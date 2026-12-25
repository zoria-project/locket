// apptheme.hpp — the desktop's live look for ZORIA's own apps (DRAGNET, INDEX, the music player): the successor of scripts/apptheme.py.
//
// The shell writes every colour and font of its theme to $XDG_STATE_HOME/zoria/app-theme.json whenever a preset, a
// colour pack or the wallpaper's palette changes it (services/AppTheme.qml). load() reads it over the classic dark look;
// a value of the wrong kind keeps the default. watch() calls back with the new theme when the file changes, so an open
// app restyles with the desktop.
#pragma once
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QFileSystemWatcher>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QRegularExpression>
#include <QStandardPaths>
#include <QDateTime>
#include <QString>
#include <QTimer>
#include <QVariantMap>

#include <cmath>
#include <functional>

namespace apptheme {

struct Theme {
    QString preset;
    bool dark = true;
    QString bg = "#0c0d0f", bgAlt = "#121417", bgRaised = "#1a1c1f", surface = "#0c0d0f";
    QString fg = "#e8ecf0", fgDim = "#82868c", fgFaint = "#4a4d52";
    QString line = "#c9cdd2", lineDim = "#2e3136";
    QString accent = "#e8ecf0", onAccent = "#0c0d0f", critical = "#ff5f46", amber = "#ffcd50", live = "#e8ecf0";
    QString font = "Iosevka Nerd Font", fontDisplay = "Less Perfect DOS VGA";
    int fontSmall = 12, fontNormal = 14, fontLarge = 16, radius = 0, gap = 8, pad = 10, uiScale = 100;
    QString surfaceStyle = "hud", iconStyle = "theme", iconTheme = "";
};

// where the shell has written its look. A ZORIA session keeps it in its profile's own state folder and names that in
// ZORIA_PROFILE_STATE (REVISH_ or ZAIAC_PROFILE_STATE under the shell's earlier names); XDG_STATE_HOME points there too,
// but not for a program started from outside the session's own environment (a service, another terminal). One that knows
// neither takes the look written last among the profiles': the one of the session that runs, not of one long gone.
inline QString path() {
    auto in = [](const QString& state) {
        for (const char* name : {"/zoria/app-theme.json", "/revish/app-theme.json", "/zaiac/app-theme.json"})
            if (QFile::exists(state + name)) return state + name;
        return QString();
    };
    QString state = qEnvironmentVariable("XDG_STATE_HOME");
    for (const QString& s : {qEnvironmentVariable("ZORIA_PROFILE_STATE"), qEnvironmentVariable("REVISH_PROFILE_STATE"), qEnvironmentVariable("ZAIAC_PROFILE_STATE"), state})
        if (!s.isEmpty()) if (const QString f = in(s); !f.isEmpty()) return f;
    if (state.isEmpty()) state = QDir::homePath() + "/.local/state";
    QString best = in(state);
    for (const QFileInfo& profile : QDir(state + "/zoria").entryInfoList(QDir::Dirs | QDir::NoDotAndDotDot | QDir::NoSymLinks))
        if (const QString f = in(profile.filePath()); !f.isEmpty() && (best.isEmpty() || QFileInfo(f).lastModified() > QFileInfo(best).lastModified())) best = f;
    return best.isEmpty() ? state + "/zoria/app-theme.json" : best;
}

// what load() last read: watch() starts from it, so a change written while the window was still being built is not lost
inline QByteArray& lastRead() { static QByteArray text; return text; }

inline Theme load() {
    Theme t;
    lastRead().clear();
    QFile f(path());
    if (!f.open(QIODevice::ReadOnly)) return t;
    lastRead() = f.readAll();
    QJsonParseError err;
    QJsonDocument doc = QJsonDocument::fromJson(lastRead(), &err);
    if (err.error != QJsonParseError::NoError || !doc.isObject()) return t;
    QJsonObject o = doc.object();
    static const QRegularExpression hex("^#[0-9a-fA-F]{6}$");
    auto colour = [&](const char* k, QString& v) { auto x = o.value(k); if (x.isString() && hex.match(x.toString()).hasMatch()) v = x.toString(); };
    auto text = [&](const char* k, QString& v) { auto x = o.value(k); if (x.isString() && !x.toString().isEmpty()) v = x.toString(); };
    auto number = [&](const char* k, int& v) { auto x = o.value(k); if (x.isDouble()) v = int(x.toDouble()); };
    text("preset", t.preset);
    if (o.value("dark").isBool()) t.dark = o.value("dark").toBool();
    colour("bg", t.bg), colour("bgAlt", t.bgAlt), colour("bgRaised", t.bgRaised), colour("surface", t.surface);
    colour("fg", t.fg), colour("fgDim", t.fgDim), colour("fgFaint", t.fgFaint), colour("line", t.line), colour("lineDim", t.lineDim);
    colour("accent", t.accent), colour("onAccent", t.onAccent), colour("critical", t.critical), colour("amber", t.amber), colour("live", t.live);
    text("font", t.font), text("fontDisplay", t.fontDisplay), text("surfaceStyle", t.surfaceStyle);
    text("iconStyle", t.iconStyle), text("iconTheme", t.iconTheme);
    number("fontSmall", t.fontSmall), number("fontNormal", t.fontNormal), number("fontLarge", t.fontLarge);
    number("radius", t.radius), number("gap", t.gap), number("pad", t.pad), number("uiScale", t.uiScale);
    return t;
}

// every value, under the file's names (for a look, and the tests)
inline QJsonObject json(const Theme& t) {
    return {{"preset", t.preset}, {"dark", t.dark}, {"bg", t.bg}, {"bgAlt", t.bgAlt}, {"bgRaised", t.bgRaised}, {"surface", t.surface},
            {"fg", t.fg}, {"fgDim", t.fgDim}, {"fgFaint", t.fgFaint}, {"line", t.line}, {"lineDim", t.lineDim}, {"accent", t.accent},
            {"onAccent", t.onAccent}, {"critical", t.critical}, {"amber", t.amber}, {"live", t.live}, {"font", t.font},
            {"fontDisplay", t.fontDisplay}, {"fontSmall", t.fontSmall}, {"fontNormal", t.fontNormal}, {"fontLarge", t.fontLarge},
            {"radius", t.radius}, {"gap", t.gap}, {"pad", t.pad}, {"surfaceStyle", t.surfaceStyle},
            {"uiScale", t.uiScale}, {"iconStyle", t.iconStyle}, {"iconTheme", t.iconTheme}};
}

// `a` moved `t` (0..1) of the way to `b`
inline QString mix(const QString& a, const QString& b, double t) {
    QString out = "#";
    for (int i : {1, 3, 5}) {
        int x = a.mid(i, 2).toInt(nullptr, 16), y = b.mid(i, 2).toInt(nullptr, 16);
        out += QString("%1").arg(int(std::nearbyint(x + (y - x) * t)), 2, 16, QChar('0'));
    }
    return out;
}

// a colour with transparency, as Qt style sheets and CSS write it
inline QString rgba(const QString& c, double alpha) {
    return QString("rgba(%1, %2, %3, %4)").arg(c.mid(1, 2).toInt(nullptr, 16)).arg(c.mid(3, 2).toInt(nullptr, 16)).arg(c.mid(5, 2).toInt(nullptr, 16)).arg(alpha, 0, 'g');
}

// Calls `callback(load())` when the shell rewrites the theme. The file is replaced, not edited, so its folder is watched
// too; a burst of events makes one call.
inline void watch(QObject* parent, std::function<void(const Theme&)> callback) {
    QString target = path();
    QDir().mkpath(QFileInfo(target).path());
    auto* watcher = new QFileSystemWatcher(parent);
    auto* timer = new QTimer(parent);
    timer->setSingleShot(true);
    timer->setInterval(150);
    auto last = std::make_shared<QByteArray>(lastRead());
    watcher->addPath(QFileInfo(target).path());
    if (QFileInfo::exists(target)) watcher->addPath(target);
    QObject::connect(watcher, &QFileSystemWatcher::fileChanged, timer, [timer] { timer->start(); });
    QObject::connect(watcher, &QFileSystemWatcher::directoryChanged, timer, [timer] { timer->start(); });
    QObject::connect(timer, &QTimer::timeout, parent, [=] {
        QFile file(target);
        if (!file.open(QIODevice::ReadOnly)) return;
        QByteArray text = file.readAll();
        if (text != *last) { *last = text; callback(load()); }
        if (!watcher->files().contains(target) && QFileInfo::exists(target)) watcher->addPath(target);
    });
    timer->start();         // the file may have changed since load(), before anything watched it
}

}  // namespace apptheme
