// system.hpp — LOCKET and the desktop around it: the keyring that is there already (looked into and copied from, never
// changed), the clipboard that empties itself, and the switch that makes LOCKET the keyring programs ask.
#pragma once
#include "service.hpp"

#include <QEventLoop>
#include <QProcess>
#include <QStandardPaths>

#include <array>
#include <csignal>
#include <fcntl.h>
#include <sys/wait.h>

namespace lk {

inline QString configDir() { return QStandardPaths::writableLocation(QStandardPaths::GenericConfigLocation); }
inline QString dataDir() { return QStandardPaths::writableLocation(QStandardPaths::GenericDataLocation); }
inline QString stateDir() { const QByteArray s = qgetenv("XDG_STATE_HOME"); return (s.isEmpty() ? QDir::homePath() + "/.local/state" : QString::fromLocal8Bit(s)) + "/locket"; }

// ---------------------------------------------------------------------------------------------- the keyring that is there
class OtherKeyring : public QObject {
    Q_OBJECT
public:
    struct Item { QString path, collection, label, type; Attributes attributes; qint64 modified = 0; bool locked = false; };

    explicit OtherKeyring(QDBusConnection bus) : m_bus(bus) { busTypes(); }
    // the program behind the name, empty when there is none (none is started by asking)
    QString who() const {
        if (!m_bus.isConnected() || !m_bus.interface()->isServiceRegistered(KeyringService::Name)) return {};
        const uint pid = m_bus.interface()->servicePid(KeyringService::Name).value();
        const QString exe = QFileInfo(QString("/proc/%1/exe").arg(pid)).symLinkTarget();
        if (!exe.isEmpty()) return QFileInfo(exe).fileName();
        QFile c(QString("/proc/%1/comm").arg(pid));                 // a program that hides its memory hides its path too
        return c.open(QIODevice::ReadOnly) ? QString::fromUtf8(c.readAll()).trimmed() : QString("a keyring");
    }
    QList<Item> items() {
        QList<Item> out;
        for (const QString& c : paths(get(KeyringService::Base, "org.freedesktop.Secret.Service", "Collections"))) {
            const QVariantMap p = all(c, "org.freedesktop.Secret.Collection");
            for (const QString& i : paths(p.value("Items"))) {
                const QVariantMap q = all(i, "org.freedesktop.Secret.Item");
                out.append({i, p.value("Label").toString(), q.value("Label").toString(), q.value("Type").toString(), attributes(q.value("Attributes")), qint64(q.value("Modified").toULongLong()), q.value("Locked").toBool()});
            }
        }
        return out;
    }
    // asks the keyring to unlock what is locked, through its own window; false when it was not
    bool unlock(const QStringList& what) {
        QList<QDBusObjectPath> l;
        for (const QString& w : what) l.append(QDBusObjectPath(w));
        const QDBusMessage r = call(KeyringService::Base, "org.freedesktop.Secret.Service", "Unlock", {QVariant::fromValue(l)});
        const QString prompt = r.arguments().value(1).value<QDBusObjectPath>().path();
        if (prompt == "/") return true;
        QEventLoop wait;
        m_wait = &wait;
        m_bus.connect(KeyringService::Name, prompt, "org.freedesktop.Secret.Prompt", "Completed", this, SLOT(completed(bool, QDBusVariant)));
        call(prompt, "org.freedesktop.Secret.Prompt", "Prompt", {QString()});
        QTimer::singleShot(120000, &wait, [&] { wait.exit(1); });
        const bool ok = wait.exec() == 0;
        m_wait = nullptr;
        m_bus.disconnect(KeyringService::Name, prompt, "org.freedesktop.Secret.Prompt", "Completed", this, SLOT(completed(bool, QDBusVariant)));
        return ok;
    }
    Secret secret(const QString& item) {                            // unwrapped: value and type
        if (m_session.isEmpty()) {
            const Way::Pair mine = Way::pair();
            const QDBusMessage r = call(KeyringService::Base, "org.freedesktop.Secret.Service", "OpenSession", {"dh-ietf1024-sha256-aes128-cbc-pkcs7", QVariant::fromValue(QDBusVariant(mine.open))});
            m_way = Way::with(mine, r.arguments().value(0).value<QDBusVariant>().variant().toByteArray());
            m_session = r.arguments().value(1).value<QDBusObjectPath>().path();
        }
        const QDBusMessage r = call(item, "org.freedesktop.Secret.Item", "GetSecret", {QVariant::fromValue(QDBusObjectPath(m_session))});
        Secret s = qdbus_cast<Secret>(r.arguments().value(0).value<QDBusArgument>());
        s.value = m_way.unwrap(s);
        return s;
    }

private slots:
    void completed(bool dismissed, const QDBusVariant&) { if (m_wait) m_wait->exit(dismissed ? 1 : 0); }

private:
    QDBusConnection m_bus;
    QEventLoop* m_wait = nullptr;
    QString m_session;
    Way m_way;

    QDBusMessage call(const QString& at, const char* face, const char* what, const QVariantList& args) {
        QDBusMessage m = QDBusMessage::createMethodCall(KeyringService::Name, at, face, what);
        m.setAutoStartService(false);
        m.setArguments(args);
        const QDBusMessage r = m_bus.call(m, QDBus::Block, 10000);
        if (r.type() == QDBusMessage::ErrorMessage) throw Error("the keyring did not answer: " + r.errorMessage());
        return r;
    }
    QVariant get(const QString& at, const char* face, const char* what) { return call(at, "org.freedesktop.DBus.Properties", "Get", {QString(face), QString(what)}).arguments().value(0).value<QDBusVariant>().variant(); }
    QVariantMap all(const QString& at, const char* face) { return qdbus_cast<QVariantMap>(call(at, "org.freedesktop.DBus.Properties", "GetAll", {QString(face)}).arguments().value(0)); }
    static QStringList paths(const QVariant& v) { QStringList o; for (const QDBusObjectPath& p : v.canConvert<QDBusArgument>() ? qdbus_cast<QList<QDBusObjectPath>>(v.value<QDBusArgument>()) : v.value<QList<QDBusObjectPath>>()) o.append(p.path()); return o; }
    static Attributes attributes(const QVariant& v) { return v.canConvert<QDBusArgument>() ? qdbus_cast<Attributes>(v.value<QDBusArgument>()) : v.value<Attributes>(); }
};

// Copies the other keyring's items into the vault's Keyring group, in one save. What is there already with the same
// attributes is left as it is. The other keyring is only read. Returns {copied, already there, could not be read}.
inline std::array<int, 3> copyIn(OtherKeyring& from, Keeper& keeper) {
    std::array<int, 3> n{0, 0, 0};
    QStringList shut;
    for (const auto& i : from.items()) if (i.locked) shut.append(i.path);
    if (!shut.isEmpty()) from.unlock(shut);
    const QList<OtherKeyring::Item> items = from.items();
    struct New { QString group; QMap<QString, QString> f; };
    QList<New> add;
    QList<QPair<QString, Attributes>> have;
    for (const Entry& e : keeper.vault().entries()) {
        if (e.binned) continue;
        Attributes a;
        for (auto it = e.fields.begin(); it != e.fields.end(); ++it) if (it.key().startsWith(KeyringService::Attr)) a[it.key().mid(int(qstrlen(KeyringService::Attr)))] = *it;
        have.append({e.group, a});
    }
    for (const auto& i : items) {
        const QString c = QString(i.collection).simplified().replace('/', '-');
        const QString group = c.isEmpty() || c.compare("login", Qt::CaseInsensitive) == 0 || c == "session" ? KeyringService::groupOf("login") : KeyringService::groupOf(c);
        if (have.contains({group, i.attributes})) { ++n[1]; continue; }
        try {
            Secret s = from.secret(i.path);
            QMap<QString, QString> f{{"Title", i.label.isNull() ? QString("") : i.label}};
            KeyringService::putSecret(f, s.value, s.type);
            wipe(s.value);
            if (!i.type.isEmpty()) f["item type"] = i.type;
            for (auto it = i.attributes.begin(); it != i.attributes.end(); ++it) f[KeyringService::Attr + it.key()] = it->isNull() ? QString("") : *it;
            f.removeIf([](auto it) { return it->isNull(); });
            add.append({group, f});
            have.append({group, i.attributes});
        } catch (const Error&) { ++n[2]; }
    }
    if (!add.isEmpty()) keeper.change([&](Vault& v) { for (const New& x : add) v.add(x.group, x.f); });
    n[0] = int(add.size());
    return n;
}

// ---------------------------------------------------------------------------------------------- the switch
// LOCKET as the desktop's keyring from the next login on. Two files in the user's own folders say so, and taking them
// away puts everything back: the bus starts LOCKET when a program asks for the keyring, and gnome-keyring, where it runs,
// leaves that part out and keeps its others. Its keyrings are not touched.
struct Takeover {
    static QString activation() { return dataDir() + "/dbus-1/services/org.freedesktop.secrets.service"; }
    static QString dropIn() { return configDir() + "/systemd/user/gnome-keyring-daemon.service.d/locket.conf"; }
    static QByteArray read(const QString& p) { QFile f(p); return f.open(QIODevice::ReadOnly) ? f.readAll() : QByteArray(); }
    static bool on() { return read(activation()).contains("# made by LOCKET"); }
    static void write(const QString& p, const QByteArray& text) {
        QDir().mkpath(QFileInfo(p).absolutePath());
        QSaveFile f(p);
        if (!f.open(QIODevice::WriteOnly) || f.write(text) != text.size() || !f.commit()) throw Error("cannot write " + p);
    }
    static void set(bool want, const QString& program) {
        const QByteArray was = read(activation());
        if (!was.isEmpty() && !was.contains("# made by LOCKET")) throw Error(activation() + " is there already and is not LOCKET's; it was left as it is");
        if (want) {
            write(activation(), "# made by LOCKET\n[D-BUS Service]\nName=org.freedesktop.secrets\nExec=" + program.toUtf8() + " --background\n");
            write(dropIn(), "# made by LOCKET\n[Service]\nExecStart=\nExecStart=/usr/bin/gnome-keyring-daemon --foreground --components=pkcs11 --control-directory=%t/keyring\n");
        } else for (const QString& p : {activation(), dropIn()}) if (read(p).contains("# made by LOCKET")) QFile::remove(p);
    }
};

// ---------------------------------------------------------------------------------------------- the clipboard
// `locket clip SECS`: holds what comes on stdin in the clipboard, marked as a secret so clipboard histories leave it
// out, and lets go of it after SECS. A process of its own, so it still does when the window is gone long before.
inline int holdClip(int secs) {
    const QString dir = QStandardPaths::writableLocation(QStandardPaths::RuntimeLocation), pidFile = dir + "/locket-clip.pid";
    QFile in;
    if (!in.open(0, QIODevice::ReadOnly)) return 1;
    QByteArray secret = in.readAll();
    QFile old(pidFile);                                             // the one before lets go first
    if (old.open(QIODevice::ReadOnly)) {
        const qint64 pid = old.readAll().trimmed().toLongLong();
        if (pid > 1 && Takeover::read(QString("/proc/%1/cmdline").arg(pid)).contains(QByteArray(1, '\0') + "clip")) ::kill(pid_t(pid), SIGTERM);
    }
    const QByteArray tool = qEnvironmentVariableIsSet("LOCKET_TEST") ? qgetenv("LOCKET_CLIP") : QByteArray("wl-copy");
    int ends[2];
    if (tool.isEmpty() || ::pipe(ends) != 0) return 1;
    const pid_t kid = ::fork();
    if (kid == 0) {
        ::dup2(ends[0], 0), ::close(ends[0]), ::close(ends[1]);
        ::execlp(tool.constData(), tool.constData(), "--sensitive", "--foreground", "--type", "text/plain;charset=utf-8", static_cast<char*>(nullptr));
        _exit(127);
    }
    ::close(ends[0]);
    static pid_t held;
    held = kid;
    signal(SIGPIPE, SIG_IGN);
    signal(SIGTERM, [](int) { ::kill(held, SIGTERM); _exit(0); });
    for (qsizetype at = 0; at < secret.size();) { const ssize_t n = ::write(ends[1], secret.constData() + at, size_t(secret.size() - at)); if (n <= 0) break; at += n; }
    wipe(secret);
    ::close(ends[1]);
    { QSaveFile f(pidFile); if (f.open(QIODevice::WriteOnly)) { f.write(QByteArray::number(getpid())); f.commit(); } }
    int status = 0;
    for (int i = 0; i < secs * 10; ++i) {                          // something else copied in the meantime ends wl-copy by itself
        if (::waitpid(kid, &status, WNOHANG) == kid) return WIFEXITED(status) ? WEXITSTATUS(status) : 0;
        usleep(100000);
    }
    ::kill(kid, SIGTERM);
    ::waitpid(kid, &status, 0);
    return 0;
}
inline bool copySecret(const QString& text, int secs) {
    int ends[2];
    if (::pipe2(ends, O_CLOEXEC) != 0) return false;
    const QByteArray self = QFile::encodeName(QCoreApplication::applicationFilePath()), n = QByteArray::number(secs);
    QByteArray data = text.toUtf8();
    const pid_t kid = ::fork();
    if (kid < 0) { ::close(ends[0]), ::close(ends[1]); return false; }
    if (kid == 0) {
        if (::fork() != 0) _exit(0);                                // nobody's child: it outlives the window
        ::setsid();
        ::dup2(ends[0], 0);
        ::execl(self.constData(), self.constData(), "clip", n.constData(), static_cast<char*>(nullptr));
        _exit(127);
    }
    ::waitpid(kid, nullptr, 0);
    ::close(ends[0]);
    const bool ok = ::write(ends[1], data.constData(), size_t(data.size())) == data.size();
    ::close(ends[1]);
    wipe(data);
    return ok;
}

}  // namespace lk
