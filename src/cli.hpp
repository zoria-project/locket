// cli.hpp — LOCKET without its window. A password is only ever read from the terminal (unseen) or from stdin, never from
// the command line, where every program could see it.
//
//   locket new FILE [--name NAME]                 a new, empty vault (KeePass KDBX 4)
//   locket list FILE                              what is in it, one JSON line an entry; no password
//   locket get FILE ID [FIELD]                    one field, the password unless another is named
//   locket set FILE ID|new [--group PATH]         fields as one JSON object on stdin after the password line
//   locket remove FILE ID                         to the vault's bin; from the bin, for good
//   locket code FILE ID                           the one-time code there is now
//   locket audit FILE                             what is weak, repeated, expired or old
//   locket generate [--length N] [--plain]        a new password
//   locket serve FILE [--index PATH]              answer programs as the desktop's keyring, without a window; when the
//                                                 vault gets locked and a program asks, the next line of stdin unlocks it
//   locket lock [--password] [--for KEY]… FILE…   a locked copy beside each file (gpg does it); likewise
//   locket unlock | sign | verify FILE…
//   ... --key-file PATH                           the vault's key file
#pragma once
#include "gpg.hpp"
#include "service.hpp"

#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>

#include <cstdio>
#include <iostream>
#include <termios.h>

namespace cli {
using namespace lk;

inline QString line(const char* ask) {
    termios was{};
    const bool tty = isatty(0) && tcgetattr(0, &was) == 0;
    if (tty) { fputs(ask, stderr); termios t = was; t.c_lflag &= ~tcflag_t(ECHO); tcsetattr(0, TCSAFLUSH, &t); }
    std::string s;
    std::getline(std::cin, s);
    if (tty) { tcsetattr(0, TCSAFLUSH, &was); fputc('\n', stderr); }
    const QString out = QString::fromStdString(s);
    explicit_bzero(s.data(), s.size());
    return out;
}
inline void say(const QString& s) { fputs((s + "\n").toUtf8().constData(), stdout); }
inline void say(const QJsonObject& o) { say(QString::fromUtf8(QJsonDocument(o).toJson(QJsonDocument::Compact))); }

inline bool knows(const QString& c) { return QStringList{"new", "list", "get", "set", "remove", "code", "audit", "generate", "serve", "lock", "unlock", "sign", "verify", "help", "--help", "-h"}.contains(c); }
inline int files(const QString& cmd, QStringList a) {               // one line a file; 0 when all went well
    QStringList whom;
    const bool password = a.removeAll("--password") > 0;
    for (int i; (i = int(a.indexOf("--for"))) >= 0;) { whom.append(a.value(i + 1)); a.remove(i, std::min<qsizetype>(2, a.size() - i)); }
    int bad = a.isEmpty() ? 2 : 0;
    for (const QString& f : a) try {
        if (cmd == "verify") { const gpg::Verdict v = gpg::verify(f); say(QJsonObject{{"file", f}, {"state", v.state}, {"signer", v.signer}, {"fp", v.fp}, {"trust", v.trust}, {"note", v.note}}); if (v.state != "good") bad = 1; }
        else say("ok " + cmd + " " + (cmd == "lock" ? gpg::lock(f, whom, password) : cmd == "unlock" ? gpg::unlock(f) : gpg::sign(f)));
    } catch (const Error& e) { say("error " + cmd + ": " + e.text()); bad = 1; }
    return bad;
}
inline int run(QStringList a) {
    if (a.first() == "help" || a.first() == "--help" || a.first() == "-h") {
        say(QString("locket                                 the window\nlocket new FILE | list FILE | get FILE ID [FIELD] | set FILE ID|new | remove FILE ID | code FILE ID | audit FILE\n"
                    "locket generate [--length N] [--plain]\nlocket lock [--password] [--for KEY] FILE... | unlock FILE... | sign FILE... | verify FILE...\nlocket serve FILE                      the desktop's keyring, without a window\nThe vault's password is asked for, or read from stdin; --key-file PATH names its key file."));
        return 0;
    }
    if (QStringList{"lock", "unlock", "sign", "verify"}.contains(a.first())) { const QString c = a.takeFirst(); try { return files(c, a); } catch (const Error& e) { say("error " + c + ": " + e.text()); return 1; } }
    auto option = [&](const QString& name) { const int i = int(a.indexOf(name)); if (i < 0 || i + 1 >= a.size()) return QString(); const QString v = a[i + 1]; a.remove(i, 2); return v; };
    try {
        const QString cmd = a.takeFirst(), keyPath = option("--key-file"), group = option("--group"), name = option("--name"), length = option("--length"), index = option("--index");
        if (cmd == "generate") { Recipe r; if (!length.isEmpty()) r.length = length.toInt(); r.plain = a.contains("--plain"); say(generate(r)); return 0; }
        if (a.isEmpty()) throw Error("which vault?");
        const QString file = a.takeFirst();
        QByteArray keyFile;
        if (!keyPath.isEmpty()) { QFile f(keyPath); if (!f.open(QIODevice::ReadOnly)) throw Error("cannot read the key file"); keyFile = f.readAll(); }
        QString pw = line("Password: ");
        QByteArray key = Vault::composite(pw, keyFile);
        if (cmd == "new") {
            if (QFileInfo::exists(file)) throw Error("there is a file of that name already");
            if (pw.isEmpty() && keyFile.isEmpty()) throw Error("a vault needs a password or a key file");
            if (isatty(0) && line("Again: ") != pw) throw Error("the two were not the same");
            Vault v = Vault::create(file, name.isEmpty() ? QFileInfo(file).completeBaseName() : name, key);
            v.save();
            return 0;
        }
        const bool pw0 = pw.isEmpty() && keyFile.isEmpty();             // no password: it starts locked
        wipe(pw);
        if (cmd == "serve") {
            Keeper keeper;
            keeper.lockMinutes = 0;
            keeper.setPath(file);
            KeyringService service(keeper, index);
            service.askToUnlock = [&] {
                std::string s;
                if (!std::getline(std::cin, s)) { service.dismissed(); return; }
                try { keeper.unlock(Vault::composite(QString::fromStdString(s), keyFile)); } catch (const Error& e) { fputs(("locket: " + e.text() + "\n").toUtf8().constData(), stderr); service.dismissed(); }
            };
            if (!pw0) keeper.unlock(key);
            if (!service.start(QDBusConnection::sessionBus())) throw Error("another keyring is answering already");
            say(QString("serving"));
            fflush(stdout);
            return QCoreApplication::exec();
        }
        Vault v = Vault::open(file, key);
        wipe(key);
        auto id = [&] { if (a.isEmpty()) throw Error("which entry?"); return a.first(); };
        if (cmd == "list") {
            for (const Entry& e : v.entries()) {
                QJsonObject o{{"id", e.id}, {"group", e.group}, {"title", e.title}, {"user", e.user}, {"url", e.url}, {"notes", e.notes}, {"tags", e.tags}, {"history", e.history},
                              {"password", e.hasPassword}, {"otp", e.hasOtp}, {"binned", e.binned}, {"created", e.created}, {"modified", e.modified}, {"expiry", e.expiry}};
                QJsonObject f;
                for (auto it = e.fields.begin(); it != e.fields.end(); ++it) f[it.key()] = e.guarded.contains(it.key()) ? QJsonValue() : QJsonValue(*it);
                o["fields"] = f;
                QJsonArray files;
                for (const Attachment& x : e.files) files.append(QJsonObject{{"name", x.name}, {"size", x.size}});
                o["files"] = files;
                say(o);
            }
        } else if (cmd == "get") { if (!v.has(id())) throw Error("there is no such entry"); say(v.value(id(), a.value(1, "Password"))); }
        else if (cmd == "set") {
            const QJsonObject o = QJsonDocument::fromJson(QByteArray::fromStdString(std::string(std::istreambuf_iterator<char>(std::cin), {}))).object();
            if (o.isEmpty()) throw Error("no fields came on stdin");
            QMap<QString, QString> f;
            for (auto it = o.begin(); it != o.end(); ++it) f[it.key()] = it->isNull() ? QString() : it->toString("");
            const QStringList guarded = {"otp"};
            if (id() == "new") say(v.add(group, f, guarded)); else v.set(id(), f, guarded);
            v.save();
        } else if (cmd == "remove") { v.remove(id()); v.save(); }
        else if (cmd == "code") { const qint64 now = QDateTime::currentSecsSinceEpoch(); say(Otp::parse(otpText(v, id())).at(now)); }
        else if (cmd == "audit") {
            for (const Finding& f : audit(v, QDateTime::currentSecsSinceEpoch()))
                if (!f.left) say(QJsonObject{{"id", f.id}, {"title", f.title}, {"kind", f.kind}, {"text", f.text}});
        }
        else throw Error("no such command: " + cmd);
        return 0;
    } catch (const Error& e) { fputs(("locket: " + e.text() + "\n").toUtf8().constData(), stderr); return 1; }
}
}  // namespace cli
