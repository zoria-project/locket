// gpg.hpp — keys and locked files, all of it done by gpg and OpenSSH themselves. Their own agents ask for a passphrase;
// LOCKET never sees one. Nothing is deleted or overwritten: a result is a new file beside the old one.
#pragma once
#include "crypto.hpp"

#include <QDateTime>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QProcess>
#include <QCoreApplication>
#include <QMap>
#include <QProcessEnvironment>
#include <QRegularExpression>
#include <QSet>
#include <QStringList>
#include <QUrl>

#include <algorithm>
#include <array>
#include <cstdio>
#include <fcntl.h>
#include <unistd.h>

namespace gpg {
using lk::Error;

struct Done { int code; QByteArray out, err; };
inline Done run(const QString& tool, const QStringList& args, const QByteArray& in = {}, int ms = 600000) {
    if (qEnvironmentVariableIsSet("LOCKET_TEST") && tool == "gpg") {
        const QString home = qEnvironmentVariable("GNUPGHOME");
        if (home.isEmpty() || QDir(home) == QDir(QDir::homePath() + "/.gnupg")) throw Error("inside a test without a GNUPGHOME of its own");
    }
    QProcess p;
    QProcessEnvironment e = QProcessEnvironment::systemEnvironment();
    e.insert("LC_ALL", "C.UTF-8");
    p.setProcessEnvironment(e);
    p.start(tool, args);
    if (!p.waitForStarted(5000)) throw Error(tool + " is not installed");
    if (!in.isEmpty()) p.write(in);
    p.closeWriteChannel();
    if (!p.waitForFinished(ms)) { p.kill(); p.waitForFinished(1000); throw Error(tool + " did not finish"); }
    return {p.exitStatus() == QProcess::NormalExit ? p.exitCode() : 255, p.readAllStandardOutput(), p.readAllStandardError()};
}
inline QStringList quietly(QStringList a) {                         // a test's key has no passphrase and asks nobody
    if (qEnvironmentVariableIsSet("LOCKET_TEST")) a = QStringList{"--batch", "--pinentry-mode", "loopback", "--passphrase", ""} + a;
    return a;
}
inline QString lastLine(const QByteArray& err) { const QStringList l = QString::fromUtf8(err).split('\n', Qt::SkipEmptyParts); return l.isEmpty() ? QString("it did not say why") : QString(l.last()).remove(QRegularExpression("^gpg: ")); }

struct Key { QString fp, name, kind; qint64 created = 0, expires = 0; bool mine = false, usable = true, canLock = false; QString trust; };
inline QList<Key> keys() {
    QList<Key> out;
    auto unescaped = [](QString s) { return QUrl::fromPercentEncoding(s.replace('%', "%25").replace("\\x", "%").toUtf8()); };
    QSet<QString> mine;
    QString fp;
    for (const QByteArray& l : run("gpg", {"--batch", "--with-colons", "--list-secret-keys"}).out.split('\n')) { const auto f = l.split(':'); if (f[0] == "sec") fp.clear(); else if (f[0] == "fpr" && fp.isEmpty()) mine.insert(fp = QString::fromLatin1(f.value(9))); }
    for (const QByteArray& l : run("gpg", {"--batch", "--with-colons", "--list-keys"}).out.split('\n')) {
        const auto f = l.split(':');
        if (f[0] == "pub") {
            static const QMap<QByteArray, QString> algo{{"1", "RSA"}, {"16", "ElGamal"}, {"17", "DSA"}, {"18", "ECDH"}, {"19", "ECDSA"}, {"22", "Ed25519"}};
            Key k;
            k.kind = algo.value(f.value(3), "key") + (f.value(3) == "1" ? " " + QString::fromLatin1(f.value(2)) : QString());
            k.created = f.value(5).toLongLong(), k.expires = f.value(6).toLongLong();
            k.usable = !QByteArray("red").contains(f.value(1)) || f.value(1).isEmpty();
            k.canLock = k.usable && f.value(11).contains('E');
            static const QMap<QByteArray, QString> trust{{"u", "yours"}, {"f", "trusted"}, {"m", "partly trusted"}, {"r", "revoked"}, {"e", "expired"}, {"n", "not trusted"}};
            k.trust = trust.value(f.value(1), "not verified");
            out.append(k);
        } else if (!out.isEmpty() && f[0] == "fpr" && out.last().fp.isEmpty()) { out.last().fp = QString::fromLatin1(f.value(9)); out.last().mine = mine.contains(out.last().fp); }
        else if (!out.isEmpty() && f[0] == "uid" && out.last().name.isEmpty()) out.last().name = unescaped(QString::fromUtf8(f.value(9)));
    }
    std::stable_sort(out.begin(), out.end(), [](const Key& a, const Key& b) { return a.mine > b.mine; });
    return out;
}
constexpr const char* OwnNames[] = {"LOCKET", "ZORIA LOCKET"};       // the second: made while LOCKET was a part of the shell
inline QString ownKey() { for (const char* n : OwnNames) for (const Key& k : keys()) if (k.mine && k.usable && k.name == QLatin1String(n)) return k.fp; return {}; }
inline QString makeOwnKey() {
    const Done d = run("gpg", quietly({"--quick-generate-key", "LOCKET", "default", "default", "never"}));
    const QString fp = ownKey();
    if (fp.isEmpty()) throw Error("gpg made no key: " + lastLine(d.err));
    return fp;
}
inline QByteArray exportKey(const QString& fp) { return run("gpg", {"--batch", "--armor", "--export", fp}).out; }
inline QString importKey(const QByteArray& data) {
    const Done d = run("gpg", {"--batch", "--status-fd", "1", "--import"}, data);
    for (const QByteArray& l : d.out.split('\n')) if (l.startsWith("[GNUPG:] IMPORT_OK ")) { const QString fp = QString::fromLatin1(l.split(' ').value(3)); for (const Key& k : keys()) if (k.fp == fp) return k.name; return fp; }
    throw Error("there is no key in that");
}

// a name beside the original that is not taken: NAME (2).ext, NAME (3).ext, …
inline QString freeName(const QString& want) {
    const QFileInfo i(want);
    QString p = want;
    const QString stem = i.completeBaseName().isEmpty() ? i.fileName() : i.completeBaseName(), ext = i.completeBaseName().isEmpty() || i.suffix().isEmpty() ? QString() : "." + i.suffix();
    for (int n = 2; QFileInfo::exists(p) || QFileInfo(p).isSymLink(); ++n) p = QString("%1/%2 (%3)%4").arg(i.absolutePath(), stem).arg(n).arg(ext);
    return p;
}
// gpg writes to a hidden name of its own and the result is moved to a free one, so a failure leaves nothing half-made
inline QString into(const QString& want, const QStringList& args, const QString& file, const QString& failed) {
    const QFileInfo i(want);
    const QString part = QString("%1/.%2.part-%3").arg(i.absolutePath(), i.fileName().left(200)).arg(getpid());
    const Done d = run("gpg", quietly(QStringList{"--quiet", "--status-fd", "1", "-o", part} + args + QStringList{"--", file}));
    if (d.code != 0 || !QFileInfo::exists(part)) { QFile::remove(part); throw Error(failed + ": " + lastLine(d.err)); }
    for (;;) {
        const QString to = freeName(want);
        if (::renameat2(AT_FDCWD, QFile::encodeName(part).constData(), AT_FDCWD, QFile::encodeName(to).constData(), RENAME_NOREPLACE) == 0) return to;
        if (errno == EEXIST) continue;
        if (errno == EINVAL && ::rename(QFile::encodeName(part).constData(), QFile::encodeName(to).constData()) == 0) return to;   // a drive that knows no such rename; the name was free a moment ago
        const QString why = QString::fromLocal8Bit(strerror(errno));
        QFile::remove(part);
        throw Error(failed + ": " + why);
    }
}
inline void isFile(const QString& f) { if (!QFileInfo(f).isFile()) throw Error(QFileInfo(f).fileName() + " is not a file"); }
inline QString lock(const QString& file, const QStringList& forWhom, bool password) {
    isFile(file);
    const QString name = QFileInfo(file).fileName();
    if (password) return into(file + ".gpg", {"--symmetric", "--cipher-algo", "AES256"}, file, name + " was not locked");
    QStringList a{"--trust-model", "always"};
    const QString own = ownKey();
    if (own.isEmpty()) throw Error("LOCKET has no key yet: make one on the Keys page");
    for (const QString& r : QStringList{own} + forWhom) a << "-r" << r;
    return into(file + ".gpg", a + QStringList{"--encrypt"}, file, name + " was not locked");
}
inline QString unlock(const QString& file) {
    isFile(file);
    static const QRegularExpression ends("\\.(gpg|pgp|asc)$", QRegularExpression::CaseInsensitiveOption);
    const QString plain = file.contains(ends) ? QString(file).remove(ends) : file + ".unlocked";
    return into(plain, {"--decrypt"}, file, QFileInfo(file).fileName() + " was not unlocked");
}
inline QString sign(const QString& file) {
    isFile(file);
    const QString own = ownKey();
    if (own.isEmpty()) throw Error("LOCKET has no key yet: make one on the Keys page");
    return into(file + ".sig", {"-u", own, "--detach-sign"}, file, QFileInfo(file).fileName() + " was not signed");
}
struct Verdict { QString state, signer, fp, trust, note; };          // state: good bad expired revoked unknown none
inline Verdict verify(const QString& file) {
    isFile(file);
    QString sig, data;
    if (file.endsWith(".sig") || file.endsWith(".asc")) sig = file, data = file.chopped(4);
    else for (const char* e : {".sig", ".asc"}) if (QFileInfo(file + e).isFile()) { sig = file + e, data = file; break; }
    Done d;
    if (!sig.isEmpty() && QFileInfo(data).isFile()) d = run("gpg", {"--batch", "--status-fd", "1", "--verify", "--", sig, data});
    else { d = run("gpg", {"--batch", "--status-fd", "1", "--verify", "--", file}); if (!d.out.contains("SIG ")) d = run("gpg", quietly({"--status-fd", "1", "-o", "/dev/null", "--yes", "--decrypt", "--", file})); }
    Verdict v{"none", {}, {}, {}, "no signature was found for it"};
    static const QList<std::array<const char*, 3>> kinds{{"BADSIG", "bad", "the signature does not match: the file was changed, or it is another file's"}, {"REVKEYSIG", "revoked", "signed with a key that was revoked"},
        {"EXPKEYSIG", "expired", "signed with a key that has expired"}, {"EXPSIG", "expired", "the signature has expired"}, {"GOODSIG", "good", "the signature matches"}, {"ERRSIG", "unknown", "signed with a key this computer does not have"}};
    int worst = 99;
    for (const QByteArray& l : d.out.split('\n')) {
        const QStringList f = QString::fromUtf8(l).split(' ');
        if (f.value(0) != "[GNUPG:]") continue;
        for (int i = 0; i < kinds.size(); ++i) if (f.value(1) == QLatin1String(kinds[i][0]) && i < worst) { worst = i; v.state = kinds[i][1], v.note = kinds[i][2]; if (v.state != "unknown") v.signer = f.mid(3).join(' '); else v.fp = f.last(); }
        if (f.value(1) == "VALIDSIG") v.fp = f.value(2);
        if (f.value(1).startsWith("TRUST_")) v.trust = f.value(1).mid(6).toLower();
    }
    return v;
}

// ---------------------------------------------------------------------------------------------- SSH
struct Ssh { QString path, kind, fp, comment; bool loaded = false; };
inline QString sshDir() { return qEnvironmentVariableIsSet("LOCKET_TEST") ? qEnvironmentVariable("LOCKET_SSH", "/nonexistent") : QDir::homePath() + "/.ssh"; }
inline QList<Ssh> sshKeys() {
    QList<Ssh> out;
    QByteArray agent;
    try { agent = run("ssh-add", {"-l"}, {}, 3000).out; } catch (const Error&) {}
    for (const QFileInfo& f : QDir(sshDir()).entryInfoList({"*.pub"}, QDir::Files, QDir::Name)) {
        const QStringList w = QString::fromUtf8(run("ssh-keygen", {"-l", "-f", f.filePath()}, {}, 5000).out).trimmed().split(' ');
        if (w.size() < 3) continue;
        Ssh s{f.filePath().chopped(4), QString(w.last()).remove('(').remove(')') + " " + w[0], w[1], w.mid(2, w.size() - 3).join(' '), agent.contains(w[1].toLatin1())};
        out.append(s);
    }
    return out;
}
// the passphrase is asked by LOCKET's own small window (`locket` as SSH_ASKPASS) and goes straight to ssh-keygen
inline QString makeSshKey(const QString& name, const QString& comment) {
    if (name.isEmpty() || name.contains('/') || name.startsWith('.')) throw Error("a key needs a plain file name");
    const QString path = sshDir() + "/" + name;
    if (QFileInfo::exists(path) || QFileInfo::exists(path + ".pub")) throw Error("there is a key of that name already");
    QDir().mkpath(sshDir());
    QFile::setPermissions(sshDir(), QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner);
    qputenv("SSH_ASKPASS", QFile::encodeName(QCoreApplication::applicationFilePath()));
    qputenv("SSH_ASKPASS_REQUIRE", "force");
    qputenv("LOCKET_ASKPASS", "1");
    const Done d = run("ssh-keygen", QStringList{"-q", "-t", "ed25519", "-f", path, "-C", comment} + (qEnvironmentVariableIsSet("LOCKET_TEST") ? QStringList{"-N", ""} : QStringList{}));
    qunsetenv("LOCKET_ASKPASS");
    if (d.code != 0) throw Error("ssh-keygen made no key: " + lastLine(d.err));
    return path;
}
inline void loadSshKey(const QString& path, bool in) {
    qputenv("SSH_ASKPASS", QFile::encodeName(QCoreApplication::applicationFilePath()));
    qputenv("SSH_ASKPASS_REQUIRE", "force");
    qputenv("LOCKET_ASKPASS", "1");
    const Done d = run("ssh-add", in ? QStringList{path} : QStringList{"-d", path});
    qunsetenv("LOCKET_ASKPASS");
    if (d.code != 0) throw Error(lastLine(d.err));
}
}  // namespace gpg
