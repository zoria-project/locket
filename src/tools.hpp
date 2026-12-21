// tools.hpp — the small ones: one-time codes (RFC 4226 and 6238), new passwords, and what is wrong with the ones there are.
#pragma once
#include "kdbx.hpp"

#include <QSet>
#include <QUrl>
#include <QUrlQuery>

#include <cmath>

namespace lk {

inline QByteArray base32(const QString& text) {
    QByteArray out;
    quint32 bits = 0;
    int have = 0;
    for (QChar ch : text.toUpper()) {
        if (ch == '=' || ch.isSpace() || ch == '-') continue;
        const int v = int(QLatin1String("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567").indexOf(ch));
        if (v < 0) throw Error("the code's secret is not in base32");
        bits = bits << 5 | quint32(v);
        have += 5;
        if (have >= 8) { have -= 8; out += char(bits >> have & 0xff); }
    }
    return out;
}

struct Otp {
    QByteArray key;
    int algo = GCRY_MD_SHA1, digits = 6, period = 30;
    QString issuer;
    // an otpauth://totp/… link, or the bare secret a site shows beside its picture
    static Otp parse(const QString& text) {
        Otp o;
        const QString t = text.trimmed();
        if (!t.startsWith("otpauth:", Qt::CaseInsensitive)) o.key = base32(t);
        else {
            const QUrl u(t);
            if (u.host().compare("totp", Qt::CaseInsensitive) != 0) throw Error("only codes that change with the time are known here (totp)");
            const QUrlQuery q(u);
            o.key = base32(q.queryItemValue("secret"));
            const QString a = q.queryItemValue("algorithm").toUpper().remove('-');
            if (a == "SHA256") o.algo = GCRY_MD_SHA256;
            else if (a == "SHA512") o.algo = GCRY_MD_SHA512;
            else if (!a.isEmpty() && a != "SHA1") throw Error("the code's algorithm is not known here: " + a);
            if (q.hasQueryItem("digits")) o.digits = q.queryItemValue("digits").toInt();
            if (q.hasQueryItem("period")) o.period = q.queryItemValue("period").toInt();
            o.issuer = q.queryItemValue("issuer", QUrl::FullyDecoded);
        }
        if (o.key.isEmpty()) throw Error("the code has no secret");
        if (o.digits < 6 || o.digits > 9 || o.period < 5 || o.period > 3600) throw Error("the code's settings are out of all measure");
        return o;
    }
    QString at(qint64 secs) const {
        QByteArray counter(8, 0);
        qToBigEndian<quint64>(quint64(secs / period), counter.data());
        const QByteArray h = hmac(algo, key, counter);
        const int from = h.back() & 0x0f;
        const quint32 v = qFromBigEndian<quint32>(h.constData() + from) & 0x7fffffff;
        return QString::number(v % quint32(std::pow(10, digits) + 0.5)).rightJustified(digits, '0');
    }
    int left(qint64 secs) const { return period - int(secs % period); }
};
inline QString otpText(const Vault& v, const QString& id) { const QString o = v.value(id, "otp"); return o.isEmpty() ? v.value(id, "TimeOtp-Secret-Base32") : o; }

struct Recipe { int length = 24; bool lower = true, upper = true, digits = true, symbols = true, plain = false; };   // plain: none that look alike
inline QString lettersOf(const Recipe& r) {
    QString s;
    if (r.lower) s += "abcdefghijklmnopqrstuvwxyz";
    if (r.upper) s += "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    if (r.digits) s += "0123456789";
    if (r.symbols) s += "!#$%&*+,-./:;=?@^_~";
    if (r.plain) for (QChar c : QString("0OoIl1|5S2Z8B")) s.remove(c);
    return s;
}
// every kind asked for is in it: a whole password is thrown again until it is, which leaves the ones allowed equally likely
inline QString generate(const Recipe& r) {
    const QString all = lettersOf(r);
    const int kinds = int(r.lower) + int(r.upper) + int(r.digits) + int(r.symbols);
    if (all.isEmpty() || r.length < std::max(4, kinds) || r.length > 512) throw Error("a password needs a length from 4 to 512 and at least one kind of letter");
    for (;;) {
        QString s;
        for (int i = 0; i < r.length; ++i) s += all[randomBelow(quint32(all.size()))];
        bool lo = false, up = false, di = false, sy = false;
        for (QChar c : s) (c.isLower() ? lo : c.isUpper() ? up : c.isDigit() ? di : sy) = true;
        if (lo == r.lower && up == r.upper && di == r.digits && sy == r.symbols) return s;
    }
}
inline double bitsOf(const Recipe& r) { return r.length * std::log2(std::max<qsizetype>(1, lettersOf(r).size())); }

// A rough number of bits for a password someone made up: the letters it draws on, less for runs, repeats and years. An
// estimate, and said to be one: it knows no dictionary.
inline double strength(const QString& p) {
    if (p.isEmpty()) return 0;
    int pool = 0;
    bool lo = false, up = false, di = false, sy = false, other = false;
    for (QChar c : p) { if (c.unicode() > 127) other = true; else if (c.isLower()) lo = true; else if (c.isUpper()) up = true; else if (c.isDigit()) di = true; else sy = true; }
    pool = lo * 26 + up * 26 + di * 10 + sy * 33 + other * 60;
    double units = 1;
    for (int i = 1; i < p.size(); ++i) {
        const int step = p[i].toLower().unicode() - p[i - 1].toLower().unicode();
        const bool run = i > 1 && step == p[i - 1].toLower().unicode() - p[i - 2].toLower().unicode() && std::abs(step) <= 1;
        units += step == 0 || run ? 0.25 : 1;
    }
    double bits = units * std::log2(std::max(2, pool));
    for (int n = 1; n <= p.size() / 2; ++n) if (p.size() % n == 0 && p.left(n).repeated(int(p.size() / n)) == p) { bits = std::min(bits, strength(p.left(n)) + 2); break; }
    const bool wordy = lo && !sy && !other && p.size() < 14;       // a word, a capital, a year: the commonest shape there is
    return wordy ? bits * 0.6 : bits;
}

struct Finding { QString id, title, kind, text; };                  // kind: repeated, weak, expired, soon, old, open
inline QList<Finding> audit(const Vault& v, qint64 now) {
    QList<Finding> out;
    QMap<QByteArray, QStringList> seen;                             // by a hash: the passwords themselves are not gathered
    const QList<Entry> all = v.entries();
    const QByteArray salt = random(16);
    QMap<QString, QByteArray> mark;
    for (const Entry& e : all) {
        if (e.binned || !e.hasPassword) continue;
        QString p = v.value(e.id, "Password");
        mark[e.id] = hmac(GCRY_MD_SHA256, salt, p.toUtf8());
        seen[mark[e.id]].append(e.title);
        const double bits = strength(p);
        if (bits < 50) out.append({e.id, e.title, "weak", QString("weak, about %1 bits").arg(qRound(bits))});
    }
    for (const Entry& e : all) {
        if (e.binned) continue;
        if (mark.contains(e.id) && seen[mark[e.id]].size() > 1) out.append({e.id, e.title, "repeated", QString("the same password in %1 entries").arg(seen[mark[e.id]].size())});
        if (e.expires && e.expiry <= now) out.append({e.id, e.title, "expired", "expired " + QDateTime::fromSecsSinceEpoch(e.expiry).toString("d MMM yyyy")});
        else if (e.expires && e.expiry <= now + 30 * 86400) out.append({e.id, e.title, "soon", "expires " + QDateTime::fromSecsSinceEpoch(e.expiry).toString("d MMM yyyy")});
        if (e.hasPassword && e.modified && now - e.modified > 730LL * 86400) out.append({e.id, e.title, "old", QString("unchanged for %1 years").arg((now - e.modified) / (365LL * 86400))});
        if (e.hasPassword && e.url.startsWith("http://", Qt::CaseInsensitive)) out.append({e.id, e.title, "open", "the site's address is not encrypted (http)"});
    }
    static const QStringList order = {"repeated", "weak", "expired", "soon", "open", "old"};
    std::stable_sort(out.begin(), out.end(), [](const Finding& a, const Finding& b) { return order.indexOf(a.kind) < order.indexOf(b.kind); });
    return out;
}

}  // namespace lk
