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

// One thing wrong with one entry. kind: repeated, weak, expired, soon, open, old; `set` tells one shared password from
// another; `left`: it was said to stay as it is.
struct Finding { QString id, title, user, kind, text, note; int set = 0; bool left = false; };
inline QList<Finding> audit(const Vault& v, qint64 now, int* entries = nullptr) {
    struct Seen { Entry e; QByteArray mark; qint64 since; QStringList left; double bits; };
    QList<Seen> all;
    QMap<QByteArray, QStringList> same;                             // by a hash: the passwords themselves are not gathered
    const QByteArray salt = random(16);
    v.eachKept([&](const Vault::Kept& k) {
        Seen s{k.entry, {}, k.since, k.left, 0};
        if (!k.password.isEmpty()) {
            QByteArray utf = k.password.toUtf8();
            s.mark = hmac(GCRY_MD_SHA256, salt, utf), s.bits = strength(k.password);
            wipe(utf);
            same[s.mark].append(k.entry.title);
        }
        all.append(s);
    });
    if (entries) *entries = int(all.size());
    auto day = [](qint64 t, const char* f) { return QLocale::c().toString(QDateTime::fromSecsSinceEpoch(t), QString(f)); };
    QMap<QByteArray, int> sets;
    QList<Finding> out;
    for (const Seen& s : all) {
        const Entry& e = s.e;
        auto add = [&](const char* kind, const QString& text, const QString& note, int set = 0) { out.append({e.id, e.title, e.user, kind, text, note, set, s.left.contains(QString(kind))}); };
        if (!s.mark.isEmpty()) {
            if (const qsizetype n = same[s.mark].size(); n > 1) {
                if (!sets.contains(s.mark)) sets[s.mark] = int(sets.size()) + 1;
                add("repeated", QString("the same password in %1 entries").arg(n), s.since > 0 ? "since " + day(s.since, "MMM yyyy") : QString(), sets[s.mark]);
            }
            if (s.bits < 50) add("weak", QString("weak, about %1 bits").arg(qRound(s.bits)), QString("about %1 bits").arg(qRound(s.bits)));
        }
        if (e.expires && e.expiry <= now) add("expired", "expired " + day(e.expiry, "d MMM yyyy"), day(e.expiry, "d MMM yyyy"));
        else if (e.expires && e.expiry <= now + 30 * 86400) add("soon", "expires " + day(e.expiry, "d MMM yyyy"), day(e.expiry, "d MMM yyyy"));
        if (!s.mark.isEmpty() && e.url.startsWith("http://", Qt::CaseInsensitive)) add("open", "the site's address is not encrypted (http)", "http://");
        if (const qint64 years = (now - s.since) / (365LL * 86400); !s.mark.isEmpty() && s.since > 0 && years >= 2) add("old", QString("the same password for %1 years").arg(years), QString("since %1, %2 years").arg(day(s.since, "yyyy")).arg(years));
    }
    static const QStringList order = {"repeated", "weak", "expired", "soon", "open", "old"};
    std::stable_sort(out.begin(), out.end(), [](const Finding& a, const Finding& b) { return a.kind == b.kind ? a.set < b.set : order.indexOf(a.kind) < order.indexOf(b.kind); });
    return out;
}

}  // namespace lk
