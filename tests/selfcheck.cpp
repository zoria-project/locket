// selfcheck.cpp — the vault's and the codes' insides, against published numbers and against a file made elsewhere.
#include "../src/tools.hpp"
#include <cstdio>
using namespace lk;
static int bad = 0;
#define IS(a, b) do { const auto got_ = (a); const decltype(got_) want_ = (b); if (!(got_ == want_)) { ++bad; printf("line %d: %s\n", __LINE__, #a); } } while (0)
template <class F> bool throws(F f) { try { f(); return false; } catch (const Error&) { return true; } }
int main(int argc, char** argv) {
    begin();
    // RFC 6238, appendix B
    Otp o; o.digits = 8;
    const QByteArray d = "12345678901234567890";
    struct { qint64 t; const char *a, *b, *c; } rfc[] = {{59, "94287082", "46119246", "90693936"}, {1111111109, "07081804", "68084774", "25091201"}, {20000000000, "65353130", "77737706", "47863826"}};
    for (auto& r : rfc) {
        o.algo = GCRY_MD_SHA1, o.key = d; IS(o.at(r.t), QString(r.a));
        o.algo = GCRY_MD_SHA256, o.key = (d + d).left(32); IS(o.at(r.t), QString(r.b));
        o.algo = GCRY_MD_SHA512, o.key = (d + d + d + d).left(64); IS(o.at(r.t), QString(r.c));
    }
    IS(base32("GEZD GNBV-gy3tqojqgezdgnbvgy3tqojq"), d);
    IS(throws([] { Otp::parse("otpauth://hotp/x?secret=GEZDGNBV"); }), true);
    IS(throws([] { Otp::parse("not base32!"); }), true);
    IS(Otp::parse("otpauth://totp/A:b?secret=GEZDGNBV&digits=8&period=60&algorithm=SHA256").period, 60);
    // Argon2id, RFC 9106's parameters without its secret and data: argon2(1) gives the same
    IS(argon2(true, "password", "somesalt", 2, 65536, 1).toHex(), QByteArray("09316115d5cf24ed5a15a31a3ba326e5cf32edc24702987c02b6566f61913cf7"));
    // passwords
    for (int i = 0; i < 300; ++i) {
        Recipe r; r.length = 4 + i % 30; r.plain = i % 2;
        const QString p = generate(r);
        IS(int(p.size()), r.length);
        for (QChar c : p) if (!lettersOf(r).contains(c)) { ++bad; puts("a letter from outside"); }
    }
    IS(strength("aaaaaaaaaaaaaaaa") < 40, true); IS(strength("Password2024") < 50, true); IS(strength("abcdefghijklmnop") < 50, true); IS(strength("k7#Qz!m2Wp@9xL&vB4t") > 90, true);
    if (argc < 2) return bad;
    // a whole life of a vault in the folder given
    const QString dir = argv[1], path = dir + "/life.kdbx";
    const QByteArray k = Vault::composite("zażółć 🔑", {}), k2 = Vault::composite("other", QByteArray(32, 'k'));
    Vault v = Vault::create(path, "Life & <death>", k, 1024, 1);
    const QString nasty = "  <a>&amp;]]>\"'\t\nżółć 🐈 ";
    const QString id = v.add("One/Two", {{"Title", nasty}, {"Password", "   "}, {"UserName", "u"}, {"Mine", nasty}, {"otp", "GEZDGNBV"}}, {"Mine", "otp"});
    v.attach(id, "a.bin", QByteArray("\0\1\2", 3)); v.attach(id, "b.bin", QByteArray(3000000, 'z'));
    v.save();
    IS(throws([&] { Vault::open(path, k2); }), true);
    Vault w = Vault::open(path, k);
    IS(w.name(), QString("Life & <death>")); IS(w.value(id, "Title"), nasty); IS(w.value(id, "Mine"), nasty); IS(w.value(id, "Password"), QString("   "));
    IS(w.entry(id).group, QString("One/Two")); IS(int(w.entry(id).files.size()), 2); IS(w.file(w.entry(id).files[1].ref).size(), qsizetype(3000000));
    IS(w.entry(id).fields.value("Mine"), QString()); IS(w.entry(id).guarded, QStringList{"Mine"});
    for (int i = 0; i < 15; ++i) w.set(id, {{"Password", QString::number(i)}});
    w.set(id, {{"Password", "14"}});                                // no change: no history of it
    IS(w.oldPasswords(id).first(), QString("13")); IS(w.entry(id).history, 10);
    w.detach(id, "a.bin"); w.set(id, {{"Mine", QString()}}); w.setKdf(k2, 1024, 1);
    w.save();
    IS(throws([&] { Vault::open(path, k); }), true);
    IS(throws([&] { v.dirty = true; v.save(); }), true);            // the first window does not write over the second's file
    Vault x = Vault::open(path, k2);
    IS(x.value(id, "Password"), QString("14")); IS(x.entry(id).fields.contains("Mine"), false);
    IS(x.file(x.entry(id).files.last().ref).size(), qsizetype(3000000));
    x.remove(id); IS(x.entry(id).binned, true); x.save(); x = Vault::open(path, k2); IS(x.entry(id).binned, true);
    IS(x.groups().contains("Recycle Bin"), false);
    x.remove(id); IS(x.has(id), false); x.save();
    IS(int(Vault::open(path, k2).entries().size()), 0);
    // every single damaged byte is noticed, and none crashes
    QFile f(path); if (!f.open(QIODevice::ReadOnly)) return 2; const QByteArray whole = f.readAll(); f.close();
    const QString hurt = dir + "/hurt.kdbx";
    for (qsizetype i = 0; i < whole.size() + 40; ++i) {
        QByteArray b = whole;
        if (i < whole.size()) b[i] = char(b[i] ^ 0x41); else b.truncate(whole.size() * (i - whole.size()) / 40);
        QFile h(hurt); if (!h.open(QIODevice::WriteOnly | QIODevice::Truncate)) return 2; h.write(b); h.close();
        if (!throws([&] { Vault::open(hurt, k2); })) { ++bad; printf("damage at %lld went unnoticed\n", static_cast<long long>(i)); }
    }
    printf("%lld bytes damaged one by one\n", static_cast<long long>(whole.size()));
    return bad ? 1 : 0;
}
