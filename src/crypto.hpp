// crypto.hpp — what LOCKET asks of libgcrypt (gpg's own library), and nothing it works out by itself: hashes, HMAC,
// AES-256-CBC, ChaCha20, Salsa20, Argon2 and the kernel's randomness, as calls on byte arrays. Every failure throws.
#pragma once
#include <QByteArray>
#include <QString>

#include <gcrypt.h>
#include <sys/prctl.h>
#include <sys/random.h>
#include <sys/resource.h>

#include <cerrno>
#include <stdexcept>
#include <vector>

namespace lk {

struct Error : std::runtime_error {
    explicit Error(const QString& s) : std::runtime_error(s.toStdString()) {}
    QString text() const { return QString::fromUtf8(what()); }
};

inline void wipe(QByteArray& b) {
    if (!b.isEmpty()) explicit_bzero(b.data(), size_t(b.size()));   // data() is this array's own copy
    b.clear();
}
inline void wipe(QString& s) {
    if (!s.isEmpty()) explicit_bzero(s.data(), size_t(s.size()) * sizeof(QChar));
    s.clear();
}

inline void check(gcry_error_t e, const char* what) {
    if (e) throw Error(QString("%1: %2").arg(QLatin1String(what), QString::fromUtf8(gcry_strerror(e))));
}

// once, before anything else; also: no core dumps, and no other program of yours may read this one's memory
inline void begin() {
    static bool done = false;
    if (done) return;
    done = true;
    prctl(PR_SET_DUMPABLE, 0);
    const rlimit none{0, 0};
    setrlimit(RLIMIT_CORE, &none);
    if (!gcry_check_version("1.10.0")) throw Error("libgcrypt 1.10 or newer is needed");
    gcry_control(GCRYCTL_DISABLE_SECMEM, 0);
    gcry_control(GCRYCTL_INITIALIZATION_FINISHED, 0);
}

inline QByteArray random(int n) {
    QByteArray out(n, Qt::Uninitialized);
    for (int at = 0; at < n;) {
        const ssize_t got = getrandom(out.data() + at, size_t(n - at), 0);
        if (got < 0) { if (errno == EINTR) continue; throw Error("the kernel gave no randomness"); }
        at += int(got);
    }
    return out;
}
// a number below `limit`, every one as likely as the next
inline quint32 randomBelow(quint32 limit) {
    const quint32 usable = quint32((quint64(1) << 32) / limit * limit - 1);
    for (;;) {
        quint32 v;
        const QByteArray r = random(4);
        memcpy(&v, r.constData(), 4);
        if (v <= usable) return v % limit;
    }
}

inline QByteArray hash(int algo, const QByteArray& data) {
    QByteArray out(int(gcry_md_get_algo_dlen(algo)), Qt::Uninitialized);
    gcry_md_hash_buffer(algo, out.data(), data.constData(), size_t(data.size()));
    return out;
}
inline QByteArray sha256(const QByteArray& d) { return hash(GCRY_MD_SHA256, d); }
inline QByteArray sha512(const QByteArray& d) { return hash(GCRY_MD_SHA512, d); }

inline QByteArray hmac(int algo, const QByteArray& key, const QByteArray& data) {
    gcry_md_hd_t h;
    check(gcry_md_open(&h, algo, GCRY_MD_FLAG_HMAC), "HMAC");
    const gcry_error_t e = gcry_md_setkey(h, key.constData(), size_t(key.size()));
    if (e) { gcry_md_close(h); check(e, "HMAC key"); }
    gcry_md_write(h, data.constData(), size_t(data.size()));
    QByteArray out(reinterpret_cast<const char*>(gcry_md_read(h, algo)), int(gcry_md_get_algo_dlen(algo)));
    gcry_md_close(h);
    return out;
}
// the same whatever the time it takes says about where two differ
inline bool same(const QByteArray& a, const QByteArray& b) {
    if (a.size() != b.size()) return false;
    unsigned char d = 0;
    for (int i = 0; i < a.size(); ++i) d |= static_cast<unsigned char>(a[i] ^ b[i]);
    return d == 0;
}

class Cipher {
public:
    Cipher(int algo, int mode, const QByteArray& key, const QByteArray& iv) {
        check(gcry_cipher_open(&m_h, algo, mode, 0), "cipher");
        gcry_error_t e = gcry_cipher_setkey(m_h, key.constData(), size_t(key.size()));
        if (!e && !iv.isEmpty()) e = gcry_cipher_setiv(m_h, iv.constData(), size_t(iv.size()));
        if (e) { gcry_cipher_close(m_h); check(e, "cipher key"); }
    }
    ~Cipher() { gcry_cipher_close(m_h); }
    Cipher(const Cipher&) = delete;
    Cipher& operator=(const Cipher&) = delete;
    void encrypt(QByteArray& d) { if (!d.isEmpty()) check(gcry_cipher_encrypt(m_h, d.data(), size_t(d.size()), nullptr, 0), "encrypt"); }
    void decrypt(QByteArray& d) { if (!d.isEmpty()) check(gcry_cipher_decrypt(m_h, d.data(), size_t(d.size()), nullptr, 0), "decrypt"); }
private:
    gcry_cipher_hd_t m_h = nullptr;
};

inline void pad(QByteArray& d) { const int n = 16 - int(d.size() % 16); d.append(QByteArray(n, char(n))); }
inline void unpad(QByteArray& d) {
    const int n = d.isEmpty() ? 0 : static_cast<unsigned char>(d.back());
    if (n < 1 || n > 16 || n > d.size() || d.size() % 16) throw Error("the data is damaged (padding)");
    for (int i = 1; i <= n; ++i) if (static_cast<unsigned char>(d[d.size() - i]) != n) throw Error("the data is damaged (padding)");
    d.chop(n);
}
inline QByteArray aesCbc(const QByteArray& key, const QByteArray& iv, QByteArray d, bool encrypt) {
    Cipher c(key.size() == 16 ? GCRY_CIPHER_AES128 : GCRY_CIPHER_AES256, GCRY_CIPHER_MODE_CBC, key, iv);
    if (encrypt) { pad(d); c.encrypt(d); return d; }
    if (d.size() % 16) throw Error("the data is damaged (length)");
    c.decrypt(d);
    unpad(d);
    return d;
}
inline QByteArray chacha20(const QByteArray& key, const QByteArray& nonce, QByteArray d) {
    Cipher c(GCRY_CIPHER_CHACHA20, GCRY_CIPHER_MODE_STREAM, key, nonce);
    c.encrypt(d);
    return d;
}

inline QByteArray argon2(bool id, const QByteArray& secret, const QByteArray& salt, quint64 passes, quint64 kib, quint32 lanes) {
    const unsigned long param[4] = {32, static_cast<unsigned long>(passes), static_cast<unsigned long>(kib), lanes};
    gcry_kdf_hd_t h;
    check(gcry_kdf_open(&h, GCRY_KDF_ARGON2, id ? GCRY_KDF_ARGON2ID : GCRY_KDF_ARGON2D, param, 4, secret.constData(), size_t(secret.size()),
                        salt.constData(), size_t(salt.size()), nullptr, 0, nullptr, 0), "Argon2");
    QByteArray out(32, Qt::Uninitialized);
    gcry_error_t e = gcry_kdf_compute(h, nullptr);
    if (!e) e = gcry_kdf_final(h, size_t(out.size()), out.data());
    gcry_kdf_close(h);
    check(e, "Argon2");
    return out;
}
// KeePass's older way from a password to a key: the two halves encrypted over and over
inline QByteArray aesKdf(const QByteArray& secret, const QByteArray& salt, quint64 rounds) {
    Cipher c(GCRY_CIPHER_AES256, GCRY_CIPHER_MODE_ECB, salt, {});
    QByteArray d = secret;
    for (quint64 i = 0; i < rounds; ++i) c.encrypt(d);
    return sha256(d);
}

}  // namespace lk
