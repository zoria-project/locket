// kdbx.hpp — a KeePass file (KDBX 4), read and written. The document inside is kept whole as it was read and only
// changed where something is changed, so whatever another program put there (icons, plugins' data, fields LOCKET has no
// name for) is written back as it came. Nothing half-written ever takes a file's place: the new one is made beside it,
// opened again to see that it says the same, and renamed over the old one.
#pragma once
#include "crypto.hpp"

#include <QDateTime>
#include <QDir>
#include <QDomDocument>
#include <QFile>
#include <QFileInfo>
#include <QMap>
#include <QStringList>
#include <QtEndian>
#include <QUrl>

#include <fcntl.h>
#include <unistd.h>
#include <zlib.h>

#include <algorithm>
#include <functional>
#include <memory>

namespace lk {

template <class T> inline QByteArray le(T v) { QByteArray b(int(sizeof(T)), 0); qToLittleEndian<T>(v, b.data()); return b; }
template <class T> inline T fromLe(const QByteArray& b) { if (b.size() < int(sizeof(T))) throw Error("the file is damaged (a number is short)"); return qFromLittleEndian<T>(b.constData()); }

inline QByteArray deflated(const QByteArray& d) {
    z_stream z{};
    if (deflateInit2(&z, 6, Z_DEFLATED, 16 + 15, 8, Z_DEFAULT_STRATEGY) != Z_OK) throw Error("zlib");
    QByteArray out(int(deflateBound(&z, uLong(d.size())) + 64), Qt::Uninitialized);
    z.next_in = reinterpret_cast<Bytef*>(const_cast<char*>(d.constData()));
    z.avail_in = uInt(d.size());
    z.next_out = reinterpret_cast<Bytef*>(out.data());
    z.avail_out = uInt(out.size());
    const int r = deflate(&z, Z_FINISH);
    out.resize(int(z.total_out));
    deflateEnd(&z);
    if (r != Z_STREAM_END) throw Error("the data could not be compressed");
    return out;
}
inline QByteArray inflated(const QByteArray& d) {
    z_stream z{};
    if (inflateInit2(&z, 16 + 15) != Z_OK) throw Error("zlib");
    z.next_in = reinterpret_cast<Bytef*>(const_cast<char*>(d.constData()));
    z.avail_in = uInt(d.size());
    QByteArray out;
    std::vector<char> buf(1 << 18);
    int r;
    do {
        z.next_out = reinterpret_cast<Bytef*>(buf.data());
        z.avail_out = uInt(buf.size());
        r = inflate(&z, Z_NO_FLUSH);
        out.append(buf.data(), int(buf.size() - z.avail_out));
        if (out.size() > (1 << 30)) { inflateEnd(&z); throw Error("the file unpacks to more than a gigabyte"); }
    } while (r == Z_OK);
    inflateEnd(&z);
    if (r != Z_STREAM_END) throw Error("the file is damaged (compression)");
    explicit_bzero(buf.data(), buf.size());
    return out;
}

const QByteArray AesId = QByteArray::fromHex("31c1f2e6bf714350be5805216afc5aff"), ChaChaId = QByteArray::fromHex("d6038a2b8b6f4cb5a524339a31dbb59a");
const QByteArray Argon2dId = QByteArray::fromHex("ef636ddf8c29444b91f7a9a403e30a0c"), Argon2idId = QByteArray::fromHex("9e298b1956db4773b23dfc3ec6f0a1e6");
const QByteArray AesKdfId = QByteArray::fromHex("c9d9f39a628a4460bf740d08c18a4fea"), AesKdf4Id = QByteArray::fromHex("7c02bb8279a74ac0927d114a00648238");

// KeePass's little dictionary of typed values
struct Dict {
    struct Value { quint8 type; QByteArray data; };
    QMap<QByteArray, Value> v;
    static Dict read(const QByteArray& b) {
        Dict d;
        qsizetype at = 2;
        if (b.size() < 3 || (fromLe<quint16>(b) & 0xff00) != 0x0100) throw Error("the file's key settings are of an unknown kind");
        auto take = [&](qint64 n) { if (n < 0 || n > b.size() - at) throw Error("the file is damaged (key settings)"); QByteArray x = b.mid(at, n); at += n; return x; };
        for (;;) {
            const quint8 type = quint8(take(1)[0]);
            if (!type) return d;
            const QByteArray key = take(fromLe<qint32>(take(4)));
            d.v[key] = {type, take(fromLe<qint32>(take(4)))};
        }
    }
    QByteArray write() const {
        QByteArray b = le<quint16>(0x0100);
        for (auto it = v.begin(); it != v.end(); ++it) b += char(it->type) + le<qint32>(qint32(it.key().size())) + it.key() + le<qint32>(qint32(it->data.size())) + it->data;
        return b + char(0);
    }
    quint64 number(const char* k) const { const QByteArray d = v.value(k).data; return d.size() == 8 ? fromLe<quint64>(d) : fromLe<quint32>(d); }
};

inline QString nowText() { return QString::fromLatin1(le<qint64>(QDateTime::currentSecsSinceEpoch() + 62135596800LL).toBase64()); }
inline qint64 timeOf(const QString& s) {                            // seconds since 1970, 0 when there is none
    if (s.contains('T')) return QDateTime::fromString(s, Qt::ISODate).toSecsSinceEpoch();
    const QByteArray b = QByteArray::fromBase64(s.toLatin1());
    return b.size() == 8 ? fromLe<qint64>(b) - 62135596800LL : 0;
}
inline QString timeText(qint64 secs) { return QString::fromLatin1(le<qint64>(secs + 62135596800LL).toBase64()); }

struct Attachment { QString name; qint64 size = 0; int ref = -1; };
struct Entry {                                                      // what a list and a page show; the password is asked for by itself
    QString id, group, title, user, url, notes, tags;
    bool hasPassword = false, hasOtp = false, binned = false, expires = false;
    qint64 created = 0, modified = 0, expiry = 0;
    int history = 0;
    QMap<QString, QString> fields;                                  // the others; a protected one has no value here
    QStringList guarded;
    QList<Attachment> files;
};

class Vault {
public:
    QString path;
    bool dirty = false;

    static QByteArray composite(const QString& password, const QByteArray& keyFile) {
        QByteArray utf = password.toUtf8(), k;
        if (!password.isEmpty() || keyFile.isEmpty()) k = sha256(utf);
        wipe(utf);
        if (!keyFile.isEmpty()) k += keyOf(keyFile);
        QByteArray out = sha256(k);
        wipe(k);
        return out;
    }
    // a key file as KeePass takes it: its XML kinds, 32 bytes, 64 hex digits, or any file's hash
    static QByteArray keyOf(const QByteArray& file) {
        if (file.contains("<KeyFile")) {
            QDomDocument d;
            if (d.setContent(file)) {
                const auto data = d.documentElement().firstChildElement("Key").firstChildElement("Data");
                const QString v = d.documentElement().firstChildElement("Meta").firstChildElement("Version").text();
                const QByteArray raw = data.text().simplified().remove(' ').toLatin1();
                const QByteArray key = v.startsWith("2") ? QByteArray::fromHex(raw) : QByteArray::fromBase64(raw);
                if (key.size() != 32) throw Error("the key file is damaged");
                if (v.startsWith("2") && data.hasAttribute("Hash") && sha256(key).left(4) != QByteArray::fromHex(data.attribute("Hash").toLatin1())) throw Error("the key file is damaged");
                return key;
            }
        }
        if (file.size() == 32) return file;
        if (file.size() == 64) { const QByteArray h = QByteArray::fromHex(file); if (h.size() == 32 && h.toHex() == file.toLower()) return h; }
        return sha256(file);
    }

    static Vault create(const QString& path, const QString& name, const QByteArray& composite, quint64 kib = 65536, quint64 passes = 6) {
        Vault v;
        v.path = path;
        v.m_cipher = ChaChaId;
        v.setKdf(composite, kib, passes);
        const QString root = newId(), now = nowText();
        v.m_doc.setContent(QString("<KeePassFile><Meta><Generator>LOCKET</Generator><DatabaseName></DatabaseName><MemoryProtection><ProtectTitle>False</ProtectTitle>"
                                   "<ProtectUserName>False</ProtectUserName><ProtectPassword>True</ProtectPassword><ProtectURL>False</ProtectURL><ProtectNotes>False</ProtectNotes>"
                                   "</MemoryProtection><RecycleBinEnabled>True</RecycleBinEnabled><HistoryMaxItems>10</HistoryMaxItems><HistoryMaxSize>6291456</HistoryMaxSize></Meta>"
                                   "<Root><Group><UUID>%1</UUID><Name></Name><Times><CreationTime>%2</CreationTime><LastModificationTime>%2</LastModificationTime><Expires>False</Expires></Times>"
                                   "</Group><DeletedObjects/></Root></KeePassFile>").arg(root, now));
        v.setText(v.meta(), "DatabaseName", name);
        v.setText(v.rootGroup(), "Name", name);
        v.dirty = true;
        return v;
    }

    static Vault open(const QString& path, const QByteArray& composite) {
        QFile f(path);
        if (!f.open(QIODevice::ReadOnly)) throw Error("cannot read " + path + ": " + f.errorString());
        Vault v;
        v.path = path;
        const QByteArray all = f.readAll();
        v.parse(all, composite);
        v.m_fileHash = sha256(all);
        return v;
    }

    // a new password (or key file): new salt, and every key after it is another
    void setKdf(const QByteArray& composite, quint64 kib, quint64 passes) {
        m_kdf = Dict();
        m_kdf.v["$UUID"] = {0x42, Argon2idId};
        m_kdf.v["S"] = {0x42, random(32)};
        m_kdf.v["P"] = {0x04, le<quint32>(2)};
        m_kdf.v["M"] = {0x05, le<quint64>(kib * 1024)};
        m_kdf.v["I"] = {0x05, le<quint64>(passes)};
        m_kdf.v["V"] = {0x04, le<quint32>(0x13)};
        m_key = derive(m_kdf, composite);
        m_composite = sha256(composite);
        dirty = true;
    }
    bool isKey(const QByteArray& composite) const { return same(m_composite, sha256(composite)); }
    QString kdfText() const {
        const QByteArray id = m_kdf.v.value("$UUID").data;
        if (id == Argon2idId || id == Argon2dId) return QString("%1, %2 MiB × %3").arg(id == Argon2idId ? QString("Argon2id") : QString("Argon2d")).arg(m_kdf.number("M") >> 20).arg(m_kdf.number("I"));
        return QString("AES-KDF × %1").arg(m_kdf.number("R"));
    }

    bool changedOutside() const {
        if (m_fileHash.isEmpty()) return QFileInfo::exists(path);
        QFile f(path);
        return !f.open(QIODevice::ReadOnly) || sha256(f.readAll()) != m_fileHash;
    }
    void save(bool over = false) {
        if (!over && changedOutside()) throw Error("the file was changed by another program since it was opened");
        const QByteArray out = serialize();
        Vault again;                                                // what was made must open and say the same before it takes the place
        again.m_key = m_key;
        again.parse(out, {});
        if (said(again.m_doc.documentElement()) != said(m_doc.documentElement()) || again.m_files.size() != usedFiles().size()) throw Error("the new file did not read back the same; the old one is untouched");
        const QString target = QFileInfo(path).isSymLink() ? QFileInfo(path).canonicalFilePath() : path;
        QDir().mkpath(QFileInfo(target).absolutePath());
        const QString part = target + ".part-" + QString::number(getpid());
        const QByteArray raw = QFile::encodeName(part);
        const int fd = ::open(raw.constData(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
        if (fd < 0) throw Error("cannot write in " + QFileInfo(target).absolutePath() + ": " + QString::fromLocal8Bit(strerror(errno)));
        qint64 at = 0;
        while (at < out.size()) {
            const ssize_t n = ::write(fd, out.constData() + at, size_t(out.size() - at));
            if (n < 0 && errno == EINTR) continue;
            if (n <= 0) break;
            at += n;
        }
        const bool whole = at == out.size() && ::fsync(fd) == 0;
        const int why = errno;
        if (::close(fd) != 0 || !whole || ::rename(raw.constData(), QFile::encodeName(target).constData()) != 0) {
            const int e = whole ? errno : why;
            ::unlink(raw.constData());
            throw Error("the file could not be written: " + QString::fromLocal8Bit(strerror(e)) + "; the old one is untouched");
        }
        const int dir = ::open(QFile::encodeName(QFileInfo(target).absolutePath()).constData(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        if (dir >= 0) { ::fsync(dir); ::close(dir); }
        m_fileHash = sha256(out);
        dirty = false;
    }

    // ------------------------------------------------------------------------------------------ what is in it
    QString name() const { return meta().firstChildElement("DatabaseName").text(); }
    QList<Entry> entries() const {
        QList<Entry> out;
        const QString bin = binId();
        std::function<void(const QDomElement&, const QString&, bool)> walk = [&](const QDomElement& g, const QString& where, bool binned) {
            for (QDomElement e = g.firstChildElement(); !e.isNull(); e = e.nextSiblingElement()) {
                if (e.tagName() == "Entry") out.append(entryOf(e, where, binned));
                else if (e.tagName() == "Group") {
                    const QString n = e.firstChildElement("Name").text();
                    walk(e, where.isEmpty() ? n : where + "/" + n, binned || (!bin.isEmpty() && idOf(e) == bin));
                }
            }
        };
        walk(rootGroup(), QString(), false);
        return out;
    }
    // every entry outside the bin with its password, the time that password has been in use since, and what was left as it
    // is there. The time comes from the history, so changing a note does not make a password young; where the history does
    // not reach back far enough, the password is older than said.
    struct Kept { Entry entry; QString password; qint64 since = 0; QStringList left; };
    void eachKept(const std::function<void(const Kept&)>& f) const {
        const QString bin = binId();
        std::function<void(const QDomElement&, const QString&)> walk = [&](const QDomElement& g, const QString& where) {
            for (QDomElement e = g.firstChildElement(); !e.isNull(); e = e.nextSiblingElement()) {
                if (e.tagName() == "Group") {
                    const QString n = e.firstChildElement("Name").text();
                    if (bin.isEmpty() || idOf(e) != bin) walk(e, where.isEmpty() ? n : where + "/" + n);
                } else if (e.tagName() == "Entry") {
                    Kept k{entryOf(e, where, false), valueIn(e, "Password"), 0, {}};
                    k.since = k.entry.modified;
                    for (QDomElement o = e.firstChildElement("History").lastChildElement("Entry"); !o.isNull() && valueIn(o, "Password") == k.password; o = o.previousSiblingElement("Entry"))
                        if (const qint64 t = timeOf(o.firstChildElement("Times").firstChildElement("LastModificationTime").text()); t > 0) k.since = std::min(k.since, t);
                    const QStringList mark = leftMark(e).firstChildElement("Value").text().split(' ', Qt::SkipEmptyParts);
                    if (mark.size() > 1 && k.since <= mark[0].toLongLong()) k.left = mark.mid(1);     // the password was changed since, by any program: it counts no more
                    f(k);
                    wipe(k.password);
                }
            }
        };
        walk(rootGroup(), QString());
    }
    QStringList groups() const {
        QStringList out;
        const QString bin = binId();
        std::function<void(const QDomElement&, const QString&)> walk = [&](const QDomElement& g, const QString& where) {
            for (QDomElement e = g.firstChildElement("Group"); !e.isNull(); e = e.nextSiblingElement("Group")) {
                if (!bin.isEmpty() && idOf(e) == bin) continue;
                const QString n = e.firstChildElement("Name").text(), p = where.isEmpty() ? n : where + "/" + n;
                out.append(p);
                walk(e, p);
            }
        };
        walk(rootGroup(), QString());
        return out;
    }
    Entry entry(const QString& id) const {
        for (const Entry& e : entries()) if (e.id == id) return e;
        throw Error("there is no such entry");
    }
    bool has(const QString& id) const { return !find(id).isNull(); }
    QString value(const QString& id, const QString& key) const { return valueIn(find(id), key); }
    QStringList oldPasswords(const QString& id) const {             // the latest first
        QStringList out;
        const QDomElement h = find(id).firstChildElement("History");
        for (QDomElement e = h.lastChildElement("Entry"); !e.isNull(); e = e.previousSiblingElement("Entry")) {
            const QString p = valueIn(e, "Password");
            if (!p.isEmpty() && !out.contains(p)) out.append(p);
        }
        out.removeAll(value(id, "Password"));
        return out;
    }

    // ------------------------------------------------------------------------------------------ changing it
    // the fields given are set, one with a null value is taken out; what was there goes to the entry's history first
    void set(const QString& id, const QMap<QString, QString>& values, const QStringList& guarded = {}) {
        QDomElement e = find(id);
        if (e.isNull()) throw Error("there is no such entry");
        bool any = false;
        for (auto it = values.begin(); it != values.end(); ++it) any |= it->isNull() ? hasKey(e, it.key()) : (!hasKey(e, it.key()) || valueIn(e, it.key()) != *it);
        if (!any) return;
        remember(e);
        if (values.contains("Password") && valueIn(e, "Password") != values["Password"]) dropMark(e);
        for (auto it = values.begin(); it != values.end(); ++it) put(e, it.key(), *it, guarded.contains(it.key()));
        touch(e);
    }
    // what the audit finds there is known and stays (the kinds of it); none: it is to be said again. Kept in the entry's
    // own custom data, which other programs carry along, and not counted as a change of the entry.
    void leave(const QString& id, const QStringList& kinds) {
        QDomElement e = find(id);
        if (e.isNull()) throw Error("there is no such entry");
        dropMark(e);
        if (!kinds.isEmpty()) {
            QDomElement all = e.firstChildElement("CustomData");
            if (all.isNull()) { all = m_doc.createElement("CustomData"); e.appendChild(all); }
            QDomElement i = m_doc.createElement("Item");
            all.appendChild(i);
            setText(i, "Key", "LOCKET.left");
            setText(i, "Value", QString::number(QDateTime::currentSecsSinceEpoch()) + " " + kinds.join(' '));
        }
        dirty = true;
    }
    QString add(const QString& group, const QMap<QString, QString>& values, const QStringList& guarded = {}) {
        QDomElement g = groupAt(group, true), e = m_doc.createElement("Entry");
        const QString id = newId(), now = nowText();
        const QDomElement firstGroup = g.firstChildElement("Group");
        if (firstGroup.isNull()) g.appendChild(e); else g.insertBefore(e, firstGroup);
        setText(e, "UUID", id);
        QDomElement times = m_doc.createElement("Times");
        e.appendChild(times);
        for (const char* k : {"CreationTime", "LastModificationTime", "LastAccessTime", "LocationChanged"}) setText(times, k, now);
        setText(times, "Expires", "False");
        setText(times, "ExpiryTime", now);
        setText(times, "UsageCount", "0");
        for (const char* k : {"Title", "UserName", "Password", "URL", "Notes"}) put(e, k, values.value(k, ""), false);
        for (auto it = values.begin(); it != values.end(); ++it) put(e, it.key(), it->isNull() ? QString("") : *it, guarded.contains(it.key()));
        dirty = true;
        return id;
    }
    void setExpiry(const QString& id, qint64 secs) {                // 0: never
        QDomElement e = find(id), t = e.firstChildElement("Times");
        if (t.isNull()) throw Error("there is no such entry");
        remember(e);
        dropMark(e);
        setText(t, "Expires", secs ? "True" : "False");
        if (secs) setText(t, "ExpiryTime", timeText(secs));
        touch(e);
    }
    void setTags(const QString& id, const QString& tags) { QDomElement e = find(id); remember(e); setText(e, "Tags", tags); touch(e); }
    void move(const QString& id, const QString& group) {
        QDomElement e = find(id), g = groupAt(group, true);
        if (e.isNull()) throw Error("there is no such entry");
        const QDomElement firstGroup = g.firstChildElement("Group");
        if (firstGroup.isNull()) g.appendChild(e); else g.insertBefore(e, firstGroup);
        setText(e.firstChildElement("Times"), "LocationChanged", nowText());
        dirty = true;
    }
    void addGroup(const QString& path) { groupAt(path, true); }
    // to the vault's own bin; from the bin, or when it has none, for good
    void remove(const QString& id) {
        QDomElement e = find(id);
        if (e.isNull()) throw Error("there is no such entry");
        const bool binned = entry(id).binned;
        if (!binned && meta().firstChildElement("RecycleBinEnabled").text().compare("False", Qt::CaseInsensitive) != 0) {
            QDomElement bin = findGroup(binId());
            if (bin.isNull()) {
                bin = makeGroup(rootGroup(), "Recycle Bin");
                setText(bin, "IconID", "43");
                setText(bin, "EnableAutoType", "false");
                setText(bin, "EnableSearching", "false");
                setText(meta(), "RecycleBinUUID", idOf(bin));
                setText(meta(), "RecycleBinChanged", nowText());
            }
            bin.appendChild(e);
            setText(e.firstChildElement("Times"), "LocationChanged", nowText());
        } else {
            QDomElement gone = root().firstChildElement("DeletedObjects");
            if (gone.isNull()) { gone = m_doc.createElement("DeletedObjects"); root().appendChild(gone); }
            QDomElement o = m_doc.createElement("DeletedObject");
            gone.appendChild(o);
            setText(o, "UUID", id);
            setText(o, "DeletionTime", nowText());
            e.parentNode().removeChild(e);
        }
        dirty = true;
    }
    QByteArray file(int ref) const { if (ref < 0 || ref >= m_files.size()) throw Error("there is no such attachment"); return m_files[ref].mid(1); }
    void attach(const QString& id, const QString& name, const QByteArray& data) {
        QDomElement e = find(id);
        if (e.isNull()) throw Error("there is no such entry");
        remember(e);
        dropFile(e, name);
        m_files.append(char(1) + data);
        QDomElement b = m_doc.createElement("Binary");
        e.insertAfter(b, e.lastChildElement(e.firstChildElement("Binary").isNull() ? "String" : "Binary"));
        setText(b, "Key", name);
        setText(b, "Value", "");
        b.firstChildElement("Value").setAttribute("Ref", int(m_files.size() - 1));
        touch(e);
    }
    void detach(const QString& id, const QString& name) { QDomElement e = find(id); remember(e); dropFile(e, name); touch(e); }

    // all of it as it is now, to go back to when a change could not be saved
    struct State { QDomDocument doc; QByteArray key, composite; Dict kdf; QList<QByteArray> files; bool dirty; };
    State state() const { return {m_doc.cloneNode(true).toDocument(), m_key, m_composite, m_kdf, m_files, dirty}; }
    void restore(const State& s) { m_doc = s.doc, m_key = s.key, m_composite = s.composite, m_kdf = s.kdf, m_files = s.files, dirty = s.dirty; }

private:
    QDomDocument m_doc;
    QByteArray m_key, m_composite, m_cipher, m_fileHash, m_publicData;
    Dict m_kdf;
    QList<QByteArray> m_files;                                      // each: a flag byte and the file
    bool m_compressed = true;

    quint32 m_version = 0x00040000;

    // a document as one string that is the same for the same content, whatever order attributes are kept in
    static QString said(const QDomElement& e) {
        QString s = "<" + e.tagName();
        QStringList at;
        for (int i = 0; i < e.attributes().size(); ++i) at.append(e.attributes().item(i).nodeName() + "=" + e.attributes().item(i).nodeValue());
        at.sort();
        s += "|" + at.join("|") + ">";
        for (QDomNode n = e.firstChild(); !n.isNull(); n = n.nextSibling()) {
            if (n.isElement()) s += said(n.toElement());
            else if (n.isText() || n.isCDATASection()) s += n.nodeValue();
        }
        return s + "</>";
    }
    static QString newId() { return QString::fromLatin1(random(16).toBase64()); }
    static QString idOf(const QDomElement& e) { return e.firstChildElement("UUID").text(); }
    QDomElement root() const { return m_doc.documentElement().firstChildElement("Root"); }
    QDomElement meta() const { return m_doc.documentElement().firstChildElement("Meta"); }
    QDomElement rootGroup() const { return root().firstChildElement("Group"); }
    QString binId() const {
        const QString id = meta().firstChildElement("RecycleBinUUID").text();
        return id == "AAAAAAAAAAAAAAAAAAAAAA==" ? QString() : id;
    }
    static QString clean(QString s) {                               // what an XML text cannot hold
        s.replace("\r\n", "\n").replace('\r', '\n');
        s.removeIf([](QChar c) { return c.unicode() < 0x20 && c != '\n' && c != '\t'; });
        return s;
    }
    void setText(QDomElement parent, const QString& tag, const QString& text) {
        QDomElement e = parent.firstChildElement(tag);
        if (e.isNull()) { e = m_doc.createElement(tag); parent.appendChild(e); }
        while (e.hasChildNodes()) e.removeChild(e.firstChild());
        if (!text.isEmpty()) e.appendChild(m_doc.createTextNode(clean(text)));
    }
    static QDomElement stringOf(const QDomElement& e, const QString& key) {
        for (QDomElement s = e.firstChildElement("String"); !s.isNull(); s = s.nextSiblingElement("String"))
            if (s.firstChildElement("Key").text() == key) return s;
        return {};
    }
    static bool hasKey(const QDomElement& e, const QString& key) { return !stringOf(e, key).isNull(); }
    static QString valueIn(const QDomElement& e, const QString& key) { return stringOf(e, key).firstChildElement("Value").text(); }
    void put(QDomElement e, const QString& key, const QString& value, bool guard) {
        QDomElement s = stringOf(e, key);
        if (value.isNull()) { if (!s.isNull()) e.removeChild(s); return; }
        if (s.isNull()) {
            s = m_doc.createElement("String");
            const QDomElement last = e.lastChildElement("String"), before = e.firstChildElement("Times");
            if (!last.isNull()) e.insertAfter(s, last); else if (!before.isNull()) e.insertAfter(s, before); else e.appendChild(s);
            setText(s, "Key", key);
        }
        setText(s, "Value", value);
        if (guard || key == "Password") s.firstChildElement("Value").setAttribute("Protected", "True");
    }
    void touch(QDomElement e) { setText(e.firstChildElement("Times"), "LastModificationTime", nowText()); dirty = true; }
    void remember(QDomElement e) {
        QDomElement h = e.firstChildElement("History");
        QDomElement old = e.cloneNode(true).toElement();
        const QDomElement oldHistory = old.firstChildElement("History");
        if (!oldHistory.isNull()) old.removeChild(oldHistory);
        if (h.isNull()) { h = m_doc.createElement("History"); e.appendChild(h); }
        h.appendChild(old);
        bool ok = false;
        int most = meta().firstChildElement("HistoryMaxItems").text().toInt(&ok);
        if (!ok) most = 10;
        while (most >= 0 && h.childNodes().size() > most) h.removeChild(h.firstChild());
    }
    static QDomElement leftMark(const QDomElement& e) {
        for (QDomElement i = e.firstChildElement("CustomData").firstChildElement("Item"); !i.isNull(); i = i.nextSiblingElement("Item"))
            if (i.firstChildElement("Key").text() == "LOCKET.left") return i;
        return {};
    }
    static void dropMark(QDomElement e) {
        const QDomElement i = leftMark(e);
        if (i.isNull()) return;
        QDomElement all = i.parentNode().toElement();
        all.removeChild(i);
        if (all.firstChildElement().isNull()) e.removeChild(all);
    }
    void dropFile(QDomElement e, const QString& name) {
        for (QDomElement b = e.firstChildElement("Binary"); !b.isNull(); b = b.nextSiblingElement("Binary"))
            if (b.firstChildElement("Key").text() == name) { e.removeChild(b); return; }
    }
    QDomElement find(const QString& id) const {
        std::function<QDomElement(const QDomElement&)> walk = [&](const QDomElement& g) -> QDomElement {
            for (QDomElement e = g.firstChildElement(); !e.isNull(); e = e.nextSiblingElement()) {
                if (e.tagName() == "Entry" && idOf(e) == id) return e;
                if (e.tagName() == "Group") { const QDomElement in = walk(e); if (!in.isNull()) return in; }
            }
            return {};
        };
        return walk(rootGroup());
    }
    QDomElement findGroup(const QString& id) const {
        if (id.isEmpty()) return {};
        std::function<QDomElement(const QDomElement&)> walk = [&](const QDomElement& g) -> QDomElement {
            if (idOf(g) == id) return g;
            for (QDomElement e = g.firstChildElement("Group"); !e.isNull(); e = e.nextSiblingElement("Group")) { const QDomElement in = walk(e); if (!in.isNull()) return in; }
            return {};
        };
        return walk(rootGroup());
    }
    QDomElement makeGroup(QDomElement parent, const QString& name) {
        QDomElement g = m_doc.createElement("Group"), t = m_doc.createElement("Times");
        parent.appendChild(g);
        setText(g, "UUID", newId());
        setText(g, "Name", name);
        g.appendChild(t);
        for (const char* k : {"CreationTime", "LastModificationTime", "LastAccessTime", "LocationChanged"}) setText(t, k, nowText());
        setText(t, "Expires", "False");
        dirty = true;
        return g;
    }
    QDomElement groupAt(const QString& path, bool make) {
        QDomElement g = rootGroup();
        for (const QString& part : path.split('/', Qt::SkipEmptyParts)) {
            QDomElement next;
            for (QDomElement e = g.firstChildElement("Group"); !e.isNull(); e = e.nextSiblingElement("Group"))
                if (e.firstChildElement("Name").text() == part && idOf(e) != binId()) { next = e; break; }
            if (next.isNull()) { if (!make) return {}; next = makeGroup(g, part); }
            g = next;
        }
        return g;
    }
    Entry entryOf(const QDomElement& e, const QString& group, bool binned) const {
        Entry o;
        o.id = idOf(e), o.group = group, o.binned = binned, o.tags = e.firstChildElement("Tags").text();
        const QDomElement t = e.firstChildElement("Times");
        o.created = timeOf(t.firstChildElement("CreationTime").text());
        o.modified = timeOf(t.firstChildElement("LastModificationTime").text());
        o.expires = t.firstChildElement("Expires").text().compare("True", Qt::CaseInsensitive) == 0;
        o.expiry = o.expires ? timeOf(t.firstChildElement("ExpiryTime").text()) : 0;
        o.history = int(e.firstChildElement("History").elementsByTagName("Entry").size());
        for (QDomElement s = e.firstChildElement("String"); !s.isNull(); s = s.nextSiblingElement("String")) {
            const QString k = s.firstChildElement("Key").text();
            const QDomElement v = s.firstChildElement("Value");
            if (k == "Title") o.title = v.text();
            else if (k == "UserName") o.user = v.text();
            else if (k == "URL") o.url = v.text();
            else if (k == "Notes") o.notes = v.text();
            else if (k == "Password") o.hasPassword = !v.text().isEmpty();
            else if (k == "otp" || k == "TimeOtp-Secret-Base32") o.hasOtp = !v.text().isEmpty();
            else if (v.attribute("Protected") == "True") { o.fields[k] = QString(); o.guarded.append(k); }
            else o.fields[k] = v.text();
        }
        for (QDomElement b = e.firstChildElement("Binary"); !b.isNull(); b = b.nextSiblingElement("Binary")) {
            bool ok = false;
            const int ref = b.firstChildElement("Value").attribute("Ref").toInt(&ok);
            if (ok && ref >= 0 && ref < m_files.size()) o.files.append({b.firstChildElement("Key").text(), m_files[ref].size() - 1, ref});
        }
        return o;
    }

    // ------------------------------------------------------------------------------------------ the format
    static QByteArray derive(const Dict& k, const QByteArray& composite) {
        const QByteArray id = k.v.value("$UUID").data, salt = k.v.value("S").data;
        if (id == Argon2idId || id == Argon2dId) {
            const quint64 mem = k.number("M"), passes = k.number("I"), lanes = k.number("P");
            if (mem > (quint64(4) << 30) || mem < 8192 || passes < 1 || passes > 10000 || lanes < 1 || lanes > 64) throw Error("the file asks for key settings out of all measure");
            if (k.v.contains("V") && k.number("V") != 0x13) throw Error("the file uses an old kind of Argon2 (0x10): save it anew in the program that made it");
            return argon2(id == Argon2idId, composite, salt, passes, mem / 1024, quint32(lanes));
        }
        if (id == AesKdfId || id == AesKdf4Id) {
            if (salt.size() != 32 || k.number("R") > 1000000000ULL) throw Error("the file asks for key settings out of all measure");
            return aesKdf(composite, salt, k.number("R"));
        }
        throw Error("the file's key derivation is not known here");
    }
    static QByteArray blockKey(quint64 i, const QByteArray& base) { return sha512(le<quint64>(i) + base); }

    // every protected value of the document, in its order, through the inner stream
    struct Inner {
        int kind; QByteArray key;
        std::unique_ptr<Cipher> c;
        Inner(int kind_, const QByteArray& key_) : kind(kind_), key(key_) {
            if (kind == 3) { const QByteArray h = sha512(key); c.reset(new Cipher(GCRY_CIPHER_CHACHA20, GCRY_CIPHER_MODE_STREAM, h.left(32), h.mid(32, 12))); }
            else if (kind == 2) c.reset(new Cipher(GCRY_CIPHER_SALSA20, GCRY_CIPHER_MODE_STREAM, sha256(key), QByteArray::fromHex("e830094b97205d2a")));
            else if (kind != 0) throw Error("the file protects its passwords in a way not known here");
        }
        void run(QByteArray& d) { if (c) c->encrypt(d); }
    };
    static void eachProtected(const QDomNode& n, const std::function<void(QDomElement)>& f) {
        for (QDomElement e = n.firstChildElement(); !e.isNull(); e = e.nextSiblingElement()) {
            if (e.tagName() == "Value" && e.attribute("Protected").compare("True", Qt::CaseInsensitive) == 0) f(e);
            else eachProtected(e, f);
        }
    }
    QList<int> usedFiles() const {
        QList<int> used;
        const QDomNodeList all = m_doc.elementsByTagName("Binary");
        for (int i = 0; i < all.size(); ++i) {
            bool ok = false;
            const int ref = all.at(i).firstChildElement("Value").attribute("Ref").toInt(&ok);
            if (ok && ref >= 0 && ref < m_files.size() && !used.contains(ref)) used.append(ref);
        }
        std::sort(used.begin(), used.end());
        return used;
    }

    void parse(const QByteArray& all, const QByteArray& composite) {
        qsizetype at = 0;
        auto take = [&](qint64 n) { if (n < 0 || n > all.size() - at) throw Error("the file is damaged (it ends too soon)"); QByteArray x = all.mid(at, n); at += n; return x; };
        if (all.size() < 12 || fromLe<quint32>(take(4)) != 0x9AA2D903 || fromLe<quint32>(take(4)) != 0xB54BFB67) throw Error("this is not a KeePass file");
        const quint32 version = fromLe<quint32>(take(4));
        if (version >> 16 != 4) throw Error("this is an older KeePass file (KDBX " + QString::number(version >> 16) + "): save it as KDBX 4 in the program that made it");
        m_version = version;
        QByteArray seed, iv, kdf;
        for (;;) {
            const quint8 id = quint8(take(1)[0]);
            const QByteArray data = take(fromLe<quint32>(take(4)));
            if (id == 0) break;
            if (id == 2) m_cipher = data;
            else if (id == 3) m_compressed = fromLe<quint32>(data) == 1;
            else if (id == 4) seed = data;
            else if (id == 7) iv = data;
            else if (id == 11) kdf = data;
            else if (id == 12) m_publicData = data;
        }
        const QByteArray header = all.left(at);
        if (take(32) != sha256(header)) throw Error("the file is damaged (its header)");
        if (m_cipher != AesId && m_cipher != ChaChaId) throw Error("the file is encrypted with a cipher not known here (Twofish?)");
        m_kdf = Dict::read(kdf);
        if (!composite.isEmpty()) { m_key = derive(m_kdf, composite); m_composite = sha256(composite); }
        QByteArray master = sha256(seed + m_key), base = sha512(seed + m_key + char(1));
        if (!same(take(32), hmac(GCRY_MD_SHA256, blockKey(~quint64(0), base), header))) throw Error("wrong password or key file");
        QByteArray body;
        for (quint64 i = 0;; ++i) {
            const QByteArray mac = take(32), size = take(4), data = take(fromLe<quint32>(size));
            if (!same(mac, hmac(GCRY_MD_SHA256, blockKey(i, base), le<quint64>(i) + size + data))) throw Error("the file is damaged");
            if (data.isEmpty()) break;
            body += data;
        }
        body = m_cipher == AesId ? aesCbc(master, iv, body, false) : chacha20(master, iv, body);
        wipe(master);
        wipe(base);
        if (m_compressed) body = inflated(body);
        qsizetype in = 0;
        auto next = [&](qint64 n) { if (n < 0 || n > body.size() - in) throw Error("the file is damaged (inside)"); QByteArray x = body.mid(in, n); in += n; return x; };
        int kind = 0;
        QByteArray streamKey;
        m_files.clear();
        for (;;) {
            const quint8 id = quint8(next(1)[0]);
            const QByteArray data = next(fromLe<quint32>(next(4)));
            if (id == 0) break;
            if (id == 1) kind = int(fromLe<quint32>(data));
            else if (id == 2) streamKey = data;
            else if (id == 3) { if (data.isEmpty()) throw Error("the file is damaged (an attachment)"); m_files.append(data); }
        }
        const auto read = m_doc.setContent(body.mid(in), QDomDocument::ParseOption::PreserveSpacingOnlyNodes);
        wipe(body);
        if (!read || rootGroup().isNull()) throw Error("the file is damaged (its document): " + read.errorMessage);
        Inner stream(kind, streamKey);
        eachProtected(m_doc, [&](QDomElement e) {
            QByteArray d = QByteArray::fromBase64(e.text().toLatin1());
            stream.run(d);
            while (e.hasChildNodes()) e.removeChild(e.firstChild());
            if (!d.isEmpty()) e.appendChild(m_doc.createTextNode(QString::fromUtf8(d)));
            wipe(d);
        });
        if (meta().isNull()) { QDomElement m = m_doc.createElement("Meta"); m_doc.documentElement().insertBefore(m, root()); }
        dirty = false;
    }

    QByteArray serialize() {
        // attachments nothing refers to any more are left out; the others move up
        const QList<int> used = usedFiles();
        QList<QByteArray> files;
        for (int ref : used) files.append(m_files[ref]);
        const QDomNodeList all = m_doc.elementsByTagName("Binary");
        for (int i = 0; i < all.size(); ++i) {
            QDomElement v = all.at(i).firstChildElement("Value");
            bool ok = false;
            const int ref = v.attribute("Ref").toInt(&ok);
            if (ok && used.contains(ref)) v.setAttribute("Ref", int(used.indexOf(ref)));
        }
        m_files = files;

        const QByteArray streamKey = random(64);
        QDomDocument out = m_doc.cloneNode(true).toDocument();
        Inner stream(3, streamKey);
        eachProtected(out, [&](QDomElement e) {
            QByteArray d = e.text().toUtf8();
            stream.run(d);
            while (e.hasChildNodes()) e.removeChild(e.firstChild());
            if (!d.isEmpty()) e.appendChild(out.createTextNode(QString::fromLatin1(d.toBase64())));
        });
        auto field = [](quint8 id, const QByteArray& d) { return QByteArray(1, char(id)) + le<quint32>(quint32(d.size())) + d; };
        QByteArray body = field(1, le<quint32>(3)) + field(2, streamKey);
        for (const QByteArray& f : m_files) body += field(3, f);
        body += field(0, {});
        if (!out.firstChild().isProcessingInstruction()) body += "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n";
        body += out.toByteArray(-1);
        if (m_compressed) body = deflated(body);

        const QByteArray seed = random(32), iv = random(m_cipher == AesId ? 16 : 12);
        QByteArray header = le<quint32>(0x9AA2D903) + le<quint32>(0xB54BFB67) + le<quint32>(m_version) + field(2, m_cipher) + field(3, le<quint32>(m_compressed ? 1 : 0)) + field(4, seed)
                          + field(7, iv) + field(11, m_kdf.write());
        if (!m_publicData.isEmpty()) header += field(12, m_publicData);
        header += field(0, "\r\n\r\n");
        QByteArray master = sha256(seed + m_key), base = sha512(seed + m_key + char(1));
        body = m_cipher == AesId ? aesCbc(master, iv, body, true) : chacha20(master, iv, body);
        QByteArray file = header + sha256(header) + hmac(GCRY_MD_SHA256, blockKey(~quint64(0), base), header);
        quint64 i = 0;
        for (qsizetype at = 0;; ++i) {
            const QByteArray data = body.mid(at, 1 << 20), size = le<quint32>(quint32(data.size()));
            file += hmac(GCRY_MD_SHA256, blockKey(i, base), le<quint64>(i) + size + data) + size + data;
            if (data.isEmpty()) break;
            at += data.size();
        }
        wipe(master);
        wipe(base);
        return file;
    }
};

}  // namespace lk
