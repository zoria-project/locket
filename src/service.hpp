// service.hpp — LOCKET as the desktop's keyring: the Secret Service (org.freedesktop.secrets), which mail programs,
// browsers, the network and git ask for their passwords, as gnome-keyring and KWallet answer it.
//
// What programs keep lies in the vault's group "Keyring" (its subgroups are further collections); nothing else of the
// vault is ever shown to them. A search has to be answered while the vault is locked too, so for each item a salted
// HMAC of each attribute is kept beside LOCKET's settings, as gnome-keyring does: enough to say "there is such an item,
// unlock first", and no names or addresses to read. The "session" collection lives in memory only.
#pragma once
#include "keeper.hpp"

#include <QDBusArgument>
#include <QDBusConnection>
#include <QDBusConnectionInterface>
#include <QDBusMessage>
#include <QDBusMetaType>
#include <QDBusObjectPath>
#include <QDBusVariant>
#include <QDBusVirtualObject>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QSaveFile>

using Attributes = QMap<QString, QString>;
struct Secret { QDBusObjectPath session; QByteArray parameters, value; QString type; };
using Secrets = QMap<QDBusObjectPath, Secret>;
Q_DECLARE_METATYPE(Attributes)
Q_DECLARE_METATYPE(Secret)
Q_DECLARE_METATYPE(Secrets)
inline QDBusArgument& operator<<(QDBusArgument& a, const Secret& s) { a.beginStructure(); a << s.session << s.parameters << s.value << s.type; a.endStructure(); return a; }
inline const QDBusArgument& operator>>(const QDBusArgument& a, Secret& s) { a.beginStructure(); a >> s.session >> s.parameters >> s.value >> s.type; a.endStructure(); return a; }

namespace lk {

inline void busTypes() { qDBusRegisterMetaType<Attributes>(); qDBusRegisterMetaType<Secret>(); qDBusRegisterMetaType<Secrets>(); }

// The way over the bus: a key agreed on by Diffie-Hellman in the 1024-bit group the standard names, then AES-128.
struct Way {
    QByteArray key;                                                 // empty: "plain", which the standard allows too
    struct Pair { QByteArray secret, open; };
    static gcry_mpi_t prime() {
        gcry_mpi_t p = nullptr;
        check(gcry_mpi_scan(&p, GCRYMPI_FMT_HEX, "00FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"
              "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE65381FFFFFFFFFFFFFFFF", 0, nullptr), "the group");
        return p;
    }
    static QByteArray power(gcry_mpi_t base, const QByteArray& e) {
        gcry_mpi_t p = prime(), x = nullptr, r = gcry_mpi_new(1024);
        check(gcry_mpi_scan(&x, GCRYMPI_FMT_USG, e.constData(), size_t(e.size()), nullptr), "a number");
        gcry_mpi_powm(r, base, x, p);
        QByteArray out(128, 0);
        size_t n = 0;
        check(gcry_mpi_print(GCRYMPI_FMT_USG, nullptr, 0, &n, r), "a number");
        if (n <= 128) gcry_mpi_print(GCRYMPI_FMT_USG, reinterpret_cast<unsigned char*>(out.data()) + 128 - n, n, &n, r);
        gcry_mpi_release(p), gcry_mpi_release(x), gcry_mpi_release(r);
        return out;
    }
    static Pair pair() {
        Pair p;
        p.secret = random(128);
        gcry_mpi_t two = gcry_mpi_set_ui(nullptr, 2);
        p.open = power(two, p.secret);
        gcry_mpi_release(two);
        return p;
    }
    static Way with(const Pair& mine, const QByteArray& theirs) {
        gcry_mpi_t t = nullptr, p = prime();
        if (theirs.isEmpty() || theirs.size() > 128) { gcry_mpi_release(p); throw Error("a public key of the wrong size"); }
        check(gcry_mpi_scan(&t, GCRYMPI_FMT_USG, theirs.constData(), size_t(theirs.size()), nullptr), "a public key");
        gcry_mpi_sub_ui(p, p, 1);
        const bool fair = gcry_mpi_cmp_ui(t, 1) > 0 && gcry_mpi_cmp(t, p) < 0;   // 0, 1 and p-1 would make the key a known one
        QByteArray shared = fair ? power(t, mine.secret) : QByteArray();
        gcry_mpi_release(t), gcry_mpi_release(p);
        if (!fair) throw Error("a public key that gives the secret away");
        Way w;
        w.key = hmac(GCRY_MD_SHA256, hmac(GCRY_MD_SHA256, QByteArray(32, 0), shared), QByteArray(1, 1)).left(16);   // HKDF, no salt, no info
        wipe(shared);
        return w;
    }
    Secret wrap(const QString& session, const QByteArray& value, const QString& type) const {
        Secret s{QDBusObjectPath(session), {}, value, type};
        if (!key.isEmpty()) { s.parameters = random(16); s.value = aesCbc(key, s.parameters, value, true); }
        return s;
    }
    QByteArray unwrap(const Secret& s) const {
        if (key.isEmpty()) return s.value;
        if (s.parameters.size() != 16 || s.value.isEmpty()) throw Error("a secret wrapped the wrong way");
        return aesCbc(key, s.parameters, s.value, false);
    }
};

class KeyringService : public QDBusVirtualObject {
    Q_OBJECT
public:
    static constexpr const char* Name = "org.freedesktop.secrets";
    static constexpr const char* Base = "/org/freedesktop/secrets";
    static constexpr const char* Group = "Keyring";
    static constexpr const char* Attr = "attribute: ";
    static QString groupOf(const QString& c) { return c == "login" ? QString(Group) : QString(Group) + "/" + c; }
    // bytes that are no text (a program's own key, say) are kept as base64, and said to be
    static void putSecret(QMap<QString, QString>& f, const QByteArray& s, const QString& type) {
        const QString t = QString::fromUtf8(s);
        const bool text = t.toUtf8() == s && std::none_of(t.begin(), t.end(), [](QChar c) { return c.unicode() < 0x20 && c != '\n' && c != '\t'; });
        f["Password"] = text ? t : QString::fromLatin1(s.toBase64());
        f["secret is"] = text ? QString() : QString("base64");
        f["content type"] = type.isEmpty() ? QString("text/plain") : type;
    }
    // who has asked for what, the latest last: shown in the window, kept nowhere
    struct Asked { qint64 when; QString program, what; };
    QList<Asked> asked;
    std::function<void()> askToUnlock;                              // shows whatever asks for the vault's password

    KeyringService(Keeper& k, const QString& indexPath) : m_keeper(k), m_indexPath(indexPath) {
        busTypes();
        readIndex();
        connect(&k, &Keeper::opened, this, [this] { refresh(); finishPrompts(true); });
        connect(&k, &Keeper::changed, this, [this] { refresh(); });
        connect(&k, &Keeper::locked, this, [this] { for (const QString& c : collections()) if (c != "session") collectionChanged(c); });
    }
    // Replaces the one there is only when it lets itself be replaced; says whether the name is LOCKET's now.
    bool start(QDBusConnection bus) {
        m_bus = bus;
        if (!m_there) m_there = bus.registerVirtualObject(Base, this, QDBusConnection::SubPath);
        if (!m_there) return false;
        m_serving = bus.interface()->registerService(Name, QDBusConnectionInterface::DontQueueService, QDBusConnectionInterface::DontAllowReplacement).value() == QDBusConnectionInterface::ServiceRegistered;
        if (m_serving && !m_watching) {
            m_watching = true;                                      // a program that is gone takes its sessions with it
            bus.connect("org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus", "NameOwnerChanged", this, SLOT(ownerChanged(QString, QString, QString)));
        }
        return m_serving;
    }
    void stop() { if (m_serving) m_bus.interface()->unregisterService(Name); m_serving = false; }
    bool serving() const { return m_serving; }
    void dismissed() { finishPrompts(false); }
    bool waiting() const { return !m_prompts.isEmpty() && std::any_of(m_prompts.begin(), m_prompts.end(), [](const Prompt& p) { return p.shown; }); }

    QString introspect(const QString& path) const override {
        const Where w = where(path);
        if (path == Base) return QStringLiteral(
            "<interface name='org.freedesktop.Secret.Service'><property name='Collections' type='ao' access='read'/>"
            "<method name='OpenSession'><arg name='algorithm' type='s' direction='in'/><arg name='input' type='v' direction='in'/><arg name='output' type='v' direction='out'/><arg name='result' type='o' direction='out'/></method>"
            "<method name='CreateCollection'><arg name='properties' type='a{sv}' direction='in'/><arg name='alias' type='s' direction='in'/><arg name='collection' type='o' direction='out'/><arg name='prompt' type='o' direction='out'/></method>"
            "<method name='SearchItems'><arg name='attributes' type='a{ss}' direction='in'/><arg name='unlocked' type='ao' direction='out'/><arg name='locked' type='ao' direction='out'/></method>"
            "<method name='Unlock'><arg name='objects' type='ao' direction='in'/><arg name='unlocked' type='ao' direction='out'/><arg name='prompt' type='o' direction='out'/></method>"
            "<method name='Lock'><arg name='objects' type='ao' direction='in'/><arg name='locked' type='ao' direction='out'/><arg name='Prompt' type='o' direction='out'/></method>"
            "<method name='GetSecrets'><arg name='items' type='ao' direction='in'/><arg name='session' type='o' direction='in'/><arg name='secrets' type='a{o(oayays)}' direction='out'/></method>"
            "<method name='ReadAlias'><arg name='name' type='s' direction='in'/><arg name='collection' type='o' direction='out'/></method>"
            "<method name='SetAlias'><arg name='name' type='s' direction='in'/><arg name='collection' type='o' direction='in'/></method>"
            "<signal name='CollectionCreated'><arg name='collection' type='o'/></signal><signal name='CollectionDeleted'><arg name='collection' type='o'/></signal><signal name='CollectionChanged'><arg name='collection' type='o'/></signal></interface>");
        if (path.startsWith(QString(Base) + "/session/")) return QStringLiteral("<interface name='org.freedesktop.Secret.Session'><method name='Close'/></interface>");
        if (path.startsWith(QString(Base) + "/prompt/")) return QStringLiteral("<interface name='org.freedesktop.Secret.Prompt'><method name='Prompt'><arg name='window-id' type='s' direction='in'/></method><method name='Dismiss'/>"
            "<signal name='Completed'><arg name='dismissed' type='b'/><arg name='result' type='v'/></signal></interface>");
        if (!w.item.isEmpty()) return QStringLiteral("<interface name='org.freedesktop.Secret.Item'><property name='Locked' type='b' access='read'/><property name='Attributes' type='a{ss}' access='readwrite'/>"
            "<property name='Label' type='s' access='readwrite'/><property name='Type' type='s' access='read'/><property name='Created' type='t' access='read'/><property name='Modified' type='t' access='read'/>"
            "<method name='Delete'><arg name='Prompt' type='o' direction='out'/></method><method name='GetSecret'><arg name='session' type='o' direction='in'/><arg name='secret' type='(oayays)' direction='out'/></method>"
            "<method name='SetSecret'><arg name='secret' type='(oayays)' direction='in'/></method></interface>");
        if (!w.collection.isEmpty()) return QStringLiteral("<interface name='org.freedesktop.Secret.Collection'><property name='Items' type='ao' access='read'/><property name='Label' type='s' access='readwrite'/>"
            "<property name='Locked' type='b' access='read'/><property name='Created' type='t' access='read'/><property name='Modified' type='t' access='read'/>"
            "<method name='Delete'><arg name='prompt' type='o' direction='out'/></method><method name='SearchItems'><arg name='attributes' type='a{ss}' direction='in'/><arg name='results' type='ao' direction='out'/></method>"
            "<method name='CreateItem'><arg name='properties' type='a{sv}' direction='in'/><arg name='secret' type='(oayays)' direction='in'/><arg name='replace' type='b' direction='in'/><arg name='item' type='o' direction='out'/><arg name='prompt' type='o' direction='out'/></method>"
            "<signal name='ItemCreated'><arg name='item' type='o'/></signal><signal name='ItemDeleted'><arg name='item' type='o'/></signal><signal name='ItemChanged'><arg name='item' type='o'/></signal></interface>");
        return {};
    }

    bool handleMessage(const QDBusMessage& m, const QDBusConnection& bus) override {
        m_bus = bus;
        try {
            const QVariantList out = answer(m);
            if (m.isReplyRequired()) bus.send(m.createReply(out));
        } catch (const Refusal& r) { bus.send(m.createErrorReply(r.name, r.text)); }
        catch (const Error& e) { bus.send(m.createErrorReply("org.freedesktop.DBus.Error.Failed", e.text())); }
        return true;
    }

private slots:
    void ownerChanged(const QString& name, const QString&, const QString& now) {
        if (!now.isEmpty()) return;
        m_sessions.removeIf([&](auto it) { return it->owner == name; });
        m_prompts.removeIf([&](auto it) { return it->owner == name; });
    }

private:
    struct Refusal { QString name, text; };
    [[noreturn]] static void refuse(const char* kind, const QString& text) { throw Refusal{kind, text}; }
    [[noreturn]] static void isLocked() { refuse("org.freedesktop.Secret.Error.IsLocked", "the vault is locked"); }
    [[noreturn]] static void noObject(const QString& p) { refuse("org.freedesktop.Secret.Error.NoSuchObject", "there is no " + p); }

    struct Where { QString collection, item; };
    struct Item { QString id, collection, label, type, contentType; Attributes attributes; QByteArray secret; qint64 created = 0, modified = 0; };   // the secret only for "session"
    struct Session { QString owner; Way way; };
    struct Prompt { QString owner; QStringList objects; bool shown = false; };
    struct Marks { QString collection; QSet<QByteArray> marks; };   // what is known of an item while the vault is locked

    Keeper& m_keeper;
    QString m_indexPath;
    QDBusConnection m_bus{"none"};
    bool m_there = false, m_serving = false, m_watching = false;
    quint64 m_next = 0;
    QMap<QString, Session> m_sessions;
    QMap<QString, Prompt> m_prompts;
    QMap<QString, Item> m_items;                                    // the vault's, while it is open
    QMap<QString, Item> m_memory;                                   // the "session" collection's
    QMap<QString, Marks> m_index;
    QByteArray m_salt;
    QStringList m_collections{"login"};
    QMap<QString, QString> m_aliases{{"default", "login"}, {"login", "login"}, {"session", "session"}};

    static QString coded(const QString& name) {
        QString s;
        for (char c : name.toUtf8()) { if (isalnum(static_cast<unsigned char>(c))) s += c; else s += "_" + QByteArray(1, c).toHex(); }
        return s;
    }
    static QString hexOf(const QString& id) { return QString::fromLatin1(QByteArray::fromBase64(id.toLatin1()).toHex()); }
    static QString idOf(const QString& hex) { return QString::fromLatin1(QByteArray::fromHex(hex.toLatin1()).toBase64()); }
    static QString pathOf(const QString& c) { return QString(Base) + "/collection/" + coded(c); }
    static QString pathOf(const Item& i) { return pathOf(i.collection) + "/" + hexOf(i.id); }
    QStringList collections() const { return m_collections + QStringList{"session"}; }
    Where where(const QString& path) const {
        const QStringList p = path.mid(int(qstrlen(Base)) + 1).split('/');
        if (p.size() < 2 || p.size() > 3) return {};
        QString c;
        if (p[0] == "aliases") c = m_aliases.value(p[1]);
        else if (p[0] == "collection") for (const QString& n : collections()) if (coded(n) == p[1]) c = n;
        if (c.isEmpty()) return {};
        return {c, p.size() == 3 ? idOf(p[2]) : QString()};
    }
    bool locked(const QString& c) const { return c != "session" && !m_keeper.open(); }
    Item* itemAt(const QString& id) {
        if (auto it = m_memory.find(id); it != m_memory.end()) return &*it;
        if (auto it = m_items.find(id); it != m_items.end()) return &*it;
        return nullptr;
    }
    Item& needed(const QString& path, const QString& id) {
        Item* i = itemAt(id);
        if (!i) { if (m_index.contains(id) && !m_keeper.open()) isLocked(); noObject(path); }
        return *i;
    }

    // ------------------------------------------------------------------------------------------ the vault's side
    void refresh() {
        if (!m_keeper.open()) { m_items.clear(); return; }
        const Vault& v = m_keeper.vault();
        QMap<QString, Item> now;
        QStringList cs{"login"};
        for (const QString& g : v.groups()) if (g.startsWith(QString(Group) + "/")) cs.append(g.mid(int(qstrlen(Group)) + 1));
        for (const Entry& e : v.entries()) {
            if (e.binned || (e.group != Group && !e.group.startsWith(QString(Group) + "/"))) continue;
            Item i{e.id, e.group == Group ? QString("login") : e.group.mid(int(qstrlen(Group)) + 1), e.title, e.fields.value("item type"), e.fields.value("content type", "text/plain"), {}, {}, e.created, e.modified};
            for (auto it = e.fields.begin(); it != e.fields.end(); ++it) if (it.key().startsWith(Attr)) i.attributes[it.key().mid(int(qstrlen(Attr)))] = *it;
            now[e.id] = i;
        }
        const QMap<QString, Item> was = m_items;
        const QStringList before = m_collections;
        m_items = now;
        m_collections = cs;
        writeIndex();
        if (!m_serving) return;
        for (const QString& c : cs) if (!before.contains(c)) signal(Base, "org.freedesktop.Secret.Service", "CollectionCreated", c);
        for (const QString& c : before) if (!cs.contains(c)) signal(Base, "org.freedesktop.Secret.Service", "CollectionDeleted", c);
        QSet<QString> touched;
        auto tell = [&](const Item& i, const char* what) { touched.insert(i.collection); QDBusMessage s = QDBusMessage::createSignal(pathOf(i.collection), "org.freedesktop.Secret.Collection", what); s << QVariant::fromValue(QDBusObjectPath(pathOf(i))); m_bus.send(s); };
        for (const Item& i : std::as_const(now)) { const auto old = was.find(i.id); if (old == was.end()) { if (!m_index.contains(i.id) || !was.isEmpty()) tell(i, "ItemCreated"); } else if (old->modified != i.modified || old->label != i.label || old->attributes != i.attributes) tell(i, "ItemChanged"); }
        for (const Item& i : was) if (!now.contains(i.id)) tell(i, "ItemDeleted");
        for (const QString& c : std::as_const(touched)) collectionChanged(c);
    }
    QByteArray secretOf(const Item& i) {
        if (i.collection == "session") return i.secret;
        const Vault& v = m_keeper.vault();
        const QString p = v.value(i.id, "Password");
        return v.value(i.id, "secret is") == "base64" ? QByteArray::fromBase64(p.toLatin1()) : p.toUtf8();
    }
    QByteArray mark(const QString& k, const QString& v) const { return hmac(GCRY_MD_SHA256, m_salt, k.toUtf8() + '\0' + v.toUtf8()).left(16); }
    void readIndex() {
        QFile f(m_indexPath);
        const QJsonObject o = f.open(QIODevice::ReadOnly) ? QJsonDocument::fromJson(f.readAll()).object() : QJsonObject();
        m_salt = QByteArray::fromBase64(o["salt"].toString().toLatin1());
        if (m_salt.size() != 32) { m_salt = random(32); return; }
        for (const QJsonValue& x : o["items"].toArray()) {
            Marks m{x["collection"].toString(), {}};
            for (const QJsonValue& y : x["marks"].toArray()) m.marks.insert(QByteArray::fromBase64(y.toString().toLatin1()));
            m_index[x["id"].toString()] = m;
            if (!m_collections.contains(m.collection)) m_collections.append(m.collection);
        }
    }
    void writeIndex() {
        m_index.clear();
        QJsonArray items;
        for (const Item& i : std::as_const(m_items)) {
            Marks m{i.collection, {}};
            QJsonArray marks;
            for (auto it = i.attributes.begin(); it != i.attributes.end(); ++it) { m.marks.insert(mark(it.key(), *it)); marks.append(QString::fromLatin1(mark(it.key(), *it).toBase64())); }
            m_index[i.id] = m;
            items.append(QJsonObject{{"id", i.id}, {"collection", i.collection}, {"marks", marks}});
        }
        if (m_indexPath.isEmpty()) return;
        QDir().mkpath(QFileInfo(m_indexPath).absolutePath());
        QSaveFile f(m_indexPath);
        if (!f.open(QIODevice::WriteOnly)) return;
        f.setPermissions(QFile::ReadOwner | QFile::WriteOwner);
        f.write(QJsonDocument(QJsonObject{{"salt", QString::fromLatin1(m_salt.toBase64())}, {"items", items}}).toJson(QJsonDocument::Compact));
        f.commit();
    }

    // ------------------------------------------------------------------------------------------ the bus's side
    static QVariant paths(const QStringList& l) { QList<QDBusObjectPath> o; for (const QString& p : l) o.append(QDBusObjectPath(p)); return QVariant::fromValue(o); }
    static QVariant path(const QString& p) { return QVariant::fromValue(QDBusObjectPath(p)); }
    static QString text(const QVariant& v) { return v.canConvert<QDBusObjectPath>() ? v.value<QDBusObjectPath>().path() : v.toString(); }
    template <class T> static T of(const QVariant& v) { return v.canConvert<QDBusArgument>() ? qdbus_cast<T>(v.value<QDBusArgument>()) : v.value<T>(); }
    static QStringList pathsOf(const QVariant& v) { QStringList o; for (const QDBusObjectPath& p : of<QList<QDBusObjectPath>>(v)) o.append(p.path()); return o; }
    void signal(const QString& at, const char* face, const char* what, const QString& c) { QDBusMessage s = QDBusMessage::createSignal(at, face, what); s << path(pathOf(c)); m_bus.send(s); }
    void collectionChanged(const QString& c) { if (m_serving) signal(Base, "org.freedesktop.Secret.Service", "CollectionChanged", c); }
    QStringList itemPaths(const QString& c) const {
        QStringList o;
        if (c == "session") { for (const Item& i : m_memory) o.append(pathOf(i)); return o; }
        if (m_keeper.open()) { for (const Item& i : m_items) if (i.collection == c) o.append(pathOf(i)); return o; }
        for (auto it = m_index.begin(); it != m_index.end(); ++it) if (it->collection == c) o.append(pathOf(c) + "/" + hexOf(it.key()));
        return o;
    }
    void search(const Attributes& a, const QString& only, QStringList& unlocked, QStringList& shut) const {
        auto fits = [&](const Item& i) { if (!only.isEmpty() && i.collection != only) return false; for (auto it = a.begin(); it != a.end(); ++it) if (!i.attributes.contains(it.key()) || i.attributes[it.key()] != *it) return false; return true; };
        for (const Item& i : m_memory) if (fits(i)) unlocked.append(pathOf(i));
        if (m_keeper.open()) { for (const Item& i : m_items) if (fits(i)) unlocked.append(pathOf(i)); return; }
        for (auto it = m_index.begin(); it != m_index.end(); ++it) {
            bool all = only.isEmpty() || it->collection == only;
            for (auto k = a.begin(); all && k != a.end(); ++k) all = it->marks.contains(mark(k.key(), *k));
            if (all) shut.append(pathOf(it->collection) + "/" + hexOf(it.key()));
        }
    }
    const Way& wayOf(const QString& session, const QString& sender) const {
        const auto it = m_sessions.find(session);
        if (it == m_sessions.end() || it->owner != sender) refuse("org.freedesktop.Secret.Error.NoSession", "there is no such session");
        return it->way;
    }
    void note(const QDBusMessage& m, const QString& what) {
        const uint pid = m_bus.interface()->servicePid(m.service()).value();
        const QString exe = QFileInfo(QString("/proc/%1/exe").arg(pid)).symLinkTarget();
        asked.append({QDateTime::currentSecsSinceEpoch(), exe.isEmpty() ? QString("process %1").arg(pid) : QFileInfo(exe).fileName(), what});
        while (asked.size() > 200) asked.removeFirst();
        emit noted();
    }
    QString newPrompt(const QString& owner, const QStringList& objects) { const QString p = QString("%1/prompt/p%2").arg(Base).arg(++m_next); m_prompts[p] = {owner, objects}; return p; }
    void finishPrompts(bool done) {
        for (auto it = m_prompts.begin(); it != m_prompts.end();) {
            if (!it->shown) { ++it; continue; }
            complete(it.key(), !done, it->objects);
            it = m_prompts.erase(it);
        }
    }
    void complete(const QString& prompt, bool wasDismissed, const QStringList& objects) {
        QDBusMessage s = QDBusMessage::createSignal(prompt, "org.freedesktop.Secret.Prompt", "Completed");
        s << wasDismissed << QVariant::fromValue(QDBusVariant(paths(wasDismissed ? QStringList() : objects)));
        m_bus.send(s);
    }

    QVariantMap propertiesOf(const QString& at) {
        QVariantMap o;
        if (at == Base) { QStringList l; for (const QString& c : collections()) l.append(pathOf(c)); o["Collections"] = paths(l); return o; }
        const Where w = where(at);
        if (w.collection.isEmpty()) noObject(at);
        if (w.item.isEmpty()) {
            quint64 made = 0, last = 0;
            for (const Item& i : std::as_const(w.collection == "session" ? m_memory : m_items)) if (i.collection == w.collection) { last = std::max(last, quint64(i.modified)); made = made ? std::min(made, quint64(i.created)) : quint64(i.created); }
            return {{"Items", paths(itemPaths(w.collection))}, {"Label", w.collection == "login" ? QString("Login") : w.collection}, {"Locked", locked(w.collection)}, {"Created", made}, {"Modified", last}};
        }
        const Item* i = itemAt(w.item);
        if (!i) {
            if (!m_index.contains(w.item) || m_keeper.open()) noObject(at);
            return {{"Locked", true}, {"Attributes", QVariant::fromValue(Attributes())}, {"Label", QString()}, {"Type", QString()}, {"Created", quint64(0)}, {"Modified", quint64(0)}};
        }
        return {{"Locked", false}, {"Attributes", QVariant::fromValue(i->attributes)}, {"Label", i->label}, {"Type", i->type}, {"Created", quint64(i->created)}, {"Modified", quint64(i->modified)}};
    }
    void setProperty(const QString& at, const QString& name, const QVariant& value) {
        const Where w = where(at);
        if (w.item.isEmpty() || (name != "Label" && name != "Attributes")) refuse("org.freedesktop.DBus.Error.PropertyReadOnly", name + " cannot be set");
        if (locked(w.collection)) isLocked();
        Item& i = needed(at, w.item);
        if (i.collection == "session") { if (name == "Label") i.label = value.toString(); else i.attributes = of<Attributes>(value); return; }
        QMap<QString, QString> f;
        if (name == "Label") f["Title"] = value.toString();
        else { for (auto it = i.attributes.begin(); it != i.attributes.end(); ++it) f[Attr + it.key()] = QString(); const Attributes a = of<Attributes>(value); for (auto it = a.begin(); it != a.end(); ++it) f[Attr + it.key()] = it->isNull() ? QString("") : *it; }
        const QString id = i.id;
        m_keeper.change([&](Vault& v) { v.set(id, f); });
    }

    QVariantList answer(const QDBusMessage& m) {
        const QString at = m.path(), face = m.interface(), what = m.member(), who = m.service(), sig = m.signature();
        const QVariantList a = m.arguments();
        auto needs = [&](const char* s) { if (sig != QLatin1String(s)) refuse("org.freedesktop.DBus.Error.InvalidArgs", QString("%1 takes (%2)").arg(what, s)); };
        if (face == "org.freedesktop.DBus.Properties") {
            if (what == "Get") { needs("ss"); const QVariantMap p = propertiesOf(at); if (!p.contains(a[1].toString())) refuse("org.freedesktop.DBus.Error.UnknownProperty", "there is no " + a[1].toString()); return {QVariant::fromValue(QDBusVariant(p[a[1].toString()]))}; }
            if (what == "GetAll") { needs("s"); return {propertiesOf(at)}; }
            if (what == "Set") { needs("ssv"); setProperty(at, a[1].toString(), a[2].value<QDBusVariant>().variant()); return {}; }
        }
        if (face == "org.freedesktop.DBus.Introspectable" && what == "Introspect") {
            QString x = "<!DOCTYPE node PUBLIC \"-//freedesktop//DTD D-BUS Object Introspection 1.0//EN\" \"http://www.freedesktop.org/standards/dbus/1.0/introspect.dtd\">\n<node>" + introspect(at)
                + "<interface name='org.freedesktop.DBus.Properties'><method name='Get'><arg type='s' direction='in'/><arg type='s' direction='in'/><arg type='v' direction='out'/></method>"
                  "<method name='GetAll'><arg type='s' direction='in'/><arg type='a{sv}' direction='out'/></method><method name='Set'><arg type='s' direction='in'/><arg type='s' direction='in'/><arg type='v' direction='in'/></method></interface>"
                  "<interface name='org.freedesktop.DBus.Introspectable'><method name='Introspect'><arg type='s' direction='out'/></method></interface>";
            QStringList below;
            const Where w = where(at);
            if (at == Base) below = {"collection", "aliases"};
            else if (at == QString(Base) + "/aliases") below = {"default"};
            else if (at == QString(Base) + "/collection") { for (const QString& c : collections()) below.append(coded(c)); }
            else if (!w.collection.isEmpty() && w.item.isEmpty()) { for (const QString& p : itemPaths(w.collection)) below.append(p.section('/', -1)); }
            for (const QString& b : below) x += "<node name='" + b + "'/>";
            return {QString(x + "</node>")};
        }
        if (at == Base) {
            if (what == "OpenSession") {
                needs("sv");
                const QString kind = a[0].toString(), s = QString("%1/session/s%2").arg(Base).arg(++m_next);
                if (m_sessions.size() > 4096) refuse("org.freedesktop.DBus.Error.LimitsExceeded", "too many sessions");
                if (kind == "plain") { m_sessions[s] = {who, {}}; return {QVariant::fromValue(QDBusVariant(QString())), path(s)}; }
                if (kind != "dh-ietf1024-sha256-aes128-cbc-pkcs7") refuse("org.freedesktop.DBus.Error.NotSupported", "that way is not known here: " + kind);
                const Way::Pair mine = Way::pair();
                m_sessions[s] = {who, Way::with(mine, a[1].value<QDBusVariant>().variant().toByteArray())};
                return {QVariant::fromValue(QDBusVariant(mine.open)), path(s)};
            }
            if (what == "SearchItems") { needs("a{ss}"); QStringList un, shut; search(of<Attributes>(a[0]), {}, un, shut); return {paths(un), paths(shut)}; }
            if (what == "Unlock" || what == "Lock") {
                needs("ao");
                QStringList done, todo;
                for (const QString& p : pathsOf(a[0])) {
                    const Where w = where(p);
                    if (w.collection.isEmpty()) continue;
                    if (what == "Lock") { if (w.collection != "session") done.append(p); } else (locked(w.collection) ? todo : done).append(p);
                }
                if (what == "Lock") { if (!done.isEmpty()) m_keeper.lock(); return {paths(done), path("/")}; }
                return {paths(done), path(todo.isEmpty() ? QString("/") : newPrompt(who, done + todo))};
            }
            if (what == "GetSecrets") {
                needs("aoo");
                const QString s = text(a[1]);
                const Way& way = wayOf(s, who);
                Secrets out;
                for (const QString& p : pathsOf(a[0])) {
                    const Where w = where(p);
                    const Item* i = w.item.isEmpty() || locked(w.collection) ? nullptr : itemAt(w.item);
                    if (!i) continue;
                    out[QDBusObjectPath(p)] = way.wrap(s, secretOf(*i), i->contentType);
                    note(m, i->label);
                }
                return {QVariant::fromValue(out)};
            }
            if (what == "ReadAlias") { needs("s"); const QString c = m_aliases.value(a[0].toString()); return {path(c.isEmpty() ? QString("/") : pathOf(c))}; }
            if (what == "SetAlias") { needs("so"); if (a[0].toString() == "default") { const Where w = where(text(a[1])); if (w.collection.isEmpty() || !w.item.isEmpty()) noObject(text(a[1])); if (w.collection != "login") refuse("org.freedesktop.DBus.Error.NotSupported", "the default stays the login collection"); } return {}; }
            if (what == "CreateCollection") {
                needs("a{sv}s");
                if (m_aliases.contains(a[1].toString())) return {path(pathOf(m_aliases[a[1].toString()])), path("/")};
                if (locked("login")) isLocked();
                QString n = of<QVariantMap>(a[0]).value("org.freedesktop.Secret.Collection.Label").toString().simplified().replace('/', '-');
                if (n.isEmpty()) n = "Collection";
                if (n == "login" || n == "session") n += " 2";
                m_keeper.change([&](Vault& v) { v.addGroup(groupOf(n)); });
                return {path(pathOf(n)), path("/")};
            }
        }
        if (what == "Close" && at.startsWith(QString(Base) + "/session/")) { wayOf(at, who); m_sessions.remove(at); return {}; }
        if (at.startsWith(QString(Base) + "/prompt/")) {
            const auto p = m_prompts.find(at);
            if (p == m_prompts.end() || p->owner != who) noObject(at);
            if (what == "Dismiss") { m_prompts.erase(p); complete(at, true, {}); return {}; }
            if (what == "Prompt") {
                needs("s");
                p->shown = true;
                note(m, "to unlock the vault");
                // after the answer to this call, which a program expects before the signal
                QTimer::singleShot(0, this, [this] { if (m_keeper.open()) finishPrompts(true); else if (askToUnlock) askToUnlock(); else finishPrompts(false); });
                return {};
            }
        }
        const Where w = where(at);
        if (w.collection.isEmpty()) noObject(at);
        if (w.item.isEmpty()) {
            if (what == "SearchItems") { needs("a{ss}"); QStringList un, shut; search(of<Attributes>(a[0]), w.collection, un, shut); return {paths(un + shut)}; }
            if (what == "Delete") {                                 // a whole collection only when it is empty: nothing here throws many passwords away at once
                if (w.collection == "login" || w.collection == "session" || !itemPaths(w.collection).isEmpty()) refuse("org.freedesktop.DBus.Error.AccessDenied", "a collection is taken away in LOCKET itself");
                refuse("org.freedesktop.DBus.Error.NotSupported", "a collection is taken away in LOCKET itself");
            }
            if (what == "CreateItem") {
                needs("a{sv}(oayays)b");
                if (locked(w.collection)) isLocked();
                const QVariantMap p = of<QVariantMap>(a[0]);
                const Secret s = of<Secret>(a[1]);
                const QByteArray value = wayOf(s.session.path(), who).unwrap(s);
                const QString label = p.value("org.freedesktop.Secret.Item.Label").toString();
                const Attributes at2 = of<Attributes>(p.value("org.freedesktop.Secret.Item.Attributes"));
                QString type = p.value("org.freedesktop.Secret.Item.Type").toString(), same;
                if (type.isEmpty()) type = at2.value("xdg:schema");
                QMap<QString, Item>& all = w.collection == "session" ? m_memory : m_items;
                if (a[2].toBool()) for (const Item& i : std::as_const(all)) if (i.collection == w.collection && i.attributes == at2) { same = i.id; break; }
                note(m, "to keep " + label);
                const qint64 now = QDateTime::currentSecsSinceEpoch();
                if (w.collection == "session") {
                    const bool fresh = same.isEmpty();
                    if (fresh) same = QString::fromLatin1(random(16).toBase64());
                    m_memory[same] = {same, "session", label, type, s.type, at2, value, fresh ? now : m_memory[same].created, now};
                    QDBusMessage g = QDBusMessage::createSignal(pathOf("session"), "org.freedesktop.Secret.Collection", fresh ? "ItemCreated" : "ItemChanged");
                    g << path(pathOf(m_memory[same]));
                    m_bus.send(g);
                    return {path(pathOf(m_memory[same])), path("/")};
                }
                QMap<QString, QString> f{{"Title", label.isNull() ? QString("") : label}, {"item type", type.isEmpty() ? QString() : type}};
                putSecret(f, value, s.type);
                for (auto it = at2.begin(); it != at2.end(); ++it) f[Attr + it.key()] = it->isNull() ? QString("") : *it;
                m_keeper.change([&](Vault& v) {
                    if (!same.isEmpty()) { v.set(same, f); return; }
                    f.removeIf([](auto it) { return it->isNull(); });
                    same = v.add(groupOf(w.collection), f);
                });
                return {path(pathOf(w.collection) + "/" + hexOf(same)), path("/")};
            }
        } else {
            if (what == "GetSecret") {
                needs("o");
                const Way& way = wayOf(text(a[0]), who);
                Item& i = needed(at, w.item);
                note(m, i.label);
                return {QVariant::fromValue(way.wrap(text(a[0]), secretOf(i), i.contentType))};
            }
            if (what == "SetSecret") {
                needs("(oayays)");
                Item& i = needed(at, w.item);
                const Secret s = of<Secret>(a[0]);
                const QByteArray value = wayOf(s.session.path(), who).unwrap(s);
                note(m, "to change " + i.label);
                if (i.collection == "session") { i.secret = value, i.contentType = s.type, i.modified = QDateTime::currentSecsSinceEpoch(); return {}; }
                QMap<QString, QString> f;
                putSecret(f, value, s.type);
                const QString id = i.id;
                m_keeper.change([&](Vault& v) { v.set(id, f); });
                return {};
            }
            if (what == "Delete") {
                Item& i = needed(at, w.item);
                note(m, "to delete " + i.label);
                const QString id = i.id;
                if (i.collection == "session") m_memory.remove(id); else m_keeper.change([&](Vault& v) { v.remove(id); });   // into the vault's bin, so it can come back
                return {path("/")};
            }
        }
        refuse("org.freedesktop.DBus.Error.UnknownMethod", "there is no " + what);
    }

signals:
    void noted();
};

}  // namespace lk
