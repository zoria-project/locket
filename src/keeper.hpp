// keeper.hpp — the one open vault of a running LOCKET, which the window and the keyring service share: it is opened,
// saved, locked by itself after a while, and says when anything about it changes.
#pragma once
#include "tools.hpp"

#include <QCoreApplication>
#include <QObject>
#include <QTimer>

#include <optional>

namespace lk {

class Keeper : public QObject {
    Q_OBJECT
public:
    int lockMinutes = 10;                                           // 0: never by itself

    Keeper() {
        m_idle.setSingleShot(true);
        connect(&m_idle, &QTimer::timeout, this, [this] { lock(); });
    }
    QString path() const { return m_path; }
    void setPath(const QString& p) { if (m_vault) lock(); m_path = p; }
    bool open() const { return bool(m_vault); }
    Vault& vault() { if (!m_vault) throw Error("the vault is locked"); return *m_vault; }

    void unlock(const QByteArray& composite) { take(Vault::open(m_path, composite)); }
    void take(Vault v) {
        m_path = v.path;
        m_vault.emplace(std::move(v));
        used();
        emit opened();
        emit changed();
    }
    void lock() {
        m_idle.stop();
        if (!m_vault) return;
        emit closing();
        m_vault.reset();
        emit locked();
    }
    void used() { if (lockMinutes > 0 && m_vault) m_idle.start(lockMinutes * 60000); else m_idle.stop(); }
    int secondsLeft() const { return m_idle.isActive() ? m_idle.remainingTime() / 1000 : -1; }
    // Does something to the vault and saves it. When the file cannot be written, the change is taken back too, so the
    // window never shows what the disk does not have.
    void change(const std::function<void(Vault&)>& f) {
        Vault& v = vault();
        const Vault::State was = v.state();
        try { f(v); if (v.dirty) v.save(); }
        catch (...) { v.restore(was); throw; }
        used();
        emit changed();
    }

signals:
    void opened();
    void closing();
    void locked();
    void changed();

private:
    QString m_path;
    std::optional<Vault> m_vault;
    QTimer m_idle;
};

}  // namespace lk
