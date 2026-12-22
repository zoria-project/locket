// window.hpp — LOCKET's window: the places on the left, what is there in the middle, one thing in full on the right.
#pragma once
#include "csv.hpp"
#include "gpg.hpp"
#include "system.hpp"
#include "widgets.hpp"

#include <QApplication>
#include <QCheckBox>
#include <QCloseEvent>
#include <QComboBox>
#include <QDateEdit>
#include <QDesktopServices>
#include <QDialog>
#include <QDialogButtonBox>
#include <QDragEnterEvent>
#include <QDropEvent>
#include <QFileDialog>
#include <QFormLayout>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QInputDialog>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QMainWindow>
#include <QMenu>
#include <QMessageBox>
#include <QMimeData>
#include <QPlainTextEdit>
#include <QPointer>
#include <QPushButton>
#include <QScrollArea>
#include <QScrollBar>
#include <QSettings>
#include <QShortcut>
#include <QSpinBox>
#include <QSplitter>
#include <QStackedWidget>
#include <QStyledItemDelegate>
#include <QTableWidget>
#include <QThread>
#include <QTreeWidget>
#include <QVBoxLayout>

namespace ui {
using namespace lk;

inline QSettings& settings() { static QSettings s(configDir() + "/locket/locket.ini", QSettings::IniFormat); return s; }
inline QLabel* label(const QString& text, const char* name = nullptr, bool wrap = false) {
    auto* l = new QLabel(text);
    l->setTextFormat(Qt::PlainText);                                // a name from a file or a program is text, never markup
    if (name) l->setObjectName(name);
    l->setWordWrap(wrap);
    return l;
}
inline void empty(QLayout* l) { while (QLayoutItem* i = l->takeAt(0)) { if (i->widget()) { i->widget()->hide(); i->widget()->deleteLater(); } if (i->layout()) empty(i->layout()); delete i; } }
inline QString spaced(QString fp, int by = 4) { for (qsizetype i = fp.size() - by; i > 0; i -= by) fp.insert(i, ' '); return fp; }
inline QString day(qint64 secs) { return QDateTime::fromSecsSinceEpoch(secs).toString("d MMM yyyy"); }

// ---------------------------------------------------------------------------------------------- writing an entry
class EntryDialog : public QDialog {
public:
    QComboBox* group;
    QLineEdit *title, *user, *password, *url, *otp, *tags;
    QPlainTextEdit* notes;
    QCheckBox* ends;
    QDateEdit* until;
    QTableWidget* more;
    QMap<QString, QString> was;
    QStringList wasGuarded;

    EntryDialog(QWidget* parent, const QStringList& groups, const Vault* v = nullptr, const Entry* e = nullptr) : QDialog(parent) {
        setWindowTitle(e ? "Change" : "New entry");
        setMinimumWidth(620);
        auto* f = new QFormLayout;
        title = new QLineEdit, user = new QLineEdit, password = new QLineEdit, url = new QLineEdit, otp = new QLineEdit, tags = new QLineEdit;
        notes = new QPlainTextEdit;
        notes->setFixedHeight(70);
        group = new QComboBox;
        group->setEditable(true);
        group->addItem("");
        group->addItems(groups);
        password->setEchoMode(QLineEdit::Password), otp->setEchoMode(QLineEdit::Password);
        otp->setPlaceholderText("The site's secret, or its otpauth:// link");
        auto* show = new QPushButton("Show");
        show->setCheckable(true);
        show->setAutoDefault(false);
        connect(show, &QPushButton::toggled, this, [this, show](bool on) { password->setEchoMode(on ? QLineEdit::Normal : QLineEdit::Password); otp->setEchoMode(password->echoMode()); show->setText(on ? "Hide" : "Show"); });
        auto* row = new QHBoxLayout;
        row->addWidget(password, 1);
        row->addWidget(show);
        length = new QSpinBox;
        length->setRange(8, 128);
        length->setValue(settings().value("length", 24).toInt());
        symbols = new QCheckBox("signs"), plain = new QCheckBox("none that look alike");
        symbols->setChecked(settings().value("symbols", true).toBool()), plain->setChecked(settings().value("plain", false).toBool());
        auto* make = new QPushButton("Generate");
        make->setObjectName("generate");
        make->setAutoDefault(false);
        strong = label("", "dim");
        connect(make, &QPushButton::clicked, this, [this] {
            Recipe r;
            r.length = length->value(), r.symbols = symbols->isChecked(), r.plain = plain->isChecked();
            settings().setValue("length", r.length), settings().setValue("symbols", r.symbols), settings().setValue("plain", r.plain);
            password->setText(generate(r));
            strong->setText(QString("%1 bits").arg(qRound(bitsOf(r))));
        });
        connect(password, &QLineEdit::textChanged, this, [this](const QString& p) { strong->setText(p.isEmpty() ? QString() : QString("about %1 bits").arg(qRound(strength(p)))); });
        auto* gen = new QHBoxLayout;
        gen->addWidget(make), gen->addWidget(length), gen->addWidget(symbols), gen->addWidget(plain), gen->addStretch(), gen->addWidget(strong);
        ends = new QCheckBox("on");
        until = new QDateEdit(QDate::currentDate().addYears(1));
        until->setCalendarPopup(true);
        until->setEnabled(false);
        connect(ends, &QCheckBox::toggled, until, &QWidget::setEnabled);
        auto* exp = new QHBoxLayout;
        exp->addWidget(ends), exp->addWidget(until), exp->addStretch();
        more = new QTableWidget(0, 3);
        more->setHorizontalHeaderLabels({"Field", "Value", "Secret"});
        more->horizontalHeader()->setSectionResizeMode(1, QHeaderView::Stretch);
        more->verticalHeader()->hide();
        more->setFixedHeight(96);
        auto* plus = new QPushButton("Add a field");
        plus->setAutoDefault(false);
        connect(plus, &QPushButton::clicked, this, [this] { addRow("", "", false); more->editItem(more->item(more->rowCount() - 1, 0)); });
        f->addRow("Name", title), f->addRow("Group", group), f->addRow("Login", user), f->addRow("Password", row), f->addRow("", gen), f->addRow("Address", url);
        f->addRow("Code", otp), f->addRow("Expires", exp), f->addRow("Tags", tags), f->addRow("Notes", notes), f->addRow("Fields", more), f->addRow("", plus);
        auto* b = new QDialogButtonBox(QDialogButtonBox::Save | QDialogButtonBox::Cancel);
        wrong = label("", "bad", true);
        wrong->hide();
        connect(b, &QDialogButtonBox::accepted, this, [this] { const QString w = problem(); if (w.isEmpty()) accept(); else { wrong->setText(w); wrong->show(); } });
        connect(b, &QDialogButtonBox::rejected, this, &QDialog::reject);
        auto* all = new QVBoxLayout(this);
        all->addLayout(f), all->addWidget(wrong), all->addWidget(b);
        if (!e) return;
        title->setText(e->title), user->setText(e->user), url->setText(e->url), notes->setPlainText(e->notes), tags->setText(e->tags), group->setCurrentText(e->group);
        password->setText(v->value(e->id, "Password")), otp->setText(otpText(*v, e->id));
        if (e->expires) { ends->setChecked(true); until->setDate(QDateTime::fromSecsSinceEpoch(e->expiry).date()); }
        for (auto it = e->fields.begin(); it != e->fields.end(); ++it) { was[it.key()] = v->value(e->id, it.key()); addRow(it.key(), was[it.key()], e->guarded.contains(it.key())); }
        wasGuarded = e->guarded;
    }
    ~EntryDialog() override { for (QLineEdit* l : {password, otp}) { QString s = l->text(); l->clear(); wipe(s); } }
    QMap<QString, QString> values(QStringList* guarded) const {
        QMap<QString, QString> f{{"Title", text(title)}, {"UserName", text(user)}, {"Password", text(password)}, {"URL", text(url)}, {"Notes", notes->toPlainText().isNull() ? QString("") : notes->toPlainText()}};
        const QString o = otp->text().trimmed();
        f["otp"] = o.isEmpty() ? QString() : o;                     // a null value takes a field out
        f["TimeOtp-Secret-Base32"] = QString();
        guarded->append("otp");
        for (auto it = was.begin(); it != was.end(); ++it) f[it.key()] = QString();
        for (int r = 0; r < more->rowCount(); ++r) {
            const QString k = more->item(r, 0)->text().trimmed(), v = more->item(r, 1)->text();
            if (k.isEmpty()) continue;
            f[k] = v.isNull() ? QString("") : v;
            if (more->item(r, 2)->checkState() == Qt::Checked) guarded->append(k);
        }
        return f;
    }
    qint64 expiry() const { return ends->isChecked() ? QDateTime(until->date(), QTime(0, 0)).toSecsSinceEpoch() : 0; }
private:
    QSpinBox* length;
    QCheckBox *symbols, *plain;
    QLabel *strong, *wrong;
    static QString text(const QLineEdit* l) { return l->text().isNull() ? QString("") : l->text(); }
    void addRow(const QString& k, const QString& v, bool secret) {
        const int r = more->rowCount();
        more->insertRow(r);
        more->setItem(r, 0, new QTableWidgetItem(k)), more->setItem(r, 1, new QTableWidgetItem(v));
        auto* c = new QTableWidgetItem;
        c->setFlags(Qt::ItemIsUserCheckable | Qt::ItemIsEnabled);
        c->setCheckState(secret ? Qt::Checked : Qt::Unchecked);
        more->setItem(r, 2, c);
    }
    QString problem() const {
        if (title->text().trimmed().isEmpty()) return "Give it a name.";
        if (!otp->text().trimmed().isEmpty()) try { Otp::parse(otp->text()); } catch (const Error& e) { return "The code: " + e.text() + "."; }
        QSet<QString> names{"Title", "UserName", "Password", "URL", "Notes", "otp", "TimeOtp-Secret-Base32"};
        for (int r = 0; r < more->rowCount(); ++r) { const QString k = more->item(r, 0)->text().trimmed(); if (k.isEmpty()) continue; if (names.contains(k)) return "There are two fields called " + k + "."; names.insert(k); }
        return {};
    }
};

// ---------------------------------------------------------------------------------------------- a password for a vault
class KeyDialog : public QDialog {
public:
    QLineEdit *one, *two, *file;
    KeyDialog(QWidget* parent, const QString& title, const QString& say) : QDialog(parent) {
        setWindowTitle(title);
        setMinimumWidth(420);
        one = new QLineEdit, two = new QLineEdit, file = new QLineEdit;
        one->setEchoMode(QLineEdit::Password), two->setEchoMode(QLineEdit::Password);
        file->setPlaceholderText("None");
        auto* pick = new QPushButton("Choose");
        pick->setAutoDefault(false);
        connect(pick, &QPushButton::clicked, this, [this] { const QString p = QFileDialog::getOpenFileName(this, "Key file"); if (!p.isEmpty()) file->setText(p); });
        auto* row = new QHBoxLayout;
        row->addWidget(file, 1), row->addWidget(pick);
        auto *strong = label("", "dim"), *wrong = label("", "bad", true);
        wrong->hide();
        connect(one, &QLineEdit::textChanged, this, [strong](const QString& p) { const double b = strength(p); strong->setText(p.isEmpty() ? QString() : QString("about %1 bits%2").arg(qRound(b)).arg(b < 60 ? ": short for the one password that guards the others" : "")); });
        auto* f = new QFormLayout;
        f->addRow("Password", one), f->addRow("Again", two), f->addRow("", strong), f->addRow("Key file", row);
        auto* b = new QDialogButtonBox(QDialogButtonBox::Save | QDialogButtonBox::Cancel);
        connect(b, &QDialogButtonBox::rejected, this, &QDialog::reject);
        connect(b, &QDialogButtonBox::accepted, this, [this, wrong] {
            QString w;
            if (one->text() != two->text()) w = "The two passwords are not the same.";
            else if (one->text().isEmpty() && file->text().isEmpty()) w = "Give it a password, a key file, or both.";
            else try { composite(); } catch (const Error& e) { w = e.text(); }
            if (w.isEmpty()) accept(); else { wrong->setText(w); wrong->show(); }
        });
        auto* all = new QVBoxLayout(this);
        all->addWidget(label(say, "dim", true)), all->addLayout(f), all->addWidget(wrong), all->addWidget(b);
    }
    static QByteArray readKey(const QString& path) {
        if (path.isEmpty()) return {};
        QFile f(path);
        if (!f.open(QIODevice::ReadOnly)) throw Error("cannot read the key file: " + f.errorString());
        const QByteArray d = f.read(16 << 20);
        if (d.isEmpty()) throw Error("the key file is empty");
        return d;
    }
    QByteArray composite() const { return Vault::composite(one->text(), readKey(file->text())); }
};

// ---------------------------------------------------------------------------------------------- the window
class Window : public QMainWindow {
    Q_OBJECT
public:
    bool staysBehind = false;                                       // closing the window leaves LOCKET answering programs

    Window(Keeper& k, KeyringService& s) : m_keeper(k), m_service(s), m_other(QDBusConnection::sessionBus()) {
        setWindowTitle("LOCKET");
        resize(980, 640);
        setAcceptDrops(true);
        auto* all = new QWidget;
        auto* row = new QHBoxLayout(all);
        row->setContentsMargins(0, 0, 0, 0);
        row->setSpacing(0);
        row->addWidget(makeSide());
        m_pages = new QStackedWidget;
        row->addWidget(m_pages, 1);
        setCentralWidget(all);
        m_pages->addWidget(makeLocked());
        m_pages->addWidget(makeEntries());
        m_pages->addWidget(makeKeys());
        m_pages->addWidget(makeFiles());
        m_pages->addWidget(makeOracle());
        m_pages->addWidget(makeAudit());
        m_pages->addWidget(makePrograms());
        m_say = label("", "say");
        m_say->hide();
        m_say->setParent(all);
        m_sayTimer.setSingleShot(true);
        connect(&m_sayTimer, &QTimer::timeout, m_say, &QWidget::hide);
        connect(&k, &Keeper::opened, this, [this] { settings().setValue("vault", m_keeper.path()); m_password->clear(); go(m_place); });
        connect(&k, &Keeper::locked, this, [this] { closeDialogs(); m_list->clear(); clearAudit(); empty(m_detail); m_shown.clear(); go(m_place); });
        connect(&k, &Keeper::changed, this, [this] { fillEntries(); fillAudit(); });
        connect(&s, &KeyringService::noted, this, [this] { if (m_place == "Programs") fillAsked(); });
        connect(&m_second, &QTimer::timeout, this, [this] { tick(); });
        m_second.start(1000);
        connect(&m_noise, &QTimer::timeout, this, [this] { sampleNoise(); });
        auto key = [this](const char* seq, auto f) { connect(new QShortcut(QKeySequence(seq), this), &QShortcut::activated, this, f); };
        key("Ctrl+L", [this] { m_keeper.lock(); });
        key("Ctrl+N", [this] { if (m_keeper.open()) writeEntry({}); });
        key("Ctrl+F", [this] { if (m_keeper.open()) { if (m_place != "Codes") go("Passwords"); m_search->setFocus(); m_search->selectAll(); } });
        key("Ctrl+Shift+C", [this] { copyField("Password", "Password"); });
        key("Ctrl+B", [this] { copyField("UserName", "Login"); });
        key("Ctrl+T", [this] { copyCode(); });
        m_theme = apptheme::load();
        paint();
        apptheme::watch(this, [this](const apptheme::Theme& t) { m_theme = t; paint(); });
        qApp->installEventFilter(this);
        go("Passwords");
    }
    void go(const QString& place) {
        m_place = place;
        if (m_say) m_say->hide();
        const bool needs = place == "Passwords" || place == "Codes" || place == "Audit";
        for (auto* b : m_side->findChildren<QPushButton*>("place")) b->setChecked(b->property("place") == place);
        m_lockBtn->setVisible(m_keeper.open());
        if (place != "Oracle") { m_noise.stop(); stopMicrophone(); }
        if (needs && !m_keeper.open()) { showLocked(); return; }
        if (place == "Passwords" || place == "Codes") { m_pages->setCurrentIndex(1); fillEntries(); }
        else if (place == "Keys") { m_pages->setCurrentIndex(2); fillKeys(); }
        else if (place == "Files") { m_pages->setCurrentIndex(3); fillRecipients(); }
        else if (place == "Oracle") { m_pages->setCurrentIndex(4); m_noise.start(120); }
        else if (place == "Audit") { m_pages->setCurrentIndex(5); fillAudit(); }
        else if (place == "Programs") { m_pages->setCurrentIndex(6); fillPrograms(); }
    }
    // a program wants something the locked vault has
    void askToUnlock() {
        const QString who = m_service.asked.isEmpty() ? QString("A program") : m_service.asked.last().program;
        go("Passwords");
        m_why->setText(who + " asks for a password it keeps here.");
        m_why->show();
        bring();
    }
    void bring() { show(); if (isMinimized()) showNormal(); raise(); activateWindow(); m_password->setFocus(); }
    void addFiles(const QStringList& files) { go("Files"); for (const QString& f : files) addFile(f); }

protected:
    void closeEvent(QCloseEvent* e) override {
        if (m_service.waiting()) m_service.dismissed();
        m_noise.stop();
        stopMicrophone();
        if (!staysBehind) m_keeper.lock();
        e->accept();
        if (!staysBehind) qApp->quit();
    }
    void resizeEvent(QResizeEvent* e) override { QMainWindow::resizeEvent(e); placeSay(); }
    void dragEnterEvent(QDragEnterEvent* e) override { if (e->mimeData()->hasUrls()) e->acceptProposedAction(); }
    void dropEvent(QDropEvent* e) override { QStringList l; for (const QUrl& u : e->mimeData()->urls()) if (u.isLocalFile()) l.append(u.toLocalFile()); if (!l.isEmpty()) addFiles(l); }
    bool eventFilter(QObject* o, QEvent* e) override {              // someone is at it: the lock starts counting anew
        if (e->type() == QEvent::KeyPress || e->type() == QEvent::MouseButtonPress || e->type() == QEvent::Wheel) m_keeper.used();
        if (m_findings && o == m_findings->viewport() && (e->type() == QEvent::Leave || e->type() == QEvent::Resize)) QTimer::singleShot(0, this, [this, gone = e->type() == QEvent::Leave] { if (!gone) fitAudit(); pointAt(gone ? nullptr : m_pointed); });
        return QMainWindow::eventFilter(o, e);
    }

private:
    Keeper& m_keeper;
    KeyringService& m_service;
    OtherKeyring m_other;
    apptheme::Theme m_theme;
    QString m_place = "Passwords", m_shown;
    QTimer m_second, m_noise, m_sayTimer;
    QWidget* m_side = nullptr;
    QStackedWidget* m_pages = nullptr;
    QPushButton *m_lockBtn = nullptr, *m_unlockBtn = nullptr;
    QLabel *m_left = nullptr, *m_say = nullptr, *m_why = nullptr, *m_wrong = nullptr, *m_vaultName = nullptr;
    QLineEdit *m_password = nullptr, *m_keyFile = nullptr, *m_search = nullptr;
    QTreeWidget *m_list = nullptr, *m_findings = nullptr, *m_keys = nullptr, *m_askedList = nullptr, *m_there = nullptr;
    QVBoxLayout *m_detail = nullptr, *m_keyDetail = nullptr;
    QPointer<QLabel> m_code, m_codeLeft, m_passwordShown;
    QListWidget *m_files = nullptr, *m_recipients = nullptr;
    QLabel *m_serves = nullptr, *m_auditSay = nullptr, *m_auditCount = nullptr;
    class AuditRows;
    AuditRows* m_auditRows = nullptr;
    QWidget* m_mend = nullptr;                                      // the two buttons at the row pointed at
    QPushButton *m_change = nullptr, *m_leave = nullptr;
    QTreeWidgetItem *m_pointed = nullptr, *m_leftHead = nullptr;
    bool m_leftOpen = false;
    QCheckBox* m_switch = nullptr;
    QWidget *m_fileButtons = nullptr, *m_thereButtons = nullptr;

    // ------------------------------------------------------------------------------------------ small things
    void say(const QString& text, bool bad = false) {
        m_say->setText(text);
        m_say->setProperty("bad", bad);
        m_say->style()->unpolish(m_say), m_say->style()->polish(m_say);
        m_say->show();
        m_say->raise();
        placeSay();
        m_sayTimer.start(bad ? 9000 : 4000);
    }
    void placeSay() { if (!m_say || !m_say->isVisible()) return; m_say->setMaximumWidth(width() - 60); m_say->setWordWrap(m_say->fontMetrics().horizontalAdvance(m_say->text()) > width() - 90); m_say->adjustSize(); m_say->move((width() - m_say->width()) / 2, height() - m_say->height() - 18); }
    template <class F> bool attempt(F f) { try { f(); return true; } catch (const Error& e) { say(sentence(e.text()), true); return false; } }
    static QString sentence(QString s) { if (!s.isEmpty()) s[0] = s[0].toUpper(); return s.endsWith('.') ? s : s + "."; }
    void copy(const QString& text, const QString& what) {
        if (text.isEmpty()) { say("There is nothing to copy."); return; }
        const int secs = settings().value("clipboard", 20).toInt();
        if (copySecret(text, secs)) say(QString("%1 copied. It leaves the clipboard in %2 seconds.").arg(what).arg(secs)); else say("It could not be copied.", true);
    }
    QPushButton* button(const QString& text, std::function<void()> f, const char* name = nullptr) {
        auto* b = new QPushButton(text);
        if (name) b->setObjectName(name);
        b->setAutoDefault(false);
        connect(b, &QPushButton::clicked, this, [f] { f(); });
        return b;
    }
    // gpg and ssh ask their questions in windows of their own: the work is done beside this one, which stays alive
    template <class T> void aside(std::function<T()> work, std::function<void(T)> then) {
        auto result = std::make_shared<std::optional<T>>();
        auto why = std::make_shared<QString>();
        QThread* t = QThread::create([=] { try { result->emplace(work()); } catch (const Error& e) { *why = e.text(); } });
        connect(t, &QThread::finished, this, [=, this] { t->deleteLater(); if (*result) then(**result); else { say(sentence(*why), true); m_fileButtons->setEnabled(true); } });
        t->start();
    }
    void closeDialogs() { for (QDialog* d : findChildren<QDialog*>()) d->reject(); }
    static QWidget* scrolled(QVBoxLayout*& inner, const char* name) {
        auto* area = new QScrollArea;
        auto* w = new QWidget;
        w->setObjectName(name);
        inner = new QVBoxLayout(w);
        inner->setContentsMargins(22, 20, 22, 20);
        inner->setAlignment(Qt::AlignTop);
        area->setWidget(w);
        area->setWidgetResizable(true);
        area->setFrameShape(QFrame::NoFrame);
        area->setObjectName(name);
        return area;
    }
    static QTreeWidget* list(const QStringList& heads = {}) {
        auto* t = new QTreeWidget;
        t->setRootIsDecorated(false), t->setIndentation(0), t->setUniformRowHeights(true), t->setFrameShape(QFrame::NoFrame);
        t->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
        if (heads.isEmpty()) t->setHeaderHidden(true); else { t->setColumnCount(int(heads.size())); t->setHeaderLabels(heads); }
        return t;
    }
    QTreeWidgetItem* heading(QTreeWidget* t, const QString& text) {
        auto* i = new QTreeWidgetItem(t, {text});
        i->setFlags(Qt::ItemIsEnabled);
        i->setForeground(0, QColor(m_theme.fgDim));
        return i;
    }

    // ------------------------------------------------------------------------------------------ the left side
    QWidget* makeSide() {
        m_side = new QWidget;
        m_side->setObjectName("side");
        m_side->setFixedWidth(158);
        auto* v = new QVBoxLayout(m_side);
        v->setContentsMargins(10, 16, 10, 12);
        v->setSpacing(2);
        v->addWidget(label("LOCKET", "title"));
        for (const char* p : {"Passwords", "Codes", "Keys", "Files", "Oracle", "Audit", "Programs"}) {
            auto* b = button(p, [this, p] { go(p); }, "place");
            b->setProperty("place", p);
            b->setCheckable(true);
            v->addWidget(b);
            if (QString(p) != "Audit") continue;
            auto* in = new QHBoxLayout(b);                          // how many it has to say, at the right
            in->setContentsMargins(0, 0, 8, 0);
            m_auditCount = label("", "small");
            m_auditCount->setAttribute(Qt::WA_TransparentForMouseEvents);
            in->addStretch(), in->addWidget(m_auditCount);
        }
        v->addStretch();
        m_left = label("", "small", true);
        m_lockBtn = button("Lock the vault", [this] { m_keeper.lock(); }, "place");
        v->addWidget(m_left), v->addWidget(m_lockBtn), v->addWidget(button("Settings", [this] { showSettings(); }, "place"));
        return m_side;
    }

    // ------------------------------------------------------------------------------------------ locked
    QWidget* makeLocked() {
        auto* w = new QWidget;
        w->setObjectName("card");
        auto* v = new QVBoxLayout(w);
        v->setAlignment(Qt::AlignCenter);
        auto* box = new QWidget;
        box->setFixedWidth(340);
        auto* b = new QVBoxLayout(box);
        m_vaultName = label("", "name", true);
        m_why = label("", "dim", true), m_wrong = label("", "bad", true);
        m_password = new QLineEdit;
        m_password->setObjectName("password");
        m_password->setEchoMode(QLineEdit::Password);
        m_password->setPlaceholderText("Password");
        m_keyFile = new QLineEdit;
        m_keyFile->setPlaceholderText("Key file");
        m_unlockBtn = button("Unlock", [this] { unlock(); }, "main");
        connect(m_password, &QLineEdit::returnPressed, this, [this] { unlock(); });
        auto* row = new QHBoxLayout;
        row->addWidget(button("New vault", [this] { newVault(); }, "quiet")), row->addWidget(button("Open another", [this] { openVault(); }, "quiet")), row->addStretch();
        auto* keyRow = new QHBoxLayout;
        keyRow->addWidget(m_keyFile, 1), keyRow->addWidget(button("Choose", [this] { const QString p = QFileDialog::getOpenFileName(this, "Key file"); if (!p.isEmpty()) m_keyFile->setText(p); }));
        b->addWidget(m_vaultName), b->addWidget(m_why), b->addSpacing(6), b->addWidget(m_password), b->addLayout(keyRow), b->addWidget(m_wrong), b->addWidget(m_unlockBtn), b->addSpacing(10), b->addLayout(row);
        v->addWidget(box);
        return w;
    }
    void showLocked() {
        m_pages->setCurrentIndex(0);
        m_wrong->hide(), m_why->hide();
        const bool there = !m_keeper.path().isEmpty() && QFileInfo::exists(m_keeper.path());
        m_vaultName->setText(there ? QFileInfo(m_keeper.path()).completeBaseName() : QString("No vault yet"));
        if (!there) { m_why->setText("A vault is one encrypted file, in KeePass's format, so other programs and your phone can open it too."); m_why->show(); }
        for (QWidget* w : std::initializer_list<QWidget*>{m_password, m_keyFile, m_unlockBtn}) w->setEnabled(there);
        m_keyFile->setText(settings().value("keyFile").toString());
        if (there) m_password->setFocus();
    }
    void unlock() {
        QApplication::setOverrideCursor(Qt::WaitCursor);
        QString wrong;
        try {
            QByteArray k = Vault::composite(m_password->text(), KeyDialog::readKey(m_keyFile->text()));
            m_keeper.unlock(k);
            wipe(k);
            settings().setValue("keyFile", m_keyFile->text());
        } catch (const Error& e) { wrong = sentence(e.text()); }
        QApplication::restoreOverrideCursor();
        if (wrong.isEmpty()) return;
        m_wrong->setText(wrong), m_wrong->show();
        m_password->selectAll(), m_password->setFocus();
    }
    void newVault() {
        QString p = QFileDialog::getSaveFileName(this, "New vault", dataDir() + "/locket/Vault.kdbx", "KeePass vault (*.kdbx)", nullptr, QFileDialog::DontConfirmOverwrite);
        if (p.isEmpty()) return;
        if (!p.endsWith(".kdbx")) p += ".kdbx";
        if (QFileInfo::exists(p)) { say("There is a file of that name already. LOCKET does not write over it.", true); return; }
        KeyDialog d(this, "New vault", "This password opens all the others. Nobody can recover it for you, LOCKET included.");
        if (d.exec() != QDialog::Accepted) return;
        attempt([&] { Vault v = Vault::create(p, QFileInfo(p).completeBaseName(), d.composite()); v.save(); settings().setValue("keyFile", d.file->text()); m_keeper.take(std::move(v)); });
    }
    void openVault() {
        const QString p = QFileDialog::getOpenFileName(this, "Open a vault", QFileInfo(m_keeper.path()).absolutePath(), "KeePass vault (*.kdbx);;All files (*)");
        if (p.isEmpty()) return;
        m_keeper.setPath(p);
        settings().setValue("vault", p), settings().remove("keyFile");
        go("Passwords");
    }

    // ------------------------------------------------------------------------------------------ passwords and codes
    QWidget* makeEntries() {
        auto* s = new QSplitter;
        s->setHandleWidth(1);
        auto* left = new QWidget;
        left->setObjectName("middle");
        auto* v = new QVBoxLayout(left);
        v->setContentsMargins(10, 12, 10, 8);
        auto* top = new QHBoxLayout;
        m_search = new QLineEdit;
        m_search->setObjectName("search");
        m_search->setPlaceholderText("Search");
        m_search->setClearButtonEnabled(true);
        top->addWidget(m_search, 1), top->addWidget(button("New", [this] { writeEntry({}); }));
        m_list = list();
        m_list->setObjectName("entries");
        connect(m_search, &QLineEdit::textChanged, this, [this] { fillEntries(); });
        connect(m_search, &QLineEdit::returnPressed, m_list, [this] { m_list->setFocus(); });
        connect(m_list, &QTreeWidget::currentItemChanged, this, [this](QTreeWidgetItem* i) { if (i && i->data(0, Qt::UserRole).isValid()) showEntry(i->data(0, Qt::UserRole).toString()); });
        connect(m_list, &QTreeWidget::itemActivated, this, [this] { copyField("Password", "Password"); });
        v->addLayout(top), v->addWidget(m_list, 1);
        s->addWidget(left), s->addWidget(scrolled(m_detail, "card"));
        s->setSizes({270, 550});
        s->setCollapsible(0, false), s->setCollapsible(1, false);
        return s;
    }
    void fillEntries() {
        if (!m_keeper.open()) return;
        const QStringList words = m_search->text().split(' ', Qt::SkipEmptyParts);
        QMap<QString, QList<Entry>> by;
        for (const Entry& e : m_keeper.vault().entries()) {
            if (m_place == "Codes" && (!e.hasOtp || e.binned)) continue;
            const QString all = QStringList{e.title, e.user, e.url, e.tags, e.group, e.notes}.join('\n');
            if (!std::all_of(words.begin(), words.end(), [&](const QString& w) { return all.contains(w, Qt::CaseInsensitive); })) continue;
            by[e.binned ? QString("\uffff") : e.group].append(e);
        }
        const QSignalBlocker quiet(m_list);
        m_list->clear();
        QTreeWidgetItem *chosen = nullptr, *first = nullptr;
        for (auto it = by.begin(); it != by.end(); ++it) {
            if (by.size() > 1 || !it.key().isEmpty()) heading(m_list, it.key() == QString("\uffff") ? QString("Bin") : it.key().isEmpty() ? QString("Ungrouped") : it.key());
            std::sort(it->begin(), it->end(), [](const Entry& a, const Entry& b) { return QString::localeAwareCompare(a.title.toLower(), b.title.toLower()) < 0; });
            for (const Entry& e : *it) {
                auto* i = new QTreeWidgetItem(m_list, {"  " + (e.title.isEmpty() ? QString("(no name)") : QString(e.title).replace('\n', ' '))});
                i->setData(0, Qt::UserRole, e.id);
                if (!first) first = i;
                if (e.id == m_shown) chosen = i;
            }
        }
        if (!chosen) chosen = first;
        m_list->setCurrentItem(chosen);
        if (chosen) showEntry(chosen->data(0, Qt::UserRole).toString());
        else { m_shown.clear(); empty(m_detail); m_detail->addWidget(label(!words.isEmpty() ? "Nothing here matches." : m_place == "Codes" ? "No codes yet. Give an entry the secret a site shows when you turn on two-step login." : "The vault is empty. New makes the first entry.", "dim", true)); }
    }
    void line(const QString& name, QWidget* value, std::initializer_list<QWidget*> buttons = {}) {
        auto* h = new QHBoxLayout;
        auto* n = label(name, "dim", true);
        n->setFixedWidth(108);
        n->setAlignment(Qt::AlignTop);
        h->addWidget(n, 0, Qt::AlignTop), h->addWidget(value, 1, qobject_cast<QPushButton*>(value) ? Qt::AlignLeft : Qt::Alignment());
        for (QWidget* b : buttons) h->addWidget(b, 0, Qt::AlignTop);
        m_detail->addLayout(h);
    }
    QLabel* told(const QString& t) { auto* l = label(t, nullptr, true); l->setTextInteractionFlags(Qt::TextSelectableByMouse); l->setMinimumWidth(60); return l; }
    void showEntry(const QString& id) {
        if (!m_keeper.open() || !m_keeper.vault().has(id)) return;
        empty(m_detail);
        m_shown = id;
        const Vault& v = m_keeper.vault();
        const Entry e = v.entry(id);
        auto* top = new QHBoxLayout;
        auto* gem = new Crystal;
        gem->setOf(QString::fromLatin1(sha256(id.toUtf8()).toHex()));
        gem->ink = QColor(m_theme.fg), gem->facet = QColor(m_theme.fgFaint);
        auto* names = new QVBoxLayout;
        names->addWidget(label(e.title, "name", true));
        const QString under = QStringList{e.binned ? QString("in the bin") : e.group, e.tags}.join("  ").trimmed();
        if (!under.isEmpty()) names->addWidget(label(under, "small", true));
        top->addLayout(names, 1), top->addWidget(gem, 0, Qt::AlignTop);
        names->setAlignment(Qt::AlignTop);
        m_detail->addLayout(top);
        if (!e.user.isEmpty()) line("Login", told(e.user), {button("Copy", [=, this] { copy(e.user, "Login"); }, "quiet")});
        if (e.hasPassword) {
            m_passwordShown = label("••••••••••••", "secret", true);
            auto* show = button("Show", [] {}, "quiet");
            show->setCheckable(true);
            QPointer<QPushButton> sp = show;
            connect(show, &QPushButton::toggled, this, [this, id, sp](bool on) {
                if (!m_passwordShown || !m_keeper.open()) return;
                m_passwordShown->setText(on ? m_keeper.vault().value(id, "Password") : QString("••••••••••••"));
                sp->setText(on ? "Hide" : "Show");
                if (on) QTimer::singleShot(10000, sp, [sp] { if (sp) sp->setChecked(false); });
            });
            line("Password", m_passwordShown, {show, button("Copy", [this] { copyField("Password", "Password"); }, "quiet")});
            line("", label(QString("about %1 bits").arg(qRound(strength(v.value(id, "Password")))), "small"));
        }
        if (e.hasOtp) {
            auto* box = new QWidget;
            auto* h = new QHBoxLayout(box);
            h->setContentsMargins(0, 0, 0, 0);
            m_code = label("", "code"), m_codeLeft = label("", "small");
            h->addWidget(m_code), h->addWidget(m_codeLeft), h->addStretch();
            line("Code", box, {button("Copy", [this] { copyCode(); }, "quiet")});
            tick();
        }
        if (!e.url.isEmpty()) {
            const QUrl u(e.url.contains("://") ? e.url : "https://" + e.url);
            auto* open = button("Open", [this, u] { if (u.scheme() == "https" || u.scheme() == "http") QDesktopServices::openUrl(u); else say("LOCKET only opens web addresses.", true); }, "quiet");
            line("Address", told(e.url), {open, button("Copy", [=, this] { copy(e.url, "Address"); }, "quiet")});
        }
        for (auto it = e.fields.begin(); it != e.fields.end(); ++it) {
            const QString k = it.key();
            const bool hidden = e.guarded.contains(k);
            line(k.startsWith("attribute: ") ? k.mid(11) : k, told(hidden ? QString("••••••••") : *it), {button("Copy", [=, this] { copyField(k, k); }, "quiet")});
        }
        if (!e.notes.isEmpty()) line("Notes", told(e.notes));
        for (const Attachment& a : e.files)
            line("File", told(a.name + QString("  %1").arg(QLocale().formattedDataSize(a.size))), {button("Save as", [=, this] { saveFile(id, a); }, "quiet"), button("Remove", [=, this] { attempt([&] { m_keeper.change([&](Vault& w) { w.detach(id, a.name); }); say("The file is out. The entry's history still has it."); }); }, "quiet")});
        if (e.expires) line("Expires", told(day(e.expiry) + (e.expiry <= QDateTime::currentSecsSinceEpoch() ? "  (past)" : "")));
        line("Changed", told(e.modified ? day(e.modified) : QString("not known")));
        const QStringList old = v.oldPasswords(id);
        if (!old.isEmpty()) {
            auto* m = button(QString("%1 earlier").arg(old.size()), [] {}, "quiet");
            auto* menu = new QMenu(m);
            for (int i = 0; i < old.size(); ++i) menu->addAction(QString("Copy the one %1 back").arg(i + 1), this, [this, id, i] { if (m_keeper.open()) copy(m_keeper.vault().oldPasswords(id).value(i), "Earlier password"); });
            m->setMenu(menu);
            m->setSizePolicy(QSizePolicy::Fixed, QSizePolicy::Fixed);
            line("History", m);
        }
        m_detail->addSpacing(12);
        auto* row = new QHBoxLayout;
        if (e.binned) row->addWidget(button("Put back", [=, this] { attempt([&] { m_keeper.change([&](Vault& w) { w.move(id, ""); }); }); }));
        else row->addWidget(button("Change", [=, this] { writeEntry(id); })), row->addWidget(button("Attach a file", [=, this] { attach(id); }));
        row->addWidget(button(e.binned ? "Delete for good" : "To the bin", [=, this] { removeEntry(e); }, e.binned ? "danger" : nullptr));
        row->addStretch();
        m_detail->addLayout(row);
    }
    void copyField(const QString& key, const QString& what) { if (m_keeper.open() && !m_shown.isEmpty() && m_pages->currentIndex() == 1) { QString s = m_keeper.vault().value(m_shown, key); copy(s, what); wipe(s); } }
    void copyCode() { if (m_keeper.open() && !m_shown.isEmpty()) attempt([&] { copy(Otp::parse(otpText(m_keeper.vault(), m_shown)).at(QDateTime::currentSecsSinceEpoch()), "Code"); }); }
    void writeEntry(const QString& id, bool password = false) {
        Vault& v = m_keeper.vault();
        const Entry e = id.isEmpty() ? Entry() : v.entry(id);
        EntryDialog d(this, v.groups(), id.isEmpty() ? nullptr : &v, id.isEmpty() ? nullptr : &e);
        if (id.isEmpty() && !m_shown.isEmpty() && !v.entry(m_shown).binned) d.group->setCurrentText(v.entry(m_shown).group);
        if (password) d.password->setFocus(), d.password->selectAll();
        if (d.exec() != QDialog::Accepted || !m_keeper.open()) return;
        QStringList guarded;
        const QMap<QString, QString> f = d.values(&guarded);
        const QString group = d.group->currentText().split('/', Qt::SkipEmptyParts).join('/');
        attempt([&] {
            QString made = id;
            m_keeper.change([&](Vault& w) {
                if (id.isEmpty()) { QMap<QString, QString> n = f; n.removeIf([](auto it) { return it->isNull(); }); made = w.add(group, n, guarded); }
                else { w.set(id, f, guarded); if (group != e.group) w.move(id, group); }
                if (d.expiry() != (id.isEmpty() ? 0 : e.expiry)) w.setExpiry(made, d.expiry());
                if (d.tags->text() != e.tags) w.setTags(made, d.tags->text());
                m_shown = made;
            });
        });
    }
    void removeEntry(const Entry& e) {
        if (e.binned && QMessageBox::question(this, "Delete for good", "“" + e.title + "” goes with its history and files, and does not come back.", QMessageBox::Yes | QMessageBox::Cancel, QMessageBox::Cancel) != QMessageBox::Yes) return;
        attempt([&] { m_keeper.change([&](Vault& v) { v.remove(e.id); }); say(e.binned ? "It is gone." : "It is in the bin."); });
    }
    void attach(const QString& id) {
        const QString p = QFileDialog::getOpenFileName(this, "Attach a file");
        if (p.isEmpty()) return;
        attempt([&] {
            QFile f(p);
            if (!f.open(QIODevice::ReadOnly)) throw Error("cannot read it: " + f.errorString());
            if (f.size() > (64 << 20)) throw Error("that file is larger than 64 MiB: lock it on the Files page instead");
            const QByteArray d = f.readAll();
            m_keeper.change([&](Vault& v) { v.attach(id, QFileInfo(p).fileName(), d); });
        });
    }
    void saveFile(const QString& id, const Attachment& a) {
        const QString p = QFileDialog::getSaveFileName(this, "Save as", QDir::homePath() + "/" + QFileInfo(a.name).fileName());
        if (p.isEmpty()) return;
        attempt([&] {
            for (const Attachment& now : m_keeper.vault().entry(id).files) if (now.name == a.name) {
                QSaveFile f(p);
                const QByteArray d = m_keeper.vault().file(now.ref);
                if (!f.open(QIODevice::WriteOnly) || !f.setPermissions(QFile::ReadOwner | QFile::WriteOwner) || f.write(d) != d.size() || !f.commit()) throw Error("cannot write it: " + f.errorString());
                say("Saved, outside the vault and not encrypted.");
                return;
            }
        });
    }

    // ------------------------------------------------------------------------------------------ keys
    QList<gpg::Key> m_gpg;
    QList<gpg::Ssh> m_ssh;
    QWidget* makeKeys() {
        auto* s = new QSplitter;
        s->setHandleWidth(1);
        auto* left = new QWidget;
        left->setObjectName("middle");
        auto* v = new QVBoxLayout(left);
        v->setContentsMargins(10, 12, 10, 8);
        auto* b = new QPushButton("Add");
        b->setAutoDefault(false);
        auto* m = new QMenu(b);
        m->addAction("LOCKET's own key", this, [this] { aside<QString>([] { const QString o = gpg::ownKey(); return o.isEmpty() ? gpg::makeOwnKey() : o; }, [this](QString) { fillKeys(); say("LOCKET has its key. Files can be locked and signed now."); }); });
        m->addAction("Someone's key, from a file", this, [this] { const QString p = QFileDialog::getOpenFileName(this, "Someone's public key"); if (p.isEmpty()) return; QFile f(p); if (f.open(QIODevice::ReadOnly)) { const QByteArray d = f.read(4 << 20); aside<QString>([d] { return gpg::importKey(d); }, [this](QString who) { fillKeys(); say("Added: " + who); }); } });
        m->addAction("New SSH key", this, [this] { newSsh(); });
        b->setMenu(m);
        m_keys = list();
        connect(m_keys, &QTreeWidget::currentItemChanged, this, [this](QTreeWidgetItem* i) { if (i && i->data(0, Qt::UserRole).isValid()) showKey(i->data(0, Qt::UserRole).toString()); });
        auto* top = new QHBoxLayout;
        top->addStretch(), top->addWidget(b);
        v->addLayout(top), v->addWidget(m_keys, 1);
        s->addWidget(left), s->addWidget(scrolled(m_keyDetail, "card"));
        s->setSizes({270, 550});
        return s;
    }
    void fillKeys() {
        struct Both { QList<gpg::Key> g; QList<gpg::Ssh> s; };
        aside<Both>([] { Both b; try { b.g = gpg::keys(); } catch (const Error&) {} try { b.s = gpg::sshKeys(); } catch (const Error&) {} return b; }, [this](Both b) {
            m_gpg = b.g, m_ssh = b.s;
            m_keys->clear();
            empty(m_keyDetail);
            auto part = [&](const QString& t, bool mine) { bool any = false; for (const gpg::Key& k : m_gpg) if (k.mine == mine) { if (!any) heading(m_keys, t); any = true; auto* i = new QTreeWidgetItem(m_keys, {"  " + k.name}); i->setData(0, Qt::UserRole, k.fp); } };
            part("Yours", true), part("Other people's", false);
            if (!m_ssh.isEmpty()) heading(m_keys, "SSH");
            for (const gpg::Ssh& k : m_ssh) { auto* i = new QTreeWidgetItem(m_keys, {"  " + QFileInfo(k.path).fileName()}); i->setData(0, Qt::UserRole, k.fp); }
            if (m_gpg.isEmpty() && m_ssh.isEmpty()) m_keyDetail->addWidget(label("No keys yet. Add makes LOCKET's own, which locks and signs files.", "dim", true));
            else m_keys->setCurrentItem(m_keys->topLevelItem(1));
        });
    }
    void showKey(const QString& fp) {
        empty(m_keyDetail);
        auto add = [&](const QString& n, const QString& v) { auto* h = new QHBoxLayout; auto* l = label(n, "dim"); l->setFixedWidth(108); h->addWidget(l, 0, Qt::AlignTop); h->addWidget(told(v), 1); m_keyDetail->addLayout(h); };
        auto head = [&](const QString& name) { auto* h = new QHBoxLayout; auto* c = new Crystal; c->setOf(fp); c->ink = QColor(m_theme.fg), c->facet = QColor(m_theme.fgFaint); h->addWidget(label(name, "name", true), 1, Qt::AlignTop); h->addWidget(c); m_keyDetail->addLayout(h); };
        auto* row = new QHBoxLayout;
        for (const gpg::Key& k : m_gpg) if (k.fp == fp) {
            head(k.name);
            add("Kind", k.kind + (k.mine ? ", yours" : "")), add("Fingerprint", spaced(fp)), add("Trust", k.trust), add("Made", day(k.created));
            if (k.expires) add("Expires", day(k.expires));
            row->addWidget(button("Copy the public key", [=, this] { attempt([&] { copy(QString::fromLatin1(gpg::exportKey(fp)), "Public key"); }); }));
        }
        for (const gpg::Ssh& k : m_ssh) if (k.fp == fp) {
            head(QFileInfo(k.path).fileName());
            add("Kind", k.kind), add("Fingerprint", k.fp), add("Comment", k.comment), add("Agent", k.loaded ? "loaded" : "not loaded");
            row->addWidget(button("Copy the public key", [=, this] { QFile f(k.path + ".pub"); if (f.open(QIODevice::ReadOnly)) copy(QString::fromUtf8(f.readAll()), "Public key"); }));
            row->addWidget(button(k.loaded ? "Take out of the agent" : "Load into the agent", [=, this] { aside<bool>([=] { gpg::loadSshKey(k.path, !k.loaded); return true; }, [this](bool) { fillKeys(); }); }));
        }
        row->addStretch();
        m_keyDetail->addSpacing(12), m_keyDetail->addLayout(row);
    }
    void newSsh() {
        bool ok = false;
        const QString n = QInputDialog::getText(this, "New SSH key", "File name in ~/.ssh:", QLineEdit::Normal, "id_ed25519", &ok).trimmed();
        if (ok) aside<QString>([n] { return gpg::makeSshKey(n, n); }, [this](QString) { fillKeys(); say("The key is made. Copy its public half to where you log in."); });
    }

    // ------------------------------------------------------------------------------------------ files
    QWidget* makeFiles() {
        auto* w = new QWidget;
        w->setObjectName("card");
        auto* v = new QVBoxLayout(w);
        v->setContentsMargins(22, 20, 22, 20);
        v->addWidget(label("Files", "name"));
        v->addWidget(label("Drop files here. A result is always a new file beside the old one, which stays as it is.", "dim", true));
        m_files = new QListWidget;
        m_files->setObjectName("files");
        m_files->setSelectionMode(QAbstractItemView::ExtendedSelection);
        m_files->setWordWrap(true);
        auto* row = new QHBoxLayout;
        row->addWidget(button("Add", [this] { for (const QString& p : QFileDialog::getOpenFileNames(this, "Files")) addFile(p); }, "quiet")), row->addWidget(button("Clear", [this] { m_files->clear(); }, "quiet")), row->addStretch();
        m_recipients = new QListWidget;
        m_recipients->setMaximumHeight(110);
        m_fileButtons = new QWidget;
        auto* b = new QHBoxLayout(m_fileButtons);
        b->setContentsMargins(0, 0, 0, 0);
        b->addWidget(button("Lock", [this] { eachFile([r = forWhom()](const QString& f) { return "locked: " + QFileInfo(gpg::lock(f, r, false)).fileName(); }); }, "main"));
        b->addWidget(button("Lock with a password", [this] { eachFile([](const QString& f) { return "locked: " + QFileInfo(gpg::lock(f, {}, true)).fileName(); }); }));
        b->addWidget(button("Unlock", [this] { eachFile([](const QString& f) { return "unlocked: " + QFileInfo(gpg::unlock(f)).fileName(); }); }));
        b->addWidget(button("Sign", [this] { eachFile([](const QString& f) { return "signed: " + QFileInfo(gpg::sign(f)).fileName(); }); }));
        b->addWidget(button("Check a signature", [this] { eachFile([](const QString& f) { const gpg::Verdict r = gpg::verify(f); return r.note + (r.signer.isEmpty() ? QString() : ", " + r.signer) + (r.trust.isEmpty() || r.trust == "ultimate" ? QString() : ", trust: " + r.trust); }); }));
        b->addStretch();
        v->addWidget(m_files, 1), v->addLayout(row), v->addWidget(label("Also for these people (a locked file is always for LOCKET's own key too)", "dim", true)), v->addWidget(m_recipients), v->addWidget(m_fileButtons);
        return w;
    }
    void addFile(const QString& p) {
        for (int i = 0; i < m_files->count(); ++i) if (m_files->item(i)->data(Qt::UserRole).toString() == p) return;
        auto* i = new QListWidgetItem(QFileInfo(p).fileName(), m_files);
        i->setData(Qt::UserRole, p);
        i->setToolTip(p);
    }
    void fillRecipients() {
        const QStringList on = forWhom();
        aside<QList<gpg::Key>>([] { try { return gpg::keys(); } catch (const Error&) { return QList<gpg::Key>(); } }, [this, on](QList<gpg::Key> ks) {
            m_recipients->clear();
            for (const gpg::Key& k : ks) if (k.canLock && !k.mine) { auto* i = new QListWidgetItem(k.name + "  (" + k.trust + ")", m_recipients); i->setFlags(i->flags() | Qt::ItemIsUserCheckable); i->setCheckState(on.contains(k.fp) ? Qt::Checked : Qt::Unchecked); i->setData(Qt::UserRole, k.fp); i->setToolTip(spaced(k.fp)); }
            if (!m_recipients->count()) { auto* i = new QListWidgetItem("Nobody's key is here yet. Keys adds one.", m_recipients); i->setFlags(Qt::NoItemFlags); }
        });
    }
    QStringList forWhom() const { QStringList o; for (int i = 0; m_recipients && i < m_recipients->count(); ++i) if (m_recipients->item(i)->checkState() == Qt::Checked) o.append(m_recipients->item(i)->data(Qt::UserRole).toString()); return o; }
    void eachFile(std::function<QString(const QString&)> f) {
        QStringList l;
        for (int i = 0; i < m_files->count(); ++i) if (m_files->selectedItems().isEmpty() || m_files->item(i)->isSelected()) l.append(m_files->item(i)->data(Qt::UserRole).toString());
        if (l.isEmpty()) { say("Add a file first."); return; }
        m_fileButtons->setEnabled(false);
        aside<QMap<QString, QString>>([=] { QMap<QString, QString> o; for (const QString& p : l) try { o[p] = f(p); } catch (const Error& e) { o[p] = "! " + e.text(); } return o; }, [this](QMap<QString, QString> o) {
            m_fileButtons->setEnabled(true);
            for (int i = 0; i < m_files->count(); ++i) { auto* it = m_files->item(i); const QString p = it->data(Qt::UserRole).toString(); if (!o.contains(p)) continue; const bool bad = o[p].startsWith("! "); it->setText(QFileInfo(p).fileName() + "\n    " + (bad ? o[p].mid(2) : o[p])); it->setForeground(QColor(bad ? m_theme.critical : m_theme.fg)); }
        });
    }

    // ------------------------------------------------------------------------------------------ the oracle
    Trace* m_trace = nullptr;
    Hexagram* m_hexagram = nullptr;
    QLabel *m_tests = nullptr, *m_about = nullptr, *m_reading = nullptr, *m_made = nullptr;
    QPushButton *m_chip = nullptr, *m_clock = nullptr, *m_mic = nullptr, *m_copyMade = nullptr, *m_saveMade = nullptr;
    QProcess* m_record = nullptr;
    noise::Source m_source = noise::Source::Chip;
    QByteArray m_pool, m_fresh, m_madeBytes;
    QWidget* makeOracle() {
        QVBoxLayout* v;
        QWidget* w = scrolled(v, "card");
        v->addWidget(label("Oracle", "name"));
        auto* src = new QHBoxLayout;
        auto pick = [&](const QString& t, noise::Source s) { auto* b = button(t, [this, s] { setSource(s); }); b->setCheckable(true); src->addWidget(b); return b; };
        m_chip = pick("Processor", noise::Source::Chip), m_clock = pick("Clock", noise::Source::Clock), m_mic = pick("Microphone", noise::Source::Microphone);
        src->addStretch();
        m_trace = new Trace;
        m_tests = label("", "mono", true), m_about = label("", "small", true);
        v->addLayout(src), v->addWidget(m_about), v->addWidget(m_trace), v->addWidget(m_tests), v->addSpacing(10);
        auto* row = new QHBoxLayout;
        row->addWidget(button("Cast", [this] { castNow(); }, "main")), row->addWidget(button("Seed", [this] { makeNow(false); })), row->addWidget(button("Key", [this] { makeNow(true); })), row->addStretch();
        v->addLayout(row), v->addSpacing(8);
        auto* res = new QHBoxLayout;
        m_hexagram = new Hexagram;
        m_hexagram->hide();
        m_reading = label("", nullptr, true), m_made = label("", "mono", true);
        m_made->setMinimumWidth(100);
        res->addWidget(m_hexagram, 0, Qt::AlignTop), res->addSpacing(12), res->addWidget(m_reading, 1);
        auto* made = new QHBoxLayout;
        m_copyMade = button("Copy", [this] { copy(QString::fromLatin1(m_madeBytes.toHex()), "It is"); }, "quiet");
        m_saveMade = button("Save as a vault's key file", [this] { saveKey(); }, "quiet");
        m_copyMade->hide(), m_saveMade->hide();
        made->addWidget(m_made, 1), made->addWidget(m_copyMade), made->addWidget(m_saveMade);
        v->addLayout(res), v->addLayout(made);
        setSource(noise::hasChip() ? noise::Source::Chip : noise::Source::Clock);
        m_chip->setVisible(noise::hasChip());
        return w;
    }
    void setSource(noise::Source s) {
        m_source = s;
        m_pool.clear(), m_fresh.clear();
        m_chip->setChecked(s == noise::Source::Chip), m_clock->setChecked(s == noise::Source::Clock), m_mic->setChecked(s == noise::Source::Microphone);
        stopMicrophone();
        if (s == noise::Source::Chip) m_about->setText("The processor's noise circuit (RDSEED). The chip evens the noise out before handing it over, so it always looks good; nobody outside can see it raw.");
        else if (s == noise::Source::Clock) m_about->setText("How long the same small piece of work takes, cycle by cycle. This is raw and looks it. Pairs of bits are compared to take the leaning out before a coin falls.");
        else {
            m_about->setText("The two lowest bits of the microphone's converter. It records while this page is open, and nothing of it is kept.");
            m_record = new QProcess(this);
            connect(m_record, &QProcess::readyReadStandardOutput, this, [this] {
                const QByteArray d = m_record->readAllStandardOutput();
                int have = 0;
                unsigned char b = 0;
                for (qsizetype i = 0; i + 1 < d.size(); i += 2) { b = static_cast<unsigned char>(b << 2 | (static_cast<unsigned char>(d[i]) & 3)); if (++have == 4) { m_fresh.append(char(b)); have = 0, b = 0; } }
                if (m_fresh.size() > 65536) m_fresh = m_fresh.right(65536);
            });
            connect(m_record, &QProcess::errorOccurred, this, [this] { m_about->setText("The microphone could not be opened (pw-record, from PipeWire, does it)."); });
            m_record->start("pw-record", {"--rate", "48000", "--channels", "1", "--format", "s16", "-"});
        }
    }
    void stopMicrophone() { if (!m_record) return; m_record->disconnect(); m_record->kill(); m_record->waitForFinished(500); m_record->deleteLater(); m_record = nullptr; }
    // bytes no one has used yet; empty when the microphone has not given enough
    QByteArray fresh(int n) {
        if (m_source == noise::Source::Chip) return noise::chip(n);
        if (m_source == noise::Source::Clock) return noise::clock(n);
        if (m_fresh.size() < n) return {};
        const QByteArray o = m_fresh.left(n);
        m_fresh.remove(0, n);
        return o;
    }
    void sampleNoise() {
        QByteArray d;
        try { d = fresh(512); } catch (const Error& e) { m_about->setText(sentence(e.text())); m_noise.stop(); return; }
        if (d.isEmpty()) return;
        m_pool = (m_pool + d).right(16384);
        const noise::Tests t = noise::look(m_pool);
        m_trace->sample = m_pool, m_trace->spread = t.spread;
        m_trace->update();
        m_tests->setText(QString("chi² %1    ones %2 %    serial correlation %3    least entropy %4 bits a byte    %5").arg(t.chi, 0, 'f', 1).arg(t.ones * 100, 0, 'f', 2).arg(t.serial, 0, 'f', 4).arg(t.minEntropy, 0, 'f', 2)
                             .arg(m_pool.size() < 16384 ? QString("gathering") : t.even ? QString("looks even") : QString("leans")));
    }
    void castNow() {
        attempt([&] {
            QByteArray d;
            noise::Cast c;
            for (int i = 0; i < 64 && !c.done; ++i) { const QByteArray more = fresh(16); if (more.isEmpty()) break; d += more; c = noise::cast(d); }
            if (!c.done) throw Error("not enough noise yet, wait a moment");
            m_hexagram->cast = c;
            m_hexagram->show(), m_hexagram->update();
            const int a = noise::number(c.lines, false), b = noise::number(c.lines, true);
            const auto& x = noise::nameOf(a);
            QString t = QString("%1  %2  %3\n%4").arg(a).arg(QString::fromUtf8(x.han), QString::fromUtf8(x.pinyin), QString::fromUtf8(x.english));
            QStringList moving;
            for (int l = 0; l < 6; ++l) if (c.lines[size_t(l)] == 6 || c.lines[size_t(l)] == 9) moving.append(QString::number(l + 1));
            if (!moving.isEmpty()) { const auto& y = noise::nameOf(b); t += QString("\n\nLine%1 %2 changing, to\n%3  %4  %5\n%6").arg(moving.size() > 1 ? "s" : "", moving.join(", ")).arg(b).arg(QString::fromUtf8(y.han), QString::fromUtf8(y.pinyin), QString::fromUtf8(y.english)); }
            else t += "\n\nNo line changes.";
            m_reading->setText(t);
        });
    }
    void makeNow(bool key) {
        attempt([&] {
            const QByteArray d = fresh(4096);
            if (d.isEmpty()) throw Error("not enough noise yet, wait a moment");
            wipe(m_madeBytes);
            m_madeBytes = key ? noise::key(d) : noise::seed(d);
            m_made->setText(key ? "Key, 256 bits, from this noise and the kernel's together. It is not shown." : "Seed  " + spaced(QString::fromLatin1(m_madeBytes.toHex()), 8));
            m_copyMade->show(), m_saveMade->setVisible(key);
        });
    }
    void saveKey() {
        const QString p = QFileDialog::getSaveFileName(this, "Key file", QDir::homePath() + "/locket.key", {}, nullptr, QFileDialog::DontConfirmOverwrite);
        if (p.isEmpty()) return;
        attempt([&] {
            QFile f(p);
            if (!f.open(QIODevice::WriteOnly | QIODevice::NewOnly, QFile::ReadOwner | QFile::WriteOwner) || f.write(m_madeBytes) != m_madeBytes.size()) throw Error("cannot write it: " + f.errorString());
            say("Saved. Settings gives it to the vault. Keep a copy: without it the vault does not open.");
        });
    }

    // ------------------------------------------------------------------------------------------ audit
    // Each entry once, under the worst that is wrong with it; those that share a password stand together. What can be done
    // about one shows at the row pointed at. No password is shown here.
    enum { IdRole = Qt::UserRole, KindsRole, HeadRole, SetRole, LeftRole };
    class AuditRows : public QStyledItemDelegate {
    public:
        QColor line, bar, chosen, over;
        int round = 4;
        QPersistentModelIndex at;                                   // the row the buttons are at: they stand where its last word was
        using QStyledItemDelegate::QStyledItemDelegate;
        QSize sizeHint(const QStyleOptionViewItem& o, const QModelIndex& i) const override {
            QSize s = QStyledItemDelegate::sizeHint(o, i);
            s.setHeight(o.fontMetrics.height() + (head(i) ? 26 : 14));
            return s;
        }
        void paint(QPainter* g, const QStyleOptionViewItem& o, const QModelIndex& i) const override {
            if (!head(i)) {
                QStyleOptionViewItem p = o;
                const bool here = at.isValid() && i.siblingAtColumn(0) == at, sel = o.state & QStyle::State_Selected;
                if (here || sel) {                                  // one bar across the row, not one for each column
                    g->save();
                    g->setClipRect(o.rect);
                    g->setRenderHint(QPainter::Antialiasing);
                    g->setPen(Qt::NoPen), g->setBrush(sel ? chosen : over);
                    g->drawRoundedRect(QRect(0, o.rect.top(), static_cast<const QTreeWidget*>(o.widget)->viewport()->width(), o.rect.height()), round, round);
                    g->restore();
                }
                p.state &= ~(QStyle::State_Selected | QStyle::State_MouseOver);
                if (!here || i.column() != 2) QStyledItemDelegate::paint(g, p, i);
                if (i.column() == 0 && i.data(SetRole).toInt()) {
                    const bool first = i.siblingAtRow(i.row() - 1).data(SetRole) != i.data(SetRole), last = i.siblingAtRow(i.row() + 1).data(SetRole) != i.data(SetRole);
                    g->fillRect(QRect(o.rect.left() + 4, o.rect.top() + (first ? 4 : 0), 2, o.rect.height() - (first ? 4 : 0) - (last ? 4 : 0)), bar);
                }
                return;
            }
            g->save();
            g->setPen(i.data(Qt::ForegroundRole).value<QBrush>().color());
            g->setFont(i.data(Qt::FontRole).value<QFont>());
            g->drawText(o.rect.adjusted(0, 0, i.column() == 2 ? -6 : 0, -5), int((i.column() == 2 ? Qt::AlignRight : Qt::AlignLeft) | Qt::AlignBottom), i.data().toString());
            g->fillRect(QRect(o.rect.left(), o.rect.bottom(), o.rect.width(), 1), line);
            g->restore();
        }
    private:
        static bool head(const QModelIndex& i) { return i.siblingAtColumn(0).data(HeadRole).toBool(); }
    };
    QWidget* makeAudit() {
        auto* w = new QWidget;
        w->setObjectName("card");
        auto* v = new QVBoxLayout(w);
        v->setContentsMargins(22, 20, 22, 20);
        m_auditSay = label("", "dim");
        m_findings = list({"Entry", "Login", "Why"});
        m_findings->setObjectName("findings");
        m_findings->setHeaderHidden(true), m_findings->setUniformRowHeights(false), m_findings->setExpandsOnDoubleClick(false);
        m_findings->header()->setStretchLastSection(false);
        m_findings->header()->setMinimumSectionSize(1);
        m_findings->setItemDelegate(m_auditRows = new AuditRows(m_findings));
        m_findings->setMouseTracking(true);
        m_findings->viewport()->installEventFilter(this);
        m_mend = new QWidget(m_findings->viewport());
        m_mend->setObjectName("mend");
        auto* b = new QHBoxLayout(m_mend);
        b->setContentsMargins(8, 0, 4, 0), b->setSpacing(6);
        m_change = button("change it", [this] { if (m_pointed) { const QString id = m_pointed->data(0, IdRole).toString(); writeEntry(id, true); } }, "main");
        m_leave = button("leave it", [this] { leaveIt(); });
        b->addWidget(m_change), b->addWidget(m_leave);
        m_mend->hide();
        connect(m_findings, &QTreeWidget::itemEntered, this, [this](QTreeWidgetItem* i) { pointAt(i); });
        connect(m_findings, &QTreeWidget::currentItemChanged, this, [this](QTreeWidgetItem* i) { pointAt(i); });
        connect(m_findings->verticalScrollBar(), &QScrollBar::valueChanged, this, [this] { pointAt(m_pointed); });
        connect(m_findings, &QTreeWidget::itemClicked, this, [this](QTreeWidgetItem* i) { if (i == m_leftHead) i->setExpanded(!i->isExpanded()); });
        connect(m_findings, &QTreeWidget::itemExpanded, this, [this](QTreeWidgetItem* i) { m_leftOpen = true; i->setText(0, "▾ left as they are"); });
        connect(m_findings, &QTreeWidget::itemCollapsed, this, [this](QTreeWidgetItem* i) { m_leftOpen = false; i->setText(0, "▸ left as they are"); pointAt(nullptr); });
        connect(m_findings, &QTreeWidget::itemActivated, this, [this](QTreeWidgetItem* i) { if (const QString id = i->data(0, IdRole).toString(); !id.isEmpty()) { m_shown = id; m_search->clear(); go("Passwords"); } });
        auto* top = new QHBoxLayout;
        top->addWidget(label("Audit", "name")), top->addStretch(), top->addWidget(m_auditSay);
        v->addLayout(top), v->addWidget(label("Counted on this computer, strength by estimate. It cannot say whether a password has leaked.", "dim", true)), v->addWidget(m_findings, 1);
        return w;
    }
    void clearAudit() { m_pointed = m_leftHead = nullptr; m_mend->hide(); m_findings->clear(); m_auditCount->clear(); }
    void fitAudit() {
        const int all = m_findings->viewport()->width();
        m_findings->resizeColumnToContents(2);
        const int last = std::max(m_findings->columnWidth(2), m_mend->sizeHint().width()), rest = std::max(0, all - last);
        m_findings->setColumnWidth(0, rest * 11 / 20), m_findings->setColumnWidth(1, rest - rest * 11 / 20), m_findings->setColumnWidth(2, last);
    }
    // the buttons go to the row under the pointer, or else to the one chosen with the keys
    void pointAt(QTreeWidgetItem* i) {
        auto row = [](QTreeWidgetItem* r) { return r && !r->data(0, IdRole).toString().isEmpty(); };
        if (!row(i)) i = m_findings->currentItem();
        if (!row(i) || m_findings->visualItemRect(i).isEmpty()) { m_pointed = nullptr; m_auditRows->at = QModelIndex(); m_mend->hide(); m_findings->viewport()->update(); return; }
        m_pointed = i;
        m_auditRows->at = m_findings->indexFromItem(i);
        m_findings->viewport()->update();
        m_leave->setText(i->data(0, LeftRole).toBool() ? "look again" : "leave it");
        const QRect r = m_findings->visualItemRect(i);
        const int wide = m_mend->sizeHint().width();
        m_mend->setGeometry(m_findings->viewport()->width() - wide, r.top() + 1, wide, r.height() - 2);
        m_mend->show();
    }
    void leaveIt() {
        if (!m_pointed) return;
        const QString id = m_pointed->data(0, IdRole).toString();
        const bool back = m_pointed->data(0, LeftRole).toBool();
        const QStringList kinds = back ? QStringList() : m_pointed->data(0, KindsRole).toStringList();
        m_findings->setCurrentItem(m_pointed);
        if (attempt([&] { m_keeper.change([&](Vault& v) { v.leave(id, kinds); }); }) && !back) say("It stays as it is. A new password there is looked at again.");
        m_findings->setFocus();
    }
    void fillAudit() {
        if (!m_keeper.open()) return;
        int entries = 0;
        const QList<Finding> all = audit(m_keeper.vault(), QDateTime::currentSecsSinceEpoch(), &entries);
        struct Row { Finding f; QStringList kinds, texts; };
        QList<Row> rows, left;
        QMap<QString, QStringList> kinds, texts;
        QMap<int, int> shown;                                       // how many of those that share a password are to be seen
        QSet<QString> have;
        for (const Finding& f : all) kinds[f.id].append(f.kind), texts[f.id].append(f.text);
        for (const Finding& f : all) if (!f.left && !have.contains(f.id)) { have.insert(f.id); rows.append({f, kinds[f.id], texts[f.id]}); if (f.set) ++shown[f.set]; }
        for (const Finding& f : all) if (!have.contains(f.id)) { have.insert(f.id); left.append({f, kinds[f.id], texts[f.id]}); }
        m_auditCount->setText(rows.isEmpty() ? QString() : QString::number(rows.size()));
        m_auditSay->setText(rows.isEmpty() ? QString("Nothing to mend.") : QString("%1 of %2 to look at").arg(rows.size()).arg(entries));
        if (m_place != "Audit") return;

        auto* cur = m_findings->currentItem();
        const int at = cur && !cur->parent() ? m_findings->indexOfTopLevelItem(cur) : -1, scroll = m_findings->verticalScrollBar()->value();
        m_pointed = m_leftHead = nullptr;
        m_mend->hide();
        m_findings->clear();
        m_auditRows->line = QColor(apptheme::mix(m_theme.bg, m_theme.fg, .12)), m_auditRows->bar = QColor(m_theme.critical), m_auditRows->round = std::clamp(m_theme.radius, 4, 12);
        m_auditRows->over = QColor(apptheme::mix(m_theme.bg, m_theme.fg, .08)), m_auditRows->chosen = QColor(apptheme::mix(m_theme.bg, m_theme.accent, .26));
        QFont small = m_findings->font();
        small.setPixelSize(std::max(9, m_theme.fontSmall)), small.setBold(true);
        auto head = [&](const QString& text, qsizetype n, const QString& ink) {
            auto* h = new QTreeWidgetItem(m_findings, {text, "", QString::number(n)});
            h->setFlags(Qt::ItemIsEnabled);
            h->setData(0, HeadRole, true);
            for (int c = 0; c < 3; ++c) h->setFont(c, small), h->setForeground(c, QColor(c ? m_theme.fgDim : ink));
            return h;
        };
        static const QMap<QString, QString> names = {{"repeated", "SAME PASSWORD"}, {"weak", "WEAK"}, {"expired", "EXPIRED"}, {"soon", "EXPIRES SOON"}, {"open", "ADDRESS NOT ENCRYPTED"}, {"old", "SAME PASSWORD FOR YEARS"}};
        auto fill = [&](QTreeWidgetItem* i, const Row& r, bool gone) {
            QString note = r.f.note;
            if (!gone && r.f.set && shown[r.f.set] == 1)            // the others were left: say whose password it is
                for (const Finding& o : all) if (o.set == r.f.set && o.id != r.f.id) { note = "as in " + o.title; break; }
            if (gone) note = names[r.f.kind].toLower();
            i->setText(0, "   " + r.f.title.simplified()), i->setText(1, r.f.user.simplified()), i->setText(2, note.simplified());
            i->setTextAlignment(2, Qt::AlignRight | Qt::AlignVCenter);
            i->setForeground(1, QColor(m_theme.fgDim)), i->setForeground(2, QColor(m_theme.fgDim));
            i->setData(0, IdRole, r.f.id), i->setData(0, KindsRole, r.kinds), i->setData(0, LeftRole, gone), i->setData(0, SetRole, gone ? 0 : r.f.set);
            for (int c = 0; c < 3; ++c) i->setToolTip(c, r.texts.join("\n"));
        };
        QString kind;
        for (const Row& r : rows) {
            if (r.f.kind != kind) {
                kind = r.f.kind;
                head(names[kind], std::count_if(rows.begin(), rows.end(), [&](const Row& o) { return o.f.kind == kind; }), kind == "repeated" || kind == "weak" || kind == "expired" ? m_theme.critical : m_theme.amber);
            }
            fill(new QTreeWidgetItem(m_findings), r, false);
        }
        if (!left.isEmpty()) {
            auto* h = head("▸ left as they are", left.size(), m_theme.fgDim);
            for (const Row& r : left) fill(new QTreeWidgetItem(h), r, true);
            m_leftHead = h;
            h->setExpanded(m_leftOpen);
        }
        fitAudit();
        m_findings->verticalScrollBar()->setValue(scroll);
        // the next one is at hand after one was dealt with
        for (int i = at; i >= 0; --i) if (auto* t = m_findings->topLevelItem(i); t && !t->data(0, IdRole).toString().isEmpty()) { m_findings->setCurrentItem(t); break; }
    }

    // ------------------------------------------------------------------------------------------ programs
    QWidget* makePrograms() {
        auto* w = new QWidget;
        w->setObjectName("card");
        auto* v = new QVBoxLayout(w);
        v->setContentsMargins(22, 20, 22, 20);
        m_serves = label("", "dim", true);
        m_switch = new QCheckBox("LOCKET keeps the passwords of other programs");
        connect(m_switch, &QCheckBox::clicked, this, [this](bool on) { flip(on); });
        m_there = list({"In the keyring that is there", "Collection"});
        m_there->setColumnWidth(0, 330);
        connect(m_there, &QTreeWidget::itemActivated, this, [this](QTreeWidgetItem* i) { copyThere(i->data(0, Qt::UserRole).toString()); });
        m_askedList = list({"Program", "What it asked for", "When"});
        m_askedList->setColumnWidth(0, 170), m_askedList->setColumnWidth(1, 300);
        auto* row = new QHBoxLayout;
        m_thereButtons = new QWidget;
        m_thereButtons->setLayout(row), row->setContentsMargins(0, 0, 0, 0);
        row->addWidget(button("Copy them into the vault", [this] { copyIn(); })), row->addWidget(button("Copy the password", [this] { if (auto* i = m_there->currentItem()) copyThere(i->data(0, Qt::UserRole).toString()); }, "quiet")), row->addStretch();
        v->addWidget(label("Programs", "name")), v->addWidget(m_serves), v->addWidget(m_switch), v->addSpacing(8), v->addWidget(m_there, 1), v->addWidget(m_thereButtons), v->addSpacing(8), v->addWidget(m_askedList, 1);
        return w;
    }
    void fillPrograms() {
        const QString who = m_service.serving() ? QString() : m_other.who();
        const bool on = Takeover::on();
        m_switch->setChecked(on);
        m_serves->setText(m_service.serving() ? "Programs ask LOCKET for their passwords. They lie in the vault's Keyring group, the only one programs can see."
                          : who.isEmpty() ? QString("No keyring is running.") : who + " keeps the passwords of your programs now." + (on ? " LOCKET takes over at your next login." : ""));
        m_there->clear();
        m_there->setVisible(!who.isEmpty()), m_thereButtons->setVisible(!who.isEmpty());
        if (!who.isEmpty()) attempt([&] { for (const auto& i : m_other.items()) { auto* t = new QTreeWidgetItem(m_there, {i.locked && i.label.isEmpty() ? QString("(locked)") : i.label, i.collection}); t->setData(0, Qt::UserRole, i.path); } });
        fillAsked();
    }
    void fillAsked() {
        m_askedList->clear();
        for (auto it = m_service.asked.rbegin(); it != m_service.asked.rend(); ++it) new QTreeWidgetItem(m_askedList, {it->program, it->what, QDateTime::fromSecsSinceEpoch(it->when).toString("HH:mm:ss")});
    }
    void copyThere(const QString& path) { attempt([&] { if (!m_other.unlock({path})) return; Secret s = m_other.secret(path); QString t = QString::fromUtf8(s.value); copy(t, "Password"); wipe(s.value), wipe(t); }); }
    bool copyIn() {
        if (!m_keeper.open()) { say("Unlock the vault first, on the Passwords page.", true); return false; }
        return attempt([&] { const auto n = lk::copyIn(m_other, m_keeper); say(QString("%1 copied, %2 were here already%3. The keyring itself is as it was.").arg(n[0]).arg(n[1]).arg(n[2] ? QString(", %1 could not be read").arg(n[2]) : QString())); fillPrograms(); });
    }
    void flip(bool on) {
        if (!on) { attempt([&] { Takeover::set(false, {}); }); fillPrograms(); say("From your next login the earlier keyring answers again. What programs have kept in LOCKET since stays in the vault."); return; }
        m_switch->setChecked(false);
        if (m_keeper.path().isEmpty() || !QFileInfo::exists(m_keeper.path())) { say("Make a vault first, on the Passwords page.", true); return; }
        if (!m_other.who().isEmpty()) {
            QMessageBox q(QMessageBox::Question, "Programs' passwords", "From your next login programs ask LOCKET, and wait for you to unlock it.\n\nCopy what the present keyring holds into the vault first? Without it, programs will ask you for those passwords again.", QMessageBox::NoButton, this);
            auto* with = q.addButton("Copy and switch", QMessageBox::AcceptRole);
            auto* bare = q.addButton("Switch only", QMessageBox::DestructiveRole);
            q.addButton(QMessageBox::Cancel);
            q.setDefaultButton(with);
            q.exec();
            if (q.clickedButton() != with && q.clickedButton() != bare) return;
            if (q.clickedButton() == with && !copyIn()) return;
        }
        attempt([&] { Takeover::set(true, QCoreApplication::applicationFilePath()); say("Done. LOCKET takes over at your next login."); });
        fillPrograms();
    }

    // ------------------------------------------------------------------------------------------ settings
    void showSettings() {
        QDialog d(this);
        d.setWindowTitle("Settings");
        d.setMinimumWidth(420);
        auto* f = new QFormLayout;
        auto *clip = new QSpinBox, *idle = new QSpinBox;
        clip->setRange(5, 300), clip->setSuffix(" s"), clip->setValue(settings().value("clipboard", 20).toInt());
        idle->setRange(0, 720), idle->setSuffix(" min"), idle->setSpecialValueText("never"), idle->setValue(m_keeper.lockMinutes);
        f->addRow("Empty the clipboard after", clip), f->addRow("Lock when idle for", idle);
        f->addRow("Vault", told(m_keeper.path().isEmpty() ? QString("none yet") : m_keeper.path()));
        if (m_keeper.open()) f->addRow("Its key", told(m_keeper.vault().kdfText()));
        auto* row = new QHBoxLayout;
        if (m_keeper.open()) row->addWidget(button("Change the password", [&, this] { changeKey(); }, "quiet")), row->addWidget(button("Bring in a table (CSV)", [this] { importCsv(); }, "quiet"));
        row->addStretch();
        auto* b = new QDialogButtonBox(QDialogButtonBox::Close);
        connect(b, &QDialogButtonBox::rejected, &d, &QDialog::reject);
        auto* v = new QVBoxLayout(&d);
        v->addLayout(f), v->addLayout(row), v->addWidget(b);
        d.exec();
        settings().setValue("clipboard", clip->value()), settings().setValue("lockMinutes", idle->value());
        m_keeper.lockMinutes = idle->value();
        m_keeper.used();
    }
    void changeKey() {
        KeyDialog d(this, "Change the password", "The vault is encrypted anew. Copies made earlier still open with the old password.");
        d.file->setText(settings().value("keyFile").toString());
        if (d.exec() != QDialog::Accepted || !m_keeper.open()) return;
        attempt([&] { const QByteArray k = d.composite(); m_keeper.change([&](Vault& v) { v.setKdf(k, 65536, 6); }); settings().setValue("keyFile", d.file->text()); say("The vault has its new password."); });
    }
    void importCsv() {
        const QString p = QFileDialog::getOpenFileName(this, "A table of passwords", {}, "Tables (*.csv);;All files (*)");
        if (p.isEmpty()) return;
        attempt([&] {
            QFile f(p);
            if (!f.open(QIODevice::ReadOnly)) throw Error("cannot read it: " + f.errorString());
            const QList<Incoming> in = fromCsv(f.readAll());
            m_keeper.change([&](Vault& v) { for (const Incoming& i : in) v.add(i.group.isEmpty() ? QString("Brought in") : i.group, i.fields, {"otp"}); });
            say(QString("%1 brought in. The table itself is not encrypted: delete it when you have checked them.").arg(in.size()));
        });
    }

    // ------------------------------------------------------------------------------------------ every second
    void tick() {
        const int left = m_keeper.secondsLeft();
        m_left->setText(left < 0 || !m_keeper.open() ? QString() : QString("Locks in %1:%2").arg(left / 60).arg(left % 60, 2, 10, QChar('0')));
        if (!m_code || !m_keeper.open() || m_shown.isEmpty()) return;
        try {
            const Otp o = Otp::parse(otpText(m_keeper.vault(), m_shown));
            const qint64 now = QDateTime::currentSecsSinceEpoch();
            m_code->setText(spaced(o.at(now), o.digits == 8 ? 4 : 3));
            m_codeLeft->setText(QString("%1 s").arg(o.left(now)));
        } catch (const Error& e) { m_code->setText("?"); m_codeLeft->setText(sentence(e.text())); }
    }

    // ------------------------------------------------------------------------------------------ the look: INDEX's, in the desktop's colours
    void paint() {
        const auto& t = m_theme;
        const int rad = std::clamp(t.radius, 4, 12), fn = std::max(10, t.fontNormal), fs = std::max(9, t.fontSmall);
        const QString shell = apptheme::mix(t.bg, t.fg, .045), hover = apptheme::mix(shell, t.fg, .07), sel = apptheme::mix(shell, t.accent, .26), field = apptheme::mix(t.bg, t.fg, .08), hair = apptheme::mix(t.bg, t.fg, .12);
        const QString font = t.font.isEmpty() ? QString("Inter") : t.font.split(',').first().trimmed();
        setStyleSheet(QString(R"(
            QMainWindow, QWidget { background-color: %1; color: %2; font-family: "%3", "Inter", "Noto Sans", "Noto Sans CJK SC", sans-serif; font-size: %4px; }
            QLabel, QCheckBox { background: transparent; }
            #side { background-color: %1; border-right: 1px solid %9; }
            #title { font-weight: 700; letter-spacing: 3px; padding: 0 8px 12px 8px; }
            #card, QScrollArea { background-color: %10; border: none; }
            #card QWidget { background-color: transparent; }
            #middle, #middle QTreeWidget { background-color: %1; }
            QSplitter::handle { background-color: %9; }
            #name { font-size: %5px; font-weight: 600; }
            #dim, #small { color: %7; } #small { font-size: %6px; }
            #bad { color: %8; }
            #secret, #mono, #code { font-family: "Iosevka Nerd Font", "JetBrains Mono", monospace; }
            #mono { color: %7; } #code { font-size: %5px; }
            QPushButton { background-color: %11; color: %2; border: 1px solid transparent; border-radius: %12px; padding: 5px 12px; }
            #card QPushButton { background-color: %11; }
            QPushButton:hover, #card QPushButton:hover { background-color: %13; }
            QPushButton:focus { border-color: %14; }
            QPushButton:checked, #card QPushButton:checked { background-color: %15; }
            QPushButton:disabled { color: %7; }
            #main, #card #main { background-color: %14; color: %16; }
            #quiet, #card #quiet { background-color: transparent; color: %7; padding: 1px 7px; }
            #quiet:hover, #card #quiet:hover, #quiet:checked { color: %2; background-color: %11; }
            #findings::item:hover { background-color: transparent; } #card #mend QPushButton { padding: 2px 10px; }
            #danger, #card #danger { color: %8; }
            #place { text-align: left; background-color: transparent; padding: 5px 8px; }
            #place:hover { background-color: %13; } #place:checked { background-color: %15; }
            QPushButton::menu-indicator { image: none; width: 0; }
            QLineEdit, QPlainTextEdit, QSpinBox, QComboBox, QDateEdit, #card QLineEdit { background-color: %11; color: %2; border: 1px solid transparent; border-radius: %12px; padding: 5px 8px; selection-background-color: %14; selection-color: %16; }
            QLineEdit:focus, QPlainTextEdit:focus, QSpinBox:focus, QComboBox:focus, #card QLineEdit:focus { border-color: %14; }
            QComboBox::drop-down, QDateEdit::drop-down, QSpinBox::up-button, QSpinBox::down-button { border: none; background: transparent; width: 18px; }
            QTreeWidget, QListWidget, QTableWidget { background-color: transparent; border: none; outline: none; }
            #card QListWidget { background-color: %11; border-radius: %12px; padding: 4px; }
            QTreeWidget::item, QListWidget::item { padding: 4px 6px; border-radius: %12px; }
            QTreeWidget::item:hover { background-color: %13; }
            QTreeWidget::item:selected, QListWidget::item:selected { background-color: %15; color: %2; }
            QHeaderView, QHeaderView::section { background-color: transparent; color: %7; border: none; border-bottom: 1px solid %9; padding: 4px 6px; min-height: 20px; font-size: %6px; }
            QCheckBox::indicator, QListView::indicator, QTableView::indicator { width: 13px; height: 13px; border: 1px solid %7; border-radius: 3px; background: transparent; }
            QCheckBox::indicator:checked, QListView::indicator:checked, QTableView::indicator:checked { background: %14; border-color: %14; }
            #say { background-color: %15; color: %2; border-radius: %12px; padding: 8px 16px; } #say[bad="true"] { color: %8; background-color: %11; border: 1px solid %8; }
            QMenu { background-color: %1; border: 1px solid %9; padding: 4px; } QMenu::item { padding: 5px 20px 5px 12px; border-radius: 4px; } QMenu::item:selected { background-color: %15; }
            QScrollBar:vertical { background: transparent; width: 10px; } QScrollBar::handle:vertical { background: %9; border-radius: 3px; min-height: 24px; margin: 2px; }
            QScrollBar::add-line, QScrollBar::sub-line, QScrollBar::add-page, QScrollBar::sub-page { background: transparent; height: 0; }
            QToolTip { background-color: %1; color: %2; border: 1px solid %9; }
        )").arg(shell, t.fg, font).arg(fn).arg(fn + 5).arg(fs).arg(t.fgDim, t.critical, hair).arg(t.bg, field).arg(rad).arg(hover, t.accent, sel, t.onAccent));
        if (m_place == "Audit") fillAudit();
        m_trace->ink = QColor(t.fg), m_trace->grid = QColor(hair);
        m_hexagram->ink = QColor(t.fg), m_hexagram->change = QColor(t.critical);
        if (m_keeper.open() && m_pages->currentIndex() == 1) fillEntries();
    }
};

}  // namespace ui
