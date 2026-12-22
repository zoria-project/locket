// window.cpp — LOCKET's window used the way a person does: buttons are clicked, fields typed in, off the screen, on a bus
// and in a home of the test's own (test_window.py gives them). Everything in it is made up.
#include "../src/window.hpp"
#include <cstdio>
using namespace lk;
static int bad = 0;
#define IS(a, b) do { const auto got_ = (a); const decltype(got_) want_ = (b); if (!(got_ == want_)) { ++bad; printf("line %d: %s\n", __LINE__, #a); QString s_; QDebug(&s_) << got_; puts(qPrintable(s_)); } } while (0)
#define OK(a) do { if (!(a)) { ++bad; printf("line %d: %s\n", __LINE__, #a); } } while (0)
static void spin(int ms = 60) { QEventLoop l; QTimer::singleShot(ms, &l, &QEventLoop::quit); l.exec(); }
template <class F> static bool until(F f, int ms = 8000) { for (int i = 0; i < ms / 40; ++i) { if (f()) return true; spin(40); } return false; }
static QPushButton* named(QWidget* w, const QString& text) { for (QPushButton* b : w->findChildren<QPushButton*>()) if (b->text() == text && b->isVisible()) return b; printf("no button %s\n", qPrintable(text)); ++bad; static QPushButton none; return &none; }
static bool shows(QWidget* w, const QString& part) { spin(30); for (QLabel* l : w->findChildren<QLabel*>()) if (l->isVisible() && l->text().contains(part)) return true; return false; }
template <class D, class F> static void inDialog(F f) { QTimer::singleShot(80, qApp, [f] { auto* d = dynamic_cast<D*>(QApplication::activeModalWidget()); if (!d) { printf("no dialog came\n"); ++bad; return; } f(d); }); }
static QString clip() { QFile f(qEnvironmentVariable("LOCKET_CLIP_OUT")); return f.open(QIODevice::ReadOnly) ? QString::fromUtf8(f.readAll()) : QString(); }

// the keyring that is there (gnome-keyring, the test's own) looked into and copied from; then LOCKET in its place
static int keyring() {
    const QString path = QDir::homePath() + "/Example.kdbx";
    const QByteArray key = Vault::composite("open sesame", {});
    Vault::create(path, "Example", key, 1024, 1).save();
    Keeper keeper;
    keeper.setPath(path);
    KeyringService service(keeper, stateDir() + "/keyring.json");
    ui::Window w(keeper, service);
    w.show();
    keeper.unlock(key);
    OtherKeyring other(QDBusConnection::sessionBus());
    IS(other.who().isEmpty(), false);
    IS(int(other.items().size()), 2);
    OK(!service.start(QDBusConnection::sessionBus()));              // it is not pushed aside
    w.go("Programs");
    OK(shows(&w, "gnome-keyring"));
    if (const QString p = qEnvironmentVariable("LOCKET_PICTURES"); !p.isEmpty()) w.grab().save(p + "/b-other.png");
    named(&w, "Copy them into the vault")->click();
    OK(shows(&w, "2 copied, 0 were here"));
    named(&w, "Copy them into the vault")->click();
    OK(shows(&w, "0 copied, 2 were here"));
    IS(int(other.items().size()), 2);
    QMap<QString, QString> got;
    for (const Entry& e : Vault::open(path, key).entries()) { got[e.title] = Vault::open(path, key).value(e.id, "Password"); IS(e.group, QString("Keyring")); }
    IS(got, (QMap<QString, QString>{{"Wi-Fi", "hasło"}, {"mail", "tajne"}}));
    // the switch: two files, put there and taken away
    OK(!Takeover::on());
    Takeover::set(true, "/x/locket"); OK(Takeover::on()); OK(QFileInfo::exists(Takeover::dropIn()));
    Takeover::set(false, {}); OK(!Takeover::on()); OK(!QFileInfo::exists(Takeover::dropIn()) && !QFileInfo::exists(Takeover::activation()));
    Takeover::write(Takeover::activation(), "someone's own");
    bool refused = false;
    try { Takeover::set(true, "/x/locket"); } catch (const Error&) { refused = true; }
    OK(refused); IS(Takeover::read(Takeover::activation()), QByteArray("someone's own"));
    // gnome-keyring gone, LOCKET answers; locked, it asks in its window and the program gets its password
    puts("ready"); fflush(stdout);
    OK(until([&] { return other.who().isEmpty(); }));
    OK(service.start(QDBusConnection::sessionBus()));
    service.askToUnlock = [&] { w.askToUnlock(); };
    keeper.lock();
    auto ask = [&](std::function<void()> then) { QProcess p; p.start("secret-tool", {"lookup", "ssid", "dom"}); OK(until([&] { return service.waiting(); })); then(); until([&] { return p.state() == QProcess::NotRunning; }); return QString::fromUtf8(p.readAllStandardOutput()); };
    IS(ask([&] { OK(shows(&w, "secret-tool asks")); w.staysBehind = true; w.close(); }), QString());   // closed instead: no password
    IS(ask([&] { OK(w.isVisible()); w.findChild<QLineEdit*>("password")->setText("open sesame"); named(&w, "Unlock")->click(); }), QString("hasło"));
    w.go("Programs"); OK(!service.asked.isEmpty()); OK(shows(&w, "Programs ask LOCKET"));
    if (const QString p = qEnvironmentVariable("LOCKET_PICTURES"); !p.isEmpty()) w.grab().save(p + "/c-serving.png");
    printf("%d wrong\n", bad);
    return bad ? 1 : 0;
}

int main(int argc, char** argv) {
    if (argc > 1 && QString(argv[1]) == "clip") { QCoreApplication app(argc, argv); return holdClip(QString(argv[2]).toInt()); }
    begin();
    QApplication app(argc, argv);
    if (argc > 1 && QString(argv[1]) == "keyring") return keyring();
    const QString pics = qEnvironmentVariable("LOCKET_PICTURES"), home = QDir::homePath();
    auto picture = [&](QWidget* w, const char* n) { spin(); if (!pics.isEmpty()) w->grab().save(pics + "/" + n + ".png"); };
    Keeper keeper;
    KeyringService service(keeper, stateDir() + "/keyring.json");
    ui::Window w(keeper, service);
    w.show();
    spin();
    OK(shows(&w, "No vault yet"));
    picture(&w, "0-none");
    const QString path = home + "/Example.kdbx";
    const QByteArray key = Vault::composite("open sesame", {});
    { Vault v = Vault::create(path, "Example", key, 1024, 1); const qint64 now = QDateTime::currentSecsSinceEpoch();
      const QString a = v.add("Mail", {{"Title", "private mail"}, {"UserName", "jan"}, {"Password", "k7#Qz!m2Wp@9xL&vB4tR"}, {"URL", "https://mail.example"}, {"Notes", "The second factor is on the old phone."}, {"otp", "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"}, {"Recovery word", "heron"}}, {"otp", "Recovery word"});
      v.set(a, {{"Password", "k7#Qz!m2Wp@9xL&vB4tS"}}); v.attach(a, "backup codes.txt", "1111 2222"); v.setTags(a, "daily");
      v.add("Mail", {{"Title", "mailing list"}, {"UserName", "jan"}, {"Password", "Password2024"}});
      v.add("Network", {{"Title", "router"}, {"UserName", "admin"}, {"Password", "Password2024"}, {"URL", "http://192.168.0.1"}});
      const QString s = v.add("Network", {{"Title", "home server <b>x</b>"}, {"Password", "Hx!92mmQ,vLp0-fT"}}); v.setExpiry(s, now - 86400);
      v.save(); }
    keeper.setPath(path);
    w.go("Passwords");
    auto* pw = w.findChild<QLineEdit*>("password");
    pw->setText("wrong");
    named(&w, "Unlock")->click();
    OK(shows(&w, "Wrong password")); OK(!keeper.open());
    picture(&w, "1-locked");
    pw->setText("open sesame");
    named(&w, "Unlock")->click();
    OK(keeper.open()); IS(pw->text(), QString());

    // one entry: shown without its password, which comes and goes
    auto* list = w.findChild<QTreeWidget*>("entries");
    auto pick = [&](const QString& t) { const auto l = list->findItems(t, Qt::MatchContains); if (l.isEmpty()) { printf("not listed: %s\n", qPrintable(t)); ++bad; return; } list->setCurrentItem(l.first()); spin(20); };
    pick("private mail");
    OK(!shows(&w, "k7#Qz")); OK(!shows(&w, "heron")); OK(shows(&w, "backup codes.txt"));
    picture(&w, "2-entry");
    named(&w, "Show")->click();
    OK(shows(&w, "k7#Qz!m2Wp@9xL&vB4tS"));
    named(&w, "Hide")->click();
    OK(!shows(&w, "k7#Qz"));
    QMetaObject::invokeMethod(&w, [&] { for (QShortcut* s : w.findChildren<QShortcut*>()) if (s->key() == QKeySequence("Ctrl+Shift+C")) emit s->activated(); });
    OK(until([&] { return clip() == "k7#Qz!m2Wp@9xL&vB4tS"; }));
    pick("home server"); OK(shows(&w, "home server <b>x</b>")); OK(shows(&w, "(past)"));   // text, not markup

    // searching, writing one, changing it, the bin
    auto* search = w.findChild<QLineEdit*>("search");
    search->setText("NETWORK rout"); OK(list->findItems("router", Qt::MatchContains).size() == 1); OK(list->findItems("private", Qt::MatchContains).isEmpty());
    search->clear();
    inDialog<ui::EntryDialog>([&](ui::EntryDialog* d) {
        d->title->setText("bank"); d->group->setCurrentText("Money/Card"); d->user->setText("jan"); d->findChild<QPushButton*>("generate")->click(); d->otp->setText("nonsense!!");
        picture(d, "3-new");
        d->findChild<QDialogButtonBox*>()->button(QDialogButtonBox::Save)->click();
        OK(d->isVisible());                                         // a code that is none is said, not saved
        d->otp->clear();
        d->findChild<QDialogButtonBox*>()->button(QDialogButtonBox::Save)->click();
    });
    named(&w, "New")->click();
    OK(shows(&w, "Money/Card"));
    auto of = [&](const QString& t) { for (const Entry& e : Vault::open(path, key).entries()) if (e.title == t) return e; return Entry(); };   // as the file has it
    IS(of("bank").group, QString("Money/Card")); IS(int(Vault::open(path, key).value(of("bank").id, "Password").size()), 24);
    pick("private mail");
    const Entry before = of("private mail");
    inDialog<ui::EntryDialog>([&](ui::EntryDialog* d) { d->user->setText("jan.k"); d->findChild<QDialogButtonBox*>()->button(QDialogButtonBox::Save)->click(); });
    named(&w, "Change")->click();
    const Entry after = of("private mail");
    IS(after.user, QString("jan.k")); IS(after.guarded, before.guarded); IS(after.hasOtp, true); IS(after.files.size(), before.files.size()); IS(after.expiry, qint64(0)); IS(after.tags, QString("daily"));
    IS(Vault::open(path, key).value(after.id, "Recovery word"), QString("heron")); IS(Vault::open(path, key).value(after.id, "Password"), QString("k7#Qz!m2Wp@9xL&vB4tS"));
    pick("bank");
    named(&w, "To the bin")->click();
    OK(of("bank").binned);
    pick("bank"); named(&w, "Put back")->click(); OK(!of("bank").binned);

    // the disk refuses: the window goes back to what the file has, and says so
    QFile::setPermissions(home, QFile::ReadOwner | QFile::ExeOwner);
    pick("router"); named(&w, "To the bin")->click();
    QFile::setPermissions(home, QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner);
    OK(shows(&w, "cannot write") || shows(&w, "Cannot write")); OK(!of("router").binned); OK(!keeper.vault().entry(of("router").id).binned);

    w.go("Codes"); OK(shows(&w, " s")); OK(list->findItems("router", Qt::MatchContains).isEmpty());
    picture(&w, "4-codes");
    // the audit: each entry once, the shared password together, the buttons at the row pointed at
    w.go("Audit"); OK(shows(&w, "3 of 5 to look at"));
    auto* found = w.findChild<QTreeWidget*>("findings");
    auto rows = [&] { QStringList l; for (int i = 0; i < found->topLevelItemCount(); ++i) l.append(found->topLevelItem(i)->text(0).trimmed()); return l; };
    IS(rows(), (QStringList{"SAME PASSWORD", "mailing list", "router", "EXPIRED", "home server <b>x</b>"}));
    auto point = [&](const QString& t) { const auto l = found->findItems(t, Qt::MatchContains | Qt::MatchRecursive); if (l.isEmpty()) { ++bad; printf("not found: %s\n", qPrintable(t)); return; } emit found->itemEntered(l.first(), 0); spin(30); };
    point("router"); picture(&w, "5-audit");
    for (QTreeWidgetItemIterator i(found); *i; ++i) for (int c = 0; c < 3; ++c) OK(!(*i)->text(c).contains("Password2024") && !(*i)->toolTip(c).contains("Password2024"));
    named(&w, "leave it")->click();
    IS(rows(), (QStringList{"SAME PASSWORD", "mailing list", "EXPIRED", "home server <b>x</b>", "▸ left as they are"})); OK(shows(&w, "2 of 5 to look at"));
    IS(found->topLevelItem(1)->text(2), QString("as in router"));
    found->topLevelItem(4)->setExpanded(true); point("router"); picture(&w, "5-audit-left");
    named(&w, "look again")->click(); IS(rows().size(), qsizetype(5)); IS(rows().last(), QString("home server <b>x</b>"));
    point("router");
    inDialog<ui::EntryDialog>([&](ui::EntryDialog* d) { OK(d->password->hasFocus()); IS(d->title->text(), QString("router")); d->findChild<QPushButton*>("generate")->click(); d->findChild<QDialogButtonBox*>()->button(QDialogButtonBox::Save)->click(); });
    named(&w, "change it")->click();
    IS(rows(), (QStringList{"WEAK", "mailing list", "EXPIRED", "home server <b>x</b>", "ADDRESS NOT ENCRYPTED", "router"}));   // its next trouble comes up
    keeper.lock(); spin(); IS(found->topLevelItemCount(), 0); OK(!shows(&w, "3 of 5")); keeper.unlock(key); spin();

    // keys and files, with gpg itself
    w.go("Keys"); spin(500);
    gpg::makeOwnKey();
    w.go("Keys"); OK(until([&] { return shows(&w, "Fingerprint"); })); picture(&w, "6-keys");
    { QFile f(home + "/letter.txt"); if (f.open(QIODevice::WriteOnly)) f.write("dear you"); }
    w.addFiles({home + "/letter.txt"});
    auto* files = w.findChild<QListWidget*>("files");
    spin(300); named(&w, "Lock")->click(); OK(until([&] { return files->item(0)->text().contains("locked: letter.txt.gpg"); }));
    named(&w, "Sign")->click(); OK(until([&] { return files->item(0)->text().contains("signed: letter.txt.sig"); }));
    named(&w, "Check a signature")->click(); OK(until([&] { return files->item(0)->text().contains("signature matches"); }));
    w.addFiles({home + "/letter.txt.gpg"}); files->setCurrentRow(1);
    named(&w, "Unlock")->click(); OK(until([&] { return files->item(1)->text().contains("unlocked: letter (2).txt"); }));
    { QFile f(home + "/letter (2).txt"); OK(f.open(QIODevice::ReadOnly) && f.readAll() == "dear you"); }
    picture(&w, "7-files");

    // the oracle
    w.go("Oracle"); spin(2500);
    named(&w, "Cast")->click(); named(&w, "Seed")->click(); OK(shows(&w, "Seed  "));
    picture(&w, "8-oracle");
    named(&w, "Clock")->click(); spin(1500); named(&w, "Cast")->click(); named(&w, "Key")->click(); OK(shows(&w, "It is not shown"));
    picture(&w, "9-clock");
    w.go("Programs"); picture(&w, "a-programs");

    // locking takes everything off the window
    w.go("Passwords"); pick("private mail"); keeper.lock(); spin();
    OK(!shows(&w, "jan.k")); IS(list->topLevelItemCount(), 0); OK(shows(&w, "Example"));
    keeper.unlock(key); pick("private mail"); OK(shows(&w, "jan.k"));
    keeper.lockMinutes = 1; keeper.used(); IS(keeper.secondsLeft() > 50, true);
    printf("%d wrong\n", bad);
    return bad ? 1 : 0;
}
