// LOCKET — Logins, OTP Codes, Keys: Encrypted, Tucked away. A password vault, the desktop's keyring, keys and locked
// files, and an oracle of physical noise.
//
//   locket [--page NAME] [FILE...]   the window (the one there is, when there is one); files go to its Files page
//   locket --background              no window until it is needed: answers programs that ask for their passwords
//   locket --show | --hide | --toggle   as a desktop's button or shortcut does it; --hide never starts one
//   locket help                      what it does without a window
#include "cli.hpp"
#include "window.hpp"

#include <QDBusInterface>

constexpr const char* AppName = "io.github.zoria_project.locket";

// what a second LOCKET, or the desktop, may ask of the one that runs
class Door : public QObject {
    Q_OBJECT
    Q_CLASSINFO("D-Bus Interface", "io.github.zoria_project.locket")
public:
    explicit Door(ui::Window& w, lk::Keeper& k) : m_w(w), m_k(k) {}
public slots:
    Q_SCRIPTABLE void Show(const QString& page, const QStringList& files) { if (!files.isEmpty()) m_w.addFiles(files); else if (!page.isEmpty()) m_w.go(page); m_w.bring(); }
    Q_SCRIPTABLE void Hide() { m_w.close(); }
    Q_SCRIPTABLE void Toggle() { if (m_w.isVisible() && !m_w.isMinimized()) m_w.close(); else m_w.bring(); }
    Q_SCRIPTABLE void Lock() { m_k.lock(); }
    void sleeping(bool going) { if (going) m_k.lock(); }
private:
    ui::Window& m_w;
    lk::Keeper& m_k;
};

static int askpass(int argc, char** argv) {                         // for ssh: one question, the answer to stdout
    QApplication app(argc, argv);
    bool ok = false;
    const QString ask = argc > 1 ? QString::fromLocal8Bit(argv[1]) : QString("Passphrase");
    if (qgetenv("SSH_ASKPASS_PROMPT") == "confirm") return QMessageBox::question(nullptr, "LOCKET", ask) == QMessageBox::Yes ? 0 : 1;
    QString s = QInputDialog::getText(nullptr, "LOCKET", ask, QLineEdit::Password, {}, &ok);
    if (ok) cli::say(s);
    lk::wipe(s);
    return ok ? 0 : 1;
}

int main(int argc, char** argv) {
    lk::begin();
    if (qEnvironmentVariableIsSet("LOCKET_ASKPASS")) return askpass(argc, argv);
    const QString first = argc > 1 ? QString::fromLocal8Bit(argv[1]) : QString();
    if (first == "clip") { QCoreApplication app(argc, argv); return lk::holdClip(std::clamp(QString::fromLocal8Bit(argc > 2 ? argv[2] : "20").toInt(), 1, 3600)); }
    if (cli::knows(first)) { QCoreApplication app(argc, argv); return cli::run(app.arguments().mid(1)); }

    QApplication app(argc, argv);
    app.setApplicationName("LOCKET");
    app.setDesktopFileName("locket");
    app.setWindowIcon(QIcon::fromTheme("locket"));
    app.setQuitOnLastWindowClosed(false);
    QStringList files = app.arguments().mid(1);
    const bool behind = files.removeAll("--background") > 0;
    files.removeAll("--show");
    const bool hide = files.removeAll("--hide") > 0, toggle = files.removeAll("--toggle") > 0;
    QString page;
    if (const int i = int(files.indexOf("--page")); i >= 0) { page = files.value(i + 1); files.remove(i, std::min<qsizetype>(2, files.size() - i)); }
    for (QString& f : files) f = QFileInfo(f).absoluteFilePath();

    QDBusConnection bus = QDBusConnection::sessionBus();
    if (bus.isConnected() && !bus.registerService(AppName)) {
        QDBusInterface first(AppName, "/", AppName, bus);
        if (hide) first.call("Hide"); else if (toggle) first.call("Toggle"); else if (!behind) first.call("Show", page, files);
        return 0;
    }
    if (hide) return 0;
    lk::Keeper keeper;
    keeper.lockMinutes = ui::settings().value("lockMinutes", 10).toInt();
    keeper.setPath(ui::settings().value("vault").toString());
    lk::KeyringService service(keeper, lk::stateDir() + "/keyring.json");
    ui::Window window(keeper, service);
    service.askToUnlock = [&] { window.askToUnlock(); };
    Door door(window, keeper);
    bus.registerObject("/", &door, QDBusConnection::ExportScriptableSlots);
    if (lk::Takeover::on() && bus.isConnected()) window.staysBehind = service.start(bus);
    if (!qEnvironmentVariableIsSet("LOCKET_TEST")) {                // a sleeping or locked computer has its vault locked
        QDBusConnection system = QDBusConnection::systemBus();
        system.connect("org.freedesktop.login1", "/org/freedesktop/login1", "org.freedesktop.login1.Manager", "PrepareForSleep", &door, SLOT(sleeping(bool)));
        system.connect("org.freedesktop.login1", QString(), "org.freedesktop.login1.Session", "Lock", &door, SLOT(Lock()));
    }
    if (behind && window.staysBehind) return app.exec();
    if (!page.isEmpty()) window.go(page);
    if (!files.isEmpty()) window.addFiles(files);
    window.show();
    return app.exec();
}
