// LOCKET — Logins, OTP Codes, Keys: Encrypted, Tucked away.
#include "cli.hpp"
#include <QCoreApplication>
int main(int argc, char** argv) {
    lk::begin();
    QCoreApplication app(argc, argv);
    return cli::run(app.arguments().mid(1));
}
