// SPDX-License-Identifier: GPL-3.0-or-later
#include <QCoreApplication>
#include <QDBusConnection>
#include <QDBusMessage>
#include <QDBusReply>
#include <cstdio>

int main(int argc,char **argv) {
    QCoreApplication app(argc,argv);
    if (argc!=3) return 2;
    const QByteArray command(argv[1]);
    const QString member = command=="connect" ? QStringLiteral("Connect") :
                           command=="disconnect" ? QStringLiteral("Disconnect") :
                           command=="status" ? QStringLiteral("Status") : QString();
    if (member.isEmpty()) return 2;
    const auto request=QDBusMessage::createMethodCall(QStringLiteral("org.sailproxy.VpnControl"),
        QStringLiteral("/org/sailproxy/VpnControl"),QStringLiteral("org.sailproxy.VpnControl"),member);
    const QDBusReply<QString> reply=QDBusConnection::systemBus().call(request,QDBus::Block,125000);
    if (!reply.isValid()) {
        std::fprintf(stderr,"%s\n",qPrintable(reply.error().message()));
        if (reply.error().type()==QDBusError::AccessDenied || reply.error().type()==QDBusError::ServiceUnknown) return 3;
        return 1;
    }
    std::fputs(reply.value().toUtf8().constData(),stdout);
    return 0;
}
