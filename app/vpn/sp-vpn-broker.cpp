// SPDX-License-Identifier: GPL-3.0-or-later
#include <QCoreApplication>
#include <QDBusConnection>
#include <QDBusConnectionInterface>
#include <QDBusContext>
#include <QDBusMessage>
#include <QDBusReply>
#include <QProcess>
#include <QTimer>
#include <grp.h>
#include <pwd.h>
#include <unistd.h>

namespace {
constexpr auto Service = "org.sailproxy.VpnControl";
constexpr auto Action = "org.sailproxy.vpn.control";
constexpr auto StageSuffix = "/.local/share/org.sailproxy/harbour-sailproxy/vpn-staging";

class ControllerProcess final : public QProcess {
public:
    ControllerProcess(uid_t uid, gid_t gid, QObject *parent) : QProcess(parent), uid(uid), gid(gid) {}
protected:
    void setupChildProcess() override {
        if (setgroups(0, nullptr) || setgid(gid) || setuid(uid) || getuid()!=uid || geteuid()!=uid)
            _exit(126);
    }
private:
    const uid_t uid;
    const gid_t gid;
};

class Broker final : public QObject, protected QDBusContext {
    Q_OBJECT
    Q_CLASSINFO("D-Bus Interface", "org.sailproxy.VpnControl")
public slots:
    QString Connect() { return dispatch(QStringLiteral("connect")); }
    QString Disconnect() { return dispatch(QStringLiteral("disconnect")); }
    QString Status() { return dispatch(QStringLiteral("status")); }
private:
    bool busy=false;
    QString dispatch(const QString &operation) {
        if (!calledFromDBus()) return {};
        const auto request=message();
        const auto bus=connection();
        setDelayedReply(true);
        const auto deny=[&](const QString &reason) {
            bus.send(request.createErrorReply(QDBusError::AccessDenied, reason));
        };
        auto iface=bus.interface();
        if (!iface || !request.service().startsWith(QLatin1Char(':'))) { deny("Missing bus identity"); return {}; }
        const QDBusReply<uint> identity=iface->serviceUid(request.service());
        if (!identity.isValid() || identity.value()<100000) { deny("Not a Sailfish user account"); return {}; }
        const uid_t uid=identity.value();
        const auto pw=getpwuid(uid);
        if (!pw || !pw->pw_dir || pw->pw_dir[0]!='/') { deny("Account home unavailable"); return {}; }
        const QString stage=QString::fromLocal8Bit(pw->pw_dir)+QLatin1String(StageSuffix);
        const auto group=getgrnam("privileged");
        if (!group || group->gr_gid==0) { deny("ConnMan controller group unavailable"); return {}; }
        const gid_t gid=group->gr_gid;
        if (busy) {
            bus.send(request.createErrorReply(QDBusError::Failed, "Another SailProxy request is active")); return {};
        }
        busy=true;
        auto auth=new QProcess(this);
        const auto finishAuth=[this,auth,bus,request,uid,gid,stage,operation](bool authorized) {
            auth->deleteLater();
            const QDBusReply<uint> current=bus.interface()->serviceUid(request.service());
            if (!authorized || !current.isValid() || current.value()!=uid) {
                busy=false;
                bus.send(request.createErrorReply(QDBusError::AccessDenied, "SailProxy VPN authorization denied or unavailable"));
                return;
            }
            auto child=new ControllerProcess(uid,gid,this);
            const auto finish=[this,child,bus,request](bool ok) {
                busy=false;
                if (ok) bus.send(request.createReply(QString::fromUtf8(child->readAllStandardOutput()).left(1024)));
                else {
                    const auto detail=QString::fromUtf8(child->readAllStandardError()).trimmed().left(240);
                    bus.send(request.createErrorReply(QDBusError::Failed,
                        detail.isEmpty() ? QStringLiteral("SailProxy VPN operation failed") : detail));
                }
                child->deleteLater();
            };
            connect(child,static_cast<void(QProcess::*)(int,QProcess::ExitStatus)>(&QProcess::finished),this,
                    [finish](int code,QProcess::ExitStatus state){ finish(code==0 && state==QProcess::NormalExit); });
            connect(child,static_cast<void(QProcess::*)(QProcess::ProcessError)>(&QProcess::error),this,
                    [finish](QProcess::ProcessError e){ if(e==QProcess::FailedToStart) finish(false); });
            QTimer::singleShot(65000,child,[child]{ if(child->state()!=QProcess::NotRunning) child->kill(); });
            child->start(QStringLiteral("/usr/libexec/harbour-sailproxy/sp-vpn-ctl"),{operation,stage});
        };
        connect(auth,static_cast<void(QProcess::*)(int,QProcess::ExitStatus)>(&QProcess::finished),this,
                [finishAuth](int code,QProcess::ExitStatus state){ finishAuth(code==0 && state==QProcess::NormalExit); });
        connect(auth,static_cast<void(QProcess::*)(QProcess::ProcessError)>(&QProcess::error),this,
                [finishAuth](QProcess::ProcessError e){ if(e==QProcess::FailedToStart) finishAuth(false); });
        QTimer::singleShot(60000,auth,[auth]{ if(auth->state()!=QProcess::NotRunning) auth->kill(); });
        auth->start(QStringLiteral("/usr/bin/pkcheck"),{QStringLiteral("--action-id"),QLatin1String(Action),
            QStringLiteral("--system-bus-name"),request.service(),QStringLiteral("--allow-user-interaction")});
        return {};
    }
};
}

int main(int argc,char **argv) {
    QCoreApplication app(argc,argv);
    if (getuid()!=0 || geteuid()!=0) return 1;
    Broker broker;
    auto bus=QDBusConnection::systemBus();
    if (!bus.registerObject(QStringLiteral("/org/sailproxy/VpnControl"),&broker,QDBusConnection::ExportAllSlots) ||
        !bus.registerService(QLatin1String(Service))) return 1;
    return app.exec();
}
#include "sp-vpn-broker.moc"
