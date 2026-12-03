#include <sailfishapp.h>
#include "profile.h"
#include "cipher.h"
#include "networkstate.h"
#include "coreupdate.h"
#include <QGuiApplication>
#include <QQuickView>
#include <QQuickItem>
#include <QQmlContext>
#include <QQmlError>
#include <QCoreApplication>
#include <QBuffer>
#include <QDir>
#include <QDateTime>
#include <QLockFile>
#include <sys/file.h>
#include <QElapsedTimer>
#include <QLocalServer>
#include <QLocalSocket>
#include <QRegularExpression>
#include <cmath>
#include <QFile>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonArray>
#include <QVariantList>
#include <QSet>
#include <QNetworkAccessManager>
#include <QNetworkProxy>
#include <QNetworkReply>
#include <QProcess>
#include <QSaveFile>
#include <QStandardPaths>
#include <QSocketNotifier>
#include <QSslCertificate>
#include <QSslSocket>
#include <QSslConfiguration>
#include <QTcpServer>
#include <QTcpSocket>
#include <QUdpSocket>
#include <QTemporaryDir>
#include <QTimer>
#include <memory>
#include <cstdio>
#include <cerrno>
#include <sys/stat.h>
#include <unistd.h>
#include <signal.h>
#include <fcntl.h>
#include <sys/prctl.h>

// Stable local proxy port so applications can be pointed at it once.
constexpr quint16 StableMixedPort=7890;
constexpr quint16 BackgroundMixedPort=17890;

class ChildProcess final : public QProcess {
    const pid_t owner = getpid();
    void setupChildProcess() override {
        struct sigaction action{};
        action.sa_handler=SIG_DFL;
        sigemptyset(&action.sa_mask);
        if (sigaction(SIGTERM,&action,nullptr)!=0) _exit(126);
        if (prctl(PR_SET_PDEATHSIG, SIGTERM, 0, 0, 0) != 0 || getppid() != owner) _exit(126);
    }
};

// Namespace-safe single-instance channel. Owning a Unix socket replaces the old
// PID-based QLockFile, whose namespace-local PID could match an unrelated host
// process and make the lock look live forever (observed: lock PID 37 = rcuop/3).
// Single-backend channel.
// Ownership is a kernel flock() on runtime/lease.lock. The inode is shared by the
// Sailjail sandbox and the host (same bind-mounted directory), and the kernel
// releases the lock when the owning process dies for any reason - so liveness is
// never inferred from a PID, which would be namespace-local and meaningless.
// A Unix socket next to it is the IPC endpoint the GUI uses to attach to a running
// backend instead of starting a second Mihomo.
class RuntimeChannel final {
public:
    explicit RuntimeChannel(const QString &dataPath)
        : dir(QDir(dataPath).filePath("runtime")),
          socketPath(QDir(dataPath).filePath("runtime/owner.sock")),
          leasePath(QDir(dataPath).filePath("runtime/lease.lock")) {
        announce.insert("role", "none");
    }
    ~RuntimeChannel() { stop(); }
    const QString &runtimePath() const { return dir; }
    QJsonObject announce;
    QLocalServer server;

    bool prepare() {
        if (!QDir().mkpath(dir)) return false;
        const QFileInfo base(QFileInfo(dir).absolutePath());
        const QFileInfo here(dir);
        const auto shared=QFileDevice::ReadGroup|QFileDevice::WriteGroup|QFileDevice::ExeGroup
                         |QFileDevice::ReadOther|QFileDevice::WriteOther|QFileDevice::ExeOther;
        if (!here.isDir() || here.isSymLink() || here.ownerId()!=geteuid() || (here.permissions()&shared)) return false;
        if (!base.isDir() || base.isSymLink() || base.ownerId()!=geteuid() || (base.permissions()&shared)) return false;
        const QRegularExpression name(QStringLiteral("^sailproxy-[A-Za-z0-9]{6}$"));
        for (const auto &entry : QDir(dir).entryInfoList(QDir::Dirs|QDir::NoSymLinks|QDir::NoDotAndDotDot)) {
            if (!name.match(entry.fileName()).hasMatch() || entry.ownerId()!=geteuid()) continue;
            if (!QDir(entry.absoluteFilePath()).removeRecursively()) return false;
        }
        return true;
    }
    // True when a live backend answers; returns its announced role and endpoints.
    bool peer(QJsonObject &info) const {
        QLocalSocket probe;
        probe.connectToServer(socketPath);
        if (!probe.waitForConnected(300)) return false;
        probe.write("status\n");
        if (!probe.waitForBytesWritten(300) || !probe.waitForReadyRead(700)) return false;
        info=QJsonDocument::fromJson(probe.readAll()).object();
        return !info.isEmpty();
    }
    bool claim(const QString &role) {
        if (owned) return true;                       // idempotent
        if (leaseFd<0) leaseFd=::open(QFile::encodeName(leasePath).constData(), O_CREAT|O_RDWR|O_CLOEXEC|O_NOFOLLOW, 0600);
        if (leaseFd<0) return false;
        if (::flock(leaseFd, LOCK_EX|LOCK_NB)!=0) { ::close(leaseFd); leaseFd=-1; return false; }
        // From here on we are the single owner; any socket file left behind is stale.
        // We hold the lease, so nobody else can be replacing this path right now.
        // Still refuse to touch anything that is not our own socket file.
        struct stat st{};
        if (lstat(QFile::encodeName(socketPath).constData(), &st) == 0) {
            if (!S_ISSOCK(st.st_mode) || st.st_uid != geteuid()) { release(); return false; }
            if (::unlink(QFile::encodeName(socketPath).constData()) != 0 && errno != ENOENT) { release(); return false; }
        }
        QLocalServer::removeServer(socketPath);
        if (!server.listen(socketPath)) { release(); return false; }
        owned=true;
        QFile::setPermissions(socketPath, QFileDevice::ReadOwner|QFileDevice::WriteOwner);
        announce.insert("role", role);
        QObject::connect(&server, &QLocalServer::newConnection, &server, [this]{
            while (auto *client = server.nextPendingConnection()) {
                QObject::connect(client, &QLocalSocket::readyRead, client, [this, client]{
                    client->readAll();
                    const auto payload=QJsonDocument(announce).toJson(QJsonDocument::Compact);
                    client->write(payload);
                    client->flush();
                    client->disconnectFromServer();
                });
                QObject::connect(client, &QLocalSocket::disconnected, client, &QObject::deleteLater);
            }
        });
        return true;
    }
    void stop() {
        if (!owned) { release(); return; }   // never unlink a socket another process owns
        server.close();
        ::unlink(QFile::encodeName(socketPath).constData());
        owned=false;
        release();
    }
private:
    void release() {
        if (leaseFd>=0) { ::flock(leaseFd, LOCK_UN); ::close(leaseFd); leaseFd=-1; }
    }
    const QString dir;
    const QString socketPath;
    const QString leasePath;
    int leaseFd=-1;
    bool owned=false;
};
class Core : public QObject {
    Q_OBJECT
    Q_PROPERTY(QString status READ status NOTIFY changed)
    Q_PROPERTY(bool ready READ ready NOTIFY changed)
    Q_PROPERTY(bool running READ running NOTIFY changed)
    Q_PROPERTY(int proxyPort READ proxyPort NOTIFY changed)
    Q_PROPERTY(bool updating READ updating NOTIFY changed)
    Q_PROPERTY(bool hasSubscription READ hasSubscription NOTIFY changed)
    Q_PROPERTY(QString profileTitle READ profileTitleText NOTIFY changed)
    Q_PROPERTY(QString subscriptionInfo READ subscriptionInfoText NOTIFY changed)
    Q_PROPERTY(int nodeCount READ nodeCount NOTIFY changed)
    Q_PROPERTY(QVariantList groups READ groups NOTIFY changed)
    Q_PROPERTY(QString result READ result NOTIFY changed)
    Q_PROPERTY(int delayProgress READ delayProgress NOTIFY changed)
    Q_PROPERTY(QString delayStatus READ delayStatusText NOTIFY changed)
    Q_PROPERTY(QString traffic READ traffic NOTIFY telemetryChanged)
    Q_PROPERTY(QStringList logEntries READ logEntries NOTIFY telemetryChanged)
    Q_PROPERTY(bool telemetryConnected READ telemetryConnected NOTIFY telemetryChanged)
    Q_PROPERTY(QString dnsPreset READ dnsPreset NOTIFY changed)
    Q_PROPERTY(int dnsPort READ dnsPort NOTIFY changed)
    Q_PROPERTY(bool usingUpdatedCore READ usingUpdatedCore CONSTANT)
    Q_PROPERTY(bool attached READ attached NOTIFY changed)
    Q_PROPERTY(bool tunEnabled READ tunEnabled WRITE setTunEnabled NOTIFY changed)
public:
    explicit Core(const QString &binary = QStringLiteral("/usr/libexec/harbour-sailproxy/mihomo"), const QString &store = {},
                  const QString &delayTarget = QStringLiteral("http://www.gstatic.com/generate_204"), const QString &dnsFixture = {},
                  const QString &runtime = {}, quint16 backgroundPort = 0, bool autoMeasure = true)
        : executable(binary), storage(store), testTarget(delayTarget), dnsTestUpstream(dnsFixture), runtimeBase(runtime),
          requestedMixedPort(backgroundPort), autoSweep(autoMeasure) {
        api.setProxy(QNetworkProxy::NoProxy);
        downloads.setProxy(QNetworkProxy::NoProxy);
        delayNet.setProxy(QNetworkProxy::NoProxy);
        loadStored();
        if (!storage.isEmpty()) {
            QFile pref(QDir(storage).filePath("dns-preset"));
            if (pref.open(QIODevice::ReadOnly)) {
                const auto code=QString::fromLatin1(pref.read(32)).trimmed();
                if (validDnsPreset(code)) dnsChoice=code;
            }
            QFile tunPref(QDir(storage).filePath("tun-enabled"));
            if (tunPref.open(QIODevice::ReadOnly)) tunEnabledValue=QString::fromLatin1(tunPref.read(8)).trimmed()=="1";
        }
        probe.setInterval(200);
        helperBeat.setInterval(4000);
        connect(&helperBeat,&QTimer::timeout,this,[this]{ if (helperMode && online && !stopping) vpnHealthCheck(); });
        connect(&probe, &QTimer::timeout, this, &Core::check);
        connect(&process, static_cast<void(QProcess::*)(int,QProcess::ExitStatus)>(&QProcess::finished), this,
                [this](int code, QProcess::ExitStatus exit) {
            reset(startupFailed ? tr("Core did not load the requested profile") : stopping ? tr("Stopped")
                    : exit == QProcess::NormalExit && code == 0 ? tr("Core exited") : tr("Core failed"));
        });
        connect(&process, static_cast<void(QProcess::*)(QProcess::ProcessError)>(&QProcess::error), this,
                [this](QProcess::ProcessError error) { if (error == QProcess::FailedToStart) reset(tr("Could not launch bundled core")); });
    }
    ~Core() override {
        disconnect(this, nullptr, nullptr, nullptr);
        stopTelemetry(true);
        revoke();
        if (download) { disconnect(download,nullptr,this,nullptr); download->abort(); }
        disconnect(&process, nullptr, this, nullptr);
        if (vpnCtlProc) {
            disconnect(vpnCtlProc, nullptr, nullptr, nullptr);
            if (vpnCtlProc->state()!=QProcess::NotRunning) { vpnCtlProc->terminate(); if (!vpnCtlProc->waitForFinished(1000)) vpnCtlProc->kill(); }
            delete vpnCtlProc; vpnCtlProc=nullptr;
        }
        if (helperMode) {
            if (!activeStageDir.isEmpty()) {
                QProcess disc;
                disc.start(QStringLiteral("/usr/libexec/harbour-sailproxy/sp-vpn-client"), {QStringLiteral("disconnect"), activeStageDir});
                disc.waitForFinished(8000);
            }
            clearVpnStage();
            helperMode=false;
        } else if (process.state()!=QProcess::NotRunning) {
            process.terminate(); if (!process.waitForFinished(1000)) { process.kill(); process.waitForFinished(1000); }
        }
    }
    QString status() const { return state; }
    bool ready() const { return online; }
    bool running() const { return helperMode || process.state() != QProcess::NotRunning; }
    int proxyPort() const { return attachedMode ? attachedPort : (online ? mixedPort : 0); }
    Q_INVOKABLE void setAttachedProxyPort(int port) { attachedPort=port; emit changed(); }
    QString dnsPreset() const { return dnsChoice; }
    int dnsPort() const { return online ? resolverPort : 0; }
    bool usingUpdatedCore() const { return !storage.isEmpty() && executable==CoreUpdate::overridePath(storage); }
    bool tunEnabled() const { return tunEnabledValue; }
    void setTunEnabled(bool value) {
        if (running() || updating() || value==tunEnabledValue) return;
        if (!storage.isEmpty()) {
            QSaveFile pref(QDir(storage).filePath("tun-enabled"));
            const QByteArray data=value?"1":"0";
            if (!QDir().mkpath(storage) || !pref.open(QIODevice::WriteOnly)
                    || !pref.setPermissions(QFileDevice::ReadOwner|QFileDevice::WriteOwner)
                    || pref.write(data)!=data.size() || !pref.commit()) {
                state=tr("Could not save TUN preference"); emit changed(); return;
            }
        }
        tunEnabledValue=value;
        emit changed();
    }
    Q_INVOKABLE void setDnsPreset(const QString &preset) {
        if (running() || updating() || !validDnsPreset(preset) || preset==dnsChoice) return;
        if (!storage.isEmpty()) {
            QSaveFile pref(QDir(storage).filePath("dns-preset"));
            const auto data=preset.toLatin1();
            if (!QDir().mkpath(storage) || !pref.open(QIODevice::WriteOnly)
                    || !pref.setPermissions(QFileDevice::ReadOwner|QFileDevice::WriteOwner)
                    || pref.write(data)!=data.size() || !pref.commit()) {
                state=tr("Could not save DNS preference"); emit changed(); return;
            }
        }
        dnsChoice=preset;
        emit changed();
    }
    bool updating() const { return download != nullptr; }
    bool hasSubscription() const { return !subscription.isEmpty(); }
    QString profileTitleText() const { return profileTitle; }
    QString subscriptionInfoText() const { return formatUserInfo(infoText); }
    static QString formatUserInfo(const QString &raw) {
        // subscription-userinfo: upload=..; download=..; total=..; expire=..
        if (raw.isEmpty()) return {};
        double upload=-1, download=-1, total=-1;
        qint64 expire=0;
        for (const auto &part : raw.split(';')) {
            const auto key=part.section('=',0,0).trimmed().toLower();
            bool ok=false;
            const auto value=part.section('=',1).trimmed().toDouble(&ok);
            if (!ok) continue;
            if (key=="upload") upload=value;
            else if (key=="download") download=value;
            else if (key=="total") total=value;
            else if (key=="expire") expire=qint64(value);
        }
        if (upload<0 && download<0 && total<=0) return {};
        auto human=[](double bytes) {
            if (bytes<0) return QStringLiteral("?");
            if (bytes>=1073741824) return QString::number(bytes/1073741824,'f',2)+" GiB";
            if (bytes>=1048576) return QString::number(bytes/1048576,'f',1)+" MiB";
            if (bytes>=1024) return QString::number(bytes/1024,'f',1)+" KiB";
            return QString::number(bytes,'f',0)+" B";
        };
        QString text=tr("Used %1 up / %2 down of %3").arg(human(upload<0?0:upload),human(download<0?0:download),human(total));
        if (expire>0) text+="   "+tr("Expires %1").arg(QDateTime::fromMSecsSinceEpoch(expire*1000).toString("yyyy-MM-dd"));
        return text;
    }
    int nodeCount() const { return nodeLinks.size(); }
    void networkChanged() {
        if (download) download->abort();
        // Subscription requests are not pooled across bearer changes (Connection: close).
        // Existing proxy flows are left alone; new sockets use the system routing decision.
    }
    Q_INVOKABLE void importYaml(const QString &path) {
        if (running() || updating()) return;
        const QUrl url(path);
        const QString local=url.isLocalFile()?url.toLocalFile():path.trimmed();
        if (local.isEmpty()) { state=tr("No file selected"); emit changed(); return; }
        const auto filename=QFile::encodeName(local);
        if (!filename.startsWith('/') || filename.contains('\0')) {
            state=tr("Only local files can be imported"); emit changed(); return;
        }
        const QFileInfo info(local);
        if (!info.exists()) { state=tr("File not found: %1").arg(info.fileName()); emit changed(); return; }
        if (info.isSymLink()) { state=tr("Refusing to import a symbolic link"); emit changed(); return; }
        if (!info.isFile()) { state=tr("Not a regular file: %1").arg(info.fileName()); emit changed(); return; }
        if (info.size()>Profile::MaxBytes) {
            state=tr("File is larger than %1 MiB").arg(Profile::MaxBytes/1048576); emit changed(); return;
        }
        if (!info.isReadable()) { state=tr("File is not readable: %1").arg(info.fileName()); emit changed(); return; }
        QByteArray bytes;
        const int fd=open(filename.constData(),O_RDONLY|O_NONBLOCK|O_NOFOLLOW|O_CLOEXEC);
        if (fd<0) { state=tr("Cannot open file (%1): %2").arg(errno).arg(QString::fromLocal8Bit(strerror(errno))); emit changed(); return; }
        struct stat statInfo{};
        QFile file;
        if (fstat(fd,&statInfo)!=0 || !S_ISREG(statInfo.st_mode)
                || !file.open(fd,QIODevice::ReadOnly,QFileDevice::AutoCloseHandle)) {
            close(fd); state=tr("Cannot read file: %1").arg(info.fileName()); emit changed(); return;
        }
        bytes=file.read(Profile::MaxBytes+1);
        file.close();
        if (bytes.isEmpty()) { state=tr("File is empty or unreadable"); emit changed(); return; }
        if (bytes.size()>Profile::MaxBytes) {
            state=tr("File is larger than %1 MiB").arg(Profile::MaxBytes/1048576); emit changed(); return;
        }
        applyProfile(bytes, {}, tr("YAML profile loaded"));
    }
    Q_INVOKABLE void subscribe(const QString &address, const QString &password = {}) { fetch(address.trimmed(), password); }
    Q_INVOKABLE bool helperAvailable() const { return probeHelper(); }
    bool attached() const { return attachedMode; }
    Q_INVOKABLE void setLocalStartAllowed(bool allowed) { localStartAllowed=allowed; }
    int apiPortForPeer() const { return apiPort; }
    QString tokenForPeer() const { return QString::fromLatin1(token); }
    Q_INVOKABLE bool attachTo(int port,const QString &secret,int mixedPort=0,int attempt=1) {
        if (port<=0 || secret.isEmpty()) {
            state=tr("Background service is still starting; retry in a moment");
            emit changed();
            return false;
        }
        if (attempt==1) {
            reset(tr("Attaching to background service"));
            // reset() clears attachedPort, so re-apply the announced mixed port afterwards.
            apiPort=port; token=secret.toLatin1(); attachedMode=true; attachedPort=mixedPort;
        }
        state=tr("Attaching to background service"); emit changed();
        watch(api.get(request("/version")),[this,port,secret,mixedPort,attempt](bool ok,const QByteArray &body){
            if (!ok || QJsonDocument::fromJson(body).object().value("version").toString().isEmpty()) {
                if (attempt>=20) {
                    reset(tr("Background service did not answer; stop it or restart Sailproxy"));
                    return;
                }
                // Bounded retry: never spawn a second core while the service is starting.
                QTimer::singleShot(500,this,[this,port,secret,mixedPort,attempt]{ attachTo(port,secret,mixedPort,attempt+1); });
                return;
            }
            online=true; state=tr("Attached to background service"); emit changed();
            refreshGroups();
        });
        return true;
    }
    Q_INVOKABLE void retryAttach(const QString &socketPath) {
        QLocalSocket probe;
        probe.connectToServer(socketPath);
        if (!probe.waitForConnected(300)) { state=tr("No background service found"); emit changed(); return; }
        probe.write("status\n");
        if (!probe.waitForBytesWritten(300) || !probe.waitForReadyRead(700)) { state=tr("Background service did not answer"); emit changed(); return; }
        const auto info=QJsonDocument::fromJson(probe.readAll()).object();
        attachTo(info.value("apiPort").toInt(), info.value("token").toString(),
                 info.value("port").toInt());
    }
    Q_INVOKABLE void setBlocked(const QString &reason) {
        blockedReason=reason;
        state=reason;
        emit changed();
    }
    // Lists YAML profiles in the app's permitted user directories. This works even
    // when the platform file picker cannot reach the folder, and stays inside the sandbox.
    Q_INVOKABLE QVariantList localProfiles() const {
        QVariantList out;
        const QString home=QDir::homePath();
        const QStringList folders{home+"/Downloads", home+"/Documents"};
        for (const auto &folder : folders) {
            const QDir dir(folder);
            if (!dir.exists()) continue;
            const auto entries=dir.entryInfoList({"*.yaml","*.yml"},
                QDir::Files|QDir::Readable|QDir::NoSymLinks, QDir::Time);
            for (const auto &entry : entries) {
                if (!entry.isFile() || entry.size()<=0 || entry.size()>Profile::MaxBytes) continue;
                out.append(QVariantMap{{"name",entry.fileName()},
                                       {"folder",QFileInfo(folder).fileName()},
                                       {"path",entry.absoluteFilePath()},
                                       {"size",entry.size()},
                                       {"modified",entry.lastModified().toString("yyyy-MM-dd hh:mm")}});
                if (out.size()>=60) return out;
            }
        }
        return out;
    }
    Q_INVOKABLE void refreshLocalProfiles() { emit changed(); }
    Q_INVOKABLE void refreshSubscription() { if (hasSubscription()) fetch(subscription, encryptedPassword); }
    QVariantList groups() const { return proxyGroups; }
    QString result() const { return feedback; }
    Q_INVOKABLE void importNode(const QString &text) {
        if (running() || updating()) return;
        const QString node=text.trimmed();
        QStringList candidate=nodeLinks;
        if (!candidate.contains(node)) candidate.append(node);
        if (!validNode(node) || !boundedNodes(candidate)) { state=tr("Invalid or unsupported node link, or profile limit exceeded"); emit changed(); return; }
        if (!saveProfile("{}",{},candidate)) { state=tr("Cannot save private profile"); emit changed(); return; }
        nodeLinks=candidate; profile="{}"; subscription.clear();
        state=tr("%1 node link(s) saved").arg(nodeLinks.size()); emit changed();
    }
    Q_INVOKABLE void clearProfile() {
        if (!running() && !updating()) applyProfile("{}", {}, tr("Profile cleared"));
    }
    Q_INVOKABLE void start() {
        if (!localStartAllowed) { state=tr("Not the proxy owner; attach instead of starting a second core"); emit changed(); return; }
        if (attachedMode) { state=tr("The background service owns the core"); emit changed(); return; }
        if (!blockedReason.isEmpty()) { state=blockedReason; emit changed(); return; }
        if (running() || updating()) return;
        reset(tr("Preparing core"));
        const QString root = runtimeBase.isEmpty()?QStandardPaths::writableLocation(QStandardPaths::RuntimeLocation):runtimeBase;
        work.reset(new QTemporaryDir(root.isEmpty() ? QDir::tempPath()+"/sailproxy-XXXXXX" : root+"/sailproxy-XXXXXX"));
        QFile rng("/dev/urandom");
        if (rng.open(QIODevice::ReadOnly)) { token = rng.read(32).toHex(); leaseId = rng.read(32).toHex(); }
        QTcpServer first, second, dnsTcp;
        QUdpSocket dnsUdp;
        bool mixedReserved=false;
        if (requestedMixedPort>0) mixedReserved=second.listen(QHostAddress::LocalHost,requestedMixedPort);
        if (!mixedReserved) mixedReserved=second.listen(QHostAddress::LocalHost,StableMixedPort);
        if (!mixedReserved) mixedReserved=second.listen(QHostAddress::LocalHost,0);
        if (!work->isValid() || token.size()!=64 || !first.listen(QHostAddress::LocalHost) || !mixedReserved) {
            reset(tr("Could not prepare private runtime")); return;
        }
        apiPort = first.serverPort(); mixedPort = second.serverPort();
        emit endpointsChanged();
        // The optional background unit is local-proxy only, even if the GUI saved VPN mode.
        const bool wantTun=tunEnabledValue && requestedMixedPort==0;
        if (wantTun && !probeHelper()) {
            reset(tr("VPN support is unavailable; turn off Global VPN to start a local proxy")); return;
        }
        const bool useTun=wantTun;
        QString targetDirPath;
        if (useTun) {
            targetDirPath=vpnStagingDir();
            if (!prepareVpnStage(targetDirPath)) { reset(tr("Could not prepare VPN staging directory")); return; }
        } else {
            targetDirPath=work->path();
        }
        QJsonObject cfg{{"mixed-port",mixedPort},{"bind-address","127.0.0.1"},{"allow-lan",false},
            {"external-controller",QString("127.0.0.1:%1").arg(apiPort)},{"secret",QString::fromLatin1(token)},
            {"tun",QJsonObject{{"enable",false}}},{"dns",QJsonObject{{"enable",false}}},
            {"mode","rule"},{"log-level","info"},{"rules",QJsonArrayDirect()}};
        if (useTun) {
            // Round-3 dataplane baseline: no top-level interface-name (CapEff=0 -> SO_BINDTODEVICE EPERM)
            // and auto-detect-interface=false (ConnMan default->vpn0 makes auto-detect select TUN itself).
            cfg.insert("tun",QJsonObject{{"enable",true},{"file-descriptor",9},
            {"stack","gvisor"},{"auto-route",false},{"auto-redirect",false},
            {"auto-detect-interface",false},{"dns-hijack",QJsonArray{"any:53","tcp://any:53"}}});
        }
        if (useTun) {
            // The TUN handles incoming system DNS internally, without a LAN listener.
            // Literal DoH destinations follow the active rules; node endpoints bootstrap
            // through a separate direct resolver and cannot recurse into proxied DoH.
            const auto cloudflare=QStringLiteral("https://1.1.1.1/dns-query");
            const auto google=QStringLiteral("https://8.8.8.8/dns-query");
            const QJsonArray upstream=!dnsTestUpstream.isEmpty() ? QJsonArray{dnsTestUpstream}
                : dnsChoice=="google" ? QJsonArray{google,cloudflare} : QJsonArray{cloudflare,google};
            cfg.insert("dns",QJsonObject{{"enable",true},{"ipv6",false},
                {"enhanced-mode","redir-host"},{"respect-rules",true},
                {"proxy-server-nameserver",QJsonArray{"223.5.5.5","119.29.29.29"}},
                {"nameserver",upstream}});
        } else if (dnsChoice!="off" || !dnsTestUpstream.isEmpty()) {
            if (!dnsTcp.listen(QHostAddress::LocalHost) || !dnsUdp.bind(QHostAddress(QHostAddress::LocalHost),dnsTcp.serverPort(),QUdpSocket::DontShareAddress)) {
                reset(tr("Could not reserve local DNS port")); return;
            }
            resolverPort=dnsTcp.serverPort();
            const QString upstream=!dnsTestUpstream.isEmpty()?dnsTestUpstream
                : dnsChoice=="cloudflare"?QStringLiteral("https://1.1.1.1/dns-query"):QStringLiteral("https://8.8.8.8/dns-query");
            cfg.insert("dns",QJsonObject{{"enable",true},{"listen",QString("127.0.0.1:%1").arg(resolverPort)},
                {"ipv6",true},{"enhanced-mode","redir-host"},{"respect-rules",false},
                {"nameserver",QJsonArray{upstream}}});
        }
        const QDir dir(targetDirPath);
        // Profiles using GEOIP/GEOSITE rules otherwise make the core download the geo
        // databases from GitHub at first start, which fails on a censored network.
        // Ship them with the package and expose them in the core working directory.
        if (!useTun) {
            QString geodata=QStringLiteral("/usr/share/harbour-sailproxy/geodata");
            if (!storage.isEmpty() && QFileInfo(QDir(storage).filePath("geodata/geoip.metadb")).isFile())
                geodata=QDir(storage).filePath("geodata");
            for (const auto &name : {QStringLiteral("geoip.metadb"),QStringLiteral("geosite.dat")}) {
                const QString src=QDir(geodata).filePath(name);
                if (!QFileInfo(src).isFile()) continue;
                const QString dst=dir.filePath(name);
                QFile::remove(dst);
                if (!QFile::link(src,dst)) QFile::copy(src,dst);
            }
        }
        if (!nodeLinks.isEmpty()) {
            QSaveFile nodes(dir.filePath("nodes.txt"));
            const auto data=nodeLinks.join('\n').toUtf8()+'\n';
            if (!nodes.open(QIODevice::WriteOnly) || !nodes.setPermissions(QFileDevice::ReadOwner|QFileDevice::WriteOwner)
                    || nodes.write(data)!=data.size() || !nodes.commit()) { reset(tr("Could not write node links")); return; }
            cfg.insert("proxy-providers",QJsonObject{{"imported",QJsonObject{{"type","file"},{"path","./nodes.txt"}}}});
            cfg.insert("proxy-groups",QJsonArray{QJsonObject{{"name","Imported"},{"type","select"},{"empty-fallback","REJECT"},{"use",QJsonArray{"imported"}}}});
            cfg.insert("rules",QJsonArray{"MATCH,Imported"});
        }
        const QString file = dir.filePath("config.yaml");
        QSaveFile save(file);
        QByteArray bytes;
        if (!Profile::render(profile,cfg,bytes)) { reset(tr("Invalid profile")); return; }
        if (!save.open(QIODevice::WriteOnly) || !save.setPermissions(QFileDevice::ReadOwner|QFileDevice::WriteOwner)
                || save.write(bytes)!=bytes.size() || !save.commit()) { reset(tr("Could not write runtime configuration")); return; }
        first.close(); second.close(); dnsTcp.close(); dnsUdp.close();
        process.setStandardInputFile(QProcess::nullDevice());
        process.setStandardOutputFile(QProcess::nullDevice());
        process.setStandardErrorFile(QProcess::nullDevice());
        state=useTun ? tr("Connecting VPN") : tr("Starting");
        if (useTun) {
            helperMode=true;
            activeStageDir=targetDirPath;
            vpnConnectOk=false;
            vpnAliveMiss=0;
            if (vpnCtlProc) { vpnCtlProc->deleteLater(); vpnCtlProc=nullptr; }
            vpnCtlProc=new QProcess(this);
            const int myGen=generation;
            connect(vpnCtlProc,static_cast<void(QProcess::*)(int,QProcess::ExitStatus)>(&QProcess::finished),
                    this,[this,myGen](int code,QProcess::ExitStatus exit){
                if (myGen!=generation) return;
                const QByteArray errOut=vpnCtlProc?vpnCtlProc->readAllStandardError().trimmed():QByteArray();
                if (vpnCtlProc) { vpnCtlProc->deleteLater(); vpnCtlProc=nullptr; }
                if (stopping) return;
                if (exit!=QProcess::NormalExit || code!=0) {
                    if (exit==QProcess::NormalExit && code==3) {
                        clearVpnStage();
                        reset(tr("VPN authorization failed: %1").arg(QString::fromUtf8(errOut).left(200)));
                        return;
                    }
                    startupFailed=true;
                    if (!errOut.isEmpty()) feedback=QString::fromUtf8(errOut).left(160);
                    stop();
                    return;
                }
                vpnConnectOk=true;
                check();
            });
            connect(vpnCtlProc,static_cast<void(QProcess::*)(QProcess::ProcessError)>(&QProcess::error),
                    this,[this,myGen](QProcess::ProcessError err){
                if (myGen!=generation || stopping) return;
                if (err==QProcess::FailedToStart) {
                    if (vpnCtlProc) { vpnCtlProc->deleteLater(); vpnCtlProc=nullptr; }
                    clearVpnStage();
                    reset(tr("Could not launch the VPN controller"));
                }
            });
            vpnCtlProc->start(QStringLiteral("/usr/libexec/harbour-sailproxy/sp-vpn-client"),
                              {QStringLiteral("connect"), targetDirPath});
        } else {
            process.start(executable, {"-d", work->path(), "-f", file});
        }
        if (!running()) return;
        probe.start();
        const int startingGeneration=generation;
        QTimer::singleShot(useTun ? 135000 : 20000,this,[this,startingGeneration]{
            if (generation!=startingGeneration || online || stopping || !running()) return;
            startupFailed=true;
            stop();
        });
        emit changed();
    }
    Q_INVOKABLE void stop() {
        if (attachedMode) { state=tr("The background service owns the core"); emit changed(); return; }
        if (!running() || stopping) return;
        stopping=true; online=false; probe.stop(); helperBeat.stop(); revoke(); stopTelemetry(true);
        state=helperMode ? tr("Disconnecting VPN") : tr("Stopping");
        emit changed();
        if (helperMode) {
            if (vpnCtlProc) {
                disconnect(vpnCtlProc,nullptr,nullptr,nullptr);
                if (vpnCtlProc->state()!=QProcess::NotRunning) { vpnCtlProc->terminate(); vpnCtlProc->kill(); }
                vpnCtlProc->deleteLater();
                vpnCtlProc=nullptr;
            }
            const QString stage=activeStageDir;
            const int myGen=generation;
            auto *disc=new QProcess(this);
            const auto finishStop=[this,disc,myGen](bool confirmed){
                disc->deleteLater();
                if (myGen!=generation) return;
                if (!confirmed) {
                    stopping=false;
                    state=tr("VPN disconnect not confirmed; retry or check system VPN settings");
                    emit changed();
                    return;
                }
                clearVpnStage();
                helperMode=false;
                const QString msg=startupFailed ? tr("VPN connection failed")
                    : !vpnLostReason.isEmpty() ? vpnLostReason : tr("Stopped");
                reset(msg);
            };
            connect(disc,static_cast<void(QProcess::*)(int,QProcess::ExitStatus)>(&QProcess::finished),this,[finishStop](int code,QProcess::ExitStatus status){ finishStop(code==0 && status==QProcess::NormalExit); });
            connect(disc,static_cast<void(QProcess::*)(QProcess::ProcessError)>(&QProcess::error),this,[finishStop](QProcess::ProcessError error){ if (error==QProcess::FailedToStart) finishStop(false); });
            QTimer::singleShot(130000,disc,[disc]{
                if (disc->state()!=QProcess::NotRunning) disc->kill();
            });
            disc->start(QStringLiteral("/usr/libexec/harbour-sailproxy/sp-vpn-client"),
                        {QStringLiteral("disconnect"), stage});
            return;
        }
        process.terminate();
        const int current=generation;
        QTimer::singleShot(1200,this,[this,current]{ if (current==generation && running()) process.kill(); });
    }
    Q_INVOKABLE void setMode(const QString &mode) {
        if (!online || pending || (mode!="rule" && mode!="direct" && mode!="global")) return;
        auto req=request("/configs");
        req.setHeader(QNetworkRequest::ContentTypeHeader,"application/json");
        auto body=new QBuffer;
        body->setData(QJsonDocument(QJsonObject{{"mode",mode}}).toJson(QJsonDocument::Compact));
        body->open(QIODevice::ReadOnly);
        auto reply=api.sendCustomRequest(req,"PATCH",body);
        body->setParent(reply);
        watch(reply,[this,mode](bool ok,const QByteArray &){ state=ok?runningStatus(mode):tr("Mode change failed"); emit changed(); });
    }
    Q_INVOKABLE void refreshGroups() {
        if (!online || pending) return;
        watch(api.get(request("/proxies")),[this](bool ok,const QByteArray &body) {
            if (!ok) { feedback=tr("Could not read proxy groups"); emit changed(); return; }
            QVariantList next;
            const auto proxies=QJsonDocument::fromJson(body).object().value("proxies").toObject();
            for (auto it=proxies.begin();it!=proxies.end();++it) {
                const auto group=it.value().toObject();
                const auto all=group.value("all").toArray();
                if (all.isEmpty()) continue;
                QVariantList members;
                for (const auto &member : all) if (member.isString()) {
                    const QString name=member.toString();
                    members.append(QVariantMap{{"id",name},{"label",displayName(name)}});
                }
                const QString current=group.value("now").toString();
                next.append(QVariantMap{{"id",it.key()},{"label",displayName(it.key())},{"current",current},
                    {"members",members},{"selectable",group.value("type").toString()=="Selector"}});
            }
            proxyGroups=next; emit changed();
            if (autoSweepPending && !next.isEmpty()) {
                autoSweepPending=false;
                testAllDelays(QString());
            }
        });
    }
    Q_INVOKABLE void selectNode(const QString &group,const QString &name) {
        if (!online || pending || group.isEmpty() || name.isEmpty()) return;
        auto req=request("/proxies/"+QString::fromLatin1(QUrl::toPercentEncoding(group)));
        req.setHeader(QNetworkRequest::ContentTypeHeader,"application/json");
        watch(api.put(req,QJsonDocument(QJsonObject{{"name",name}}).toJson(QJsonDocument::Compact)),[this](bool ok,const QByteArray &) {
            feedback=ok ? tr("Node selected") : tr("Node selection failed"); emit changed();
            if (ok) refreshGroups();
        });
    }
    Q_INVOKABLE void testDelay(const QString &name) {
        if (!online || pending || name.isEmpty()) return;
        const auto path="/proxies/"+QString::fromLatin1(QUrl::toPercentEncoding(name))
            +"/delay?timeout=8000&url="+QString::fromLatin1(QUrl::toPercentEncoding(testTarget));
        watch(api.get(request(path)),[this,name](bool ok,const QByteArray &bytes) {
            const int ms=QJsonDocument::fromJson(bytes).object().value("delay").toInt(-1);
            const int result=ok && ms>=0 ? ms : delayFailure(bytes);
            nodeDelays.insert(name,result); applyDelays();
            feedback=result>=0 ? tr("Delay: %1 ms").arg(ms) : result==-1 ? tr("Delay test timed out") : tr("Delay probe failed");
            emit changed();
        },9500);
    }
    // Measures every member of a group (or of every group) with limited concurrency so the
    // node list can show which nodes are actually reachable.
    Q_INVOKABLE void testAllDelays(const QString &group = {}) {
        if (!online || !delayQueue.isEmpty()) return;
        QStringList wanted;
        for (const auto &entry : proxyGroups) {
            const auto map=entry.toMap();
            if (!group.isEmpty() && map.value("id").toString()!=group) continue;
            for (const auto &member : map.value("members").toList()) {
                const QString id=member.toMap().value("id").toString();
                if (id.isEmpty() || id=="DIRECT" || id=="REJECT" || id=="REJECT-DROP" || id=="COMPATIBLE") continue;
                if (!wanted.contains(id)) wanted.append(id);
            }
        }
        if (wanted.isEmpty()) return;
        delayTotal=wanted.size(); delayDone=0;
        for (const auto &id : wanted) { nodeDelays.remove(id); delayQueue.append(id); }
        applyDelays();
        feedback=tr("Testing %1 nodes...").arg(wanted.size());
        emit changed();
        pumpDelays();
    }
    Q_INVOKABLE void cancelDelayTests() {
        delayQueue.clear();
        for (auto reply : delayReplies) { disconnect(reply,nullptr,this,nullptr); reply->abort(); reply->deleteLater(); }
        delayReplies.clear();
        delayTotal=delayDone=0;
        feedback.clear();
        emit changed();
    }
    QString delayText(const QString &name) const {
        if (!nodeDelays.contains(name)) return {};
        const int ms=nodeDelays.value(name);
        return ms<0 ? tr("timeout") : QString("%1 ms").arg(ms);
    }
    int delayProgress() const { return delayTotal>0 ? (100*delayDone)/delayTotal : 0; }
    QString delayStatusText() const {
        return delayTotal>0 ? tr("%1 of %2 tested").arg(delayDone).arg(delayTotal) : QString();
    }
    QString traffic() const { return trafficText; }
    QStringList logEntries() const { return logs; }
    bool telemetryConnected() const { return rates.reply && events.reply; }
    bool telemetryWantedForTest() const { return telemetryWanted; }
    Q_INVOKABLE void observeTelemetry(bool active) {
        telemetryWanted=active;
        if (!active) { stopTelemetry(false); return; }
        if (!online || stopping) return;
        if (!rates.reply) openStream(rates,"/traffic");
        if (!events.reply) openStream(events,"/logs?level=info");
        emit telemetryChanged();
    }
signals:
    void changed();
    void endpointsChanged();
    void telemetryChanged();
private:
    static QJsonValue QJsonArrayDirect();
    struct Stream { QNetworkReply *reply=nullptr; QByteArray partial; bool skipping=false; };
    Stream rates, events;
    QString trafficText;
    QStringList logs;
    bool telemetryWanted=false;
    static QString rate(double value) {
        if (!std::isfinite(value) || value<0) return QStringLiteral("\u2014");
        if (value >= 1048576) return QString::number(value/1048576,'f',1)+" MiB/s";
        if (value >= 1024) return QString::number(value/1024,'f',1)+" KiB/s";
        return QString::number(value,'f',0)+" B/s";
    }
    void acceptLine(Stream &stream,const QByteArray &line) {
        const auto json=QJsonDocument::fromJson(line).object();
        if (&stream==&rates) {
            if (!json.value("up").isDouble() || !json.value("down").isDouble()) return;
            trafficText=tr("Up %1   Down %2").arg(rate(json.value("up").toDouble()),rate(json.value("down").toDouble()));
        } else {
            const auto kind=json.value("type").toString();
            const auto payload=json.value("payload").toString();
            if (kind.isEmpty() || payload.isEmpty()) return;
            QString message;
            // Never expose arbitrary core log strings: they can contain profile URLs, credentials, and destinations.
            if (kind=="error") message=tr("Core reported an error");
            else if (kind=="warning" || kind=="warn") message=tr("Core reported a warning");
            else if (payload.startsWith("[TCP]")) message=tr("TCP connection handled");
            else if (payload.startsWith("[UDP]")) message=tr("UDP connection handled");
            else return;
            logs.prepend(QDateTime::currentDateTime().toString("hh:mm:ss")+"  "+message);
            if (logs.size()>100) logs.removeLast();
        }
        emit telemetryChanged();
    }
    void openStream(Stream &stream,const QString &path) {
        auto r=api.get(request(path));
        stream.reply=r;
        r->setReadBufferSize(32768);
        connect(r,&QNetworkReply::readyRead,this,[this,r,&stream] {
            while (stream.reply==r && r->bytesAvailable()>0) {
                const QByteArray bytes=r->read(8192);
                if (bytes.isEmpty()) break;
                for (const char c : bytes) {
                    if (stream.reply!=r) return;
                    if (c=='\n') {
                        const auto line=stream.partial;
                        stream.partial.clear();
                        const bool valid=!stream.skipping;
                        stream.skipping=false;
                        if (valid) acceptLine(stream,line);
                    } else if (!stream.skipping) {
                        if (stream.partial.size()<16384) stream.partial.append(c);
                        else { stream.partial.clear(); stream.skipping=true; }
                    }
                }
            }
        });
        connect(r,&QNetworkReply::finished,this,[this,r,&stream] {
            if (stream.reply==r) { stream=Stream(); emit telemetryChanged(); }
            r->deleteLater();
        });
    }
    void stopTelemetry(bool clear) {
        for (auto stream : {&rates,&events}) {
            auto r=stream->reply;
            *stream=Stream();
            if (r) r->abort();
        }
        trafficText.clear();
        if (clear) logs.clear();
        emit telemetryChanged();
    }
    const QString executable, storage, testTarget, dnsTestUpstream, runtimeBase;
    const quint16 requestedMixedPort;
    const bool autoSweep;
    bool autoSweepPending=false;
    QString blockedReason;
    QString dnsChoice="off";
    int resolverPort=0;
    static bool validDnsPreset(const QString &code) { return code=="off" || code=="cloudflare" || code=="google"; }
    ChildProcess process;
    QNetworkAccessManager api, downloads;
    QNetworkReply *download=nullptr;
    QByteArray incoming;
    QString subscription, encryptedPassword, infoText, profileTitle;
    QStringList nodeLinks;
    QVariantList proxyGroups;
    QHash<QString,int> nodeDelays;      // node id -> measured ms, or -1 for a failed probe
    QStringList delayQueue;
    QList<QNetworkReply*> delayReplies;
    QNetworkAccessManager delayNet;
    QTimer helperBeat;
    int delayTotal=0, delayDone=0;
    QString feedback;
    static QString displayName(const QString &name) { return name.contains("://") ? tr("Hidden node label") : name.left(128); }
    static bool validNode(const QString &text) {
        if (text.size()>8192) return false;
        const int split=text.indexOf("://");
        const QString scheme=text.left(split);
        if (split<=0 || split+3==text.size() || !QStringList{"ss","ssr","vmess","vless","trojan","hysteria","hysteria2","hy2","tuic","socks5"}.contains(scheme)) return false;
        for (const auto c : text) if (c.isSpace() || c.category()==QChar::Other_Control) return false;
        return true;
    }
    static bool boundedNodes(const QStringList &nodes) {
        if (nodes.size()>500) return false;
        qint64 size=0;
        for (const auto &node : nodes) { size+=node.toUtf8().size()+1; if (size>Profile::MaxBytes/2) return false; }
        return true;
    }
    static QStringList plainUriList(QByteArray bytes) {
        if (bytes.startsWith(QByteArray::fromHex("efbbbf"))) bytes.remove(0,3);
        const auto text=QString::fromUtf8(bytes);
        if (text.toUtf8()!=bytes) return {};
        QStringList result;
        QSet<QString> seen;
        for (const auto &line : text.split('\n')) {
            const auto node=line.trimmed();
            if (node.isEmpty() || node.startsWith('#')) continue;
            if (!validNode(node)) return {};
            if (!seen.contains(node)) { result.append(node); seen.insert(node); }
            if (result.size()>500) return {};
        }
        return boundedNodes(result)?result:QStringList();
    }
    static QStringList subscriptionNodes(const QByteArray &input) {
        auto result=plainUriList(input);
        if (!result.isEmpty()) return result;
        QByteArray encoded;
        bool padded=false;
        int padding=0;
        for (const char c : input) {
            if (c==' ' || c=='\r' || c=='\n' || c=='\t') continue;
            if (c=='=') { padded=true; if (++padding>2) return {}; continue; }
            if (padded || !((c>='a' && c<='z') || (c>='A' && c<='Z') || (c>='0' && c<='9') || c=='+' || c=='/' || c=='-' || c=='_')) return {};
            encoded.append(c);
        }
        if (encoded.isEmpty() || encoded.size()%4==1 || (padding && (encoded.size()+padding)%4!=0)) return {};
        const bool standard=encoded.contains('+') || encoded.contains('/');
        const bool urlSafe=encoded.contains('-') || encoded.contains('_');
        if (standard && urlSafe) return {};
        const auto format=urlSafe?QByteArray::Base64UrlEncoding:QByteArray::Base64Encoding;
        const auto decoded=QByteArray::fromBase64(encoded,format);
        if (decoded.toBase64(format|QByteArray::OmitTrailingEquals)!=encoded) return {};
        return plainUriList(decoded);
    }
    static QUrl subscriptionUrl(const QString &address) {
        if (address.isEmpty() || address.size()>4096) return {};
        const QUrl url(address,QUrl::StrictMode);
        if (!url.isValid() || (url.scheme()!="https" && url.scheme()!="http") || url.host().isEmpty()) return {};
        // Credentials in the authority would place secrets in the host field and are refused.
        if (!url.userInfo().isEmpty()) return {};
        if (url.hasFragment()) return {};
        return url;
    }
    void loadStored() {
        if (storage.isEmpty()) return;
        QFile f(QDir(storage).filePath("profile.json"));
        if (!f.exists()) return;
        if (QFileInfo(f).isSymLink() || !f.open(QIODevice::ReadOnly) || f.size() > Profile::MaxBytes*2) return;
        const auto record=QJsonDocument::fromJson(f.read(Profile::MaxBytes*2)).object();
        const auto yaml=QByteArray::fromBase64(record.value("profile").toString().toLatin1());
        const auto address=record.value("subscription").toString();
        QByteArray safe;
        if ((!address.isEmpty() && subscriptionUrl(address).isEmpty()) || !Profile::render(yaml,QJsonObject{},safe)) return;
        QStringList links;
        const auto savedNodes=record.value("nodes").toArray();
        if (savedNodes.size()>500) return;
        for (const auto &link : savedNodes) {
            if (!validNode(link.toString())) return;
            links.append(link.toString());
        }
        if (!boundedNodes(links)) return;
        profile=links.isEmpty()?safe:QByteArray("{}"); subscription=address; nodeLinks=links;
        encryptedPassword=record.value("encrypted_password").toString();
        infoText=record.value("user_info").toString();
        profileTitle=record.value("title").toString();
        state=tr("Saved profile loaded");
    }
    bool saveProfile(const QByteArray &safe, const QString &address, const QStringList &links={}) {
        if (storage.isEmpty()) return true;
        if (!QDir().mkpath(storage)) return false;
        const auto data=QJsonDocument(QJsonObject{{"profile",QString::fromLatin1(safe.toBase64())},
            {"subscription",address},{"nodes",QJsonArray::fromStringList(links)},
            {"encrypted_password",encryptedPassword},{"user_info",infoText},{"title",profileTitle}}).toJson(QJsonDocument::Compact);
        QSaveFile f(QDir(storage).filePath("profile.json"));
        return f.open(QIODevice::WriteOnly) && f.setPermissions(QFileDevice::ReadOwner|QFileDevice::WriteOwner)
                && f.write(data)==data.size() && f.commit();
    }
    void applyProfile(const QByteArray &input, const QString &address, const QString &success, const QString &password={}) {
        QByteArray safe;
        QStringList links;
        QByteArray content=input;
        bool decrypted=false;
        if (!password.isEmpty()) {
            const auto plain=Cipher::decryptSubscription(password.toUtf8(),input);
            if (plain.isEmpty()) {
                state=tr("Decryption failed; check the subscription password"); emit changed(); return;
            }
            content=plain; decrypted=true;
        }
        bool ok=Profile::render(content,QJsonObject{},safe) && safe.size()<=Profile::MaxBytes
                && (address.isEmpty() || safe.trimmed()!="{}");
        if (!ok && !address.isEmpty() && content.size()<=Profile::MaxBytes) {
            links=subscriptionNodes(content);
            ok=!links.isEmpty();
            if (ok) safe="{}";
        }
        if (!ok) state=address.isEmpty()?tr("Cannot import this YAML profile"):tr("Unsupported subscription content; previous profile kept");
        else {
            encryptedPassword = decrypted ? password : QString();
            if (!saveProfile(safe,address,links)) { state=tr("Cannot save private profile"); emit changed(); return; }
            profile=safe; subscription=address; nodeLinks=links;
            const auto meta=Profile::metadata(content);
            if (meta.contains("subscription-userinfo")) infoText=meta.value("subscription-userinfo").left(256);
            else infoText.clear();
            if (meta.contains("profile-title")) {
                auto title=meta.value("profile-title");
                if (title.startsWith("base64:")) title=QString::fromUtf8(QByteArray::fromBase64(title.mid(7).toLatin1()));
                profileTitle=title.left(128);
            }
            state=success;
        }
        emit changed();
    }
    void fetch(const QString &address, const QString &password={}) {
        if (running() || updating()) return;
        const QUrl url=subscriptionUrl(address);
        if (url.isEmpty()) { state=tr("Enter an http(s) subscription URL; do not embed credentials in the authority"); emit changed(); return; }
        QNetworkRequest req(url);
        auto tls=req.sslConfiguration();
        tls.setProtocol(QSsl::TlsV1_2OrLater);
        req.setSslConfiguration(tls);
        // Match Clash Mi's UA so subscription providers that inspect it do not reject the request.
        req.setRawHeader("User-Agent","ClashMeta/1.19.34; mihomo/1.19.34");
        req.setRawHeader("Accept","*/*");
        req.setRawHeader("Connection","close");
        // QNetworkAccessManager follows redirects by itself; pins to the original host through redirects
        // are enforced below by refusing cross-origin final URLs that carry query tokens.
        req.setAttribute(QNetworkRequest::FollowRedirectsAttribute,true);
        incoming.clear();
        auto r=downloads.get(req);
        download=r;
        r->setReadBufferSize(65536);
        const auto drain=[this,r] {
            incoming+=r->read(qMax(0,Profile::MaxBytes+1-incoming.size()));
            if (incoming.size()>Profile::MaxBytes && !r->isFinished()) r->abort();
        };
        connect(r,&QNetworkReply::readyRead,this,drain);
        connect(r,&QNetworkReply::finished,this,[this,r,address,password,drain] {
            drain();
            const QByteArray response=incoming;
            incoming.clear(); download=nullptr;
            const int code=r->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt();
            const int netError=int(r->error());
            const auto redirected=r->url();
            const auto redirectTarget=r->attribute(QNetworkRequest::RedirectionTargetAttribute).toUrl();
            r->deleteLater();
            if (code==200) {
                if (!QUrl(address).host().isEmpty() && redirected.host()!=QUrl(address).host()) {
                    state=tr("Subscription redirected to a different host; keeping previous profile"); emit changed(); return;
                }
                applyProfile(response,address,tr("Subscription updated"),password);
            } else {
                state=code ? tr("Subscription request failed (HTTP %1); previous profile kept").arg(code)
                           : tr("Subscription connection failed (%1); previous profile kept").arg(netError);
                emit changed();
            }
        });
        QTimer::singleShot(20000,r,[r]{ if (!r->isFinished()) r->abort(); });
        state=tr("Downloading subscription"); emit changed();
    }
    QTimer probe;
    QNetworkReply *pending=nullptr;
    QNetworkReply *vpnAliveReply=nullptr;
    QProcess *vpnCtlProc=nullptr;
    std::unique_ptr<QTemporaryDir> work;
    QByteArray token;
    QByteArray profile="{}";
    QString state=tr("Stopped");
    QString activeStageDir, vpnLostReason;
    int generation=0, apiPort=0, mixedPort=0, attempts=0, vpnAliveMiss=0;
    bool online=false, stopping=false, startupFailed=false, tunEnabledValue=false, helperMode=false, tunFallback=false, attachedMode=false, localStartAllowed=true, vpnConnectOk=false;
    int attachedPort=0;
    QByteArray leaseId;
    QString vpnStagingDir() const {
        return storage.isEmpty() ? QString() : QDir(storage).filePath(QStringLiteral("vpn-staging"));
    }
    bool prepareVpnStage(const QString &stageDir) const {
        if (stageDir.isEmpty() || !QDir().mkpath(stageDir)) return false;
        const QByteArray enc=QFile::encodeName(stageDir);
        if (::chmod(enc.constData(), 0700)!=0) return false;
        struct stat st{};
        if (::lstat(enc.constData(), &st)!=0 || !S_ISDIR(st.st_mode)
                || st.st_uid!=geteuid() || (st.st_mode & 0777)!=0700) return false;
        return true;
    }
    void clearVpnStage() const {
        const QString stageDir=vpnStagingDir();
        if (stageDir.isEmpty()) return;
        const QDir dir(stageDir);
        if (!dir.exists()) return;
        for (const auto &name : {QStringLiteral("config.yaml"),QStringLiteral("nodes.txt"),
                                 QStringLiteral("geoip.metadb"),QStringLiteral("geosite.dat")})
            QFile::remove(dir.filePath(name));
    }
    void vpnHealthCheck() {
        if (vpnAliveReply || !helperMode || !online || stopping) return;
        auto r=api.get(request(QStringLiteral("/version")));
        vpnAliveReply=r;
        const int myGen=generation;
        QTimer::singleShot(1500,r,[r]{ if (!r->isFinished()) r->abort(); });
        connect(r,&QNetworkReply::finished,this,[this,r,myGen]{
            const bool mine=(vpnAliveReply==r);
            if (mine) vpnAliveReply=nullptr;
            const int code=r->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt();
            const bool ok=mine && r->error()==QNetworkReply::NoError && code>=200 && code<300;
            r->deleteLater();
            if (!mine || myGen!=generation || !helperMode || !online || stopping) return;
            if (ok) { vpnAliveMiss=0; return; }
            if (++vpnAliveMiss>=2) {
                vpnLostReason=tr("VPN core exited unexpectedly");
                stop();
            }
        });
    }
    void revoke() {
        if (pending) { auto reply=pending; pending=nullptr; reply->abort(); }
        if (vpnAliveReply) { auto reply=vpnAliveReply; vpnAliveReply=nullptr; reply->abort(); }
    }
    void reset(const QString &message) {
        ++generation; probe.stop(); helperBeat.stop(); revoke();
        if (vpnCtlProc) {
            disconnect(vpnCtlProc,nullptr,nullptr,nullptr);
            if (vpnCtlProc->state()!=QProcess::NotRunning) { vpnCtlProc->terminate(); vpnCtlProc->kill(); }
            vpnCtlProc->deleteLater();
            vpnCtlProc=nullptr;
        }
        online=false; stopping=false; startupFailed=false; attempts=0; helperMode=false; attachedMode=false; attachedPort=0;
        vpnConnectOk=false; vpnAliveMiss=0; activeStageDir.clear(); vpnLostReason.clear(); leaseId.clear();
        stopTelemetry(true);
        cancelDelayTests();
        nodeDelays.clear(); delayTotal=delayDone=0;
        autoSweepPending=false;
        work.reset(); token.clear(); proxyGroups.clear(); feedback.clear(); apiPort=0; mixedPort=0; resolverPort=0; state=message; emit changed();
    }
    // Re-applies measured delays to the cached group model so the UI updates in place.
    void applyDelays() {
        if (proxyGroups.isEmpty()) return;
        QVariantList updated;
        updated.reserve(proxyGroups.size());
        for (const auto &entry : proxyGroups) {
            auto map=entry.toMap();
            QVariantList members;
            const auto list=map.value("members").toList();
            members.reserve(list.size());
            for (const auto &member : list) {
                auto item=member.toMap();
                const QString id=item.value("id").toString();
                if (nodeDelays.contains(id)) {
                    const int ms=nodeDelays.value(id);
                    item.insert("delay", ms);
                    item.insert("delayText", ms<0 ? tr("timeout") : QString("%1 ms").arg(ms));
                } else {
                    item.insert("delay", -2);
                    item.insert("delayText", QString());
                }
                members.append(item);
            }
            map.insert("members", members);
            updated.append(map);
        }
        proxyGroups=updated;
    }
    static int delayFailure(const QByteArray &body) {
        const auto message=QJsonDocument::fromJson(body).object().value("message").toString();
        return message.compare(QStringLiteral("Timeout"),Qt::CaseInsensitive)==0 ? -1 : -3;
    }
    void pumpDelays() {
        constexpr int MaxParallel=6;
        while (!delayQueue.isEmpty() && delayReplies.size()<MaxParallel) {
            const QString name=delayQueue.takeFirst();
            const auto path="/proxies/"+QString::fromLatin1(QUrl::toPercentEncoding(name))
                +"/delay?timeout=8000&url="+QString::fromLatin1(QUrl::toPercentEncoding(testTarget));
            auto reply=delayNet.get(request(path));
            delayReplies.append(reply);
            auto timeout=new QTimer(reply);
            timeout->setSingleShot(true);
            connect(timeout,&QTimer::timeout,reply,[reply]{ if (!reply->isFinished()) reply->abort(); });
            timeout->start(9500);
            connect(reply,&QNetworkReply::finished,this,[this,reply,name]{
                delayReplies.removeAll(reply);
                const int code=reply->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt();
                const QByteArray body=reply->readAll();
                const int ms=QJsonDocument::fromJson(body).object().value("delay").toInt(-1);
                nodeDelays.insert(name, (code==200 && ms>=0) ? ms : delayFailure(body));
                reply->deleteLater();
                ++delayDone;
                applyDelays();
                emit changed();
                if (!delayQueue.isEmpty()) pumpDelays();
                else if (delayReplies.isEmpty()) {
                    int ok=0;
                    for (auto it=nodeDelays.begin(); it!=nodeDelays.end(); ++it) if (it.value()>=0) ++ok;
                    feedback=tr("%1 of %2 nodes responded").arg(ok).arg(delayTotal);
                    delayTotal=delayDone=0;
                    emit changed();
                }
            });
        }
    }
    // Non-mutating reachability check used before deciding whether to use ConnMan VPN.
    bool probeHelper() const {
        if (storage.isEmpty()) return false;
        return QFileInfo(QStringLiteral("/usr/libexec/harbour-sailproxy/sp-vpn-client")).isExecutable()
            && QFileInfo(QStringLiteral("/usr/libexec/harbour-sailproxy/sp-handover")).isExecutable()
            && QFileInfo(QStringLiteral("/usr/libexec/harbour-sailproxy/sp-vpn-task")).isExecutable()
            && QFileInfo(QStringLiteral("/usr/lib64/connman/plugins-vpn/sailproxy.so")).isFile();
    }
    QNetworkRequest request(const QString &path) {
        QNetworkRequest r(QUrl(QString("http://127.0.0.1:%1%2").arg(apiPort).arg(path)));
        r.setRawHeader("Authorization","Bearer "+token);
        return r;
    }
    template<typename F> void watch(QNetworkReply *reply,F callback,int timeout=1000) {
        pending=reply;
        QTimer::singleShot(timeout,reply,[reply]{ if (!reply->isFinished()) reply->abort(); });
        connect(reply,&QNetworkReply::finished,this,[this,reply,callback]{
            const bool current=pending==reply;
            if (current) pending=nullptr;
            const int code=reply->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt();
            const QByteArray data=reply->readAll();
            reply->deleteLater();
            if (current) callback(reply->error()==QNetworkReply::NoError && code>=200 && code<300,data);
        });
    }
    void check() {
        if (pending || !running() || stopping) return;
        // A profile can make Mihomo fetch/load providers or establish ConnMan VPN;
        // allow up to ~30 s in VPN mode (20 s in local mode) before rolling back.
        if (helperMode && !vpnConnectOk) return;
        if (++attempts>100) { startupFailed=true; stop(); return; }
        if (!nodeLinks.isEmpty()) {
            // The authenticated controller can appear before its file provider has loaded.
            watch(api.get(request("/proxies/Imported")),[this](bool ok,const QByteArray &data){
                if (!ok) return;
                const auto all=QJsonDocument::fromJson(data).object().value("all").toArray();
                for (const auto &value : all) {
                    const auto name=value.toString();
                    if (!name.isEmpty() && name!="COMPATIBLE" && name!="DIRECT" && name!="REJECT" && name!="REJECT-DROP") {
                        markReady(); return;
                    }
                }
            });
        } else {
            watch(api.get(request("/version")),[this](bool ok,const QByteArray &data){
                if (ok && !QJsonDocument::fromJson(data).object().value("version").toString().isEmpty()) markReady();
            });
        }
    }
    void markReady() {
        probe.stop(); online=true;
        if (helperMode) helperBeat.start();
        state=runningStatus("rule");
        emit changed();
        if (telemetryWanted) observeTelemetry(true);
        if (autoSweep) {
            // Give Mihomo a moment to finish activating providers and health checks;
            // probing immediately makes the first requests fail spuriously.
            QTimer::singleShot(2500,this,[this]{
                if (!online) return;
                autoSweepPending=true;
                refreshGroups();
            });
        }
    }
    QString runningStatus(const QString &mode) const {
        return tr("Running: %1").arg(mode)
            + (helperMode ? tr(" (ConnMan VPN)") : tunFallback ? tr(" - VPN provider unavailable, local proxy only") : QString());
    }
};

#include <QJsonArray>
QJsonValue Core::QJsonArrayDirect() { return QJsonArray{QStringLiteral("MATCH,DIRECT")}; }

namespace {
volatile sig_atomic_t stopSignalFd=-1;
void writeStopSignal(int) {
    const int saved=errno;
    const char wake=1;
    if (stopSignalFd>=0) { const auto ignored=write(stopSignalFd,&wake,1); (void)ignored; }
    errno=saved;
}
class ShutdownChannel final {
    struct sigaction previousTerm{}, previousInt{};
    bool term=false, interrupt=false;
public:
    int readFd=-1, writeFd=-1;
    bool open() {
        int fds[2];
        if (pipe2(fds,O_CLOEXEC|O_NONBLOCK)!=0) return false;
        readFd=fds[0]; writeFd=fds[1]; stopSignalFd=writeFd;
        struct sigaction action{};
        action.sa_handler=writeStopSignal;
        sigemptyset(&action.sa_mask);
        term=sigaction(SIGTERM,&action,&previousTerm)==0;
        interrupt=sigaction(SIGINT,&action,&previousInt)==0;
        return term && interrupt;
    }
    ~ShutdownChannel() {
        stopSignalFd=-1;
        if (term) sigaction(SIGTERM,&previousTerm,nullptr);
        if (interrupt) sigaction(SIGINT,&previousInt,nullptr);
        if (readFd>=0) close(readFd);
        if (writeFd>=0) close(writeFd);
    }
};

int runBackground(QCoreApplication &app,const QString &store,const QString &binary) {
    constexpr quint16 Port=17890;
    if (store.isEmpty()) return 10;
    RuntimeChannel lease(store);
    if (!lease.prepare() || !lease.claim(QStringLiteral("service"))) { std::fputs("Sailproxy is already running or the private data path is unavailable\n",stderr); return 10; }
    ShutdownChannel stop;
    if (!stop.open()) return 10;
    QSocketNotifier control(stop.readFd,QSocketNotifier::Read);
    Core core(binary,store,{}, {},lease.runtimePath(),Port,false);
    bool shuttingDown=false, hadReady=false;
    QObject::connect(&control,&QSocketNotifier::activated,&app,[&](int) {
        control.setEnabled(false);
        shuttingDown=true;
        if (core.running()) core.stop(); else app.exit(0);
    });
    const auto publish=[&]{
        lease.announce.insert("port", int(core.proxyPort()));
        lease.announce.insert("apiPort", core.apiPortForPeer());
        lease.announce.insert("token", core.tokenForPeer());
    };
    QObject::connect(&core,&Core::endpointsChanged,&app,publish);
    QObject::connect(&core,&Core::changed,&app,[&] {
        if (core.ready()) publish();
        if (shuttingDown && !core.running()) app.exit(0);
        else if (!hadReady && core.ready()) {
            hadReady=true;
            publish();
            std::printf("Sailproxy ready on 127.0.0.1:%u\n",unsigned(Port));
            std::fflush(stdout);
        } else if (hadReady && !core.running()) { std::fputs("Mihomo exited unexpectedly\n",stderr); app.exit(10); }
    });
    QTimer::singleShot(10000,&app,[&] { if (!hadReady && !shuttingDown) { std::fputs("Mihomo did not become ready\n",stderr); app.exit(10); } });
    QTimer::singleShot(0,&core,[&] { if (!shuttingDown) core.start(); });
    return app.exec();
}
}

int main(int argc,char **argv) {
    // The GUI must never run as root. A build-time-only flag allows the sandbox
    // diagnostic mode to be exercised by firejail, which must start as root.
#ifdef SAILPROXY_ALLOW_ROOT_DIAG
    const bool rootDiag = argc>1 && QByteArray(argv[1])=="--diag-import";
#else
    const bool rootDiag = false;
#endif
    if (geteuid()==0 && !rootDiag) return 1;
    umask(0077);
    // Real devices keep the original short timeouts; only the SDK build engine,
    // which runs aarch64 binaries through qemu-user, opts into stretched ones.
    const bool slowHarness=!qEnvironmentVariableIsEmpty("SAILPROXY_SELFTEST_SLOW");
    const QByteArray option=argc>1?QByteArray(argv[1]):QByteArray();
    if ((argc==2 && option=="--background") || (argc==4 && option=="--background-test")) {
        QCoreApplication app(argc,argv);
        QCoreApplication::setOrganizationName("org.sailproxy");
        QCoreApplication::setApplicationName("harbour-sailproxy");
        const bool test=option=="--background-test";
        const auto store=test?QString::fromLocal8Bit(argv[3]):QStandardPaths::writableLocation(QStandardPaths::AppDataLocation);
        return runBackground(app,store,test?QString::fromLocal8Bit(argv[2]):CoreUpdate::selectedPath(store));
    }
    if ((argc==4 && option=="--core-install") || (argc==2 && (option=="--core-reset" || option=="--core-info"))) {
        QCoreApplication app(argc,argv);
        QCoreApplication::setOrganizationName("org.sailproxy");
        QCoreApplication::setApplicationName("harbour-sailproxy");
        const auto store=QStandardPaths::writableLocation(QStandardPaths::AppDataLocation);
        if (store.isEmpty()) return 9;
        if (option=="--core-info") {
            std::puts(CoreUpdate::selectedPath(store)==CoreUpdate::bundledPath()?"Bundled core selected":"Updated core selected");
            return 0;
        }
        RuntimeChannel lease(store);
        if (!lease.prepare()) { std::fputs("Private data path unavailable\n",stderr); return 9; }
        QJsonObject busy;
        if (lease.peer(busy)) { std::fputs("Close Sailproxy before changing its core\n",stderr); return 9; }
        if (!lease.claim(QStringLiteral("cli"))) { std::fputs("Close Sailproxy before changing its core\n",stderr); return 9; }
        if (option=="--core-reset") {
            if (!CoreUpdate::reset(store)) return 9;
            std::puts("Bundled core restored"); return 0;
        }
        QString error;
        if (!CoreUpdate::install(QString::fromLocal8Bit(argv[2]),QString::fromLocal8Bit(argv[3]),store,error)) {
            std::fprintf(stderr,"%s; previous core kept\n",qPrintable(error)); return 9;
        }
        std::puts("Verified official core installed; launch Sailproxy to use it"); return 0;
    }
    if (argc==3 && QByteArray(argv[1])=="--runtime-recover") {
        QCoreApplication app(argc,argv);
        RuntimeChannel lease(QString::fromLocal8Bit(argv[2]));
        if (!lease.prepare()) return 8;
        QJsonObject other;
        if (lease.peer(other)) { std::printf("BUSY role=%s\n", qPrintable(other.value("role").toString())); return 8; }
        if (!lease.claim(QStringLiteral("probe"))) return 8;
        std::puts("PASS: acquired private runtime and cleared stale sessions");
        return 0;
    }
    if (argc==4 && QByteArray(argv[1])=="--lifecycle-probe") {
        QCoreApplication app(argc,argv);
        const auto store=QString::fromLocal8Bit(argv[3]);
        RuntimeChannel lease(store);
        if (!lease.prepare() || !lease.claim(QStringLiteral("probe"))) return 8;
        Core core(QString::fromLocal8Bit(argv[2]),store,QString(),QString(),lease.runtimePath(),0,false);
        QObject::connect(&core,&Core::changed,&app,[&] {
            if (core.ready()) { std::printf("READY %d\n",core.proxyPort()); std::fflush(stdout); }
        });
        QTimer::singleShot(0,&core,[&]{ core.start(); });
        QTimer::singleShot(30000,&app,[&]{ app.exit(8); });
        return app.exec();
    }
    if (argc == 2 && QByteArray(argv[1]) == "--network-check") {
        QCoreApplication app(argc,argv);
        using C=QNetworkConfiguration;
        if (NetworkState::classify(C::BearerWLAN)!="wifi" || NetworkState::classify(C::BearerLTE)!="mobile") return 6;
        NetworkState network;
        QTimer::singleShot(1500,&app,[&] { std::printf("ConnMan bearer: %s\n",qPrintable(network.summary())); app.exit(0); });
        return app.exec();
    }
    if ((argc==4 || argc==5 || argc==6) && option=="--subscription-test") {
        QCoreApplication app(argc,argv);
        if (!QSslSocket::supportsSsl()) { std::fputs("Qt TLS backend unavailable\n",stderr); return 5; }
        auto tls=QSslConfiguration::defaultConfiguration();
        const auto fixtureCas=QSslCertificate::fromPath(QString::fromLocal8Bit(argv[3]));
        if (fixtureCas.isEmpty()) return 5;
        tls.setCaCertificates(fixtureCas);
        QSslConfiguration::setDefaultConfiguration(tls);
        QTemporaryDir temp;
        if (!temp.isValid()) return 5;
        bool first=false;
        const int wanted=argc>=5?QByteArray(argv[4]).toInt():0;
        const QString decryptPassword=argc==6?QString::fromLocal8Bit(argv[5]):QString();
        auto verify=[&](Core &c) {
            if (c.updating()) return;
            if (!c.hasSubscription() || c.nodeCount()!=wanted || c.status()!=Core::tr("Subscription updated")) {
                std::fprintf(stderr,"%s; %d node link(s)\n",qPrintable(c.status()),c.nodeCount()); app.exit(5); return;
            }
            std::puts(first ? "PASS: restored subscription refreshed over verified TLS" : "PASS: HTTPS subscription imported over verified TLS");
            if (first) app.exit(0); else { first=true; app.exit(0); }
        };
        {
            Core c(QString(),temp.path(),{}, {}, {}, 0, false);
            QObject::connect(&c,&Core::changed,&app,[&]{ verify(c); });
            QTimer::singleShot(0,&c,[&]{ c.subscribe(QString::fromLocal8Bit(argv[2]),decryptPassword); });
            const int result=app.exec();
            if (result || !first) return 5;
        }
        Core c(QString(),temp.path(),{}, {}, {}, 0, false);
        if (!c.hasSubscription() || c.nodeCount()!=wanted) return 5;
        QObject::connect(&c,&Core::changed,&app,[&]{ verify(c); });
        QTimer::singleShot(0,&c,[&]{ c.refreshSubscription(); });
        return app.exec();
    }
    if (argc == 4 && QByteArray(argv[1]) == "--diag-delays") {
        QCoreApplication app(argc, argv);
        QCoreApplication::setOrganizationName("org.sailproxy");
        QCoreApplication::setApplicationName("harbour-sailproxy");
        Core core(QStringLiteral("/usr/libexec/harbour-sailproxy/mihomo"), QString::fromLocal8Bit(argv[2]),{}, {}, {}, 0, false);
        core.importYaml(QString::fromLocal8Bit(argv[3]));
        std::printf("import=%s\n", qPrintable(core.status()));
        bool started=false, tested=false;
        QObject::connect(&core,&Core::changed,&app,[&]{
            if (core.ready() && !started) { started=true; core.refreshGroups(); return; }
            if (started && !tested && !core.groups().isEmpty()) {
                tested=true;
                std::printf("groups=%d\n", core.groups().size());
                core.testAllDelays(QString());
                return;
            }
            if (tested && core.delayStatusText().isEmpty()) {
                int ok=0, bad=0, unknown=0;
                for (const auto &entry : core.groups()) {
                    for (const auto &member : entry.toMap().value("members").toList()) {
                        const auto map=member.toMap();
                        const QVariant delayValue=map.value("delay");
                        const int ms=delayValue.isValid() ? delayValue.toInt() : -2;
                        if (ms==-2) ++unknown;
                        else if (ms<0) ++bad;
                        else { ++ok; std::printf("  %s = %s\n", qPrintable(map.value("label").toString()),
                                                   qPrintable(map.value("delayText").toString())); }
                    }
                }
                std::printf("responded=%d timeout=%d untested=%d\n", ok, bad, unknown);
                app.exit(ok>0 ? 0 : 7);
            }
        });
        QTimer::singleShot(90000,&app,[&]{
            std::printf("TIMEOUT status=%s delay=%s\n", qPrintable(core.status()), qPrintable(core.delayStatusText()));
            app.exit(6);
        });
        QTimer::singleShot(0,&core,[&]{ core.start(); });
        return app.exec();
    }
    if (argc == 3 && QByteArray(argv[1]) == "--diag-attach") {
        // Mirrors the GUI startup decision so it can be tested without a screen.
        QCoreApplication app(argc, argv);
        QCoreApplication::setOrganizationName("org.sailproxy");
        QCoreApplication::setApplicationName("harbour-sailproxy");
        const QString store=QString::fromLocal8Bit(argv[2]);
        RuntimeChannel channel(store);
        if (!channel.prepare()) { std::printf("DECISION prepare_failed\n"); return 20; }
        QJsonObject info;
        const bool peerAlive=channel.peer(info);
        const bool isService=peerAlive && info.value("role").toString()=="service";
        std::printf("peer=%d role=%s apiPort=%d tokenLen=%d\n", int(peerAlive),
                    qPrintable(info.value("role").toString()), info.value("apiPort").toInt(),
                    info.value("token").toString().size());
        Core core(QStringLiteral("/usr/libexec/harbour-sailproxy/mihomo"), store, {}, {}, QString(), 0, false);
        core.setLocalStartAllowed(!isService);
        bool attached=false;
        if (isService) {
            attached=core.attachTo(info.value("apiPort").toInt(), info.value("token").toString(),
                                   info.value("port").toInt());
        }
        else { if (!channel.claim(QStringLiteral("gui"))) { std::printf("DECISION blocked_already_open\n"); return 22; } std::printf("DECISION owner_gui\n"); }
        if (isService && !attached) { std::printf("DECISION attach_pending\n"); }
        QTimer::singleShot(6000,&app,[&]{
            std::printf("FINAL attached=%d status=%s ready=%d mixedPort=%d apiPort=%d\n", int(core.attached()),
                        qPrintable(core.status()), int(core.ready()), core.proxyPort(), core.apiPortForPeer());
            app.exit(core.attached() && core.ready() ? 0 : 30);
        });
        return app.exec();
    }
    
if (argc == 4 && QByteArray(argv[1]) == "--diag-lock") {
        // Exercises the instance channel: claim a role, optionally probe, then hold.
        QCoreApplication app(argc, argv);
        QCoreApplication::setOrganizationName("org.sailproxy");
        QCoreApplication::setApplicationName("harbour-sailproxy");
        const QString store=QString::fromLocal8Bit(argv[2]);
        const QString role=QString::fromLocal8Bit(argv[3]);
        RuntimeChannel channel(store);
        if (!channel.prepare()) { std::printf("RESULT prepare_failed\n"); return 20; }
        QJsonObject peerInfo;
        const bool peerAlive=channel.peer(peerInfo);
        std::printf("peer_alive=%d role=%s\n", int(peerAlive), qPrintable(peerInfo.value("role").toString()));
        if (role=="probe") return peerAlive ? 0 : 1;
        if (!channel.claim(role)) { std::printf("RESULT claim_failed\n"); return 21; }
        std::printf("RESULT claimed role=%s socket=%s\n", qPrintable(role),
                    qPrintable(QDir(store).filePath("runtime/owner.sock")));
        std::fflush(stdout);
        QTimer::singleShot(30000, &app, [&]{ app.exit(0); });
        return app.exec();
    }
    
if (argc == 4 && QByteArray(argv[1]) == "--diag-hold") {
        QCoreApplication app(argc, argv);
        QCoreApplication::setOrganizationName("org.sailproxy");
        QCoreApplication::setApplicationName("harbour-sailproxy");
        Core core(QStringLiteral("/usr/libexec/harbour-sailproxy/mihomo"), QString::fromLocal8Bit(argv[2]));
        core.importYaml(QString::fromLocal8Bit(argv[3]));
        bool printed=false;
        QObject::connect(&core,&Core::changed,&app,[&]{
            if (core.ready() && !printed) {
                printed=true;
                std::printf("READY port=%d\n", core.proxyPort());
                std::fflush(stdout);
            }
        });
        QTimer::singleShot(60000,&app,[&]{ core.stop(); app.exit(0); });
        QTimer::singleShot(0,&core,[&]{ core.start(); });
        return app.exec();
    }
    
if (argc == 4 && QByteArray(argv[1]) == "--diag-proxy") {
        QCoreApplication app(argc, argv);
        QCoreApplication::setOrganizationName("org.sailproxy");
        QCoreApplication::setApplicationName("harbour-sailproxy");
        Core core(QStringLiteral("/usr/libexec/harbour-sailproxy/mihomo"), QString::fromLocal8Bit(argv[2]));
        core.importYaml(QString::fromLocal8Bit(argv[3]));
        bool checked=false;
        auto remaining=std::make_shared<int>(2);
        auto *manager=new QNetworkAccessManager(&app);
        QObject::connect(&core,&Core::changed,&app,[&,manager,remaining]{
            if (!core.ready() || checked) return;
            checked=true;
            const int port=core.proxyPort();
            std::printf("proxy port=%d\n", port);
            manager->setProxy(QNetworkProxy(QNetworkProxy::HttpProxy,"127.0.0.1",quint16(port)));
            const QStringList targets{QStringLiteral("https://www.gstatic.com/generate_204"),
                                      QStringLiteral("https://www.google.com/generate_204")};
            QTimer::singleShot(3000,&app,[manager,targets,remaining,&core]{
                for (const auto &target : targets) {
                    QNetworkRequest req{QUrl(target)};
                    req.setAttribute(QNetworkRequest::FollowRedirectsAttribute,true);
                    QNetworkReply *reply=manager->get(req);
                    QTimer::singleShot(20000,reply,[reply]{ if (!reply->isFinished()) reply->abort(); });
                    QObject::connect(reply,&QNetworkReply::finished,&core,[reply,target,remaining,&core]{
                        const int code=reply->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt();
                        const int netError=int(reply->error());
                        const int size=int(reply->readAll().size());
                        std::printf("  %s -> code=%d error=%d bytes=%d\n", qPrintable(target), code, netError, size);
                        reply->deleteLater();
                        if (--(*remaining)==0) core.stop();
                    });
                }
            });
        });
        QTimer::singleShot(50000,&app,[&]{ std::printf("done status=%s\n", qPrintable(core.status())); app.exit(0); });
        QTimer::singleShot(0,&core,[&]{ core.start(); });
        return app.exec();
    }
    if (argc == 4 && QByteArray(argv[1]) == "--diag-autosweep") {
        QCoreApplication app(argc, argv);
        QCoreApplication::setOrganizationName("org.sailproxy");
        QCoreApplication::setApplicationName("harbour-sailproxy");
        Core core(QStringLiteral("/usr/libexec/harbour-sailproxy/mihomo"), QString::fromLocal8Bit(argv[2]));
        core.importYaml(QString::fromLocal8Bit(argv[3]));
        bool sawSweep=false;
        QElapsedTimer clock;
        clock.start();
        QObject::connect(&core,&Core::changed,&app,[&]{
            if (!core.delayStatusText().isEmpty()) {
                if (!sawSweep) { sawSweep=true; std::printf("sweep started after %lld ms\n", clock.elapsed()); }
                return;
            }
            if (sawSweep) {
                int ok=0, bad=0;
                QSet<QString> seen;
                for (const auto &entry : core.groups())
                    for (const auto &member : entry.toMap().value("members").toList()) {
                        const auto map=member.toMap();
                        const QString id=map.value("id").toString();
                        if (seen.contains(id)) continue;
                        seen.insert(id);
                        const QVariant dv=map.value("delay");
                        if (!dv.isValid()) continue;
                        if (dv.toInt()<0) ++bad; else ++ok;
                    }
                std::printf("sweep finished after %lld ms: responded=%d timeout=%d unique=%d\n",
                            clock.elapsed(), ok, bad, seen.size());
                std::printf("groups=%d\n", core.groups().size());
                app.exit(ok>0 ? 0 : 7);
            }
        });
        QTimer::singleShot(200000,&app,[&]{
            std::printf("TIMEOUT status=%s delay=%s\n", qPrintable(core.status()), qPrintable(core.delayStatusText()));
            app.exit(6);
        });
        QTimer::singleShot(0,&core,[&]{ core.start(); });
        return app.exec();
    }
    if (argc == 4 && QByteArray(argv[1]) == "--diag-run-store") {
        QCoreApplication app(argc, argv);
        QCoreApplication::setOrganizationName("org.sailproxy");
        QCoreApplication::setApplicationName("harbour-sailproxy");
        Core core(QStringLiteral("/usr/libexec/harbour-sailproxy/mihomo"), QString::fromLocal8Bit(argv[2]),{}, {}, {}, 0, false);
        std::printf("tunEnabled=%d helperAvailable=%d\n", int(core.tunEnabled()), int(core.helperAvailable()));
        core.importYaml(QString::fromLocal8Bit(argv[3]));
        std::printf("import=%s\n", qPrintable(core.status()));
        QObject::connect(&core,&Core::changed,&app,[&]{
            if (core.ready()) core.refreshGroups();
            if (!core.groups().isEmpty()) {
                std::printf("status=%s\n", qPrintable(core.status()));
                std::printf("groups=%d\n", core.groups().size());
                app.exit(0);
            }
        });
        QTimer::singleShot(40000,&app,[&]{
            std::printf("TIMEOUT status=%s\n", qPrintable(core.status()));
            app.exit(6);
        });
        QTimer::singleShot(0,&core,[&]{ core.start(); });
        return app.exec();
    }
    if ((argc == 3 || argc == 4) && QByteArray(argv[1]) == "--diag-vpn") {
        QCoreApplication app(argc, argv);
        QCoreApplication::setOrganizationName("org.sailproxy");
        QCoreApplication::setApplicationName("harbour-sailproxy");
        const QString store=QStandardPaths::writableLocation(QStandardPaths::AppDataLocation);
        if (store.isEmpty()) return 6;
        ShutdownChannel stopChan;
        if (!stopChan.open()) return 6;
        QSocketNotifier sigNote(stopChan.readFd, QSocketNotifier::Read);
        Core core(QStringLiteral("/usr/libexec/harbour-sailproxy/mihomo"), store, {}, {}, {}, 0, false);
        const int holdSecs=argc==4 ? qMax(1, QByteArray(argv[3]).toInt()) : 35;
        core.importYaml(QString::fromLocal8Bit(argv[2]));
        core.setTunEnabled(true);
        std::printf("helperAvailable=%d tunEnabled=%d import=%s\n",
                    int(core.helperAvailable()), int(core.tunEnabled()), qPrintable(core.status()));
        std::fflush(stdout);
        bool wasReady=false, stoppingVpn=false;
        QObject::connect(&sigNote, &QSocketNotifier::activated, &app, [&](int){
            sigNote.setEnabled(false);
            stoppingVpn=true;
            if (core.running()) core.stop(); else app.exit(0);
        });
        QObject::connect(&core, &Core::changed, &app, [&]{
            if (!wasReady && core.ready()) {
                wasReady=true;
                std::printf("VPN_READY port=%d api=%d token=%s status=%s\n",
                            core.proxyPort(), core.apiPortForPeer(),
                            qPrintable(core.tokenForPeer()), qPrintable(core.status()));
                std::fflush(stdout);
                QTimer::singleShot(holdSecs*1000, &core, [&]{
                    if (!stoppingVpn && core.running()) { stoppingVpn=true; core.stop(); }
                });
            } else if (!core.running() && (wasReady || stoppingVpn || core.status()==Core::tr("VPN connection failed"))) {
                std::printf("VPN_STOPPED status=%s result=%s\n",
                            qPrintable(core.status()), qPrintable(core.result()));
                std::fflush(stdout);
                app.exit(wasReady && core.status()==Core::tr("Stopped") ? 0 : 7);
            }
        });
        QTimer::singleShot((holdSecs+40)*1000, &app, [&]{
            std::printf("TIMEOUT status=%s result=%s\n", qPrintable(core.status()), qPrintable(core.result()));
            std::fflush(stdout);
            if (core.running()) core.stop();
            QTimer::singleShot(3000, &app, [&]{ app.exit(6); });
        });
        QTimer::singleShot(0, &core, [&]{ core.start(); });
        return app.exec();
    }
    if (argc == 3 && QByteArray(argv[1]) == "--diag-run") {
        QCoreApplication app(argc, argv);
        QCoreApplication::setOrganizationName("org.sailproxy");
        QCoreApplication::setApplicationName("harbour-sailproxy");
        QTemporaryDir store;
        if (!store.isValid()) return 6;
        Core core(QStringLiteral("/usr/libexec/harbour-sailproxy/mihomo"), store.path(),{}, {}, {}, 0, false);
        core.importYaml(QString::fromLocal8Bit(argv[2]));
        std::printf("import=%s\n", qPrintable(core.status()));
        QObject::connect(&core,&Core::changed,&app,[&]{
            if (core.ready()) {
                core.refreshGroups();
                return;
            }
        });
        QObject::connect(&core,&Core::changed,&app,[&]{
            if (!core.groups().isEmpty()) {
                std::printf("groups=%d\n", core.groups().size());
                for (const auto &g : core.groups()) {
                    const auto map=g.toMap();
                    std::printf("  %s (%s) members=%d now=%s\n",
                                qPrintable(map.value("label").toString()),
                                qPrintable(map.value("id").toString()),
                                map.value("members").toList().size(),
                                qPrintable(map.value("current").toString()));
                }
                app.exit(0);
            }
        });
        QTimer::singleShot(15000,&app,[&]{
            std::printf("TIMEOUT status=%s\n", qPrintable(core.status()));
            app.exit(6);
        });
        QTimer::singleShot(0,&core,[&]{ core.start(); });
        return app.exec();
    }
    if (argc == 2 && QByteArray(argv[1]) == "--diag-list") {
        QCoreApplication app(argc, argv);
        QCoreApplication::setOrganizationName("org.sailproxy");
        QCoreApplication::setApplicationName("harbour-sailproxy");
        QTemporaryDir store;
        Core core(QString(), store.path(),{}, {}, {}, 0, false);
        const auto files=core.localProfiles();
        std::printf("home=%s found=%d\n", qPrintable(QDir::homePath()), files.size());
        for (const auto &entry : files) {
            const auto map=entry.toMap();
            std::printf("  %s [%s] %lld bytes %s\n", qPrintable(map.value("name").toString()),
                        qPrintable(map.value("folder").toString()), map.value("size").toLongLong(),
                        qPrintable(map.value("path").toString()));
        }
        return files.isEmpty() ? 1 : 0;
    }
    if (argc == 3 && QByteArray(argv[1]) == "--diag-import") {
        QCoreApplication app(argc, argv);
        QCoreApplication::setOrganizationName("org.sailproxy");
        QCoreApplication::setApplicationName("harbour-sailproxy");
        const QString input=QString::fromLocal8Bit(argv[2]);
        const QUrl url(input);
        const QString local=url.isLocalFile()?url.toLocalFile():input;
        std::printf("input=%s\n", qPrintable(input));
        std::printf("isLocalFile=%d local=%s\n", int(url.isLocalFile()), qPrintable(local));
        const QFileInfo info(local);
        std::printf("exists=%d isFile=%d isSymLink=%d isReadable=%d size=%lld\n",
                    int(info.exists()), int(info.isFile()), int(info.isSymLink()),
                    int(info.isReadable()), qint64(info.size()));
        QTemporaryDir store;
        Core core(QString(), store.path(),{}, {}, {}, 0, false);
        core.importYaml(input);
        std::printf("status=%s\n", qPrintable(core.status()));
        return core.status()==Core::tr("YAML profile loaded") ? 0 : 1;
    }
    if (argc == 3 && QByteArray(argv[1]) == "--dns-test") {
        QCoreApplication app(argc,argv);
        QTemporaryDir temp;
        QUdpSocket upstream, client;
        const QHostAddress loopback(QHostAddress::LocalHost);
        if (!temp.isValid() || !upstream.bind(loopback,0) || !client.bind(loopback,0)) return 7;
        const auto query=QByteArray::fromHex("123401000001000000000000097361696c70726f787907696e76616c69640000010001");
        const auto answer=QByteArray::fromHex("c00c000100010000003c0004c0000217");
        bool forwarded=false, stopping=false;
        QObject::connect(&upstream,&QUdpSocket::readyRead,&app,[&] {
            while (upstream.hasPendingDatagrams()) {
                QByteArray bytes(int(upstream.pendingDatagramSize()),'\0');
                QHostAddress peer; quint16 port=0;
                upstream.readDatagram(bytes.data(),bytes.size(),&peer,&port);
                if (!bytes.contains(query.mid(12))) continue;
                forwarded=true;
                const auto response=bytes.left(2)+QByteArray::fromHex("81800001000100000000")+query.mid(12)+answer;
                upstream.writeDatagram(response,peer,port);
            }
        });
        const QString server=QString("udp://127.0.0.1:%1").arg(upstream.localPort());
        Core core(QString::fromLocal8Bit(argv[2]),temp.path(),QString(),server,{},0,false);
        if (core.dnsPreset()!="off") return 7;
        core.setDnsPreset("cloudflare");
        Core reloaded(QString(),temp.path());
        if (reloaded.dnsPreset()!="cloudflare") return 7;
        QTimer retry;
        QObject::connect(&client,&QUdpSocket::readyRead,&app,[&] {
            if (stopping) return;
            QByteArray response(int(client.pendingDatagramSize()),'\0');
            QHostAddress peer; quint16 port=0;
            client.readDatagram(response.data(),response.size(),&peer,&port);
            if (!forwarded || peer!=loopback || port!=core.dnsPort() || !response.startsWith(query.left(2))
                    || !response.endsWith(QByteArray::fromHex("c0000217"))) { app.exit(7); return; }
            std::puts("PASS: private DNS preset, loopback DNS forwarding and resolver response");
            stopping=true; retry.stop(); core.stop();
        });
        // The HTTP API can be up slightly before the DNS listener, so retry the probe
        // instead of sending one datagram that may be dropped.
        retry.setInterval(400);
        QObject::connect(&retry,&QTimer::timeout,&app,[&]{
            if (core.ready() && core.dnsPort()>0 && !stopping) client.writeDatagram(query,loopback,core.dnsPort());
        });
        QObject::connect(&core,&Core::changed,&app,[&] {
            if (core.ready() && core.dnsPort() && !retry.isActive()) retry.start();
            if (stopping && !core.running() && !core.dnsPort()) app.exit(0);
        });
        QTimer::singleShot(slowHarness?180000:25000,&app,[&]{ std::fputs("DNS smoke test timed out\n",stderr); app.exit(7); });
        QTimer::singleShot(0,&core,[&]{ core.start(); });
        return app.exec();
    }
    if (argc == 3 && QByteArray(argv[1]) == "--self-test") {
        QCoreApplication app(argc, argv);
        QElapsedTimer harnessClock;
        harnessClock.start();
        qint64 harnessMark=0;
        auto traceStep=[&](const char *what) {
            const qint64 now=harnessClock.elapsed();
            std::printf("[%6lld ms] %s (+%lld ms)\n", (long long)now, what, (long long)(now-harnessMark));
            std::fflush(stdout);
            harnessMark=now;
        };
        traceStep("self-test start");
        QTemporaryDir input;
        if (!input.isValid()) { std::fputs("selftest: temp dir\n",stderr); return 4; }
        const QString store=QDir(input.path()).filePath("private");
        QTcpServer fixture;
        if (!fixture.listen(QHostAddress::LocalHost)) { std::fputs("selftest: fixture listen\n",stderr); return 4; }
        QObject::connect(&fixture,&QTcpServer::newConnection,&app,[&] {
            while (auto s=fixture.nextPendingConnection()) {
                QObject::connect(s,&QTcpSocket::readyRead,s,[s] {
                    if (!s->peek(8192).contains("\r\n\r\n")) return;
                    s->readAll();
                    s->write("HTTP/1.1 200 OK\r\nContent-Length: 17\r\nConnection: close\r\n\r\nlocal-fixture-ok\n");
                    s->disconnectFromHost();
                });
            }
        });
        Core core(QString::fromLocal8Bit(argv[2]),store,QString("http://127.0.0.1:%1/").arg(fixture.serverPort()),{}, {}, 0, false);
        QByteArray rendered;
        const QByteArray example="tun: {enable: true}\ndns: {enable: true}\nexternal-controller: 0.0.0.0:9090\n"
            "listeners: [{name: untrusted, type: mixed, port: 9000}]\n"
            "proxies: []\nproxy-groups: [{name: Local, type: select, proxies: [DIRECT]}]\nrules: ['MATCH,Local']\n";
        if (!Profile::render(example,QJsonObject{},rendered) || rendered.contains("0.0.0.0") || rendered.contains("listeners")
                || !rendered.contains("MATCH,Local") || rendered.contains("tun:") || rendered.contains("dns:")) {
            std::fprintf(stderr,"sanitize fixture failed\n"); return 4;
        }
        const QByteArray sanitized=rendered;
        for (const QByteArray &bad : {QByteArray("rules: []\nRULES: []"), QByteArray("proxies: &a [*a]"),
                 QByteArray("---\n{}\n---\n{}"), QByteArray("proxy-providers: {custom: {type: file, path: /etc/passwd}}")}) {
            if (Profile::render(bad,QJsonObject{},rendered)) { std::fprintf(stderr,"accepted unsafe fixture\n"); return 4; }
        }
        QFile profileFile(QDir(input.path()).filePath("fixture.yaml"));
        if (!input.isValid() || !profileFile.open(QIODevice::WriteOnly) || profileFile.write(sanitized)!=sanitized.size()) { std::fputs("fixture write failed\n",stderr); return 4; }
        profileFile.close();
        const auto symlink=QDir(input.path()).filePath("symlink.yaml");
        if (!QFile::link(profileFile.fileName(),symlink)) { std::fputs("symlink create failed\n",stderr); return 4; }
        core.importYaml(QUrl::fromLocalFile(symlink).toString());
        if (!core.status().contains("symbolic link")) { std::fprintf(stderr,"symlink import: %s\n",qPrintable(core.status())); return 4; }
        core.importYaml(QUrl::fromLocalFile(profileFile.fileName()).toString());
        if (core.status()!=Core::tr("YAML profile loaded")) { std::fprintf(stderr,"file import: %s\n",qPrintable(core.status())); return 4; }
        const QFileInfo saved(QDir(store).filePath("profile.json"));
        if (!saved.isFile()) { std::fputs("profile.json missing\n",stderr); return 4; }
        if (saved.permissions() & (QFileDevice::ReadGroup|QFileDevice::ReadOther)) { std::fputs("profile.json group/world readable\n",stderr); return 4; }
        Core reopened(QString::fromLocal8Bit(argv[2]),store,{}, {}, {}, 0, false);
        if (reopened.status()!=Core::tr("Saved profile loaded")) { std::fprintf(stderr,"reopen: %s\n",qPrintable(reopened.status())); return 4; }
        // http/https are both accepted now; only embedded credentials and fragments must be rejected.
        core.subscribe("https://user:pw@127.0.0.1/test");
        if (core.updating() || core.hasSubscription() || core.status().contains("pw")) {
            std::fprintf(stderr,"credential URL guard failed: %s\n",qPrintable(core.status()));
            return 4;
        }
        std::puts("PASS: sanitized YAML persisted privately and reloaded; credential-bearing URL rejected");
        int step=0;
        bool fetched=false, hadTraffic=false;
        QNetworkAccessManager probeProxy;
        const auto finishTelemetry=[&] {
            if (step!=9 || !fetched || !hadTraffic || core.logEntries().isEmpty()) return;
            ++step;
            if (core.logEntries().join('\n').contains("127.0.0.1") || !core.logEntries().join('\n').contains(Core::tr("TCP connection handled"))) {
                std::fputs("Unexpected sanitized log event\n",stderr); app.exit(4); return;
            }
            traceStep("proxy traffic + log event observed");
            std::puts("PASS: real proxy traffic and redacted log event reached client");
            core.observeTelemetry(false);
            step=2; core.stop();
        };
        QObject::connect(&core,&Core::telemetryChanged,&app,[&]{
            if (step==9 && !core.traffic().isEmpty() && core.traffic()!=Core::tr("Up %1   Down %2").arg("0 B/s","0 B/s")) hadTraffic=true;
            finishTelemetry();
        });
        QObject::connect(&core,&Core::changed,&app,[&] {
            if (step==0 && core.ready() && core.proxyPort()>0) {
                ++step;
                traceStep("core ready, switching to direct");
                core.setMode("direct");
            } else if (step==1 && core.status()==Core::tr("Running: %1").arg("direct")) {
                traceStep("direct mode confirmed, starting telemetry");
                step=9;
                core.observeTelemetry(true);
                // The telemetry stream may deliver its first sample later than the probe.
                // Retry instead of relying on a single attempt (this is what broke under qemu).
                QTimer::singleShot(slowHarness?2000:450,&app,[&] {
                    probeProxy.setProxy(QNetworkProxy(QNetworkProxy::HttpProxy,"127.0.0.1",core.proxyPort()));
                    auto tries=std::make_shared<int>(0);
                    auto retry=std::make_shared<QTimer>();
                    retry->setInterval(700);
                    QObject::connect(retry.get(),&QTimer::timeout,&app,[&,tries,retry] {
                        if (*tries>=12) { retry->stop(); finishTelemetry(); return; }
                        ++*tries;
                        QNetworkRequest request(QUrl(QString("http://127.0.0.1:%1/").arg(fixture.serverPort())));
                        auto reply=probeProxy.get(request);
                        QObject::connect(reply,&QNetworkReply::finished,&app,[&,reply] {
                            if (reply->error()==QNetworkReply::NoError && reply->readAll()=="local-fixture-ok\n") fetched=true;
                            reply->deleteLater();
                            finishTelemetry();
                        });
                    });
                    retry->start();
                });
            } else if (step==2 && !core.running() && !core.ready() && !core.proxyPort()) {
                ++step;
                traceStep("core stopped cleanly");
                std::puts("PASS: client backend start, authenticated readiness, PATCH, stop");
                const auto auth=QByteArray("aes-128-gcm:fixture-only").toBase64(QByteArray::OmitTrailingEquals);
                core.importNode(QString("ss://%1@192.0.2.1:443#Fixture-SS").arg(QString::fromLatin1(auth)));
                core.importNode("trojan://fixture-only@192.0.2.2:443#Fixture-Trojan");
                core.importNode("vless://00000000-0000-4000-8000-000000000001@192.0.2.3:443?encryption=none&security=tls#Fixture-VLESS");
                core.importNode("hysteria2://fixture-only@192.0.2.4:443#Fixture-HY2");
                if (core.status()!=Core::tr("%1 node link(s) saved").arg(4)) { app.exit(4); return; }
                QTimer::singleShot(0,&core,[&]{ core.start(); });
            } else if (step==3 && core.ready()) {
                traceStep("core restarted with node links");
                ++step; core.refreshGroups();
                auto retry=new QTimer(&core);
                QObject::connect(retry,&QTimer::timeout,&core,[&core,&step,retry]{ if (step==4) core.refreshGroups(); else retry->stop(); });
                retry->start(250);
            } else if (step==4 && !core.groups().isEmpty()) {
                ++step;
                QSet<QString> found;
                for (const auto &g : core.groups()) {
                    const auto details=g.toMap();
                    if (details.value("id").toString()!="Imported") continue;
                    for (const auto &n : details.value("members").toList())
                        found.insert(n.toMap().value("id").toString());
                }
                traceStep("proxy groups loaded");
                if (!found.contains("Fixture-SS") || !found.contains("Fixture-Trojan") || !found.contains("Fixture-VLESS")
                        || !found.contains("Fixture-HY2")) {
                    std::fprintf(stderr,"Synthetic node fixture incomplete (SS=%d Trojan=%d VLESS=%d HY2=%d)\n",
                                 found.contains("Fixture-SS"),found.contains("Fixture-Trojan"),found.contains("Fixture-VLESS"),found.contains("Fixture-HY2"));
                    app.exit(4); return;
                }
                traceStep("selecting node");
                core.selectNode("Imported","Fixture-SS");
            } else if (step==5 && core.result()==Core::tr("Node selected")) {
                ++step;
            } else if (step==6) {
                ++step; core.testDelay("DIRECT");
            } else if (step==7 && core.result()!=Core::tr("Node selected")) {
                ++step;
                if (!core.result().startsWith(QStringLiteral("Delay: "))) { app.exit(4); return; }
                traceStep("all backend checks complete");
                std::puts("PASS: SS/Trojan/VLESS/Hysteria2 URI import, group list, node selection, local delay");
                core.stop();
            } else if (step==8 && !core.running()) {
                app.exit(0);
            }
        });
        QTimer::singleShot(slowHarness?180000:12000,&app,[&]{
            std::printf("[%6lld ms] TIMEOUT at step %d\n", (long long)harnessClock.elapsed(), step);
            std::printf("  status=%s running=%d ready=%d port=%d\n", qPrintable(core.status()),
                        int(core.running()), int(core.ready()), core.proxyPort());
            std::printf("  telemetry wanted=%d connected=%d traffic=%s logs=%d\n",
                        int(core.telemetryWantedForTest()), int(core.telemetryConnected()),
                        qPrintable(core.traffic()), core.logEntries().size());
            std::printf("  flags fetched=%d hadTraffic=%d slow=%d\n", int(fetched), int(hadTraffic), int(slowHarness));
            for (const auto &line : core.logEntries()) std::printf("  log: %s\n", qPrintable(line));
            std::fflush(stdout);
            app.exit(3);
        });
        QTimer::singleShot(0,&core,[&]{ core.start(); });
        return app.exec();
    }
    std::unique_ptr<QGuiApplication> app(SailfishApp::application(argc,argv));
    const bool renderCheck=argc==3 && option=="--ui-render-check";
    const bool uiCheck=argc==3 && (option=="--ui-check" || renderCheck);
    QCoreApplication::setOrganizationName("org.sailproxy");
    QCoreApplication::setApplicationName("harbour-sailproxy");
    const QString storage=uiCheck?QString():QStandardPaths::writableLocation(QStandardPaths::AppDataLocation);
    std::unique_ptr<RuntimeChannel> lease;
    bool blocked=false, attached=false;
    QJsonObject serviceInfo;
    if (!uiCheck) {
        if (storage.isEmpty()) return 8;
        lease.reset(new RuntimeChannel(storage));
        if (lease->prepare()) {
            QJsonObject other;
            if (lease->peer(other) && other.value("role").toString()==QStringLiteral("service")) {
                attached=true;
                serviceInfo=other;
            } else if (!lease->claim(QStringLiteral("gui"))) {
                blocked=true;
                lease.reset();
            }
        } else {
            blocked=true;
            lease.reset();
        }
    }
    Core core(CoreUpdate::selectedPath(storage),storage,QStringLiteral("http://www.gstatic.com/generate_204"),{},lease?lease->runtimePath():QString());
    if (blocked) core.setBlocked(QStringLiteral("Sailproxy is already open. Close the other window and try again."));
    core.setLocalStartAllowed(!blocked && !attached);
    if (attached) {
        core.attachTo(serviceInfo.value("apiPort").toInt(), serviceInfo.value("token").toString(),
                      serviceInfo.value("port").toInt());
    }
    NetworkState network;
    QObject::connect(&network,&NetworkState::changed,&core,&Core::networkChanged);
    std::unique_ptr<QQuickView> view(SailfishApp::createView());
    view->rootContext()->setContextProperty("core",&core);
    view->rootContext()->setContextProperty("networkState",&network);
    view->setSource(uiCheck ? QUrl::fromLocalFile(QFileInfo(QString::fromLocal8Bit(argv[2])).absoluteFilePath())
                            : SailfishApp::pathTo("qml/harbour-sailproxy.qml"));
    if (view->status()!=QQuickView::Ready) {
        for (const auto &error : view->errors()) std::fprintf(stderr,"%s\n",qPrintable(error.toString()));
        return 2;
    }
    if (uiCheck) {
        QVariant result;
        if (!QMetaObject::invokeMethod(view->rootObject(),"verifyPages",Q_RETURN_ARG(QVariant,result)) || !result.toBool()) return 2;
        std::puts("PASS: Silica root and detail pages instantiated");
        if (!renderCheck) return 0;
        QObject::connect(view.get(),&QQuickWindow::frameSwapped,app.get(),[&]{
            std::puts("PASS: Silica frame rendered by the Wayland surface"); app->exit(0);
        },Qt::QueuedConnection);
        QTimer::singleShot(5000,app.get(),[&]{ std::fputs("No frame produced by compositor\n",stderr); app->exit(2); });
    }
    view->show();
    return app->exec();
}
#include "main.moc"
