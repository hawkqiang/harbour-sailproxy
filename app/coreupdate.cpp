#include "coreupdate.h"
#include <QCryptographicHash>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QProcess>
#include <QRegularExpression>
#include <QSaveFile>
#include <QTemporaryDir>
#include <unistd.h>

namespace {
constexpr qint64 MaxArchive = 64 * 1024 * 1024;
constexpr qint64 MaxCore = 128 * 1024 * 1024;
constexpr qint64 MaxMetadata = 512 * 1024;
const auto PrivateReadWrite = QFileDevice::ReadOwner | QFileDevice::WriteOwner;
const auto PrivateExecutable = PrivateReadWrite | QFileDevice::ExeOwner;

bool run(QProcess &proc,const QString &exe,const QStringList &args,int deadline) {
    proc.setStandardErrorFile(QProcess::nullDevice());
    proc.start(exe,args);
    if (!proc.waitForStarted(2000)) return false;
    if (!proc.waitForFinished(deadline)) { proc.kill(); proc.waitForFinished(2000); return false; }
    return proc.exitStatus()==QProcess::NormalExit && proc.exitCode()==0;
}

bool copyBounded(QIODevice &src,QIODevice &out,qint64 max,QCryptographicHash *hash=nullptr) {
    qint64 total=0;
    for (;;) {
        const QByteArray chunk=src.read(65536);
        if (chunk.isEmpty()) return src.atEnd() && total>0;
        total+=chunk.size();
        if (total>max || out.write(chunk)!=chunk.size()) return false;
        if (hash) hash->addData(chunk);
    }
}

bool isArm64Elf(const QByteArray &h) {
    return h.size()>=20 && h.startsWith(QByteArray::fromHex("7f454c46020101"))
        && quint8(h[18])==183 && quint8(h[19])==0;
}
}

QString CoreUpdate::bundledPath() { return QStringLiteral("/usr/libexec/harbour-sailproxy/mihomo"); }
QString CoreUpdate::overridePath(const QString &dataDir) { return QDir(dataDir).filePath("mihomo.override"); }
QString CoreUpdate::selectedPath(const QString &dataDir) {
    if (dataDir.isEmpty()) return bundledPath();
    const QFileInfo info(overridePath(dataDir));
    const auto unauthorized=QFileDevice::WriteGroup|QFileDevice::WriteOther;
    if (!info.isFile() || info.isSymLink() || !info.isExecutable() || info.ownerId()!=geteuid() || (info.permissions()&unauthorized)) return bundledPath();
    QFile file(info.absoluteFilePath());
    return file.open(QIODevice::ReadOnly) && isArm64Elf(file.read(20)) ? file.fileName() : bundledPath();
}

bool CoreUpdate::reset(const QString &dataDir) {
    const QString path=overridePath(dataDir);
    return !QFileInfo::exists(path) || QFile::remove(path);
}

bool CoreUpdate::install(const QString &tag,const QString &archivePath,const QString &dataDir,QString &error) {
    const QRegularExpression stable(QStringLiteral("^v[0-9]{1,6}\\.[0-9]{1,6}\\.[0-9]{1,6}$"));
    if (!stable.match(tag).hasMatch() || dataDir.isEmpty()) { error="Specify an official stable tag such as v1.19.34"; return false; }
    const QFileInfo archive(archivePath);
    if (!archive.isFile() || archive.size()<1 || archive.size()>MaxArchive) { error="Invalid or oversized core archive"; return false; }
    QTemporaryDir stage(QDir(dataDir).filePath("core-stage-XXXXXX"));
    if (!stage.isValid()) { error="Could not create private update staging"; return false; }
    const QDir work(stage.path());
    const QString metadataPath=work.filePath("release.json");
    QProcess fetch;
    fetch.setStandardInputFile(QProcess::nullDevice());
    fetch.setStandardOutputFile(metadataPath);
    auto env=QProcessEnvironment::systemEnvironment();
    for (const auto &key : {"CURL_CA_BUNDLE","SSL_CERT_FILE","SSL_CERT_DIR","SSLKEYLOGFILE"}) env.remove(key);
    fetch.setProcessEnvironment(env);
    const QString endpoint="https://api.github.com/repos/MetaCubeX/mihomo/releases/tags/"+tag;
    if (!run(fetch,"/usr/bin/curl",{"-q","-fsS","--noproxy","*","--proto","=https","--tlsv1.2","--max-time","15",
            "--max-filesize",QString::number(MaxMetadata),"-A","Sailproxy/0.1",endpoint},17000)) {
        error="Could not verify the release with GitHub"; return false;
    }
    QFile metadata(metadataPath);
    if (!metadata.open(QIODevice::ReadOnly) || metadata.size()>MaxMetadata) { error="Invalid release metadata"; return false; }
    const auto release=QJsonDocument::fromJson(metadata.read(MaxMetadata)).object();
    if (release.value("tag_name").toString()!=tag || !release.value("draft").isBool() || release.value("draft").toBool()
            || !release.value("prerelease").isBool() || release.value("prerelease").toBool()) {
        error="Not an official stable release"; return false;
    }
    const auto assetName="mihomo-linux-arm64-"+tag+".gz";
    const auto expectedUrl="https://github.com/MetaCubeX/mihomo/releases/download/"+tag+"/"+assetName;
    QByteArray expected;
    const QRegularExpression digestFormat(QStringLiteral("^sha256:([a-f0-9]{64})$"));
    for (const auto &listItem : release.value("assets").toArray()) {
        const auto item=listItem.toObject();
        if (item.value("name").toString()!=assetName || item.value("browser_download_url").toString()!=expectedUrl
                || item.value("state").toString()!="uploaded" || item.value("size").toDouble()!=archive.size()) continue;
        const auto match=digestFormat.match(item.value("digest").toString());
        if (match.hasMatch()) expected=QByteArray::fromHex(match.captured(1).toLatin1());
    }
    if (expected.size()!=32) { error="No matching official Linux ARM64 asset digest"; return false; }
    QFile src(archive.absoluteFilePath()), snapshot(work.filePath("asset.gz"));
    QCryptographicHash hash(QCryptographicHash::Sha256);
    if (!src.open(QIODevice::ReadOnly) || !snapshot.open(QIODevice::WriteOnly) || !copyBounded(src,snapshot,MaxArchive,&hash)
            || !snapshot.flush() || hash.result()!=expected) { error="Archive SHA-256 mismatch or read error"; return false; }
    snapshot.close();
    const QString candidatePath=work.filePath("mihomo");
    QProcess unpack;
    unpack.setStandardInputFile(QProcess::nullDevice());
    unpack.setStandardOutputFile(candidatePath);
    if (!run(unpack,"/bin/gzip",{"-dc","--",snapshot.fileName()},10000)) { error="Could not unpack official archive"; return false; }
    QFile core(candidatePath);
    if (!core.open(QIODevice::ReadOnly) || core.size()>MaxCore || !isArm64Elf(core.read(20))
            || !core.setPermissions(PrivateExecutable) || !core.seek(0)) { error="Candidate is not an executable ARM64 ELF"; return false; }
    QProcess version;
    version.setWorkingDirectory(work.path());
    version.setStandardInputFile(QProcess::nullDevice());
    if (!run(version,candidatePath,{"-v"},4000)
            || !version.readAllStandardOutput().startsWith("Mihomo Meta "+tag.toLatin1()+" linux arm64 ")) {
        error="Candidate failed the on-device version check"; return false;
    }
    QSaveFile dest(overridePath(dataDir));
    if (!dest.open(QIODevice::WriteOnly) || !dest.setPermissions(PrivateExecutable) || !copyBounded(core,dest,MaxCore) || !dest.commit()) {
        error="Could not atomically install the core"; return false;
    }
    return true;
}
