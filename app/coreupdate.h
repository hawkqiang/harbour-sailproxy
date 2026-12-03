#pragma once
#include <QString>

namespace CoreUpdate {
QString bundledPath();
QString overridePath(const QString &dataDir);
QString selectedPath(const QString &dataDir);
bool install(const QString &tag, const QString &archivePath, const QString &dataDir, QString &error);
bool reset(const QString &dataDir);
}
