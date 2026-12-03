#pragma once
#include <QByteArray>
#include <QJsonObject>
#include <QMap>

namespace Profile {
constexpr int MaxBytes = 2 * 1024 * 1024;
// The supplied base object contains trusted application-owned settings only.
bool render(const QByteArray &input, const QJsonObject &base, QByteArray &output);
// Extract top-level scalar/sequence aliases useful for subscription metadata.
// Only simple string values are returned; anything unexpected is omitted.
QMap<QString,QString> metadata(const QByteArray &input);
}
