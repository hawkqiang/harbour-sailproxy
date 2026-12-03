#pragma once

#include <QObject>
#include <QNetworkConfigurationManager>
#include <QTimer>

class NetworkState final : public QObject {
    Q_OBJECT
    Q_PROPERTY(QString summary READ summary NOTIFY changed)
public:
    explicit NetworkState(QObject *parent=nullptr);
    QString summary() const;
    static QString classify(QNetworkConfiguration::BearerType type);
signals:
    void changed();
private:
    void refresh();
    QNetworkConfigurationManager manager;
    QTimer debounce;
    QString transport, activeIdentity;
};
