#include "networkstate.h"

NetworkState::NetworkState(QObject *parent) : QObject(parent) {
    debounce.setSingleShot(true);
    debounce.setInterval(300);
    auto schedule=[this] { if (!debounce.isActive()) debounce.start(); };
    connect(&manager,&QNetworkConfigurationManager::configurationAdded,this,schedule);
    connect(&manager,&QNetworkConfigurationManager::configurationRemoved,this,schedule);
    connect(&manager,&QNetworkConfigurationManager::configurationChanged,this,schedule);
    connect(&manager,&QNetworkConfigurationManager::onlineStateChanged,this,schedule);
    connect(&debounce,&QTimer::timeout,this,&NetworkState::refresh);
    refresh();
}

QString NetworkState::classify(QNetworkConfiguration::BearerType type) {
    using C=QNetworkConfiguration;
    switch (type) {
    case C::BearerWLAN: return "wifi";
    case C::BearerEthernet: return "ethernet";
    case C::Bearer2G: case C::BearerCDMA2000: case C::BearerWCDMA: case C::BearerHSPA:
    case C::BearerEVDO: case C::BearerLTE: case C::Bearer3G: case C::Bearer4G: return "mobile";
    case C::BearerBluetooth: return "bluetooth";
    default: return "other";
    }
}

void NetworkState::refresh() {
    using C=QNetworkConfiguration;
    const auto preferred=manager.defaultConfiguration();
    QString next="unknown", identity;
    if (preferred.isValid() && (preferred.state() & C::Active)==C::Active && preferred.bearerType()!=C::BearerUnknown) {
        next=classify(preferred.bearerType());
        identity=preferred.identifier();
    } else {
        const auto active=manager.allConfigurations(C::Active);
        for (const auto &entry : active) {
            if (entry.type()!=C::InternetAccessPoint || entry.bearerType()==C::BearerUnknown) continue;
            const QString bearer=classify(entry.bearerType());
            if (next=="unknown") next=bearer;
            else if (next!=bearer) { next="multiple"; break; }
        }
        if (active.isEmpty() && !manager.isOnline()) next="offline";
    }
    if (next!=transport || identity!=activeIdentity) { transport=next; activeIdentity=identity; emit changed(); }
}

QString NetworkState::summary() const {
    if (transport=="wifi") return tr("Wi-Fi");
    if (transport=="mobile") return tr("Mobile data");
    if (transport=="ethernet") return tr("Ethernet");
    if (transport=="bluetooth") return tr("Bluetooth");
    if (transport=="multiple") return tr("Multiple active networks");
    if (transport=="other") return tr("Other network");
    if (transport=="offline") return tr("Offline or not visible");
    return tr("Network type unavailable");
}
