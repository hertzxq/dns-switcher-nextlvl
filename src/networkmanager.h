#pragma once

#include "transaction.h"
#include <QDBusConnection>
#include <functional>

namespace dns {
class NetworkManager final : public Backend {
public:
    explicit NetworkManager(QDBusConnection bus = QDBusConnection::systemBus(),
                            std::function<int(const QString &)> deviceIndex = {});
    QList<Link> links() override;
    Snapshot read(const Link &link) override;
    QString checkpoint(const Link &link) override;
    void save(const Link &link, const DnsSettings &dns, quint64 version) override;
    void apply(const Link &link, const DnsSettings &dns, quint64 version) override;
    QList<int> query(int ifindex) override;
    void finish(const QString &checkpoint) override;
    void rollback(const Link &link, const QString &checkpoint) override;
    QList<Sample> check(const Profile &profile, const Link &link, const std::atomic_bool &cancel) override;
private:
    QVariantList call(const QString &service, const QString &path, const QString &interface,
                      const QString &method, const QVariantList &args = {}, int timeout = 2500,
                      bool authorize = false);
    QVariantMap properties(const QString &service, const QString &path, const QString &interface);
    QVariant property(const QString &service, const QString &path, const QString &interface,
                      const QString &name);
    QList<Link> activation(const QString &path);
    void requireActive(const Link &link);
    QDBusConnection bus_;
    QString nmOwner_;
    std::function<int(const QString &)> deviceIndex_;
};
}
