#pragma once

#include "probe.h"
#include <optional>

namespace dns {
struct Link {
    QString uuid, name, iface, device, active, settings;
    int index = 0;
    bool operator==(const Link &) const = default;
};

struct DnsSettings {
    QStringList v4, v6;
    bool ignoreV4 = false, ignoreV6 = false;
    int tls = -1;
    bool operator==(const DnsSettings &) const = default;
    bool automatic() const;
};

struct State {
    DnsSettings saved, applied;
    QStringList servers;
    QString tls;
    QStringList masks;
};

struct Snapshot {
    State state;
    quint64 savedVersion = 0, appliedVersion = 0;
};

class Backend {
public:
    virtual ~Backend() = default;
    virtual QList<Link> links() = 0;
    virtual Snapshot read(const Link &link) = 0;
    virtual QString checkpoint(const Link &link) = 0;
    virtual void save(const Link &link, const DnsSettings &dns, quint64 version) = 0;
    virtual void apply(const Link &link, const DnsSettings &dns, quint64 version) = 0;
    virtual QList<int> query(int ifindex) = 0;
    virtual void finish(const QString &checkpoint) = 0;
    virtual void rollback(const Link &link, const QString &checkpoint) = 0;
    virtual QList<Sample> check(const Profile &profile, const Link &link, const std::atomic_bool &cancel);
};

struct Selection {
    int profile = -1;
    bool router = false;
};

struct Result {
    bool ok = false;
    bool uncertain = false;
    QString message;
};

Link chooseLink(const QList<Link> &links, const QString &uuid);
DnsSettings desired(const Profile *profile);
Selection selection(const State &state, const Config &config);
Result change(Backend &backend, const Link &link, const Profile *profile, const std::atomic_bool &cancel);

class Failover {
public:
    std::optional<Result> tick(Backend &backend, const Config &config, const Link &link,
                               const State &state, const std::atomic_bool &cancel);
    void reset();
private:
    QString observed_;
    int failures_ = 0;
    bool tried_ = false;
};
}
