#pragma once

#include <QHostAddress>
#include <QStringList>

namespace dns {
struct Server {
    QHostAddress ip;
    QString tlsName;
    QString text() const;
    bool operator==(const Server &) const = default;
};

struct Profile {
    QString name;
    QList<Server> servers;
    bool tls = false;
    bool operator==(const Profile &) const = default;
};

struct Config {
    QList<Profile> profiles;
    QString targetUuid;
    bool failover = false;
    bool operator==(const Config &) const = default;
};

constexpr int maxServers = 6;
constexpr int maxProfiles = 16;
inline constexpr auto probeHost = "example.com";
Server parseServer(const QString &text, bool tls);
void validate(const Config &config);
Config loadConfig(const QString &path);
void saveConfig(const QString &path, const Config &config);
[[noreturn]] void fail(const QString &message);
}
