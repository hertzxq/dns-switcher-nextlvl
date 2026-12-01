#include "networkmanager.h"

#include <QDBusArgument>
#include <QDBusMessage>
#include <QDBusMetaType>
#include <QFileInfo>
#include <QNetworkInterface>
#include <QSet>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <cstring>

namespace dns {
namespace {
const QString nm = "org.freedesktop.NetworkManager";
const QString nmPath = "/org/freedesktop/NetworkManager";
const QString activeInterface = nm + ".Connection.Active";
const QString deviceInterface = nm + ".Device";
const QString settingsInterface = nm + ".Settings.Connection";
const QString resolve = "org.freedesktop.resolve1";
const QString resolvePath = "/org/freedesktop/resolve1";
const QString resolver = resolve + ".Manager";
const QString linkInterface = resolve + ".Link";
const QString propertiesInterface = "org.freedesktop.DBus.Properties";

using Settings = QMap<QString, QVariantMap>;
using RollbackResult = QMap<QString, uint>;
using Paths = QList<QDBusObjectPath>;
using ServerList = QStringList;

struct ResolvedServer {
    int family = 0;
    QByteArray bytes;
    ushort port = 0;
    QString hostname;
};
struct Route {
    int index = 0;
    QString domain;
    bool routeOnly = false;
};
struct Answer {
    int index = 0, family = 0;
    QByteArray bytes;
};

const QDBusArgument &operator>>(const QDBusArgument &arg, ResolvedServer &server)
{
    arg.beginStructure();
    arg >> server.family >> server.bytes >> server.port >> server.hostname;
    arg.endStructure();
    return arg;
}

const QDBusArgument &operator>>(const QDBusArgument &arg, Route &route)
{
    arg.beginStructure();
    arg >> route.index >> route.domain >> route.routeOnly;
    arg.endStructure();
    return arg;
}

const QDBusArgument &operator>>(const QDBusArgument &arg, Answer &answer)
{
    arg.beginStructure();
    arg >> answer.index >> answer.family >> answer.bytes;
    arg.endStructure();
    return arg;
}

template<typename T>
QList<T> array(const QVariant &variant, const QString &signature)
{
    const auto arg = variant.value<QDBusArgument>();
    if (arg.currentSignature() != signature)
        fail("Некорректный ответ D-Bus. Ожидался тип " + signature + '.');
    QList<T> result;
    arg.beginArray();
    while (!arg.atEnd()) {
        T value;
        arg >> value;
        result.append(value);
    }
    arg.endArray();
    return result;
}

template<typename T>
T decode(const QVariant &variant, const QString &signature)
{
    if (variant.metaType() == QMetaType::fromType<T>())
        return variant.value<T>();
    const auto argument = variant.value<QDBusArgument>();
    if (argument.currentSignature() != signature)
        fail("Некорректный ответ D-Bus. Ожидался тип " + signature + '.');
    T result;
    argument >> result;
    return result;
}

QVariant required(const QVariantMap &map, const QString &key)
{
    const auto value = map.value(key);
    if (!value.isValid())
        fail("D-Bus не вернул свойство " + key + '.');
    return value;
}

QVariant first(const QVariantList &args)
{
    if (args.isEmpty())
        fail("Пустой ответ D-Bus.");
    return args.first();
}

QString path(const QVariant &value)
{
    const auto result = value.value<QDBusObjectPath>().path();
    if (result.isEmpty())
        fail("Некорректный путь D-Bus.");
    return result;
}

QString normalized(const QString &text)
{
    const auto parts = text.split('#');
    const QHostAddress ip(parts.first());
    if (ip.isNull())
        return text;
    return ip.toString() + (parts.size() == 2 ? '#' + parts.last().toLower() : QString());
}

ServerList dnsList(const QVariantMap &setting, bool ipv6)
{
    const auto data = setting.value("dns-data");
    if (data.isValid()) {
        auto servers = decode<QStringList>(data, "as");
        for (auto &server : servers)
            server = normalized(server);
        return servers;
    }
    const auto old = setting.value("dns");
    ServerList servers;
    if (old.isValid() && ipv6) {
        for (const auto &bytes : array<QByteArray>(old, "aay")) {
            if (bytes.size() != 16)
                fail("Некорректный адрес IPv6 от NetworkManager.");
            Q_IPV6ADDR ip{};
            std::memcpy(ip.c, bytes.constData(), sizeof(ip.c));
            servers.append(QHostAddress(ip).toString());
        }
    } else if (old.isValid()) {
        for (const auto &ip : array<uint>(old, "au"))
            servers.append(QHostAddress(ntohl(ip)).toString());
    }
    return servers;
}

DnsSettings getDns(const Settings &settings)
{
    const auto v4 = settings.value("ipv4");
    const auto v6 = settings.value("ipv6");
    return {dnsList(v4, false), dnsList(v6, true), v4.value("ignore-auto-dns").toBool(),
            v6.value("ignore-auto-dns").toBool(), settings.value("connection").value("dns-over-tls", -1).toInt()};
}

Settings withDns(Settings settings, const DnsSettings &dns)
{
    const auto update = [&settings](const QString &family, const QStringList &servers, bool ignore) {
        if (!settings.contains(family)) {
            if (!servers.isEmpty())
                fail("NetworkManager не настроил семейство адресов " + family + '.');
            return;
        }
        auto &values = settings[family];
        const auto method = values.value("method").toString();
        if (!servers.isEmpty() && (method == "disabled" || method == "ignore" || method == "link-local"))
            fail("NetworkManager не использует серверы DNS в режиме " + family + ' ' + method + '.');
        values.remove("dns");
        values.remove("dns-data");
        if (!servers.isEmpty())
            values.insert("dns-data", servers);
        values.insert("ignore-auto-dns", ignore);
    };
    update("ipv4", dns.v4, dns.ignoreV4);
    update("ipv6", dns.v6, dns.ignoreV6);
    settings["connection"].insert("dns-over-tls", dns.tls);
    return settings;
}

QString serverText(const ResolvedServer &server)
{
    QHostAddress address;
    if (server.family == AF_INET && server.bytes.size() == 4) {
        quint32 ip;
        std::memcpy(&ip, server.bytes.constData(), sizeof(ip));
        address = QHostAddress(ntohl(ip));
    } else if (server.family == AF_INET6 && server.bytes.size() == 16) {
        Q_IPV6ADDR ip{};
        std::memcpy(ip.c, server.bytes.constData(), sizeof(ip.c));
        address = QHostAddress(ip);
    } else {
        fail("Некорректный адрес DNS от systemd-resolved.");
    }
    auto text = address.toString();
    if (server.port && server.port != (server.hostname.isEmpty() ? 53 : 853))
        text = QString("[%1]:%2").arg(text).arg(server.port);
    if (!server.hostname.isEmpty())
        text += '#' + server.hostname.toLower();
    return text;
}
}

NetworkManager::NetworkManager(QDBusConnection bus, std::function<int(const QString &)> deviceIndex)
    : bus_(std::move(bus)), deviceIndex_(std::move(deviceIndex))
{
    qDBusRegisterMetaType<Settings>();
    qDBusRegisterMetaType<Paths>();
    nmOwner_ = first(call("org.freedesktop.DBus", "/org/freedesktop/DBus",
        "org.freedesktop.DBus", "GetNameOwner", {nm})).toString();
    if (!nmOwner_.startsWith(':'))
        fail("NetworkManager не зарегистрирован в системной шине.");
    if (!deviceIndex_) {
        deviceIndex_ = [](const QString &iface) {
            return QFileInfo::exists("/sys/class/net/" + iface + "/device")
                ? QNetworkInterface::interfaceIndexFromName(iface) : 0;
        };
    }
}

QVariantList NetworkManager::call(const QString &service, const QString &object, const QString &interface,
                                  const QString &method, const QVariantList &args, int timeout, bool authorize)
{
    auto message = QDBusMessage::createMethodCall(service == nm ? nmOwner_ : service,
                                                 object, interface, method);
    message.setArguments(args);
    message.setInteractiveAuthorizationAllowed(authorize);
    const auto answer = bus_.call(message, QDBus::Block, timeout);
    if (answer.type() != QDBusMessage::ReplyMessage)
        fail(method + " — " + answer.errorName() + ": " + answer.errorMessage());
    return answer.arguments();
}

QVariantMap NetworkManager::properties(const QString &service, const QString &object, const QString &interface)
{
    return decode<QVariantMap>(first(call(service, object, propertiesInterface, "GetAll", {interface})), "a{sv}");
}

QVariant NetworkManager::property(const QString &service, const QString &object, const QString &interface,
                                  const QString &name)
{
    return first(call(service, object, propertiesInterface, "Get", {interface, name}))
        .value<QDBusVariant>().variant();
}

QList<Link> NetworkManager::activation(const QString &object)
{
    const auto active = properties(nm, object, activeInterface);
    const auto type = required(active, "Type").toString();
    if (required(active, "State").toUInt() != 2 || required(active, "Vpn").toBool()
        || (type != "802-3-ethernet" && type != "802-11-wireless"))
        return {};
    QList<Link> result;
    for (const auto &device : decode<Paths>(required(active, "Devices"), "ao")) {
        const auto props = properties(nm, device.path(), deviceInterface);
        const auto iface = required(props, "Interface").toString();
        const auto deviceType = required(props, "DeviceType").toUInt();
        const auto index = deviceIndex_(iface);
        if (!index || deviceType != (type == "802-3-ethernet" ? 1u : 2u)
            || !required(props, "Managed").toBool() || required(props, "State").toUInt() != 100
            || iface != required(props, "IpInterface").toString()
            || path(required(props, "ActiveConnection")) != object)
            continue;
        result.append({required(active, "Uuid").toString(), required(active, "Id").toString(),
                       iface, device.path(), object, path(required(active, "Connection")), index});
    }
    return result;
}

QList<Link> NetworkManager::links()
{
    QList<Link> result;
    for (const auto &active : decode<Paths>(property(nm, nmPath, nm, "ActiveConnections"), "ao"))
        result.append(activation(active.path()));
    return result;
}

void NetworkManager::requireActive(const Link &link)
{
    if (!activation(link.active).contains(link))
        fail("Физический интерфейс или активный UUID изменились: " + link.iface + '.');
}

Snapshot NetworkManager::read(const Link &link)
{
    requireActive(link);
    const auto savedVersion = property(nm, link.settings, settingsInterface, "VersionId").toULongLong();
    const auto saved = decode<Settings>(first(call(nm, link.settings, settingsInterface, "GetSettings")), "a{sa{sv}}");
    const auto appliedReply = call(nm, link.device, deviceInterface, "GetAppliedConnection", {0u});
    const auto applied = decode<Settings>(first(appliedReply), "a{sa{sv}}");
    const auto appliedVersion = appliedReply.value(1).toULongLong();
    if (!savedVersion || !appliedVersion || saved.value("connection").value("uuid").toString() != link.uuid
        || applied.value("connection").value("uuid").toString() != link.uuid
        || property(nm, link.settings, settingsInterface, "VersionId").toULongLong() != savedVersion)
        fail("NetworkManager не подтвердил версию и UUID подключения.");
    const auto resolvedPath = path(first(call(resolve, resolvePath, resolver, "GetLink", {link.index})));
    const auto resolved = properties(resolve, resolvedPath, linkInterface);
    State state{getDns(saved), getDns(applied), {}, required(resolved, "DNSOverTLS").toString(), {}};
    for (const auto &server : array<ResolvedServer>(required(resolved, "DNSEx"), "a(iayqs)"))
        state.servers.append(serverText(server));
    const auto hostname = QString::fromLatin1(probeHost);
    int specificity = -1;
    QSet<int> routes;
    for (const auto &route : array<Route>(property(resolve, resolvePath, resolver, "Domains"), "a(isb)")) {
        if (route.domain != "." && route.domain.compare(hostname, Qt::CaseInsensitive) != 0
            && !hostname.endsWith('.' + route.domain, Qt::CaseInsensitive))
            continue;
        const auto length = int(route.domain.size());
        if (length > specificity) {
            specificity = length;
            routes.clear();
        }
        if (length == specificity)
            routes.insert(route.index);
    }
    if (specificity == -1) {
        QSet<int> otherResolvers;
        for (const auto &server : array<Answer>(property(resolve, resolvePath, resolver, "DNS"), "a(iiay)"))
            if (server.index != link.index)
                otherResolvers.insert(server.index);
        for (const auto index : otherResolvers) {
            if (!index || property(resolve,
                path(first(call(resolve, resolvePath, resolver, "GetLink", {index}))),
                linkInterface, "DefaultRoute").toBool())
                routes.insert(index);
        }
    }
    routes.remove(link.index);
    for (const auto index : routes) {
        const auto name = QNetworkInterface::interfaceNameFromIndex(index);
        state.masks.append(!index ? QString("глобальный DNS") : name.isEmpty() ? QString::number(index) : name);
    }
    state.masks.sort();
    return {state, savedVersion, appliedVersion};
}

QString NetworkManager::checkpoint(const Link &link)
{
    requireActive(link);
    const Paths devices{QDBusObjectPath(link.device)};
    return path(first(call(nm, nmPath, nm, "CheckpointCreate",
        {QVariant::fromValue(devices), 120u, 0u}, 30000, true)));
}

void NetworkManager::save(const Link &link, const DnsSettings &dns, quint64 version)
{
    requireActive(link);
    const auto settings = decode<Settings>(first(call(nm, link.settings, settingsInterface, "GetSettings")), "a{sa{sv}}");
    if (settings.value("connection").value("uuid").toString() != link.uuid)
        fail("UUID сохранённого подключения изменился.");
    // Keep the existing persistence mode and prevent partial live reapplication.
    call(nm, link.settings, settingsInterface, "Update2", {QVariant::fromValue(withDns(settings, dns)),
        0x40u, QVariantMap{{"version-id", QVariant::fromValue(version)}}}, 15000, true);
}

void NetworkManager::apply(const Link &link, const DnsSettings &dns, quint64 version)
{
    requireActive(link);
    const auto reply = call(nm, link.device, deviceInterface, "GetAppliedConnection", {0u});
    const auto applied = decode<Settings>(first(reply), "a{sa{sv}}");
    if (applied.value("connection").value("uuid").toString() != link.uuid
        || reply.value(1).toULongLong() != version)
        fail("Активное подключение изменилось перед применением.");
    call(nm, link.device, deviceInterface, "Reapply",
        {QVariant::fromValue(withDns(applied, dns)), QVariant::fromValue(version), 0u}, 15000, true);
}

QList<int> NetworkManager::query(int ifindex)
{
    constexpr quint64 dns = 1ull << 0;
    constexpr quint64 excludeLocal = (1ull << 11) | (1ull << 12) | (1ull << 13) | (1ull << 14) | (1ull << 24);
    constexpr quint64 fromNetwork = 1ull << 23;
    const auto reply = call(resolve, resolvePath, resolver, "ResolveHostname",
        {ifindex, QString::fromLatin1(probeHost), int(AF_INET), QVariant::fromValue(dns | excludeLocal)}, 6500);
    const auto flags = reply.value(2).toULongLong();
    if (!(flags & dns) || !(flags & fromNetwork))
        fail("systemd-resolved не подтвердил ответ DNS из сети.");
    QList<int> indices;
    for (const auto &answer : array<Answer>(first(reply), "a(iiay)"))
        if (answer.family == AF_INET && answer.bytes.size() == 4)
            indices.append(answer.index);
    return indices;
}

void NetworkManager::finish(const QString &checkpoint)
{
    call(nm, nmPath, nm, "CheckpointDestroy", {QVariant::fromValue(QDBusObjectPath(checkpoint))}, 6000, true);
}

void NetworkManager::rollback(const Link &link, const QString &checkpoint)
{
    const auto result = decode<RollbackResult>(first(call(nm, nmPath, nm, "CheckpointRollback",
        {QVariant::fromValue(QDBusObjectPath(checkpoint))}, 8000, true)), "a{su}");
    if (const auto code = result.value(link.device, 999u); code != 0)
        fail(QString("NetworkManager сообщил об ошибке отката устройства (код %1).").arg(code));
}

QList<Sample> NetworkManager::check(const Profile &profile, const Link &link, const std::atomic_bool &cancel)
{
    requireActive(link);
    return Backend::check(profile, link, cancel);
}
}
