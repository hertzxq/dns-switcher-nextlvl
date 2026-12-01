#include "profiles.h"

#include <QDir>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QRegularExpression>
#include <QSaveFile>
#include <QSet>
#include <QUuid>
#include <stdexcept>

namespace dns {
void fail(const QString &message)
{
    throw std::runtime_error(message.toStdString());
}

QString Server::text() const
{
    return ip.toString() + (tlsName.isEmpty() ? QString() : '#' + tlsName);
}

Server parseServer(const QString &text, bool tls)
{
    const auto parts = text.trimmed().split('#');
    const QHostAddress ip(parts.first());
    bool convertibleToV4 = false;
    ip.toIPv4Address(&convertibleToV4);
    if (ip.isNull() || ip.isMulticast() || ip == QHostAddress::AnyIPv4
        || ip == QHostAddress::AnyIPv6 || ip == QHostAddress::Broadcast
        || ip.isLinkLocal() || !ip.scopeId().isEmpty()
        || (ip.protocol() == QAbstractSocket::IPv6Protocol && convertibleToV4))
        fail("Некорректный адрес DNS: " + text);
    if (!tls && parts.size() == 1)
        return {ip, {}};
    static const QRegularExpression hostname(
        R"(^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$)",
        QRegularExpression::CaseInsensitiveOption);
    if (!tls || parts.size() != 2 || !hostname.match(parts.last()).hasMatch()
        || !QHostAddress(parts.last()).isNull())
        fail("Для DNS-over-TLS укажите IP#имя-сертификата, для обычного DNS — только IP: " + text);
    return {ip, parts.last().toLower()};
}

void validate(const Config &config)
{
    if (!config.targetUuid.isEmpty() && QUuid(config.targetUuid).toString(QUuid::WithoutBraces)
        != config.targetUuid)
        fail("Некорректный UUID подключения.");
    if (config.profiles.size() > maxProfiles)
        fail(QString("Максимум профилей: %1.").arg(maxProfiles));
    QSet<QString> names;
    for (const auto &profile : config.profiles) {
        if (profile.name.isEmpty() || profile.name.size() > 60 || profile.name != profile.name.trimmed()
            || profile.name.contains(QRegularExpression(R"([\p{C}\p{Zl}\p{Zp}])")))
            fail("Введите имя профиля длиной от 1 до 60 символов.");
        const auto key = profile.name.normalized(QString::NormalizationForm_C).toCaseFolded();
        if (names.contains(key))
            fail("Имя профиля уже используется: " + profile.name);
        names.insert(key);
        if (profile.servers.isEmpty() || profile.servers.size() > maxServers)
            fail(QString("Укажите от 1 до %1 серверов.").arg(maxServers));
        QSet<QHostAddress> addresses;
        for (const auto &server : profile.servers) {
            if (parseServer(server.text(), profile.tls) != server || addresses.contains(server.ip))
                fail("Повторяющийся или некорректный адрес DNS: " + server.text());
            addresses.insert(server.ip);
        }
    }
}

Config loadConfig(const QString &path)
{
    QFile file(path);
    if (!file.exists())
        return {};
    if (!file.open(QIODevice::ReadOnly) || file.size() > 128 * 1024)
        fail("Не удалось прочитать настройки: " + path);
    const auto document = QJsonDocument::fromJson(file.readAll());
    const auto root = document.object();
    if (root.value("version").toDouble() != 1 || !root.value("targetUuid").isString()
        || !root.value("failover").isBool() || !root.value("profiles").isArray())
        fail("Формат настроек не распознан: " + path);
    Config result{{}, root.value("targetUuid").toString(), root.value("failover").toBool()};
    for (const auto &entry : root.value("profiles").toArray()) {
        const auto object = entry.toObject();
        if (!object.value("name").isString() || !object.value("tls").isBool()
            || !object.value("servers").isArray())
            fail("Формат профиля не распознан: " + path);
        Profile profile{object.value("name").toString(), {}, object.value("tls").toBool()};
        for (const auto &server : object.value("servers").toArray())
            profile.servers.append(parseServer(server.toString(), profile.tls));
        result.profiles.append(profile);
    }
    validate(result);
    return result;
}

void saveConfig(const QString &path, const Config &config)
{
    validate(config);
    QJsonArray profiles;
    for (const auto &profile : config.profiles) {
        QJsonArray servers;
        for (const auto &server : profile.servers)
            servers.append(server.text());
        profiles.append(QJsonObject{{"name", profile.name}, {"tls", profile.tls}, {"servers", servers}});
    }
    const QJsonDocument document(QJsonObject{{"version", 1}, {"targetUuid", config.targetUuid},
        {"failover", config.failover}, {"profiles", profiles}});
    const QByteArray bytes = document.toJson();
    QSaveFile file(path);
    if (!QDir().mkpath(QFileInfo(path).absolutePath()) || !file.open(QIODevice::WriteOnly)
        || file.write(bytes) != bytes.size() || !file.commit())
        fail("Не удалось сохранить настройки: " + file.errorString());
}
}
