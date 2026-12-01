#include "probe.h"

#include <QDeadlineTimer>
#include <QHash>
#include <QRandomGenerator>
#include <QSet>
#include <QSslSocket>
#include <QTcpSocket>
#include <QUdpSocket>
#include <QtEndian>
#include <sys/socket.h>

namespace dns {
namespace {
quint16 read16(const QByteArray &bytes, qsizetype i)
{
    return qFromBigEndian<quint16>(bytes.constData() + i);
}

QByteArray makeQuery()
{
    QByteArray query(12, '\0');
    qToBigEndian<quint16>(QRandomGenerator::global()->generate(), query.data());
    query[2] = 1; // Recursion desired.
    query[5] = 1;
    for (const auto &label : QByteArray(probeHost).split('.')) {
        query.append(char(label.size()));
        query.append(label);
    }
    query.append(QByteArray("\0\0\1\0\1", 5)); // Root, A, IN.
    return query;
}

QByteArray readName(const QByteArray &bytes, qsizetype &offset)
{
    QByteArray name;
    qsizetype cursor = offset;
    bool jumped = false;
    while (cursor < bytes.size()) {
        const auto length = quint8(bytes[cursor++]);
        if (length == 0) {
            if (!jumped)
                offset = cursor;
            return name.toLower();
        }
        if ((length & 0xc0) == 0xc0 && cursor < bytes.size()) {
            const auto destination = ((length & 0x3f) << 8) | quint8(bytes[cursor]);
            if (destination < 12 || destination >= offset || (jumped && destination >= cursor - 1))
                break;
            if (!jumped)
                offset = cursor + 1;
            jumped = true;
            cursor = destination;
            continue;
        }
        if (length > 63 || length > bytes.size() - cursor || name.size() + length >= 253)
            break;
        name += bytes.mid(cursor, length) + '.';
        cursor += length;
    }
    fail("Некорректное имя в ответе DNS.");
}

bool checkReply(const QByteArray &bytes, const QByteArray &query, bool allowTruncation)
{
    if (bytes.size() < 12 || read16(bytes, 0) != read16(query, 0) || read16(bytes, 4) != 1)
        fail("Некорректный ответ DNS.");
    const auto flags = read16(bytes, 2);
    if ((flags & 0xf800) != 0x8000 || !(flags & 0x80) || (flags & 0xf) != 0)
        fail(QString("Сервер отклонил запрос DNS (код %1) или не поддерживает рекурсию.").arg(flags & 0xf));
    qsizetype offset = 12;
    const auto host = readName(bytes, offset);
    if (host != QByteArray(probeHost) + '.' || bytes.size() - offset < 4
        || read16(bytes, offset) != 1 || read16(bytes, offset + 2) != 1)
        fail("Ответ DNS относится к другому запросу.");
    if ((flags & 0x200) && allowTruncation)
        return false;
    if (flags & 0x200)
        fail("Неполный ответ DNS.");
    offset += 4;
    QSet<QByteArray> addresses;
    QHash<QByteArray, QByteArray> aliases;
    for (int i = 0; i < read16(bytes, 6); ++i) {
        const auto owner = readName(bytes, offset);
        if (bytes.size() - offset < 10)
            fail("Неполная запись DNS.");
        const auto type = read16(bytes, offset);
        const auto recordClass = read16(bytes, offset + 2);
        const auto length = read16(bytes, offset + 8);
        offset += 10;
        if (length > bytes.size() - offset)
            fail("Неполные данные DNS.");
        if (recordClass == 1 && type == 1 && length == 4)
            addresses.insert(owner);
        if (recordClass == 1 && type == 5) {
            auto next = offset;
            const auto canonical = readName(bytes, next);
            if (next != offset + length)
                fail("Некорректная запись CNAME.");
            aliases.insert(owner, canonical);
        }
        offset += length;
    }
    auto name = host;
    for (int i = 0; i <= aliases.size(); ++i) {
        if (addresses.contains(name))
            return true;
        if (!aliases.contains(name))
            break;
        name = aliases.value(name);
    }
    fail("В ответе DNS нет IPv4-адреса для проверочного имени.");
}

int remaining(const QDeadlineTimer &deadline)
{
    if (deadline.hasExpired())
        fail("Истекло время ожидания DNS.");
    return int(deadline.remainingTime());
}

void bindDevice(QAbstractSocket &socket, const QHostAddress &address, const QString &device)
{
    if (device.isEmpty())
        return;
    const QHostAddress any = address.protocol() == QAbstractSocket::IPv4Protocol
        ? QHostAddress::AnyIPv4 : QHostAddress::AnyIPv6;
    const auto name = device.toUtf8();
    if (!socket.bind(any) || setsockopt(int(socket.socketDescriptor()), SOL_SOCKET, SO_BINDTODEVICE,
        name.constData(), socklen_t(name.size() + 1)) != 0)
        fail("Не удалось привязать проверку к интерфейсу " + device + '.');
}

QByteArray readExact(QTcpSocket &socket, qsizetype size, const QDeadlineTimer &deadline)
{
    QByteArray bytes;
    while (bytes.size() < size) {
        if (!socket.bytesAvailable() && !socket.waitForReadyRead(remaining(deadline)))
            fail("DNS: " + socket.errorString());
        bytes += socket.read(size - bytes.size());
    }
    return bytes;
}

void queryStream(const Server &server, const QString &device, quint16 port,
                 const QByteArray &query, const QDeadlineTimer &deadline)
{
    QSslSocket encrypted;
    QTcpSocket plain;
    QTcpSocket &socket = server.tlsName.isEmpty() ? plain : encrypted;
    bindDevice(socket, server.ip, device);
    if (server.tlsName.isEmpty()) {
        socket.connectToHost(server.ip, port);
        if (!socket.waitForConnected(remaining(deadline)))
            fail("DNS/TCP: " + socket.errorString());
    } else {
        encrypted.setPeerVerifyMode(QSslSocket::VerifyPeer);
        encrypted.connectToHostEncrypted(server.ip.toString(), port, server.tlsName);
        if (!encrypted.waitForEncrypted(remaining(deadline)))
            fail("DNS-over-TLS: " + encrypted.errorString());
    }
    QByteArray frame(2, '\0');
    qToBigEndian<quint16>(query.size(), frame.data());
    frame += query;
    if (socket.write(frame) != frame.size())
        fail("DNS: " + socket.errorString());
    checkReply(readExact(socket, read16(readExact(socket, 2, deadline), 0), deadline), query, false);
}
}

QString probe(const Server &server, const QString &device, quint16 port, int timeoutMs)
{
    try {
        const QDeadlineTimer deadline(timeoutMs);
        const auto query = makeQuery();
        if (!server.tlsName.isEmpty()) {
            queryStream(server, device, port ? port : 853, query, deadline);
            return {};
        }
        port = port ? port : 53;
        QUdpSocket socket;
        bindDevice(socket, server.ip, device);
        socket.connectToHost(server.ip, port);
        if (socket.write(query) != query.size())
            fail("DNS/UDP: " + socket.errorString());
        if (!socket.hasPendingDatagrams() && !socket.waitForReadyRead(remaining(deadline)))
            fail("DNS/UDP: " + socket.errorString());
        QByteArray reply(socket.pendingDatagramSize(), Qt::Uninitialized);
        if (socket.readDatagram(reply.data(), reply.size()) != reply.size())
            fail("DNS/UDP: " + socket.errorString());
        if (!checkReply(reply, query, true))
            queryStream(server, device, port, query, deadline);
        return {};
    } catch (const std::exception &error) {
        return QString::fromUtf8(error.what());
    }
}

QList<Sample> sample(const Profile &profile, const QString &device, const std::atomic_bool &cancel)
{
    QList<Sample> results;
    for (const auto &server : profile.servers) {
        if (cancel.load())
            break;
        results.append({server, probe(server, device)});
    }
    return results;
}
}
