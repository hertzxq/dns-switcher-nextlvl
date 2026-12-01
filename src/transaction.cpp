#include "transaction.h"

#include <QDeadlineTimer>
#include <QNetworkInterface>
#include <QThread>
#include <algorithm>

namespace dns {
namespace {
QString errorText(const std::exception &error)
{
    return QString::fromUtf8(error.what());
}

void guard(const std::atomic_bool &cancel)
{
    if (cancel.load())
        fail("Операция отменена.");
}

bool sameServers(QStringList first, QStringList second)
{
    first.sort();
    second.sort();
    return first == second;
}

bool matchesApplied(const State &state, const DnsSettings &expected)
{
    return state.applied == expected && (expected.automatic()
        ? !state.servers.isEmpty() && state.tls == "no"
        : state.tls == (expected.tls == 2 ? "yes" : "no")
          && sameServers(state.servers, expected.v4 + expected.v6));
}

bool sameLink(const Link &a, const Link &b)
{
    return a.uuid == b.uuid && a.iface == b.iface && a.device == b.device
        && a.settings == b.settings && a.index == b.index;
}

State waitForState(Backend &backend, const Link &link, const DnsSettings &expected,
                   const std::atomic_bool &cancel)
{
    const QDeadlineTimer deadline(4500);
    do {
        guard(cancel);
        const auto state = backend.read(link).state;
        if (matchesApplied(state, expected))
            return state;
        QThread::msleep(150);
    } while (!deadline.hasExpired());
    fail("NetworkManager и systemd-resolved не подтвердили новые настройки DNS.");
}

QString verify(Backend &backend, const Link &link, const State &state)
{
    if (!backend.query(link.index).contains(link.index))
        fail("Проверка DNS на " + link.iface + " вернула ответ с другого интерфейса.");
    const auto routed = backend.query(0);
    if (routed.isEmpty())
        fail("Системный DNS не вернул адрес.");
    QStringList others = state.masks;
    for (const int index : routed) {
        if (index == link.index)
            continue;
        const auto name = QNetworkInterface::interfaceNameFromIndex(index);
        others.append(name.isEmpty() ? QString("системный маршрут (%1)").arg(index) : name);
    }
    others.removeDuplicates();
    return others.isEmpty() ? QString() : "Системный DNS также маршрутизируется через: " + others.join(", ");
}

void confirmRollback(Backend &backend, const Link &link, const State &original)
{
    const QDeadlineTimer deadline(8000);
    QString details;
    do {
        try {
            const auto links = backend.links();
            for (const auto &active : links) {
                if (!sameLink(active, link))
                    continue;
                const auto restored = backend.read(active).state;
                if (restored.saved == original.saved && restored.applied == original.applied
                    && restored.tls == original.tls && sameServers(restored.servers, original.servers))
                    return;
            }
            details = "Состояние DNS после отката отличается от исходного.";
        } catch (const std::exception &error) {
            details = errorText(error);
        }
        QThread::msleep(180);
    } while (!deadline.hasExpired());
    fail(details);
}
}

bool DnsSettings::automatic() const
{
    return v4.isEmpty() && v6.isEmpty() && !ignoreV4 && !ignoreV6 && tls <= 0;
}

QList<Sample> Backend::check(const Profile &profile, const Link &link, const std::atomic_bool &cancel)
{
    return sample(profile, link.iface, cancel);
}

Link chooseLink(const QList<Link> &links, const QString &uuid)
{
    if (uuid.isEmpty()) {
        if (links.size() == 1)
            return links.first();
        if (links.size() > 1)
            fail("Выберите физическое подключение в настройках.");
        fail("Активное физическое подключение NetworkManager не найдено.");
    }
    QList<Link> matches;
    for (const auto &link : links)
        if (link.uuid == uuid)
            matches.append(link);
    if (matches.size() != 1)
        fail("Выбранное физическое подключение недоступно или используется на нескольких интерфейсах.");
    return matches.first();
}

DnsSettings desired(const Profile *profile)
{
    DnsSettings result;
    result.tls = profile && profile->tls ? 2 : 0;
    result.ignoreV4 = result.ignoreV6 = profile != nullptr;
    if (profile)
        for (const auto &server : profile->servers)
            (server.ip.protocol() == QAbstractSocket::IPv4Protocol ? result.v4 : result.v6).append(server.text());
    return result;
}

Selection selection(const State &state, const Config &config)
{
    if (state.saved.automatic() && state.applied.automatic()
        && state.tls == "no" && !state.servers.isEmpty())
        return {-1, true};
    for (int i = 0; i < config.profiles.size(); ++i)
        if (const auto expected = desired(&config.profiles[i]); state.saved == expected && matchesApplied(state, expected))
            return {i, false};
    return {};
}

Result change(Backend &backend, const Link &link, const Profile *profile, const std::atomic_bool &cancel)
{
    QString checkpoint;
    State original;
    bool mutationAttempted = false;
    try {
        guard(cancel);
        if (profile) {
            validate({{*profile}, {}, false});
            QStringList errors;
            const auto samples = backend.check(*profile, link, cancel);
            guard(cancel);
            for (const auto &sample : samples)
                if (!sample.error.isEmpty())
                    errors.append(sample.server.text() + " — " + sample.error);
            if (!errors.isEmpty() || samples.size() != profile->servers.size())
                fail("Предварительная проверка DNS не пройдена.\n" + errors.join('\n'));
        }
        const auto before = backend.read(link);
        original = before.state;
        guard(cancel);
        checkpoint = backend.checkpoint(link);
        const auto current = backend.read(link);
        guard(cancel);
        if (before.savedVersion != current.savedVersion || before.appliedVersion != current.appliedVersion)
            fail("Параметры подключения изменились во время проверки.");
        const auto expected = desired(profile);
        mutationAttempted = true;
        backend.apply(link, expected, before.appliedVersion);
        const auto applied = waitForState(backend, link, expected, cancel);
        guard(cancel);
        const auto routing = verify(backend, link, applied);
        guard(cancel);
        // Persist only after the new live configuration has answered both DNS checks.
        backend.save(link, expected, before.savedVersion);
        const auto final = backend.read(link).state;
        guard(cancel);
        if (final.saved != expected || !matchesApplied(final, expected) || final.masks != applied.masks)
            fail("DNS или его маршрутизация изменились во время проверки.");
        backend.finish(checkpoint);
        return {true, false, (profile ? "DNS проверен: " + profile->name : "DNS роутера проверен.")
            + (routing.isEmpty() ? QString() : "\n" + routing + '.')};
    } catch (const std::exception &error) {
        const auto cause = errorText(error);
        if (checkpoint.isEmpty())
            return {false, false, cause};
        if (!mutationAttempted) {
            try {
                backend.finish(checkpoint);
                return {false, false, cause};
            } catch (const std::exception &cleanupError) {
                return {false, true, cause + "\nНе удалось закрыть контрольную точку NetworkManager: "
                    + errorText(cleanupError)};
            }
        }
        QString rollbackError;
        try {
            backend.rollback(link, checkpoint);
        } catch (const std::exception &failure) {
            rollbackError = errorText(failure);
        }
        try {
            confirmRollback(backend, link, original);
            return {false, false, cause + "\nИсходные параметры DNS подтверждены."};
        } catch (const std::exception &failure) {
            return {false, true, cause + "\nОткат не подтверждён: "
                + (rollbackError.isEmpty() ? QString() : rollbackError + '\n') + errorText(failure)};
        }
    }
}

void Failover::reset()
{
    observed_.clear();
    failures_ = 0;
    tried_ = false;
}

std::optional<Result> Failover::tick(Backend &backend, const Config &config, const Link &link,
                                     const State &state, const std::atomic_bool &cancel)
{
    const auto selected = selection(state, config);
    if (!config.failover || selected.profile < 0 || !state.masks.isEmpty()) {
        reset();
        return {};
    }
    const auto &active = config.profiles[selected.profile];
    const auto key = link.uuid + ' ' + link.iface + ' ' + active.name;
    if (observed_ != key) {
        reset();
        observed_ = key;
    }
    try {
        const auto routed = backend.query(0);
        if (!routed.isEmpty()) {
            // A successful lookup on another link does not measure this profile.
            if (routed.contains(link.index)) {
                failures_ = 0;
                tried_ = false;
            } else {
                failures_ = 0;
            }
            return {};
        }
    } catch (const std::exception &) {
        // A failed system lookup counts toward the consecutive-failure threshold.
    }
    if (cancel.load() || tried_ || ++failures_ < 3)
        return {};
    tried_ = true;
    QStringList errors;
    auto target = link;
    for (int i = selected.profile + 1; i < config.profiles.size() && !cancel.load(); ++i) {
        const auto result = change(backend, target, &config.profiles[i], cancel);
        if (result.ok || result.uncertain)
            return result;
        errors.append(config.profiles[i].name + ": " + result.message);
        const auto current = chooseLink(backend.links(), link.uuid);
        if (!sameLink(current, link))
            fail("Физический интерфейс изменился во время автоматического переключения.");
        target = current;
    }
    if (cancel.load())
        return {};
    auto result = change(backend, target, nullptr, cancel);
    if (!errors.isEmpty())
        result.message += "\n" + errors.join('\n');
    return result;
}
}
