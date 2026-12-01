#include "networkmanager.h"

#include <QCoreApplication>
#include <QFile>
#include <QSslConfiguration>
#include <QTemporaryDir>
#include <iostream>

namespace {
using namespace dns;
const QString uuid = "81f0a141-1642-33fb-b248-b0ff4de862da";
const Link wired{uuid, "Wired connection 1", "enp7s0", "/device/2", "/active/2", "/settings/1", 2};
const Profile magic{"MagicDNS DoT", {parseServer("192.0.2.53#magic.example", true)}, true};
const Profile plain{"Plain", {parseServer("192.0.2.54", false), parseServer("2001:db8::54", false)}, false};
const Profile spare{"Spare", {parseServer("192.0.2.55", false)}, false};
const State router{{}, {}, {"192.168.1.1"}, "no", {}};

void requireTest(bool condition, const char *expression, int line)
{
    if (!condition)
        fail(QString("Line %1: %2").arg(line).arg(expression));
}

#define CHECK(expression) requireTest(bool(expression), #expression, __LINE__)

template<typename Callback>
void rejects(Callback operation)
{
    try {
        operation();
    } catch (const std::exception &) {
        return;
    }
    fail("Expected an error.");
}

void profiles()
{
    const QTemporaryDir directory;
    const auto path = directory.filePath("config/dns-switcher/profiles.json");
    CHECK(loadConfig(path) == Config{});
    const Config config{{spare, magic, plain}, uuid, true};
    saveConfig(path, config);
    CHECK(loadConfig(path) == config);
    saveConfig(path, {{plain, magic}, {}, false});
    CHECK(loadConfig(path).profiles.first() == plain);
    rejects([&] { saveConfig(path, {{plain, plain}, {}, false}); });
    CHECK(loadConfig(path).profiles.size() == 2);
    rejects([] { parseServer("192.0.2.1", true); });
    rejects([] { parseServer("192.0.2.1#not/a/name", true); });
    rejects([] { parseServer("192.0.2.1#127.0.0.1", true); });
    rejects([] { parseServer("192.0.2.1#dns.example", false); });
    rejects([] { parseServer("fe80::1%lo", false); });
    rejects([] { parseServer("224.0.0.1", false); });
    rejects([] { parseServer("::ffff:0.0.0.0", false); });
    CHECK(parseServer("2001:DB8::5#DNS.EXAMPLE", true).text() == "2001:db8::5#dns.example");
    QFile file(path);
    CHECK(file.open(QIODevice::WriteOnly | QIODevice::Truncate));
    CHECK(file.write("{corrupt") == 8);
    file.close();
    rejects([&] { loadConfig(path); });
    CHECK(file.open(QIODevice::ReadOnly));
    CHECK(file.readAll() == "{corrupt");
}

class Fixture : public Backend {
public:
    Link link = wired;
    State state = router, original;
    quint64 savedVersion = 3, appliedVersion = 7;
    QStringList events, badPreflight;
    QList<int> routed = {wired.index};
    bool staleAfterCheckpoint = false, denyCheckpoint = false, denySave = false;
    bool failApply = false, failSystemQuery = false, failScopedQuery = false;
    bool failReadAfterSave = false, failReadAfterRollback = false, failRollback = false, failFinish = false;
    bool healthyAfterApply = false, vpnAnswersScoped = false, scopedVerified = false, systemVerified = false;
    std::atomic_bool *cancelAfterApply = nullptr;

    QList<Link> links() override { return {link}; }
    Snapshot read(const Link &target) override
    {
        events.append("read");
        if (target != link || (failReadAfterSave && events.contains("save") && !events.contains("rollback"))
            || (failReadAfterRollback && events.contains("rollback")))
            fail("fixture read failure");
        return {state, savedVersion, appliedVersion};
    }
    QString checkpoint(const Link &) override
    {
        events.append("checkpoint");
        if (denyCheckpoint)
            fail("fixture authorization denied");
        original = state;
        if (staleAfterCheckpoint)
            ++appliedVersion;
        return "/checkpoint/1";
    }
    void save(const Link &, const DnsSettings &dns, quint64 version) override
    {
        events.append("save");
        CHECK(version == savedVersion);
        CHECK(scopedVerified && systemVerified);
        if (denySave)
            fail("fixture authorization denied during save");
        state.saved = dns;
        ++savedVersion;
    }
    void apply(const Link &, const DnsSettings &dns, quint64 version) override
    {
        events.append("apply");
        CHECK(version == appliedVersion);
        state.applied = dns;
        ++appliedVersion;
        state.servers = dns.automatic() ? router.servers : dns.v4 + dns.v6;
        state.tls = dns.tls == 2 ? "yes" : "no";
        if (healthyAfterApply)
            failSystemQuery = false;
        if (cancelAfterApply)
            cancelAfterApply->store(true);
        if (failApply)
            fail("fixture partially completed reapply");
    }
    QList<int> query(int ifindex) override
    {
        events.append(ifindex ? "scoped" : "system");
        if (ifindex && failScopedQuery)
            fail("fixture link DNS outage");
        if (!ifindex && failSystemQuery)
            fail("fixture system DNS outage");
        if (ifindex)
            scopedVerified = true;
        else
            systemVerified = true;
        return ifindex && !vpnAnswersScoped ? QList<int>{ifindex} : routed;
    }
    void finish(const QString &) override
    {
        events.append("finish");
        if (failFinish)
            fail("fixture checkpoint commit failed");
    }
    void rollback(const Link &, const QString &) override
    {
        events.append("rollback");
        if (failRollback)
            fail("fixture rollback denied");
        state = original;
        link.active += "r";
    }
    QList<Sample> check(const Profile &profile, const Link &target, const std::atomic_bool &) override
    {
        CHECK(target == link);
        events.append("probe " + profile.name);
        QList<Sample> samples;
        for (const auto &server : profile.servers)
            samples.append({server, badPreflight.contains(profile.name) ? QString("fixture probe failure") : QString()});
        return samples;
    }
};

void targeting()
{
    auto other = wired;
    other.uuid = "471b713c-8dfd-461b-a8c7-7973ffcd2149";
    other.iface = "wlan0";
    CHECK(chooseLink({wired}, {}) == wired);
    CHECK(chooseLink({other, wired}, uuid) == wired);
    rejects([&] { chooseLink({other, wired}, {}); });
    rejects([&] { chooseLink({other}, uuid); });
    rejects([&] { chooseLink({wired, wired}, uuid); });

    Config config{{magic, plain}, {}, false};
    auto actual = router;
    CHECK(selection(actual, config).router);
    actual.applied = actual.saved = desired(&magic);
    CHECK(selection(actual, config).profile == -1);
    actual.servers = {magic.servers.first().text()};
    CHECK(selection(actual, config).profile == -1);
    actual.tls = "yes";
    CHECK(selection(actual, config).profile == 0);
    actual.saved = desired(&plain);
    CHECK(selection(actual, config).profile == -1);
}

void transactions()
{
    std::atomic_bool cancel = false;
    {
        Fixture f;
        f.badPreflight = {magic.name};
        const auto result = change(f, wired, &magic, cancel);
        CHECK(!result.ok && !result.uncertain && f.events == QStringList{"probe MagicDNS DoT"});
        CHECK(f.state.servers == router.servers);
    }
    {
        // The direct TLS preflight passes, Incy still answers system DNS, and the changed link breaks.
        Fixture f;
        f.state.masks = {"tun_incy"};
        f.routed = {3};
        f.failScopedQuery = true;
        const auto result = change(f, wired, &magic, cancel);
        CHECK(!result.ok && !result.uncertain && f.events.contains("rollback"));
        CHECK(!f.events.contains("save") && !f.events.contains("system"));
        CHECK(f.state.saved == router.saved && f.state.applied == router.applied && f.state.servers == router.servers);
        f.failScopedQuery = false;
        CHECK(change(f, f.link, nullptr, cancel).ok);
        CHECK(f.state.saved == desired(nullptr) && f.state.applied == desired(nullptr));
    }
    {
        Fixture f;
        f.state.masks = {"tun_incy"};
        f.routed = {3};
        const auto result = change(f, wired, &magic, cancel);
        CHECK(result.ok && result.message.contains("tun_incy"));
        CHECK(f.events.indexOf("scoped") < f.events.indexOf("system"));
        CHECK(f.events.indexOf("system") < f.events.indexOf("save"));
        CHECK(f.state.saved == desired(&magic) && f.state.applied == desired(&magic));
    }
    {
        Fixture f;
        f.vpnAnswersScoped = true;
        f.routed = {3};
        CHECK(!change(f, wired, &magic, cancel).ok && f.events.contains("rollback"));
    }
    {
        Fixture f;
        f.failSystemQuery = true;
        const auto result = change(f, wired, &magic, cancel);
        CHECK(!result.ok && !result.uncertain && f.events.contains("rollback"));
        CHECK(f.events.contains("scoped") && f.events.contains("system") && !f.events.contains("save"));
        CHECK(f.state.servers == router.servers);
    }
    {
        Fixture f;
        f.denyCheckpoint = true;
        const auto result = change(f, wired, &plain, cancel);
        CHECK(!result.ok && !result.uncertain && result.message.contains("authorization denied"));
        CHECK(!f.events.contains("apply") && !f.events.contains("rollback"));
    }
    {
        Fixture f;
        f.denySave = true;
        const auto result = change(f, wired, &plain, cancel);
        CHECK(!result.ok && !result.uncertain && f.events.contains("rollback"));
        CHECK(f.state.applied == router.applied && f.state.saved == router.saved);
    }
    {
        Fixture f;
        f.staleAfterCheckpoint = true;
        CHECK(!change(f, wired, &plain, cancel).ok);
        CHECK(f.events.contains("finish") && !f.events.contains("apply") && !f.events.contains("rollback"));
        auto stale = wired;
        stale.active += "old";
        CHECK(!change(f, stale, nullptr, cancel).ok && !f.events.contains("apply"));
    }
    {
        Fixture f;
        f.failApply = true;
        f.state = {desired(&plain), desired(&plain), desired(&plain).v4 + desired(&plain).v6, "no", {}};
        const auto initial = f.state;
        const auto result = change(f, wired, &magic, cancel);
        CHECK(!result.ok && !result.uncertain && f.events.contains("rollback"));
        CHECK(f.state.saved == initial.saved && f.state.applied == initial.applied && f.state.servers == initial.servers);
        CHECK(!f.events.contains("save"));
    }
    {
        Fixture f;
        f.failReadAfterSave = true;
        CHECK(!change(f, wired, &magic, cancel).ok && f.events.contains("rollback"));
        CHECK(f.state.saved == router.saved);
    }
    {
        Fixture f;
        f.cancelAfterApply = &cancel;
        const auto result = change(f, wired, &magic, cancel);
        CHECK(!result.ok && !result.uncertain && cancel.load() && f.events.contains("rollback"));
        CHECK(!f.events.contains("save") && !f.events.contains("finish"));
        cancel.store(false);
    }
    {
        Fixture f;
        f.failFinish = true;
        const auto result = change(f, wired, &magic, cancel);
        CHECK(!result.ok && !result.uncertain && f.events.contains("rollback"));
        CHECK(f.state.saved == router.saved && f.state.applied == router.applied);
    }
    {
        Fixture f;
        f.failApply = f.failRollback = f.failReadAfterRollback = true;
        const auto result = change(f, wired, &plain, cancel);
        CHECK(!result.ok && result.uncertain && result.message.contains("rollback denied")
              && result.message.contains("read failure"));
    }
}

void automation()
{
    std::atomic_bool cancel = false;
    const Config enabled{{plain, magic, spare}, {}, true};
    const auto original = desired(&plain);
    const State active{original, original, original.v4 + original.v6, "no", {}};
    {
        Fixture f;
        f.state = active;
        f.failSystemQuery = f.healthyAfterApply = true;
        f.badPreflight = {magic.name};
        Failover failover;
        CHECK(!failover.tick(f, enabled, wired, f.state, cancel));
        CHECK(!failover.tick(f, enabled, wired, f.state, cancel));
        const auto result = failover.tick(f, enabled, wired, f.state, cancel);
        CHECK(result && result->ok && f.state.saved == desired(&spare));
        CHECK(f.events.indexOf("probe MagicDNS DoT") < f.events.indexOf("probe Spare"));
    }
    {
        Fixture f;
        f.state = active;
        f.failSystemQuery = f.healthyAfterApply = true;
        f.badPreflight = {magic.name, spare.name};
        Failover failover;
        for (int i = 0; i < 2; ++i)
            CHECK(!failover.tick(f, enabled, wired, f.state, cancel));
        const auto result = failover.tick(f, enabled, wired, f.state, cancel);
        CHECK(result && result->ok && f.state.saved.automatic());
    }
    {
        Fixture f;
        f.state = active;
        f.failSystemQuery = true;
        f.badPreflight = {magic.name, spare.name};
        Failover failover;
        Config disabled = enabled;
        disabled.failover = false;
        CHECK(!failover.tick(f, disabled, wired, f.state, cancel) && f.events.isEmpty());
        f.state.masks = {"tun_incy"};
        CHECK(!failover.tick(f, enabled, wired, f.state, cancel) && f.events.isEmpty());
        f.state.masks.clear();
        for (int i = 0; i < 2; ++i)
            CHECK(!failover.tick(f, enabled, wired, f.state, cancel));
        const auto result = failover.tick(f, enabled, wired, f.state, cancel);
        CHECK(result && !result->ok && f.state.saved == original && f.events.count("checkpoint") == 1);
        for (int i = 0; i < 4; ++i)
            CHECK(!failover.tick(f, enabled, f.link, f.state, cancel));
        CHECK(f.events.count("checkpoint") == 1);
    }
}

void wire()
{
    NetworkManager backend(QDBusConnection::sessionBus(), [](const QString &iface) {
        return iface == "enp7s0" ? 2 : 0;
    });
    const auto links = backend.links();
    CHECK(links.size() == 1 && links.first() == wired);
    const auto initial = backend.read(wired);
    CHECK(initial.state.saved == router.saved && initial.state.applied == router.applied);
    CHECK(initial.state.servers == router.servers && initial.state.tls == "no");
    CHECK(initial.state.masks.size() == 1);
    const auto checkpoint = backend.checkpoint(wired);
    const auto tls = desired(&magic);
    backend.apply(wired, tls, initial.appliedVersion);
    const auto applied = backend.read(wired);
    CHECK(applied.state.saved == router.saved && applied.state.applied == tls);
    CHECK(applied.state.servers == tls.v4 && applied.state.tls == "yes");
    CHECK(backend.query(2) == QList<int>{2});
    CHECK(backend.query(0) == QList<int>{3});
    backend.save(wired, tls, initial.savedVersion);
    CHECK(backend.read(wired).state.saved == tls);
    backend.rollback(wired, checkpoint);
    const auto restored = backend.read(wired).state;
    CHECK(restored.saved == router.saved && restored.applied == router.applied);
    CHECK(restored.masks == initial.state.masks);
    backend.finish(backend.checkpoint(wired));
}
}

int main(int argc, char **argv)
{
    QCoreApplication app(argc, argv);
    const auto args = app.arguments();
    try {
        if (args.value(1) == "--wire") {
            wire();
            std::cout << "PASS private D-Bus NetworkManager/resolved wire contract\n";
        } else if (args.value(1) == "--probe") {
            if (args.size() == 6) {
                auto config = QSslConfiguration::defaultConfiguration();
                config.addCaCertificates(QSslCertificate::fromPath(args[5]));
                QSslConfiguration::setDefaultConfiguration(config);
            }
            const auto server = dns::parseServer(args[2], args[2].contains('#'));
            const auto error = dns::probe(server, "lo", args[3].toUShort(), args[4].toInt());
            if (!error.isEmpty()) {
                std::cout << error.toStdString() << '\n';
                return 1;
            }
        } else {
            profiles();
            std::cout << "PASS profiles, atomic storage, ordering and invalid input\n";
            targeting();
            std::cout << "PASS target selection and genuine saved/applied/resolved state\n";
            transactions();
            std::cout << "PASS MagicDNS outage, VPN masking, denial, stale target, reread, rollback and cancellation\n";
            automation();
            std::cout << "PASS failover opt-in, consecutive threshold, ordering, router fallback and retry latch\n";
        }
    } catch (const std::exception &error) {
        std::cerr << "FAIL " << error.what() << '\n';
        return 2;
    }
}
