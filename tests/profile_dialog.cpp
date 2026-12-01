#include "profiledialog.h"

#include <QApplication>
#include <QCheckBox>
#include <QComboBox>
#include <QDialogButtonBox>
#include <QDir>
#include <QFile>
#include <QLabel>
#include <QLineEdit>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QTemporaryDir>
#include <iostream>

namespace {
using namespace dns;

void require(bool condition, const char *description)
{
    if (!condition)
        fail(QString::fromUtf8(description));
}

template<typename T>
T *field(ProfileDialog &dialog, const char *name)
{
    auto *widget = dialog.findChild<T *>(QString::fromLatin1(name));
    require(widget, name);
    return widget;
}

void capture(ProfileDialog &dialog, const QString &name)
{
    QApplication::processEvents();
    const auto path = qEnvironmentVariable("DNS_SWITCHER_SCREENSHOTS");
    if (!path.isEmpty())
        require(dialog.grab().save(QDir(path).filePath(name)), "Cannot save dialog screenshot");
}

void submit(ProfileDialog &dialog)
{
    auto *buttons = dialog.findChild<QDialogButtonBox *>();
    require(buttons && buttons->button(QDialogButtonBox::Save)->text() == "Сохранить"
            && buttons->button(QDialogButtonBox::Cancel)->text() == "Отмена", "Russian action labels");
    buttons->button(QDialogButtonBox::Save)->click();
}

void magicDns(const QString &path)
{
    int saved = 0;
    ProfileDialog dialog(nullptr, {}, [&](const Profile &profile) {
        saveConfig(path, {{profile}, {}, false});
        ++saved;
    });
    dialog.show();
    auto *tls = field<QLineEdit>(dialog, "tlsName");
    auto *extra = field<QPlainTextEdit>(dialog, "extraDns");
    require(!tls->isVisible() && !extra->isVisible(), "Plain DNS starts with a short form");
    capture(dialog, "add-dns.png");
    field<QPushButton>(dialog, "magicDnsPreset")->click();
    require(tls->isVisible() && !extra->isVisible() && saved == 0 && !QFile::exists(path),
            "The preset only populates the form");
    require(field<QLineEdit>(dialog, "primaryDns")->text() == "217.144.190.216"
            && field<QLineEdit>(dialog, "backupDns")->text() == "109.120.187.249"
            && tls->text() == "dns.magicdns.ru", "The preset matches the MagicDNS site");
    capture(dialog, "add-dns-magicdns.png");
    tls->setText("https://dns.magicdns.ru/dns-query");
    submit(dialog);
    auto *error = field<QLabel>(dialog, "inputError");
    require(dialog.isVisible() && saved == 0 && error->isVisible()
            && error->text().contains("DNS-over-HTTPS (DoH)"), "DoH URL rejected inline");
    capture(dialog, "add-dns-doh-error.png");
    tls->setText("dns.magicdns.ru");
    submit(dialog);
    const Profile expected{"MagicDNS", {parseServer("217.144.190.216#dns.magicdns.ru", true),
        parseServer("109.120.187.249#dns.magicdns.ru", true)}, true};
    require(dialog.result() == QDialog::Accepted && saved == 1
            && loadConfig(path).profiles == QList{expected}, "MagicDNS saved with a shared TLS name");
}

void oldProfile(const QString &path)
{
    QFile file(path);
    require(file.open(QIODevice::WriteOnly), "Cannot create old-profile fixture");
    file.write(R"({"version":1,"targetUuid":"81f0a141-1642-33fb-b248-b0ff4de862da","failover":true,"profiles":[{"name":"Mixed",
        "tls":true,"servers":["192.0.2.1#first.example","192.0.2.2#second.example",
        "2001:db8::3#first.example","2001:db8::4#fourth.example"]}]})");
    file.close();
    const auto before = loadConfig(path);
    ProfileDialog dialog(nullptr, before.profiles.first(), [&](const Profile &profile) {
        auto updated = before;
        updated.profiles[0] = profile;
        saveConfig(path, updated);
    });
    dialog.show();
    require(field<QPlainTextEdit>(dialog, "tlsOverrides")->isVisible(), "Old TLS overrides are discoverable");
    require(field<QPlainTextEdit>(dialog, "extraDns")->isVisible(), "Old extra addresses are discoverable");
    capture(dialog, "edit-dns-advanced.png");
    field<QCheckBox>(dialog, "extraOptions")->click();
    require(!field<QPlainTextEdit>(dialog, "tlsOverrides")->isVisible(), "Advanced controls can collapse");
    submit(dialog);
    require(dialog.result() == QDialog::Accepted && loadConfig(path) == before,
            "Editing preserves different per-address TLS names, order and failover");
}

void plainDns()
{
    Profile saved;
    ProfileDialog dialog(nullptr, {}, [&](const Profile &profile) { saved = profile; });
    dialog.show();
    field<QLineEdit>(dialog, "profileName")->setText("Plain");
    auto *primary = field<QLineEdit>(dialog, "primaryDns");
    primary->setText("https://dns.magicdns.ru/dns-query");
    submit(dialog);
    require(field<QLabel>(dialog, "inputError")->text().contains("DNS-over-HTTPS (DoH)"),
            "Plain DNS also rejects DoH URLs explicitly");
    primary->setText("192.0.2.53#dns.example");
    submit(dialog);
    require(field<QLabel>(dialog, "inputError")->text().contains("в отдельном поле"),
            "The old shorthand points users to the separate field");
    primary->setText("2001:db8::53");
    field<QCheckBox>(dialog, "extraOptions")->click();
    field<QPlainTextEdit>(dialog, "extraDns")->setPlainText("192.0.2.53");
    submit(dialog);
    require(dialog.result() == QDialog::Accepted && !saved.tls && saved.servers.size() == 2,
            "Plain DNS saves with an empty backup and optional additional IP");
}
}

int main(int argc, char **argv)
{
    QApplication app(argc, argv);
    try {
        const QTemporaryDir directory;
        require(directory.isValid(), "Cannot create isolated test directory");
        magicDns(directory.filePath("magicdns.json"));
        oldProfile(directory.filePath("legacy.json"));
        plainDns();
        std::cout << "PASS profile dialog, MagicDNS site values, DoH help and legacy TLS round trip\n";
    } catch (const std::exception &error) {
        std::cerr << "FAIL " << error.what() << '\n';
        return 1;
    }
}
