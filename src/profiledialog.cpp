#include "profiledialog.h"

#include <QCheckBox>
#include <QComboBox>
#include <QDialogButtonBox>
#include <QFormLayout>
#include <QHash>
#include <QLabel>
#include <QLineEdit>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QVBoxLayout>

namespace dns {
namespace {
void checkInput(const QString &value)
{
    if (value.trimmed().startsWith("https://", Qt::CaseInsensitive))
        fail("Это URL DNS-over-HTTPS (DoH). Здесь доступны обычный DNS и DNS-over-TLS (DoT). Для DoT введите IP DNS и имя TLS без https://.");
}

QStringList lines(const QString &text)
{
    QStringList result;
    for (const auto &line : text.split('\n')) {
        const auto value = line.trimmed();
        if (!value.isEmpty())
            result.append(value);
    }
    return result;
}

Profile fromForm(QString name, bool tls, QStringList addresses, const QString &sharedName,
                 const QStringList &exceptions)
{
    for (const auto &address : addresses)
        checkInput(address);
    if (tls) {
        checkInput(sharedName);
        for (const auto &exception : exceptions)
            checkInput(exception);
    }
    if (addresses.first().isEmpty())
        fail("Введите IP-адрес в поле «Основной DNS».");
    QHash<QHostAddress, QString> names;
    if (tls) {
        for (const auto &exception : exceptions) {
            const auto server = parseServer(exception, true);
            if (names.contains(server.ip))
                fail("Укажите одно отдельное имя TLS для каждого IP.");
            names.insert(server.ip, server.tlsName);
        }
    }
    Profile profile{std::move(name), {}, tls};
    for (const auto &address : addresses) {
        if (address.isEmpty())
            continue;
        if (address.contains('#'))
            fail("В полях DNS укажите только IP. Для DoT введите имя TLS в отдельном поле.");
        const auto server = parseServer(address, false);
        if (!tls) {
            profile.servers.append(server);
            continue;
        }
        if (names.contains(server.ip)) {
            profile.servers.append({server.ip, names.take(server.ip)});
            continue;
        }
        if (sharedName.isEmpty())
            fail("Введите имя сервера TLS (DoT), например dns.magicdns.ru.");
        try {
            profile.servers.append(parseServer(server.text() + '#' + sharedName, true));
        } catch (const std::exception &) {
            fail("Введите имя сервера TLS (DoT) без IP, протокола и пути, например dns.magicdns.ru.");
        }
    }
    if (!names.isEmpty())
        fail("Для каждого отдельного имени TLS добавьте соответствующий IP в список DNS.");
    validate({{profile}, {}, false});
    return profile;
}
}

ProfileDialog::ProfileDialog(QWidget *parent, const Profile &original,
                             std::function<void(const Profile &)> save) : QDialog(parent)
{
    const bool adding = original.name.isEmpty();
    setWindowTitle(adding ? "Добавить DNS" : "Изменить профиль DNS");
    setMinimumWidth(490);
    auto *layout = new QVBoxLayout(this);
    layout->setSizeConstraint(QLayout::SetFixedSize);
    auto *form = new QFormLayout;
    form->setFieldGrowthPolicy(QFormLayout::AllNonFixedFieldsGrow);
    layout->addLayout(form);
    auto *name = new QLineEdit(original.name, this);
    name->setObjectName("profileName");
    name->setMaxLength(60);
    form->addRow("Название", name);
    auto *protocol = new QComboBox(this);
    protocol->setObjectName("protocol");
    protocol->addItems({"Обычный DNS", "DNS-over-TLS (DoT)"});
    protocol->setCurrentIndex(original.tls ? 1 : 0);
    form->addRow("Протокол", protocol);
    auto *primary = new QLineEdit(this);
    primary->setObjectName("primaryDns");
    primary->setPlaceholderText("Например, 1.1.1.1");
    form->addRow("Основной DNS", primary);
    auto *backup = new QLineEdit(this);
    backup->setObjectName("backupDns");
    form->addRow("Резервный DNS (необязательно)", backup);
    auto *hostname = new QLineEdit(this);
    hostname->setObjectName("tlsName");
    hostname->setPlaceholderText("Например, dns.magicdns.ru");
    form->addRow("Имя сервера TLS (DoT)", hostname);
    auto *hint = new QLabel(this);
    hint->setWordWrap(true);
    layout->addWidget(hint);

    auto *advanced = new QCheckBox("Дополнительные адреса и настройки", this);
    advanced->setObjectName("extraOptions");
    layout->addWidget(advanced);
    auto *options = new QWidget(this);
    auto *extraForm = new QFormLayout(options);
    extraForm->setContentsMargins(0, 0, 0, 0);
    auto *extra = new QPlainTextEdit(options);
    extra->setObjectName("extraDns");
    extra->setPlaceholderText("Один IPv4 или IPv6 адрес на строку");
    extra->setFixedHeight(68);
    extraForm->addRow("Дополнительные DNS", extra);
    auto *exceptions = new QPlainTextEdit(options);
    exceptions->setObjectName("tlsOverrides");
    exceptions->setPlaceholderText("IP#имя-сервера, по одному на строку");
    exceptions->setFixedHeight(68);
    extraForm->addRow("Отдельные имена TLS", exceptions);
    layout->addWidget(options);

    const auto servers = original.servers;
    if (!servers.isEmpty()) {
        primary->setText(servers[0].ip.toString());
        hostname->setText(servers[0].tlsName);
    }
    if (servers.size() > 1)
        backup->setText(servers[1].ip.toString());
    QStringList extraAddresses, overrides;
    for (int i = 0; i < servers.size(); ++i) {
        if (i > 1)
            extraAddresses.append(servers[i].ip.toString());
        if (servers[i].tlsName != hostname->text())
            overrides.append(servers[i].text());
    }
    extra->setPlainText(extraAddresses.join('\n'));
    exceptions->setPlainText(overrides.join('\n'));
    advanced->setChecked(!extraAddresses.isEmpty() || !overrides.isEmpty());
    options->setVisible(advanced->isChecked());
    connect(advanced, &QCheckBox::toggled, options, &QWidget::setVisible);
    const auto updateProtocol = [=](int index) {
        form->setRowVisible(hostname, index == 1);
        extraForm->setRowVisible(exceptions, index == 1);
        hint->setText(index == 1 ? "Введите IPv4 или IPv6 адреса и общее имя TLS из настроек провайдера."
                                 : "Введите IPv4 или IPv6 адреса.");
    };
    updateProtocol(protocol->currentIndex());
    connect(protocol, &QComboBox::currentIndexChanged, this, updateProtocol);

    auto *error = new QLabel(this);
    error->setObjectName("inputError");
    error->setTextFormat(Qt::PlainText);
    error->setWordWrap(true);
    auto errorFont = error->font();
    errorFont.setBold(true);
    error->setFont(errorFont);
    error->hide();
    for (auto *field : {name, primary, backup, hostname})
        connect(field, &QLineEdit::textChanged, error, &QLabel::hide);
    for (auto *field : {extra, exceptions})
        connect(field, &QPlainTextEdit::textChanged, error, &QLabel::hide);
    connect(protocol, &QComboBox::currentIndexChanged, error, &QLabel::hide);
    if (adding) {
        auto *preset = new QPushButton("Подставить MagicDNS", this);
        preset->setObjectName("magicDnsPreset");
        layout->addWidget(preset, 0, Qt::AlignLeft);
        connect(preset, &QPushButton::clicked, this, [=] {
            if (name->text().trimmed().isEmpty())
                name->setText("MagicDNS");
            protocol->setCurrentIndex(1);
            primary->setText("217.144.190.216");
            backup->setText("109.120.187.249");
            hostname->setText("dns.magicdns.ru");
            extra->clear();
            exceptions->clear();
            advanced->setChecked(false);
        });
    }
    layout->addWidget(error);
    auto *buttons = new QDialogButtonBox(QDialogButtonBox::Save | QDialogButtonBox::Cancel, this);
    buttons->button(QDialogButtonBox::Save)->setText("Сохранить");
    buttons->button(QDialogButtonBox::Cancel)->setText("Отмена");
    layout->addWidget(buttons);
    connect(buttons, &QDialogButtonBox::rejected, this, &QDialog::reject);
    connect(buttons, &QDialogButtonBox::accepted, this, [=, this, save = std::move(save)] {
        try {
            QStringList addresses{primary->text().trimmed(), backup->text().trimmed()};
            addresses += lines(extra->toPlainText());
            save(fromForm(name->text().trimmed(), protocol->currentIndex() == 1, addresses,
                          hostname->text().trimmed(), lines(exceptions->toPlainText())));
            accept();
        } catch (const std::exception &exception) {
            error->setText(QString::fromUtf8(exception.what()));
            error->show();
        }
    });
    name->setFocus();
}
}
