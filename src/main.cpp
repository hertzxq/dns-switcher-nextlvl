#include "networkmanager.h"

#include <QAction>
#include <QApplication>
#include <QCheckBox>
#include <QComboBox>
#include <QCommandLineParser>
#include <QDialog>
#include <QDialogButtonBox>
#include <QFormLayout>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QLockFile>
#include <QMenu>
#include <QMessageBox>
#include <QPainter>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QSessionManager>
#include <QSocketNotifier>
#include <QStandardPaths>
#include <QSystemTrayIcon>
#include <QThread>
#include <QTimer>
#include <QVBoxLayout>
#include <csignal>
#include <iostream>
#include <memory>
#include <pthread.h>
#include <sys/signalfd.h>
#include <unistd.h>

namespace {
using namespace dns;
const QString title = "DNS Switcher";

QString exceptionText(const std::exception &error)
{
    return QString::fromUtf8(error.what());
}

QString label(const Link &link)
{
    return link.name + " · " + link.iface;
}

QString menuText(QString text)
{
    return text.replace('&', "&&");
}

QIcon trayIcon(const QColor &color)
{
    QPixmap pixmap(48, 48);
    pixmap.fill(Qt::transparent);
    QPainter painter(&pixmap);
    painter.setRenderHint(QPainter::Antialiasing);
    painter.setPen(QPen(QColor("#18212a"), 4));
    painter.setBrush(color);
    painter.drawEllipse(QRectF(5, 5, 38, 38));
    painter.setPen(QPen(QColor("#18212a"), 2.5));
    painter.setBrush(Qt::NoBrush);
    painter.drawEllipse(QRectF(17, 7, 14, 34));
    painter.drawLine(QPointF(8, 24), QPointF(40, 24));
    return QIcon(pixmap);
}

std::optional<Profile> editProfile(QWidget *parent, const Profile &original)
{
    QDialog dialog(parent);
    dialog.setWindowTitle("Профиль DNS");
    auto *layout = new QFormLayout(&dialog);
    auto *name = new QLineEdit(original.name, &dialog);
    name->setMaxLength(60);
    auto *protocol = new QComboBox(&dialog);
    protocol->addItems({"Обычный DNS", "DNS-over-TLS"});
    protocol->setCurrentIndex(original.tls ? 1 : 0);
    auto *servers = new QPlainTextEdit(&dialog);
    QStringList addresses;
    for (const auto &server : original.servers)
        addresses.append(server.text());
    servers->setPlainText(addresses.join('\n'));
    auto *hint = new QLabel(&dialog);
    const auto setHint = [hint](int index) {
        hint->setText(index ? "Один сервер на строку, например 1.1.1.1#cloudflare-dns.com"
                            : "Один IPv4 или IPv6 адрес на строку, например 1.1.1.1");
    };
    setHint(protocol->currentIndex());
    QObject::connect(protocol, &QComboBox::currentIndexChanged, &dialog, setHint);
    layout->addRow("Имя", name);
    layout->addRow("Протокол", protocol);
    layout->addRow("Серверы", servers);
    layout->addRow(hint);
    auto *buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel, &dialog);
    layout->addRow(buttons);
    std::optional<Profile> result;
    QObject::connect(buttons, &QDialogButtonBox::accepted, &dialog, [&] {
        try {
            Profile profile{name->text().trimmed(), {}, protocol->currentIndex() == 1};
            for (const auto &line : servers->toPlainText().split('\n'))
                if (!line.trimmed().isEmpty())
                    profile.servers.append(parseServer(line, profile.tls));
            validate({{profile}, {}, false});
            result = profile;
            dialog.accept();
        } catch (const std::exception &error) {
            QMessageBox::warning(&dialog, title, exceptionText(error));
        }
    });
    QObject::connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
    dialog.resize(510, 270);
    dialog.exec();
    return result;
}

std::optional<Config> editConfig(QWidget *parent, Config draft, const QList<Link> &links)
{
    QDialog dialog(parent);
    dialog.setWindowTitle("Настройки DNS Switcher");
    auto *layout = new QVBoxLayout(&dialog);
    auto *form = new QFormLayout;
    auto *target = new QComboBox(&dialog);
    target->addItem("Автоматически (одно физическое подключение)", QString());
    for (const auto &link : links)
        target->addItem(label(link), link.uuid);
    if (target->findData(draft.targetUuid) == -1)
        target->addItem("Недоступно · " + draft.targetUuid, draft.targetUuid);
    target->setCurrentIndex(target->findData(draft.targetUuid));
    form->addRow("Подключение", target);
    layout->addLayout(form);

    layout->addWidget(new QLabel("Профили DNS", &dialog));
    auto *list = new QListWidget(&dialog);
    layout->addWidget(list, 1);
    auto *row = new QHBoxLayout;
    auto *add = new QPushButton("Добавить…", &dialog);
    auto *edit = new QPushButton("Изменить…", &dialog);
    auto *remove = new QPushButton("Удалить", &dialog);
    auto *up = new QPushButton("Выше", &dialog);
    auto *down = new QPushButton("Ниже", &dialog);
    for (auto *button : {add, edit, remove, up, down})
        row->addWidget(button);
    layout->addLayout(row);
    const auto updateButtons = [&](int selected) {
        add->setEnabled(draft.profiles.size() < maxProfiles);
        edit->setEnabled(selected >= 0);
        remove->setEnabled(selected >= 0);
        up->setEnabled(selected > 0);
        down->setEnabled(selected >= 0 && selected + 1 < draft.profiles.size());
    };
    const auto reload = [&](int index) {
        list->clear();
        for (const auto &profile : draft.profiles)
            list->addItem(profile.name + (profile.tls ? " · DNS-over-TLS" : " · DNS"));
        list->setCurrentRow(index);
        updateButtons(index);
    };
    QObject::connect(list, &QListWidget::currentRowChanged, &dialog, updateButtons);
    const auto changeProfile = [&](int index) {
        const auto edited = editProfile(&dialog, index < 0 ? Profile{} : draft.profiles[index]);
        if (!edited)
            return;
        auto candidate = draft;
        if (index < 0) {
            index = candidate.profiles.size();
            candidate.profiles.append(*edited);
        } else {
            candidate.profiles[index] = *edited;
        }
        try {
            validate(candidate);
            draft = candidate;
            reload(index);
        } catch (const std::exception &error) {
            QMessageBox::warning(&dialog, title, exceptionText(error));
        }
    };
    QObject::connect(add, &QPushButton::clicked, &dialog, [&] { changeProfile(-1); });
    QObject::connect(edit, &QPushButton::clicked, &dialog, [&] { changeProfile(list->currentRow()); });
    QObject::connect(list, &QListWidget::itemDoubleClicked, &dialog, [&] { changeProfile(list->currentRow()); });
    QObject::connect(remove, &QPushButton::clicked, &dialog, [&] {
        const auto index = list->currentRow();
        draft.profiles.removeAt(index);
        reload(qMin(index, int(draft.profiles.size()) - 1));
    });
    QObject::connect(up, &QPushButton::clicked, &dialog, [&] {
        const auto index = list->currentRow();
        draft.profiles.swapItemsAt(index, index - 1);
        reload(index - 1);
    });
    QObject::connect(down, &QPushButton::clicked, &dialog, [&] {
        const auto index = list->currentRow();
        draft.profiles.swapItemsAt(index, index + 1);
        reload(index + 1);
    });
    reload(draft.profiles.isEmpty() ? -1 : 0);
    auto *automatic = new QCheckBox("Автоматически переключать DNS после трёх ошибок подряд", &dialog);
    automatic->setChecked(draft.failover);
    layout->addWidget(automatic);
    auto *description = new QLabel("Проверяет следующие профили по списку и затем пробует DNS роутера.", &dialog);
    description->setWordWrap(true);
    layout->addWidget(description);
    auto *buttons = new QDialogButtonBox(QDialogButtonBox::Save | QDialogButtonBox::Cancel, &dialog);
    layout->addWidget(buttons);
    QObject::connect(buttons, &QDialogButtonBox::accepted, &dialog, &QDialog::accept);
    QObject::connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
    dialog.resize(535, 380);
    if (dialog.exec() != QDialog::Accepted)
        return {};
    draft.targetUuid = target->currentData().toString();
    draft.failover = automatic->isChecked();
    return draft;
}

struct Live {
    QList<Link> links;
    std::optional<Link> target;
    std::optional<State> state;
    QString error;
};

struct JobResult {
    Live live;
    std::optional<Result> operation;
    QString samples;
};

void readLive(Backend &backend, const Config &config, Live &live)
{
    live = {};
    try {
        live.links = backend.links();
        live.target = chooseLink(live.links, config.targetUuid);
        live.state = backend.read(*live.target).state;
    } catch (const std::exception &error) {
        live.error = exceptionText(error);
    }
}

QString modeText(const Live &live, const Config &config)
{
    if (!live.state)
        return "Текущее состояние DNS неизвестно";
    const auto mode = selection(*live.state, config);
    if (mode.router)
        return "DNS роутера";
    if (mode.profile >= 0)
        return config.profiles[mode.profile].name;
    return "Пользовательские или несогласованные настройки DNS";
}

class Tray final : public QObject {
public:
    explicit Tray(QString configuration) : configPath_(std::move(configuration))
    {
        try {
            config_ = loadConfig(configPath_);
        } catch (const std::exception &error) {
            configError_ = exceptionText(error);
        }
        tray_.setContextMenu(&menu_);
        connect(&tray_, &QSystemTrayIcon::activated, this, [this](QSystemTrayIcon::ActivationReason reason) {
            if (reason == QSystemTrayIcon::Trigger || reason == QSystemTrayIcon::DoubleClick)
                showWindow();
        });
        window_.setWindowTitle(title);
        window_.resize(480, 260);
        auto *layout = new QVBoxLayout(&window_);
        auto *heading = new QLabel(title, &window_);
        auto font = heading->font();
        font.setPointSize(font.pointSize() + 6);
        font.setBold(true);
        heading->setFont(font);
        layout->addWidget(heading);
        summary_ = new QLabel(&window_);
        summary_->setTextFormat(Qt::PlainText);
        summary_->setTextInteractionFlags(Qt::TextSelectableByMouse);
        summary_->setWordWrap(true);
        layout->addWidget(summary_, 1);
        auto *buttons = new QHBoxLayout;
        layout->addLayout(buttons);
        auto *profiles = new QPushButton("Меню DNS", &window_);
        profiles->setMenu(&menu_);
        buttons->addWidget(profiles);
        auto *settings = new QPushButton("Настройки…", &window_);
        connect(settings, &QPushButton::clicked, this, [this] { settingsDialog(); });
        buttons->addWidget(settings);
        update();
        tray_.show();
        if (!QSystemTrayIcon::isSystemTrayAvailable())
            showWindow();
        connect(&timer_, &QTimer::timeout, this, [this] { start(Job::Refresh); });
        timer_.start(12000);
        QTimer::singleShot(0, this, [this] { start(Job::Refresh); });
        connect(qApp, &QCoreApplication::aboutToQuit, this, [this] { cancel_.store(true); });
        connect(qApp, &QGuiApplication::commitDataRequest, this, [this](QSessionManager &) {
            shutdown();
        });
    }

    ~Tray() override
    {
        cancel_.store(true);
        if (worker_) {
            worker_->wait();
            delete worker_;
        }
        tray_.hide();
    }

    void shutdown()
    {
        if (closing_)
            return;
        closing_ = true;
        cancel_.store(true);
        timer_.stop();
        if (worker_) {
            progress_ = "Завершение операции NetworkManager…";
            QTimer::singleShot(0, this, [this] { update(); });
        } else {
            qApp->quit();
        }
    }

private:
    enum class Job { Refresh, Apply, Router, Sample };

    void start(Job job, int index = -1)
    {
        if (worker_ || editing_ || closing_)
            return;
        const auto link = live_.target;
        if (job != Job::Refresh && !link) {
            message("Нет выбранного активного физического подключения.", true);
            update();
            showWindow();
            return;
        }
        const Config config = config_;
        const auto output = std::make_shared<JobResult>();
        const bool automatic = job == Job::Refresh && !needsReview_ && configError_.isEmpty();
        if (job != Job::Refresh)
            lastMessage_.clear();
        cancel_.store(false);
        progress_ = job == Job::Refresh ? "Чтение состояния DNS…" :
                    job == Job::Sample ? "Проверка серверов DNS…" : "Проверка и применение DNS…";
        worker_ = QThread::create([this, job, index, config, link, output, automatic] {
            try {
                NetworkManager backend;
                if (job == Job::Apply || job == Job::Router) {
                    failover_.reset();
                    output->operation = change(backend, *link,
                        job == Job::Apply ? &config.profiles[index] : nullptr, cancel_);
                } else if (job == Job::Sample) {
                    QStringList lines;
                    for (const auto &result : backend.check(config.profiles[index], *link, cancel_))
                        lines.append(result.server.text() + " — "
                            + (result.error.isEmpty() ? QString("ответ получен") : result.error));
                    output->samples = lines.join('\n');
                }
                readLive(backend, config, output->live);
                if (automatic && output->live.state && !cancel_.load()) {
                    output->operation = failover_.tick(backend, config, *output->live.target,
                                                       *output->live.state, cancel_);
                    if (output->operation)
                        readLive(backend, config, output->live);
                }
            } catch (const std::exception &error) {
                output->live.error = exceptionText(error);
                output->live.state.reset();
            }
        });
        connect(worker_, &QThread::finished, this, [this, output, job, link] {
            worker_->deleteLater();
            worker_ = nullptr;
            progress_.clear();
            live_ = output->live;
            if (output->operation) {
                const auto &result = *output->operation;
                needsReview_ = result.uncertain || (needsReview_ && !result.ok);
                message(result.message, !result.ok);
            }
            if (closing_) {
                qApp->quit();
                return;
            }
            update();
            if (output->operation && !output->operation->ok && !QSystemTrayIcon::supportsMessages())
                showWindow();
            if (!output->samples.isEmpty()) {
                QMessageBox box(QMessageBox::Information, "Проверка серверов DNS",
                    "Запрос example.com через " + label(*link) + ":\n\n" + output->samples,
                    QMessageBox::Ok, window_.isVisible() ? &window_ : nullptr);
                box.setTextFormat(Qt::PlainText);
                editing_ = true;
                box.exec();
                editing_ = false;
            }
            if (job == Job::Sample && output->samples.isEmpty() && !live_.error.isEmpty())
                showWindow();
        });
        worker_->start();
        if (job != Job::Refresh)
            QTimer::singleShot(0, this, [this] { update(); });
    }

    void showWindow()
    {
        window_.show();
        window_.raise();
        window_.activateWindow();
    }

    void settingsDialog()
    {
        if (worker_ || editing_ || closing_)
            return;
        if (!configError_.isEmpty()) {
            message(configError_, true);
            update();
            showWindow();
            return;
        }
        editing_ = true;
        const auto edited = editConfig(window_.isVisible() ? &window_ : nullptr, config_, live_.links);
        editing_ = false;
        if (!edited || closing_)
            return;
        try {
            saveConfig(configPath_, *edited);
            failover_.reset();
            config_ = *edited;
        if (config_.targetUuid != (live_.target ? live_.target->uuid : QString())) {
                live_.target.reset();
                live_.state.reset();
            }
            update();
            start(Job::Refresh);
        } catch (const std::exception &error) {
            message(exceptionText(error), true);
            update();
        }
    }

    void message(const QString &message, bool warning)
    {
        lastMessage_ = message;
        if (!closing_ && QSystemTrayIcon::supportsMessages())
            tray_.showMessage(title, message, warning ? QSystemTrayIcon::Warning : QSystemTrayIcon::Information);
        if (closing_ || warning)
            std::cerr << message.toStdString() << '\n';
    }

    void update()
    {
        const auto mode = modeText(live_, config_);
        const auto servers = live_.state ? live_.state->servers.join(", ") : QString();
        QStringList status{mode};
        if (live_.target)
            status.append(label(*live_.target));
        if (!servers.isEmpty())
            status.append(servers);
        const auto masks = live_.state ? live_.state->masks : QStringList();
        if (!masks.isEmpty())
            status.append("Другие маршруты для example.com: " + masks.join(", "));
        if (!live_.error.isEmpty())
            status.append(live_.error);
        if (!configError_.isEmpty())
            status.append(configError_);
        if (needsReview_)
            status.append("Откат требует проверки. Автоматическое переключение приостановлено.");
        if (!progress_.isEmpty())
            status.append(progress_);
        if (!lastMessage_.isEmpty())
            status.append(lastMessage_);
        summary_->setText(status.join('\n'));
        const auto selected = live_.state ? selection(*live_.state, config_) : Selection{};
        const QColor color = needsReview_ || !live_.state || !masks.isEmpty() || (!selected.router && selected.profile < 0)
            ? QColor("#efba67") : selected.router ? QColor("#a6bac9") : QColor("#8addae");
        tray_.setIcon(trayIcon(color));
        window_.setWindowIcon(tray_.icon());
        tray_.setToolTip(status.mid(0, 4).join('\n'));

        menu_.clear();
        for (const auto &line : status.mid(0, 4))
            menu_.addAction(menuText(line))->setEnabled(false);
        if (!progress_.isEmpty())
            menu_.addAction(menuText(progress_))->setEnabled(false);
        if (!lastMessage_.isEmpty())
            menu_.addAction(menuText(lastMessage_.section('\n', 0, 0).left(105)))->setEnabled(false);
        menu_.addSeparator();
        const bool available = !closing_ && !worker_ && !editing_;
        const auto router = menu_.addAction("DNS роутера", this, [this] { start(Job::Router); });
        router->setEnabled(available);
        router->setCheckable(true);
        router->setChecked(selected.router);
        for (int i = 0; i < config_.profiles.size(); ++i) {
            auto *action = menu_.addAction(menuText(config_.profiles[i].name), this, [this, i] { start(Job::Apply, i); });
            action->setCheckable(true);
            action->setChecked(i == selected.profile);
            action->setEnabled(available && live_.target.has_value());
        }
        auto *samples = menu_.addMenu("Проверить серверы…");
        samples->setEnabled(available && live_.target && !config_.profiles.isEmpty());
        for (int i = 0; i < config_.profiles.size(); ++i)
            samples->addAction(menuText(config_.profiles[i].name), this, [this, i] { start(Job::Sample, i); });
        menu_.addSeparator();
        menu_.addAction("Настройки…", this, [this] { settingsDialog(); })->setEnabled(available);
        menu_.addAction("Открыть DNS Switcher", this, [this] { showWindow(); });
        menu_.addAction("Выход", this, [this] { shutdown(); })->setEnabled(!closing_);
    }

    const QString configPath_;
    Config config_;
    Live live_;
    Failover failover_;
    QString configError_, progress_, lastMessage_;
    std::atomic_bool cancel_{false};
    bool editing_ = false, closing_ = false, needsReview_ = false;
    QThread *worker_ = nullptr;
    QTimer timer_;
    QMenu menu_;
    QSystemTrayIcon tray_;
    QWidget window_;
    QLabel *summary_ = nullptr;
};

int printStatus(const QString &configPath)
{
    try {
        const auto config = loadConfig(configPath);
        NetworkManager backend;
        Live live;
        readLive(backend, config, live);
        QJsonObject output{{"mode", modeText(live, config)}, {"error", live.error}};
        if (live.target)
            output.insert("target", QJsonObject{{"name", live.target->name}, {"interface", live.target->iface},
                                                {"uuid", live.target->uuid}});
        if (live.state) {
            output.insert("servers", QJsonArray::fromStringList(live.state->servers));
            output.insert("dnsOverTls", live.state->tls);
            output.insert("otherDnsRoutes", QJsonArray::fromStringList(live.state->masks));
        }
        std::cout << QJsonDocument(output).toJson().constData();
        return live.state ? 0 : 1;
    } catch (const std::exception &error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
}

int main(int argc, char **argv)
{
    const auto config = QStandardPaths::writableLocation(QStandardPaths::ConfigLocation)
        + "/dns-switcher/profiles.json";
    if (argc == 2 && QString::fromLocal8Bit(argv[1]) == "--status") {
        QCoreApplication app(argc, argv);
        return printStatus(config);
    }
    sigset_t signalsToWatch;
    sigemptyset(&signalsToWatch);
    sigaddset(&signalsToWatch, SIGINT);
    sigaddset(&signalsToWatch, SIGTERM);
    if (pthread_sigmask(SIG_BLOCK, &signalsToWatch, nullptr) != 0)
        return 1;
    const int signalFd = signalfd(-1, &signalsToWatch, SFD_CLOEXEC | SFD_NONBLOCK);
    if (signalFd < 0)
        return 1;
    QApplication app(argc, argv);
    app.setApplicationName("dns-switcher");
    app.setDesktopFileName("org.ryoku.DnsSwitcher");
    app.setApplicationDisplayName(title);
    app.setQuitOnLastWindowClosed(false);
    QCommandLineParser parser;
    parser.setApplicationDescription("Переключатель DNS для NetworkManager");
    parser.addHelpOption();
    parser.addOption({"status", "Показать текущее состояние DNS в JSON."});
    parser.process(app);
    if (parser.isSet("status"))
        return printStatus(config);
    QLockFile lock(QStandardPaths::writableLocation(QStandardPaths::RuntimeLocation) + "/dns-switcher.lock");
    lock.setStaleLockTime(0);
    if (!lock.tryLock()) {
        std::cerr << "DNS Switcher уже запущен или не удалось создать файл блокировки.\n";
        return 1;
    }
    Tray tray(config);
    QSocketNotifier notifier(signalFd, QSocketNotifier::Read);
    QObject::connect(&notifier, &QSocketNotifier::activated, &tray, [&] {
        signalfd_siginfo signal{};
        if (read(signalFd, &signal, sizeof(signal)) == sizeof(signal))
            tray.shutdown();
    });
    const int result = app.exec();
    notifier.setEnabled(false);
    close(signalFd);
    return result;
}
