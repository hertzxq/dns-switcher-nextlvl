#pragma once

#include "profiles.h"
#include <atomic>

namespace dns {
struct Sample {
    Server server;
    QString error;
};

QString probe(const Server &server, const QString &device = {}, quint16 port = 0,
              int timeoutMs = 2200);
QList<Sample> sample(const Profile &profile, const QString &device, const std::atomic_bool &cancel);
}
