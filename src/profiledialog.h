#pragma once

#include "profiles.h"
#include <QDialog>
#include <functional>

namespace dns {
class ProfileDialog final : public QDialog {
public:
    ProfileDialog(QWidget *parent, const Profile &original,
                  std::function<void(const Profile &)> save);
};
}
