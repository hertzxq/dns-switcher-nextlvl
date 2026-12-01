#pragma once

#include <QIcon>
#include <QImage>

namespace dns {
inline constexpr auto appIconName = "org.ryoku.DnsSwitcher";
QImage renderAppIcon(int size);
QIcon appIcon();
QIcon trayStatusIcon(const QColor &color);
}
