#include "icons.h"

#include <QPainter>

namespace dns {
namespace {
void drawSwitch(QPainter &painter, const QColor &top, const QColor &bottom)
{
    const auto arrow = [&painter](const QColor &color, int from, int to, int y) {
        const int inward = from < to ? -8 : 8;
        painter.setPen(QPen(color, 5, Qt::SolidLine, Qt::RoundCap, Qt::RoundJoin));
        painter.drawLine(QPointF(from, y), QPointF(to, y));
        painter.drawPolyline(QPolygonF{QPointF(to + inward, y - 6), QPointF(to, y),
                                        QPointF(to + inward, y + 6)});
    };
    arrow(top, 18, 46, 23);
    arrow(bottom, 46, 18, 41);
}
}

QImage renderAppIcon(int size)
{
    QImage image(size, size, QImage::Format_ARGB32_Premultiplied);
    image.fill(Qt::transparent);
    QPainter painter(&image);
    painter.setRenderHint(QPainter::Antialiasing);
    painter.scale(size / 64.0, size / 64.0);
    painter.setPen(QPen(QColor("#547288"), 2));
    painter.setBrush(QColor("#192b3d"));
    painter.drawRoundedRect(QRectF(3, 3, 58, 58), 14, 14);
    drawSwitch(painter, QColor("#83ebc7"), QColor("#e6f4ff"));
    return image;
}

QIcon appIcon()
{
    QIcon fallback;
    for (const int size : {16, 32, 48, 128, 256})
        fallback.addPixmap(QPixmap::fromImage(renderAppIcon(size)));
    return QIcon::fromTheme(appIconName, fallback);
}

QIcon trayStatusIcon(const QColor &color)
{
    QPixmap pixmap(48, 48);
    pixmap.fill(Qt::transparent);
    QPainter painter(&pixmap);
    painter.setRenderHint(QPainter::Antialiasing);
    painter.scale(48.0 / 64.0, 48.0 / 64.0);
    painter.setPen(QPen(QColor("#18212a"), 4));
    painter.setBrush(color);
    painter.drawEllipse(QRectF(4, 4, 56, 56));
    drawSwitch(painter, QColor("#18212a"), QColor("#18212a"));
    return QIcon(pixmap);
}
}
