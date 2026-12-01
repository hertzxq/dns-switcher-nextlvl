#include "icons.h"

#include <QCoreApplication>
#include <QDir>
#include <iostream>

int main(int argc, char **argv)
{
    QCoreApplication app(argc, argv);
    const auto args = app.arguments();
    const QDir output(args.value(1));
    if (args.size() < 3)
        return 1;
    for (const auto &sizeText : args.mid(2)) {
        const auto size = sizeText.toInt();
        const auto path = output.filePath(sizeText + ".png");
        if (size <= 0 || !dns::renderAppIcon(size).save(path)) {
            std::cerr << "Could not render " << path.toStdString() << '\n';
            return 1;
        }
    }
}
