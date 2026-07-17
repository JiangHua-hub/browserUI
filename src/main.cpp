#include "mainwindow.h"

#include <QApplication>
#include <QIcon>

int main(int argc, char *argv[])
{
    QApplication app(argc, argv);
    app.setQuitOnLastWindowClosed(false);

    app.setWindowIcon(QIcon(":/app_icon.ico"));

    MainWindow window;
    window.show();

    return app.exec();
}
