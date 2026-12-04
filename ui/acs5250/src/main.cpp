// ibmi-acs — Modern IBM i Access Client Solutions (ACS) 5250 desktop client
// talking over the stateless ibmi-5250-ndjson/1 protocol (TCP, stdio, or SSH).

#include <QGuiApplication>
#include <QQmlApplicationEngine>
#include <QQmlContext>
#include <QQuickStyle>
#include <QUrl>
#include <cstdio>

#include "cli_options.h"
#include "screen5250_view.h"
#include "session_backend.h"
#include "session_recorder.h"
#include "theme.h"

int main(int argc, char *argv[]) {
    QGuiApplication app(argc, argv);
    app.setApplicationName(QStringLiteral("ibmi-acs"));
    app.setApplicationVersion(QStringLiteral("0.1.0"));
#ifdef Q_OS_LINUX
    app.setDesktopFileName(QStringLiteral("ibmi-acs"));
#endif

    LaunchConfig cfg;
    if (!CliOptions::parse(app.arguments(), &cfg)) {
        std::fprintf(stderr, "ibmi-acs: %s\n\n%s",
                     qPrintable(cfg.error),
                     qPrintable(CliOptions::usageText()));
        return 2;
    }
    if (cfg.showHelp) {
        std::fputs(qPrintable(CliOptions::usageText()), stdout);
        return 0;
    }
    if (cfg.showVersion) {
        std::printf("%s %s\n", qPrintable(app.applicationName()),
                    qPrintable(app.applicationVersion()));
        return 0;
    }

    QQuickStyle::setStyle(QStringLiteral("Material"));

    qmlRegisterType<Screen5250View>("IbmiAcs", 1, 0, "Screen5250View");
    qmlRegisterUncreatableType<SessionBackend>("IbmiAcs", 1, 0, "SessionBackend",
                                               QStringLiteral("Provided as context property"));
    qmlRegisterUncreatableType<SessionRecorder>("IbmiAcs", 1, 0, "SessionRecorder",
                                                QStringLiteral("Provided via SessionBackend"));

    Theme theme;
    SessionBackend backend;

    if (!cfg.recordOut.isEmpty()) {
        backend.recorder()->setOutputPath(cfg.recordOut);
        backend.recorder()->start();
    }

    switch (cfg.mode) {
    case LaunchConfig::Mode::Tcp:
        backend.connectTcp(cfg.host, cfg.port);
        break;
    case LaunchConfig::Mode::Exec:
    case LaunchConfig::Mode::Ssh:
        backend.launchProcess(cfg.program, cfg.arguments);
        break;
    case LaunchConfig::Mode::Demo:
    default:
        break;
    }

    QQmlApplicationEngine engine;
    engine.rootContext()->setContextProperty(QStringLiteral("theme"), &theme);
    engine.rootContext()->setContextProperty(QStringLiteral("backend"), &backend);
    engine.load(QUrl(QStringLiteral("qrc:/Main.qml")));
    if (engine.rootObjects().isEmpty())
        return 1;

    return app.exec();
}
