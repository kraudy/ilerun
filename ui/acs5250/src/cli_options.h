#pragma once

#include <QString>
#include <QStringList>

struct LaunchConfig {
    enum class Mode {
        Demo,
        Tcp,
        Exec,
        Ssh
    };

    Mode mode = Mode::Demo;
    QString host = QStringLiteral("127.0.0.1");
    int port = 5250;
    QString program;
    QStringList arguments;
    QString sshTarget;
    int sshPort = 0;
    QString remoteCmd = QStringLiteral("ibmitermd --headless");
    QString recordOut;
    bool showHelp = false;
    bool showVersion = false;
    QString error;
};

namespace CliOptions {

// Parse raw argv (including argv[0]) into a LaunchConfig.
// Supports:
//   --host <host> [--port <port>]
//   --exec <program> [args...]   (or --exec "<program> <args...>")
//   -- <program> [args...]
//   --ssh <user@host> [--ssh-port <port>] [--remote-cmd "<cmd>"]
bool parse(const QStringList &rawArgs, LaunchConfig *out);

QString usageText();

} // namespace CliOptions
