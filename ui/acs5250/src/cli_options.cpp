#include "cli_options.h"

#include <QProcess>

namespace CliOptions {

static bool parsePort(const QString &s, int *outPort) {
    bool ok = false;
    const int p = s.toInt(&ok);
    if (!ok || p < 1 || p > 65535)
        return false;
    *outPort = p;
    return true;
}

bool parse(const QStringList &rawArgs, LaunchConfig *out) {
    if (!out)
        return false;
    *out = LaunchConfig{};

    bool hasHost = false;
    bool hasPort = false;
    bool hasExec = false;
    bool hasSsh = false;

    for (int i = 1; i < rawArgs.size(); ++i) {
        const QString &arg = rawArgs[i];

        if (arg == QLatin1String("-h") || arg == QLatin1String("--help")) {
            out->showHelp = true;
            return true;
        }
        if (arg == QLatin1String("-v") || arg == QLatin1String("--version")) {
            out->showVersion = true;
            return true;
        }

        if (arg == QLatin1String("--")) {
            if (i + 1 >= rawArgs.size()) {
                out->error = QStringLiteral("Missing command after '--'");
                return false;
            }
            hasExec = true;
            out->mode = LaunchConfig::Mode::Exec;
            out->program = rawArgs[i + 1];
            out->arguments = rawArgs.mid(i + 2);
            break;
        }

        if (arg == QLatin1String("-e") || arg == QLatin1String("--exec")) {
            if (i + 1 >= rawArgs.size()) {
                out->error = QStringLiteral("Missing command after %1").arg(arg);
                return false;
            }
            hasExec = true;
            out->mode = LaunchConfig::Mode::Exec;
            // Support both single quoted string (--exec "ibmitermd --headless")
            // and direct token list (--exec ibmitermd --headless).
            if (i + 2 == rawArgs.size()) {
                const QStringList parts = QProcess::splitCommand(rawArgs[i + 1]);
                if (parts.isEmpty()) {
                    out->error = QStringLiteral("Empty command passed to %1").arg(arg);
                    return false;
                }
                out->program = parts.first();
                out->arguments = parts.mid(1);
            } else {
                out->program = rawArgs[i + 1];
                out->arguments = rawArgs.mid(i + 2);
            }
            break;
        }

        if (arg == QLatin1String("-H") || arg == QLatin1String("--host")) {
            if (i + 1 >= rawArgs.size()) {
                out->error = QStringLiteral("Missing host after %1").arg(arg);
                return false;
            }
            hasHost = true;
            out->host = rawArgs[++i].trimmed();
            continue;
        }

        if (arg == QLatin1String("-p") || arg == QLatin1String("--port")) {
            if (i + 1 >= rawArgs.size() || !parsePort(rawArgs[i + 1], &out->port)) {
                out->error = QStringLiteral("Invalid port for %1 (expected 1..65535)").arg(arg);
                return false;
            }
            hasPort = true;
            ++i;
            continue;
        }

        if (arg == QLatin1String("--ssh")) {
            if (i + 1 >= rawArgs.size() || rawArgs[i + 1].trimmed().isEmpty()) {
                out->error = QStringLiteral("Missing user@host after --ssh");
                return false;
            }
            hasSsh = true;
            out->sshTarget = rawArgs[++i].trimmed();
            continue;
        }

        if (arg == QLatin1String("--ssh-port")) {
            if (i + 1 >= rawArgs.size() || !parsePort(rawArgs[i + 1], &out->sshPort)) {
                out->error = QStringLiteral("Invalid port for --ssh-port (expected 1..65535)");
                return false;
            }
            ++i;
            continue;
        }

        if (arg == QLatin1String("--remote-cmd")) {
            if (i + 1 >= rawArgs.size() || rawArgs[i + 1].trimmed().isEmpty()) {
                out->error = QStringLiteral("Missing command after --remote-cmd");
                return false;
            }
            out->remoteCmd = rawArgs[++i].trimmed();
            continue;
        }

        if (arg == QLatin1String("--record-out")) {
            if (i + 1 >= rawArgs.size() || rawArgs[i + 1].trimmed().isEmpty()) {
                out->error = QStringLiteral("Missing output file path after --record-out");
                return false;
            }
            out->recordOut = rawArgs[++i].trimmed();
            continue;
        }

        out->error = QStringLiteral("Unknown option: %1").arg(arg);
        return false;
    }

    const int modeCount = (hasHost ? 1 : 0) + (hasExec ? 1 : 0) + (hasSsh ? 1 : 0);
    if (modeCount > 1) {
        out->error = QStringLiteral("Specify only one of --host, --ssh, or --exec/--");
        return false;
    }

    if (hasSsh) {
        out->mode = LaunchConfig::Mode::Ssh;
        out->program = QStringLiteral("ssh");
        out->arguments = {QStringLiteral("-T")};
        if (out->sshPort > 0) {
            out->arguments << QStringLiteral("-p") << QString::number(out->sshPort);
        }
        out->arguments << out->sshTarget << out->remoteCmd;
    } else if (hasHost || hasPort) {
        out->mode = LaunchConfig::Mode::Tcp;
    } else if (!hasExec) {
        out->mode = LaunchConfig::Mode::Demo;
    }

    return true;
}

QString usageText() {
    return QStringLiteral(
        "Usage: ibmi-acs [options]\n"
        "Modern IBM i ACS-style 5250 GUI client (ibmi-5250-ndjson/1)\n\n"
        "Options:\n"
        "  -H, --host <host>           Connect to remote NDJSON TCP host\n"
        "  -p, --port <port>           NDJSON TCP port (default: 5250)\n"
        "  --ssh <user@host>           Launch remote headless session over SSH stdio\n"
        "  --ssh-port <port>           SSH port (optional, passed as ssh -p)\n"
        "  --remote-cmd <cmd>          Remote SSH command (default: \"ibmitermd --headless\")\n"
        "  --record-out <path>         Start recording session to .script or .ndjson file\n"
        "  -e, --exec <cmd> [args...]  Launch local headless command over stdio\n"
        "  -- <program> [args...]      Launch local headless program over stdio\n"
        "  -h, --help                  Show this help message\n"
        "  -v, --version               Show version\n");
}

} // namespace CliOptions
