// Live Omarchy theme & Hyprland corner-rounding follower on Linux;
// clean default dark IBM i ACS palette (#38BDF8, radius=4) on Windows/macOS.
#include "theme.h"

#include <QColor>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QJsonDocument>
#include <QJsonObject>
#include <QRegularExpression>
#include <QStandardPaths>
#include <cmath>

Theme::Theme(const QString &directory, QObject *parent, const QString &hyprctl)
    : QObject(parent) {
#ifdef Q_OS_LINUX
    m_directory = directory.isEmpty()
                      ? QDir::homePath() + QStringLiteral("/.local/state/omarchy/current")
                      : directory;
#else
    // On Windows/macOS default cleanly to the built-in dark IBM i ACS palette
    // unless a custom theme directory is explicitly passed (e.g. unit tests).
    m_directory = directory;
#endif

    m_debounce.setSingleShot(true);
    m_debounce.setInterval(80);
    connect(&m_watcher, &QFileSystemWatcher::directoryChanged, this, [this] { m_debounce.start(); });
    connect(&m_watcher, &QFileSystemWatcher::fileChanged, this, [this] { m_debounce.start(); });
    connect(&m_debounce, &QTimer::timeout, this, &Theme::reload);

#ifdef Q_OS_LINUX
    m_hyprctl = !hyprctl.isEmpty()
                    ? hyprctl
                    : (directory.isEmpty() && !qEnvironmentVariableIsEmpty("HYPRLAND_INSTANCE_SIGNATURE")
                           ? QStandardPaths::findExecutable(QStringLiteral("hyprctl"))
                           : QString());
#else
    Q_UNUSED(hyprctl);
    m_hyprctl.clear();
#endif

    m_roundingTimeout.setSingleShot(true);
    m_roundingTimeout.setInterval(500);
    connect(&m_roundingTimeout, &QTimer::timeout, &m_roundingProcess, &QProcess::kill);
    connect(&m_roundingProcess, &QProcess::errorOccurred, this, [this] { m_roundingTimeout.stop(); });
    connect(&m_roundingProcess, &QProcess::finished, this,
            [this](int code, QProcess::ExitStatus status) {
                m_roundingTimeout.stop();
                const auto value = QJsonDocument::fromJson(m_roundingProcess.readAllStandardOutput())
                                       .object()
                                       .value(QStringLiteral("int"));
                if (code != 0 || status != QProcess::NormalExit || !value.isDouble() || value.toInt(-1) < 0)
                    return;
                if (value.toInt() != m_radius) {
                    m_radius = value.toInt();
                    emit changed();
                }
            });
    m_roundingPoll.setInterval(1500);
    connect(&m_roundingPoll, &QTimer::timeout, this, &Theme::refreshRounding);
    if (!m_hyprctl.isEmpty())
        m_roundingPoll.start();
    if (!m_directory.isEmpty())
        reload();
}

Theme::~Theme() {
    if (m_roundingProcess.state() != QProcess::NotRunning) {
        m_roundingProcess.kill();
        m_roundingProcess.waitForFinished(500);
    }
}

void Theme::refreshRounding() {
#ifdef Q_OS_LINUX
    if (m_hyprctl.isEmpty() || m_roundingProcess.state() != QProcess::NotRunning)
        return;
    m_roundingProcess.start(m_hyprctl, {QStringLiteral("-j"), QStringLiteral("getoption"),
                                        QStringLiteral("decoration:rounding")});
    m_roundingTimeout.start();
#endif
}

QString Theme::readAccent(const QString &path) {
    QFile file(path);
    if (file.open(QIODevice::ReadOnly)) {
        static const QRegularExpression expr(
            QStringLiteral(R"re(^\s*accent\s*=\s*["'](#[0-9a-fA-F]{6})["'])re"),
            QRegularExpression::MultilineOption);
        const auto match = expr.match(QString::fromUtf8(file.readAll()));
        if (match.hasMatch())
            return match.captured(1);
    }
    return QStringLiteral("#38BDF8");
}

QString Theme::accentForeground() const {
    const QColor c(m_accent);
    auto linear = [](double v) {
        return v <= .04045 ? v / 12.92 : std::pow((v + .055) / 1.055, 2.4);
    };
    const double lum = .2126 * linear(c.redF()) + .7152 * linear(c.greenF()) + .0722 * linear(c.blueF());
    return lum > .179 ? QStringLiteral("#0B0F17") : QStringLiteral("#F8FAFC");
}

void Theme::reload() {
    if (m_directory.isEmpty())
        return;
    refreshRounding();
    const auto paths = m_watcher.files() + m_watcher.directories();
    if (!paths.isEmpty())
        m_watcher.removePaths(paths);

    QString ancestor = m_directory;
    while (!QFileInfo::exists(ancestor) && !QFileInfo(ancestor).isRoot()) {
        const QString parent = QFileInfo(ancestor).absolutePath();
        if (parent == ancestor)
            break;
        ancestor = parent;
    }
    QStringList candidates{ancestor, QFileInfo(ancestor).absolutePath(), m_directory,
                           m_directory + QStringLiteral("/theme"),
                           m_directory + QStringLiteral("/theme/colors.toml")};
    candidates.removeDuplicates();
    for (const auto &path : candidates) {
        if (QFileInfo::exists(path))
            m_watcher.addPath(path);
    }

    const QString accent = readAccent(m_directory + QStringLiteral("/theme/colors.toml"));
    if (accent != m_accent) {
        m_accent = accent;
        emit changed();
    }
}
