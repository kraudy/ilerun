#include "session_backend.h"

#include <QClipboard>
#include <QGuiApplication>
#include <QVariantMap>

SessionBackend::SessionBackend(QObject *parent) : QObject(parent) {
    connect(&m_socket, &QTcpSocket::connected, this, &SessionBackend::onTcpConnected);
    connect(&m_socket, &QTcpSocket::disconnected, this, &SessionBackend::onTcpDisconnected);
    connect(&m_socket, &QTcpSocket::readyRead, this, &SessionBackend::onTcpReadyRead);
    connect(&m_socket, &QTcpSocket::errorOccurred, this, &SessionBackend::onTcpError);

    connect(&m_process, &QProcess::readyReadStandardOutput, this, &SessionBackend::onProcessReadyRead);
    connect(&m_process, &QProcess::finished, this, &SessionBackend::onProcessFinished);

    startDemo();
}

SessionBackend::~SessionBackend() {
    m_recorder.flushOutputFile();
    if (m_socket.state() != QAbstractSocket::UnconnectedState)
        m_socket.abort();
    if (m_process.state() != QProcess::NotRunning) {
        m_process.terminate();
        if (!m_process.waitForFinished(300))
            m_process.kill();
    }
}

void SessionBackend::setHost(const QString &h) {
    const QString trimmed = h.trimmed();
    if (trimmed != m_host) {
        m_host = trimmed;
        emit connectionChanged();
    }
}

void SessionBackend::setPort(int p) {
    if (p > 0 && p <= 65535 && p != m_port) {
        m_port = p;
        emit connectionChanged();
    }
}

QString SessionBackend::mode() const {
    switch (m_mode) {
    case TransportMode::Tcp:
        return QStringLiteral("NDJSON/TCP");
    case TransportMode::Process:
        return QStringLiteral("NDJSON/STDIO");
    case TransportMode::Demo:
    default:
        return QStringLiteral("DEMO");
    }
}

bool SessionBackend::connected() const {
    if (m_mode == TransportMode::Tcp)
        return m_socket.state() == QAbstractSocket::ConnectedState;
    if (m_mode == TransportMode::Process)
        return m_process.state() == QProcess::Running;
    return true;
}

QString SessionBackend::oiaIndicators() const {
    if (m_screen.oia.indOn.isEmpty())
        return QString();
    QStringList parts;
    for (int ind : m_screen.oia.indOn)
        parts.append(QStringLiteral("%1").arg(ind, 2, 10, QLatin1Char('0')));
    return QStringLiteral("IN:%1").arg(parts.join(QLatin1Char(',')));
}

QVariantList SessionBackend::activeKeys() const {
    QVariantList list;
    for (const Key5250 &k : m_screen.keys) {
        QVariantMap m;
        m.insert(QStringLiteral("name"), k.name);
        m.insert(QStringLiteral("kind"), k.kind);
        m.insert(QStringLiteral("aid"), k.aid);
        m.insert(QStringLiteral("text"), k.text);
        m.insert(QStringLiteral("active"), k.active);
        list.append(m);
    }
    return list;
}

void SessionBackend::setStatusBanner(const QString &msg) {
    if (msg != m_statusBanner) {
        m_statusBanner = msg;
        emit connectionChanged();
    }
}

void SessionBackend::connectTcp(const QString &host, int port) {
    disconnectSession();
    m_host = host.trimmed().isEmpty() ? QStringLiteral("127.0.0.1") : host.trimmed();
    m_port = (port > 0 && port <= 65535) ? port : 5250;
    m_mode = TransportMode::Tcp;
    m_tcpRxBuf.clear();
    m_inputInhibited = true;
    m_screen.oia.status = QStringLiteral("X SYSTEM");
    setStatusBanner(QStringLiteral("Connecting to %1:%2 ...").arg(m_host).arg(m_port));
    emit screenChanged();
    m_socket.connectToHost(m_host, static_cast<quint16>(m_port));
}

void SessionBackend::reconnect() {
    if (m_mode == TransportMode::Tcp)
        connectTcp(m_host, m_port);
    else if (m_mode == TransportMode::Demo)
        startDemo();
}

void SessionBackend::disconnectSession() {
    if (m_socket.state() != QAbstractSocket::UnconnectedState) {
        m_socket.disconnectFromHost();
        if (m_socket.state() != QAbstractSocket::UnconnectedState)
            m_socket.abort();
    }
    if (m_process.state() != QProcess::NotRunning) {
        m_process.write(Protocol5250::buildQuitLine());
        m_process.closeWriteChannel();
        if (!m_process.waitForFinished(300))
            m_process.kill();
    }
    m_tcpRxBuf.clear();
    m_procRxBuf.clear();
    emit connectionChanged();
}

void SessionBackend::startDemo() {
    disconnectSession();
    m_mode = TransportMode::Demo;
    m_demoScreenId = 2;
    m_demoDept = QStringLiteral("A00");
    applyNdjsonLine(Protocol5250::demoMainScreenJson());
    setStatusBanner(QStringLiteral("Classic 5250 demo (MAIN / DEPTS / NEWEMP)"));
    emit connectionChanged();
}

bool SessionBackend::launchProcess(const QString &program, const QStringList &arguments) {
    disconnectSession();
    m_mode = TransportMode::Process;
    m_procRxBuf.clear();
    m_inputInhibited = true;
    m_screen.oia.status = QStringLiteral("X SYSTEM");
    setStatusBanner(QStringLiteral("Launching %1 ...").arg(program));
    m_process.start(program, arguments);
    if (!m_process.waitForStarted(3000)) {
        setStatusBanner(QStringLiteral("Failed to start %1: %2").arg(program, m_process.errorString()));
        m_mode = TransportMode::Demo;
        emit connectionChanged();
        return false;
    }
    setStatusBanner(QStringLiteral("Connected to stdio: %1").arg(program));
    emit connectionChanged();
    return true;
}

void SessionBackend::onTcpConnected() {
    setStatusBanner(QStringLiteral("Connected to %1:%2 (NDJSON)").arg(m_host).arg(m_port));
    m_inputInhibited = false;
    emit connectionChanged();
    requestSnapshot();
}

void SessionBackend::onTcpDisconnected() {
    if (m_mode == TransportMode::Tcp) {
        m_inputInhibited = true;
        m_screen.oia.status = QStringLiteral("DISCONNECTED");
        setStatusBanner(QStringLiteral("Disconnected from %1:%2").arg(m_host).arg(m_port));
        emit screenChanged();
        emit connectionChanged();
    }
}

void SessionBackend::onTcpError(QAbstractSocket::SocketError) {
    if (m_mode == TransportMode::Tcp) {
        m_inputInhibited = true;
        m_screen.oia.status = QStringLiteral("COMM_ERR");
        setStatusBanner(QStringLiteral("TCP error (%1:%2): %3")
                            .arg(m_host)
                            .arg(m_port)
                            .arg(m_socket.errorString()));
        emit screenChanged();
        emit connectionChanged();
    }
}

void SessionBackend::onTcpReadyRead() {
    m_tcpRxBuf.append(m_socket.readAll());
    processIncomingBuffer(&m_tcpRxBuf);
}

void SessionBackend::onProcessReadyRead() {
    m_procRxBuf.append(m_process.readAllStandardOutput());
    processIncomingBuffer(&m_procRxBuf);
}

void SessionBackend::onProcessFinished(int exitCode, QProcess::ExitStatus) {
    if (m_mode == TransportMode::Process) {
        m_inputInhibited = true;
        m_screen.oia.status = QStringLiteral("JOB_ENDED");
        setStatusBanner(QStringLiteral("Session process exited (code %1)").arg(exitCode));
        emit screenChanged();
        emit connectionChanged();
    }
}

void SessionBackend::processIncomingBuffer(QByteArray *buf) {
    while (true) {
        const int nl = buf->indexOf('\n');
        if (nl < 0)
            break;
        const QByteArray line = buf->left(nl).trimmed();
        buf->remove(0, nl + 1);
        if (!line.isEmpty())
            applyNdjsonLine(line);
    }
}

bool SessionBackend::applyNdjsonLine(const QByteArray &line) {
    WireMessage5250 msg;
    QString err;
    if (!Protocol5250::parseWireLine(line, &msg, &err))
        return false;

    m_lastWireJson = QString::fromUtf8(line);

    if (msg.kind == WireMessage5250::Kind::Error) {
        m_inputInhibited = false;
        m_screen.oia.status = QStringLiteral("INPUT_ERR");
        setStatusBanner(QStringLiteral("Host error: %1").arg(msg.errorMessage));
        m_recorder.recordResultError(msg.errorMessage);
        ++m_revision;
        emit screenChanged();
        return true;
    }

    if (msg.kind == WireMessage5250::Kind::Exit) {
        m_inputInhibited = true;
        m_screen.oia.status = QStringLiteral("SIGNOFF");
        const QString prog = msg.exitProgram.isEmpty() ? QStringLiteral("job") : msg.exitProgram;
        const QString detail = msg.exitReason.isEmpty()
                                   ? QStringLiteral("Program %1 ended (status %2, %3 steps)")
                                         .arg(prog)
                                         .arg(msg.exitStatus)
                                         .arg(msg.exitSteps)
                                   : QStringLiteral("Program %1 ended (status %2): %3")
                                         .arg(prog)
                                         .arg(msg.exitStatus)
                                         .arg(msg.exitReason);
        setStatusBanner(detail);
        m_recorder.recordResultExit(prog, msg.exitStatus, msg.exitReason);
        ++m_revision;
        emit screenChanged();
        return true;
    }

    m_screen = msg.screen;
    m_inputInhibited = (m_screen.op == QLatin1String("write") ||
                        m_screen.oia.status == QLatin1String("DISPLAY"));
    if (!m_screen.oia.message.isEmpty())
        setStatusBanner(m_screen.oia.message);

    for (int i = 0; i < m_screen.fields.size(); ++i)
        syncFieldToScreenBuffer(i);

    m_recorder.recordResultScreen(m_screen);
    focusFirstEditableOrOia();
    ++m_revision;
    emit screenChanged();
    emit cursorChanged();
    return true;
}

void SessionBackend::writeWireLine(const QByteArray &line) {
    if (m_mode == TransportMode::Tcp && m_socket.state() == QAbstractSocket::ConnectedState) {
        m_socket.write(line);
        m_socket.flush();
    } else if (m_mode == TransportMode::Process && m_process.state() == QProcess::Running) {
        m_process.write(line);
    }
}

void SessionBackend::requestSnapshot() {
    if (m_mode == TransportMode::Demo) {
        if (m_demoScreenId == 2)
            applyNdjsonLine(Protocol5250::demoMainScreenJson(QStringLiteral("Snapshot refreshed.")));
        else if (m_demoScreenId == 0)
            applyNdjsonLine(Protocol5250::demoDeptsScreenJson(QStringLiteral("Snapshot refreshed.")));
        else
            applyNdjsonLine(Protocol5250::demoNewEmpScreenJson(m_demoDept, QStringLiteral("Snapshot refreshed.")));
        return;
    }
    writeWireLine(Protocol5250::buildSnapshotLine());
}

void SessionBackend::sendAid(const QString &aidName) {
    if (m_inputInhibited && m_mode != TransportMode::Demo)
        return;

    const QString effectiveAid = aidName.isEmpty() ? QStringLiteral("Enter") : aidName;
    if (m_recorder.isRecording())
        m_recorder.recordSubmit(m_screen, effectiveAid);

    if (m_mode == TransportMode::Demo) {
        handleDemoAid(effectiveAid);
        return;
    }

    const QByteArray payload = Protocol5250::buildInputLine(effectiveAid, m_screen.fields, false);
    m_lastWireJson = QString::fromUtf8(payload.trimmed());
    m_inputInhibited = true;
    m_screen.oia.status = QStringLiteral("X SYSTEM");
    ++m_revision;
    emit screenChanged();
    writeWireLine(payload);
}

int SessionBackend::findCommandLineField() const {
    for (int i = 0; i < m_screen.fields.size(); ++i) {
        const Field5250 &f = m_screen.fields[i];
        if (!f.isEditable() || f.sflRrn > 0)
            continue;
        if (f.name.compare(QLatin1String("CMD"), Qt::CaseInsensitive) == 0 ||
            f.name.compare(QLatin1String("CMDLINE"), Qt::CaseInsensitive) == 0) {
            return i;
        }
    }
    for (int i = 0; i < m_screen.fields.size(); ++i) {
        const Field5250 &f = m_screen.fields[i];
        if (!f.isEditable() || f.sflRrn > 0)
            continue;
        if (f.row >= 1 && f.row <= m_screen.lines.size()) {
            const int arrowIdx = m_screen.lines[f.row - 1].indexOf(QLatin1String("===>"));
            if (arrowIdx >= 0 && f.col >= arrowIdx + 4)
                return i;
        }
    }
    return -1;
}

bool SessionBackend::launchCommand(const QString &command, bool promptWithF4) {
    if (m_inputInhibited && m_mode != TransportMode::Demo)
        return false;

    const QString trimmed = command.trimmed();
    if (trimmed.isEmpty())
        return false;

    const int cmdIdx = findCommandLineField();
    if (cmdIdx < 0) {
        setStatusBanner(QStringLiteral("No command line (===>) on current screen for %1 — press F3/F12 first")
                            .arg(trimmed));
        return false;
    }

    Field5250 &f = m_screen.fields[cmdIdx];
    f.value = trimmed.left(f.len);
    f.modified = true;
    m_activeFieldIndex = cmdIdx;
    m_cursorRow = f.row;
    m_cursorCol = f.col + qMin(f.value.size(), qMax(0, f.len - 1));
    syncFieldToScreenBuffer(cmdIdx);
    emit cursorChanged();

    sendAid(promptWithF4 ? QStringLiteral("F4") : QStringLiteral("Enter"));
    return true;
}

void SessionBackend::sendCommand(const QString &command) {
    const QString trimmed = command.trimmed();
    if (trimmed.isEmpty())
        return;
    if (m_mode == TransportMode::Demo) {
        const QString up = trimmed.toUpper();
        if (up == QLatin1String("GO MAIN") || up == QLatin1String("MAIN")) {
            m_demoScreenId = 2;
            applyNdjsonLine(Protocol5250::demoMainScreenJson());
        } else if (up.startsWith(QLatin1String("DEPTS")) || up.startsWith(QLatin1String("WRKLIBPDM"))) {
            m_demoScreenId = 0;
            applyNdjsonLine(Protocol5250::demoDeptsScreenJson(
                QStringLiteral("Demo command '%1' — connect to ibmitermd for live PDM").arg(trimmed)));
        } else {
            applyNdjsonLine(Protocol5250::demoMainScreenJson(
                QStringLiteral("Demo command '%1' — connect to ibmitermd --tcp 5250 for live execution").arg(trimmed)));
        }
        return;
    }
    const QByteArray payload = Protocol5250::buildCommandLine(trimmed);
    m_lastWireJson = QString::fromUtf8(payload.trimmed());
    m_inputInhibited = true;
    m_screen.oia.status = QStringLiteral("X SYSTEM");
    ++m_revision;
    emit screenChanged();
    writeWireLine(payload);
}

void SessionBackend::sendQuit() {
    if (m_mode == TransportMode::Demo) {
        setStatusBanner(QStringLiteral("Demo session reset."));
        startDemo();
        return;
    }
    writeWireLine(Protocol5250::buildQuitLine());
    disconnectSession();
}

void SessionBackend::resetErrorState() {
    if (m_mode == TransportMode::Demo) {
        m_inputInhibited = false;
        m_screen.oia.status = QStringLiteral("INPUT_READY");
    }
    if (m_activeFieldIndex >= 0 && !m_inputInhibited) {
        Field5250 &f = m_screen.fields[m_activeFieldIndex];
        f.value = f.originalValue;
        f.modified = false;
        m_cursorCol = f.col;
        syncFieldToScreenBuffer(m_activeFieldIndex);
    }
    setStatusBanner(QStringLiteral("Input reset."));
    ++m_revision;
    emit screenChanged();
    emit cursorChanged();
}

void SessionBackend::copyScreenText() const {
    if (QClipboard *cb = QGuiApplication::clipboard())
        cb->setText(m_screen.lines.join(QLatin1Char('\n')));
}

bool SessionBackend::activateSubfileRow(int row1) {
    if (m_inputInhibited && m_mode != TransportMode::Demo)
        return false;
    int targetIdx = -1;
    for (int i = 0; i < m_screen.fields.size(); ++i) {
        const Field5250 &f = m_screen.fields[i];
        if (f.isEditable() && f.row == row1 &&
            (f.sflRrn > 0 || f.name.startsWith(QLatin1String("OPT"), Qt::CaseInsensitive))) {
            targetIdx = i;
            break;
        }
    }
    if (targetIdx < 0)
        return false;

    const QString allText = m_screen.lines.join(QLatin1Char('\n'));
    const bool prefer12 = (formatName().compare(QLatin1String("WRKLIBPDM"), Qt::CaseInsensitive) == 0) ||
                          (allText.contains(QLatin1String("12=Work with"), Qt::CaseInsensitive) &&
                           !allText.contains(QLatin1String("5=Display"), Qt::CaseInsensitive));
    Field5250 &f = m_screen.fields[targetIdx];
    f.value = (prefer12 ? QStringLiteral("12") : QStringLiteral("5")).left(f.len);
    f.modified = true;
    syncFieldToScreenBuffer(targetIdx);
    sendAid(QStringLiteral("Enter"));
    return true;
}

void SessionBackend::focusFirstEditableOrOia() {
    m_activeFieldIndex = findFieldAt(m_screen.oia.cursorRow, m_screen.oia.cursorCol, true);
    if (m_activeFieldIndex >= 0) {
        m_cursorRow = m_screen.oia.cursorRow;
        m_cursorCol = m_screen.oia.cursorCol;
        return;
    }
    for (int i = 0; i < m_screen.fields.size(); ++i) {
        if (m_screen.fields[i].isEditable()) {
            m_activeFieldIndex = i;
            m_cursorRow = m_screen.fields[i].row;
            m_cursorCol = m_screen.fields[i].col;
            return;
        }
    }
    m_cursorRow = qBound(1, m_screen.oia.cursorRow, m_screen.rows);
    m_cursorCol = qBound(1, m_screen.oia.cursorCol, m_screen.cols);
}

int SessionBackend::findFieldAt(int row1, int col1, bool editableOnly) const {
    for (int i = 0; i < m_screen.fields.size(); ++i) {
        const Field5250 &f = m_screen.fields[i];
        if (editableOnly && !f.isEditable())
            continue;
        if (f.row == row1 && col1 >= f.col && col1 < f.col + f.len)
            return i;
    }
    return -1;
}

void SessionBackend::syncFieldToScreenBuffer(int idx) {
    if (idx < 0 || idx >= m_screen.fields.size())
        return;
    const Field5250 &f = m_screen.fields[idx];
    if (f.row < 1 || f.row > m_screen.rows || f.col < 1 || f.len <= 0)
        return;
    QString &line = m_screen.lines[f.row - 1];
    const int start = f.col - 1;
    const int width = qMin(f.len, m_screen.cols - start);
    if (width <= 0)
        return;

    for (int i = 0; i < width; ++i) {
        QChar ch = QLatin1Char(' ');
        if (!f.hidden && i < f.value.size())
            ch = f.value.at(i);
        line[start + i] = ch;
    }
}

void SessionBackend::focusCell(int row1, int col1) {
    m_cursorRow = qBound(1, row1, m_screen.rows);
    m_cursorCol = qBound(1, col1, m_screen.cols);
    m_activeFieldIndex = findFieldAt(m_cursorRow, m_cursorCol, true);
    emit cursorChanged();
}

void SessionBackend::nextField() {
    const int n = m_screen.fields.size();
    if (n == 0)
        return;
    const int start = (m_activeFieldIndex >= 0) ? (m_activeFieldIndex + 1) % n : 0;
    for (int step = 0; step < n; ++step) {
        const int idx = (start + step) % n;
        if (m_screen.fields[idx].isEditable()) {
            m_activeFieldIndex = idx;
            m_cursorRow = m_screen.fields[idx].row;
            m_cursorCol = m_screen.fields[idx].col;
            emit cursorChanged();
            return;
        }
    }
}

void SessionBackend::prevField() {
    const int n = m_screen.fields.size();
    if (n == 0)
        return;
    const int start = (m_activeFieldIndex >= 0) ? (m_activeFieldIndex - 1 + n) % n : n - 1;
    for (int step = 0; step < n; ++step) {
        const int idx = (start - step + n) % n;
        if (m_screen.fields[idx].isEditable()) {
            m_activeFieldIndex = idx;
            m_cursorRow = m_screen.fields[idx].row;
            m_cursorCol = m_screen.fields[idx].col;
            emit cursorChanged();
            return;
        }
    }
}

void SessionBackend::insertText(const QString &text) {
    if (m_inputInhibited || text.isEmpty())
        return;
    if (m_activeFieldIndex < 0) {
        m_activeFieldIndex = findFieldAt(m_cursorRow, m_cursorCol, true);
        if (m_activeFieldIndex < 0)
            return;
    }

    Field5250 &f = m_screen.fields[m_activeFieldIndex];
    if (!f.isEditable())
        return;

    int offset = qBound(0, m_cursorCol - f.col, f.len - 1);
    for (const QChar rawCh : text) {
        if (rawCh < QLatin1Char(' ') || rawCh == QChar(0x7F))
            continue;
        QChar ch = f.upper ? rawCh.toUpper() : rawCh;
        if (f.numeric && !(ch.isDigit() || ch == QLatin1Char('.') || ch == QLatin1Char('-') ||
                           ch == QLatin1Char('+') || ch == QLatin1Char(' '))) {
            continue;
        }
        while (f.value.size() < offset)
            f.value.append(QLatin1Char(' '));
        if (m_insertMode) {
            if (f.value.size() >= f.len)
                f.value.truncate(f.len - 1);
            f.value.insert(offset, ch);
        } else {
            if (offset < f.value.size())
                f.value[offset] = ch;
            else
                f.value.append(ch);
        }
        f.modified = true;
        ++offset;
        if (offset >= f.len) {
            syncFieldToScreenBuffer(m_activeFieldIndex);
            ++m_revision;
            emit screenChanged();
            nextField();
            return;
        }
    }

    m_cursorRow = f.row;
    m_cursorCol = f.col + offset;
    syncFieldToScreenBuffer(m_activeFieldIndex);
    ++m_revision;
    emit screenChanged();
    emit cursorChanged();
}

void SessionBackend::backspace() {
    if (m_inputInhibited || m_activeFieldIndex < 0)
        return;
    Field5250 &f = m_screen.fields[m_activeFieldIndex];
    int offset = m_cursorCol - f.col;
    if (offset <= 0)
        return;
    --offset;
    if (offset < f.value.size())
        f.value.remove(offset, 1);
    f.modified = true;
    m_cursorCol = f.col + offset;
    syncFieldToScreenBuffer(m_activeFieldIndex);
    ++m_revision;
    emit screenChanged();
    emit cursorChanged();
}

void SessionBackend::deleteChar() {
    if (m_inputInhibited || m_activeFieldIndex < 0)
        return;
    Field5250 &f = m_screen.fields[m_activeFieldIndex];
    int offset = m_cursorCol - f.col;
    if (offset >= 0 && offset < f.value.size()) {
        f.value.remove(offset, 1);
        f.modified = true;
        syncFieldToScreenBuffer(m_activeFieldIndex);
        ++m_revision;
        emit screenChanged();
    }
}

void SessionBackend::eraseToEndOfField() {
    if (m_inputInhibited || m_activeFieldIndex < 0)
        return;
    Field5250 &f = m_screen.fields[m_activeFieldIndex];
    int offset = qBound(0, m_cursorCol - f.col, f.len);
    if (offset < f.value.size())
        f.value.truncate(offset);
    f.modified = true;
    syncFieldToScreenBuffer(m_activeFieldIndex);
    ++m_revision;
    emit screenChanged();
    nextField();
}

void SessionBackend::moveLeft() {
    if (m_cursorCol > 1)
        --m_cursorCol;
    m_activeFieldIndex = findFieldAt(m_cursorRow, m_cursorCol, true);
    emit cursorChanged();
}

void SessionBackend::moveRight() {
    if (m_cursorCol < m_screen.cols)
        ++m_cursorCol;
    m_activeFieldIndex = findFieldAt(m_cursorRow, m_cursorCol, true);
    emit cursorChanged();
}

void SessionBackend::moveUp() {
    if (m_cursorRow > 1)
        --m_cursorRow;
    m_activeFieldIndex = findFieldAt(m_cursorRow, m_cursorCol, true);
    emit cursorChanged();
}

void SessionBackend::moveDown() {
    if (m_cursorRow < m_screen.rows)
        ++m_cursorRow;
    m_activeFieldIndex = findFieldAt(m_cursorRow, m_cursorCol, true);
    emit cursorChanged();
}

void SessionBackend::moveHome() {
    if (m_activeFieldIndex >= 0) {
        m_cursorCol = m_screen.fields[m_activeFieldIndex].col;
        emit cursorChanged();
    } else {
        focusFirstEditableOrOia();
        emit cursorChanged();
    }
}

void SessionBackend::moveEnd() {
    if (m_activeFieldIndex >= 0) {
        const Field5250 &f = m_screen.fields[m_activeFieldIndex];
        const int trimmedLen = f.value.trimmed().size();
        m_cursorCol = f.col + qMin(trimmedLen, qMax(0, f.len - 1));
        emit cursorChanged();
    }
}

void SessionBackend::toggleInsert() {
    m_insertMode = !m_insertMode;
    emit cursorChanged();
}

void SessionBackend::handleDemoAid(const QString &aidName) {
    const QByteArray wire = Protocol5250::buildInputLine(aidName, m_screen.fields, false);
    if (m_demoScreenId == 2) {
        if (aidName == QLatin1String("F3") || aidName == QLatin1String("F12")) {
            applyNdjsonLine(Protocol5250::demoMainScreenJson(
                QStringLiteral("Use option 90 or type SIGNOFF to sign off.")));
            return;
        }
        QString cmd;
        for (const Field5250 &f : m_screen.fields) {
            if (f.name == QLatin1String("CMD"))
                cmd = f.value.trimmed().toUpper();
        }
        if (aidName == QLatin1String("F4") && !cmd.isEmpty()) {
            applyNdjsonLine(Protocol5250::demoMainScreenJson(
                QStringLiteral("F4 Prompt dispatched for '%1' — connect to ibmitermd or PUB400 for live prompt")
                    .arg(cmd)));
            return;
        }
        if (cmd == QLatin1String("1") || cmd == QLatin1String("WRKLIBPDM") || cmd == QLatin1String("DEPTS")) {
            m_demoScreenId = 0;
            applyNdjsonLine(Protocol5250::demoDeptsScreenJson(
                cmd == QLatin1String("1") ? QString()
                                          : QStringLiteral("Demo command '%1' — connect to ibmitermd for live PDM").arg(cmd)));
            return;
        }
        if (cmd == QLatin1String("2")) {
            m_demoScreenId = 1;
            applyNdjsonLine(Protocol5250::demoNewEmpScreenJson(m_demoDept));
            return;
        }
        if (cmd == QLatin1String("GO MAIN") || cmd == QLatin1String("MAIN")) {
            applyNdjsonLine(Protocol5250::demoMainScreenJson(QStringLiteral("IBM i Main Menu refreshed.")));
            return;
        }
        applyNdjsonLine(Protocol5250::demoMainScreenJson(
            QStringLiteral("Demo: %1 (%2) — enter 1 for DEPTS, 2 for NEWEMP, or connect to ibmitermd")
                .arg(aidName, cmd.isEmpty() ? QStringLiteral("none") : cmd)));
        return;
    }
    if (m_demoScreenId == 0) {
        if (aidName == QLatin1String("F6")) {
            m_demoScreenId = 1;
            applyNdjsonLine(Protocol5250::demoNewEmpScreenJson(m_demoDept));
            m_lastWireJson = QString::fromUtf8(wire.trimmed());
            emit screenChanged();
            return;
        }
        if (aidName == QLatin1String("F3") || aidName == QLatin1String("F12")) {
            m_demoScreenId = 2;
            applyNdjsonLine(Protocol5250::demoMainScreenJson(
                QStringLiteral("Returned to MAIN via %1.").arg(aidName)));
            return;
        }
        static const char *const kDemoDepts[] = {"A00", "B01", "C01", "D11", "E01"};
        for (const Field5250 &f : m_screen.fields) {
            if (f.name == QLatin1String("OPT") && f.sflRrn >= 1 && f.sflRrn <= 5) {
                const QString opt = f.value.trimmed();
                if (opt == QLatin1String("6")) {
                    m_demoDept = QString::fromLatin1(kDemoDepts[f.sflRrn - 1]);
                    m_demoScreenId = 1;
                    applyNdjsonLine(Protocol5250::demoNewEmpScreenJson(
                        m_demoDept, QStringLiteral("Opened NEWEMP for department %1 via subfile RRN %2")
                                        .arg(m_demoDept)
                                        .arg(f.sflRrn)));
                    return;
                }
                if (!opt.isEmpty()) {
                    const QString dept = QString::fromLatin1(kDemoDepts[f.sflRrn - 1]);
                    applyNdjsonLine(Protocol5250::demoDeptsScreenJson(
                        QStringLiteral("Option %1 selected for dept %2 (RRN %3) — sent NDJSON input")
                            .arg(opt, dept)
                            .arg(f.sflRrn)));
                    return;
                }
            }
        }
        applyNdjsonLine(Protocol5250::demoDeptsScreenJson(
            QStringLiteral("AID %1 processed. Double-click a row or press F6 / F3.").arg(aidName)));
    } else {
        if (aidName == QLatin1String("F12") || aidName == QLatin1String("F3")) {
            m_demoScreenId = 0;
            applyNdjsonLine(Protocol5250::demoDeptsScreenJson(
                QStringLiteral("Returned from NEWEMP via %1.").arg(aidName)));
            return;
        }
        if (aidName == QLatin1String("Enter")) {
            QString empNo, first, last;
            for (const Field5250 &f : m_screen.fields) {
                if (f.name == QLatin1String("EMPNO")) empNo = f.value.trimmed();
                if (f.name == QLatin1String("FIRSTNME")) first = f.value.trimmed();
                if (f.name == QLatin1String("LASTNAME")) last = f.value.trimmed();
            }
            m_demoScreenId = 0;
            applyNdjsonLine(Protocol5250::demoDeptsScreenJson(
                QStringLiteral("Employee %1 (%2 %3) submitted in demo mode -> NDJSON ready!")
                    .arg(empNo.isEmpty() ? QStringLiteral("000390") : empNo,
                         first.isEmpty() ? QStringLiteral("ADA") : first,
                         last.isEmpty() ? QStringLiteral("LOVELACE") : last)));
            return;
        }
        applyNdjsonLine(Protocol5250::demoNewEmpScreenJson(
            m_demoDept, QStringLiteral("AID %1 dispatched on NEWEMPR.").arg(aidName)));
    }
}
