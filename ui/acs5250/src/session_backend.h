#pragma once

#include "protocol.h"
#include "session_recorder.h"

#include <QObject>
#include <QProcess>
#include <QTcpSocket>
#include <QVariantList>

class SessionBackend : public QObject {
    Q_OBJECT
    Q_PROPERTY(QString host READ host WRITE setHost NOTIFY connectionChanged)
    Q_PROPERTY(int port READ port WRITE setPort NOTIFY connectionChanged)
    Q_PROPERTY(QString mode READ mode NOTIFY connectionChanged)
    Q_PROPERTY(bool connected READ connected NOTIFY connectionChanged)
    Q_PROPERTY(bool inputInhibited READ inputInhibited NOTIFY screenChanged)
    Q_PROPERTY(bool insertMode READ insertMode NOTIFY cursorChanged)
    Q_PROPERTY(QString systemName READ systemName NOTIFY screenChanged)
    Q_PROPERTY(QString formatName READ formatName NOTIFY screenChanged)
    Q_PROPERTY(QString oiaStatus READ oiaStatus NOTIFY screenChanged)
    Q_PROPERTY(QString oiaIndicators READ oiaIndicators NOTIFY screenChanged)
    Q_PROPERTY(QString statusBanner READ statusBanner NOTIFY connectionChanged)
    Q_PROPERTY(int cursorRow READ cursorRow NOTIFY cursorChanged)
    Q_PROPERTY(int cursorCol READ cursorCol NOTIFY cursorChanged)
    Q_PROPERTY(int screenRows READ screenRows NOTIFY screenChanged)
    Q_PROPERTY(int screenCols READ screenCols NOTIFY screenChanged)
    Q_PROPERTY(QVariantList activeKeys READ activeKeys NOTIFY screenChanged)
    Q_PROPERTY(QString lastWireJson READ lastWireJson NOTIFY screenChanged)
    Q_PROPERTY(int revision READ revision NOTIFY screenChanged)
    Q_PROPERTY(SessionRecorder *recorder READ recorder CONSTANT)

public:
    enum class TransportMode {
        Demo,
        Tcp,
        Process
    };

    explicit SessionBackend(QObject *parent = nullptr);
    ~SessionBackend() override;

    QString host() const { return m_host; }
    void setHost(const QString &h);
    int port() const { return m_port; }
    void setPort(int p);

    QString mode() const;
    bool connected() const;
    bool inputInhibited() const { return m_inputInhibited; }
    bool insertMode() const { return m_insertMode; }
    QString systemName() const { return m_screen.oia.system.isEmpty() ? QStringLiteral("LINUXIBMI") : m_screen.oia.system; }
    QString formatName() const { return m_screen.oia.format.isEmpty() ? m_screen.format : m_screen.oia.format; }
    QString oiaStatus() const { return m_screen.oia.status; }
    QString oiaIndicators() const;
    QString statusBanner() const { return m_statusBanner; }
    int cursorRow() const { return m_cursorRow; }
    int cursorCol() const { return m_cursorCol; }
    int screenRows() const { return m_screen.rows; }
    int screenCols() const { return m_screen.cols; }
    QVariantList activeKeys() const;
    QString lastWireJson() const { return m_lastWireJson; }
    int revision() const { return m_revision; }

    const Screen5250 &screen() const { return m_screen; }
    int activeFieldIndex() const { return m_activeFieldIndex; }
    SessionRecorder *recorder() { return &m_recorder; }
    const SessionRecorder *recorder() const { return &m_recorder; }

    Q_INVOKABLE void connectTcp(const QString &host, int port);
    Q_INVOKABLE void reconnect();
    Q_INVOKABLE void disconnectSession();
    Q_INVOKABLE void startDemo();
    Q_INVOKABLE bool launchProcess(const QString &program, const QStringList &arguments);

    Q_INVOKABLE void requestSnapshot();
    Q_INVOKABLE void sendAid(const QString &aidName);
    Q_INVOKABLE void sendCommand(const QString &command);
    Q_INVOKABLE bool launchCommand(const QString &command, bool promptWithF4 = false);
    Q_INVOKABLE void sendQuit();
    Q_INVOKABLE void resetErrorState();
    Q_INVOKABLE void copyScreenText() const;
    Q_INVOKABLE bool activateSubfileRow(int row1);

    // Interactive 5250 field & cursor operations
    Q_INVOKABLE void focusCell(int row1, int col1);
    Q_INVOKABLE void nextField();
    Q_INVOKABLE void prevField();
    Q_INVOKABLE void insertText(const QString &text);
    Q_INVOKABLE void backspace();
    Q_INVOKABLE void deleteChar();
    Q_INVOKABLE void eraseToEndOfField();
    Q_INVOKABLE void moveLeft();
    Q_INVOKABLE void moveRight();
    Q_INVOKABLE void moveUp();
    Q_INVOKABLE void moveDown();
    Q_INVOKABLE void moveHome();
    Q_INVOKABLE void moveEnd();
    Q_INVOKABLE void toggleInsert();

    // Direct ingestion helper for tests and offline verification
    bool applyNdjsonLine(const QByteArray &line);

signals:
    void connectionChanged();
    void screenChanged();
    void cursorChanged();

private slots:
    void onTcpConnected();
    void onTcpDisconnected();
    void onTcpReadyRead();
    void onTcpError(QAbstractSocket::SocketError err);
    void onProcessReadyRead();
    void onProcessFinished(int exitCode, QProcess::ExitStatus status);

private:
    void processIncomingBuffer(QByteArray *buf);
    void writeWireLine(const QByteArray &line);
    void focusFirstEditableOrOia();
    int findFieldAt(int row1, int col1, bool editableOnly) const;
    int findCommandLineField() const;
    void syncFieldToScreenBuffer(int idx);
    void handleDemoAid(const QString &aidName);
    void setStatusBanner(const QString &msg);

    TransportMode m_mode = TransportMode::Demo;
    QString m_host = QStringLiteral("127.0.0.1");
    int m_port = 5250;
    QString m_statusBanner = QStringLiteral("Classic 5250 demo — click F-keys on screen or double-click subfile rows");

    QTcpSocket m_socket;
    QByteArray m_tcpRxBuf;

    QProcess m_process;
    QByteArray m_procRxBuf;

    Screen5250 m_screen;
    bool m_inputInhibited = false;
    bool m_insertMode = false;
    int m_activeFieldIndex = -1;
    int m_cursorRow = 1;
    int m_cursorCol = 1;
    QString m_lastWireJson;
    int m_revision = 0;
    SessionRecorder m_recorder;

    // Demo state machine (0=DEPTS, 1=NEWEMP, 2=MAIN)
    int m_demoScreenId = 2;
    QString m_demoDept = QStringLiteral("A00");
};
