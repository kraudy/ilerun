#pragma once

#include "protocol.h"

#include <QObject>
#include <QString>
#include <QVector>

struct RecordedFieldEdit {
    QString name;
    QString label;
    int row = 1;
    int col = 1;
    QString value;
    int sflRrn = 0;
    bool hidden = false;
};

struct RecordedStep {
    int stepNumber = 0;
    QString timestampIso;
    QString format;
    QString sflFormat;
    QString aid;
    QString screenTitle;
    QString screenKeyLine;
    QVector<RecordedFieldEdit> edits;

    bool hasResult = false;
    QString resultStatus; // "screen", "error", "exit"
    QString resultFormat;
    QString resultTitle;
    QString resultKeyLine;
};

class SessionRecorder : public QObject {
    Q_OBJECT
    Q_PROPERTY(bool recording READ isRecording NOTIFY stateChanged)
    Q_PROPERTY(int stepCount READ stepCount NOTIFY stateChanged)
    Q_PROPERTY(QString outputPath READ outputPath WRITE setOutputPath NOTIFY stateChanged)
    Q_PROPERTY(QString lastError READ lastError NOTIFY stateChanged)

public:
    explicit SessionRecorder(QObject *parent = nullptr);

    bool isRecording() const { return m_recording; }
    int stepCount() const { return m_steps.size(); }
    const QVector<RecordedStep> &steps() const { return m_steps; }

    QString outputPath() const { return m_outputPath; }
    void setOutputPath(const QString &path);
    QString lastError() const { return m_lastError; }

    Q_INVOKABLE void start();
    Q_INVOKABLE void stop();
    Q_INVOKABLE void toggle();
    Q_INVOKABLE void clear();

    void recordSubmit(const Screen5250 &screen, const QString &aidName);
    void recordResultScreen(const Screen5250 &screen);
    void recordResultError(const QString &message);
    void recordResultExit(const QString &program, int status, const QString &reason);

    Q_INVOKABLE QString exportScript() const;
    Q_INVOKABLE QString exportNdjson() const;
    Q_INVOKABLE QString defaultFilename(const QString &ext) const;
    Q_INVOKABLE bool saveToFile(const QString &pathOrUrl, const QString &formatHint = QString()) const;
    Q_INVOKABLE void copyToClipboard(const QString &formatHint) const;
    bool flushOutputFile() const;

    // Pure formatting and screen-inspection helpers
    static QString quoteScriptValue(const QString &raw);
    static QString sanitizeScriptName(const QString &name, const QString &fallback);
    static QString inferFieldLabel(const Screen5250 &screen, const Field5250 &field);
    static QString extractScreenTitle(const Screen5250 &screen);
    static QString extractKeyLine(const Screen5250 &screen);
    static QString inferSflFormat(const QString &formatName);

signals:
    void stateChanged();

private:
    static QString collapseSpaces(const QString &text);
    static QString sanitizeComment(const QString &text);

    bool m_recording = false;
    QVector<RecordedStep> m_steps;
    int m_pendingResultIndex = -1;
    QString m_outputPath;
    mutable QString m_lastError;
};
