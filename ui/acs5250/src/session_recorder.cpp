#include "session_recorder.h"

#include <QClipboard>
#include <QDateTime>
#include <QFile>
#include <QGuiApplication>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QMap>
#include <QRegularExpression>
#include <QUrl>

SessionRecorder::SessionRecorder(QObject *parent) : QObject(parent) {}

void SessionRecorder::setOutputPath(const QString &path) {
    const QString trimmed = path.trimmed();
    if (trimmed != m_outputPath) {
        m_outputPath = trimmed;
        emit stateChanged();
    }
}

void SessionRecorder::start() {
    if (!m_recording) {
        m_recording = true;
        m_pendingResultIndex = -1;
        m_lastError.clear();
        emit stateChanged();
    }
}

void SessionRecorder::stop() {
    if (m_recording) {
        m_recording = false;
        m_pendingResultIndex = -1;
        flushOutputFile();
        emit stateChanged();
    }
}

void SessionRecorder::toggle() {
    if (m_recording)
        stop();
    else
        start();
}

void SessionRecorder::clear() {
    m_steps.clear();
    m_pendingResultIndex = -1;
    m_lastError.clear();
    emit stateChanged();
}

QString SessionRecorder::collapseSpaces(const QString &text) {
    static const QRegularExpression wsRe(QStringLiteral(R"re(\s+)re"));
    return text.trimmed().replace(wsRe, QStringLiteral(" "));
}

QString SessionRecorder::sanitizeComment(const QString &text) {
    QString s = text;
    s.replace(QLatin1Char('\r'), QLatin1Char(' '));
    s.replace(QLatin1Char('\n'), QLatin1Char(' '));
    return collapseSpaces(s);
}

QString SessionRecorder::sanitizeScriptName(const QString &name, const QString &fallback) {
    QString out;
    out.reserve(name.size());
    for (const QChar ch : name.trimmed()) {
        if (ch.isLetterOrNumber() || ch == QLatin1Char('_') || ch == QLatin1Char('$') ||
            ch == QLatin1Char('#') || ch == QLatin1Char('@') || ch == QLatin1Char('*')) {
            out.append(ch);
        }
    }
    return out.isEmpty() ? fallback : out.left(31);
}

QString SessionRecorder::quoteScriptValue(const QString &raw) {
    QString clean = raw;
    clean.replace(QLatin1Char('\r'), QLatin1Char(' '));
    clean.replace(QLatin1Char('\n'), QLatin1Char(' '));

    // Matches dsp_split_tokens() in c/src/ibmi_dsp.c: quotes strip matching
    // delimiters with no backslash escapes, and adjacent quoted segments join
    // into a single token.
    if (!clean.contains(QLatin1Char('"'))) {
        return QLatin1Char('"') + clean + QLatin1Char('"');
    }
    if (!clean.contains(QLatin1Char('\''))) {
        return QLatin1Char('\'') + clean + QLatin1Char('\'');
    }

    QString out;
    const QStringList parts = clean.split(QLatin1Char('"'), Qt::KeepEmptyParts);
    for (int i = 0; i < parts.size(); ++i) {
        if (!parts[i].isEmpty()) {
            out.append(QLatin1Char('"'));
            out.append(parts[i]);
            out.append(QLatin1Char('"'));
        }
        if (i + 1 < parts.size()) {
            out.append(QStringLiteral("'\"'"));
        }
    }
    return out.isEmpty() ? QStringLiteral("\"\"") : out;
}

QString SessionRecorder::inferSflFormat(const QString &formatName) {
    static const QRegularExpression suffixDigits(QStringLiteral(R"re((\d+)$)re"));
    const QRegularExpressionMatch m = suffixDigits.match(formatName.trimmed());
    if (m.hasMatch())
        return QStringLiteral("SFL%1").arg(m.captured(1));
    return QStringLiteral("SFL01");
}

QString SessionRecorder::extractScreenTitle(const Screen5250 &screen) {
    if (!screen.lines.isEmpty()) {
        const QString first = collapseSpaces(screen.lines.first());
        if (!first.isEmpty())
            return first;
    }
    for (const QString &line : screen.lines) {
        const QString t = collapseSpaces(line);
        if (!t.isEmpty())
            return t;
    }
    return screen.oia.format.isEmpty() ? screen.format : screen.oia.format;
}

QString SessionRecorder::extractKeyLine(const Screen5250 &screen) {
    if (!screen.oia.message.trimmed().isEmpty())
        return collapseSpaces(screen.oia.message);

    if (screen.lines.size() >= 24) {
        const QString bottom = collapseSpaces(screen.lines[23]);
        if (!bottom.isEmpty())
            return bottom;
    }
    if (screen.lines.size() >= 2) {
        const QString second = collapseSpaces(screen.lines[1]);
        if (!second.isEmpty())
            return second;
    }
    for (int i = 2; i < screen.lines.size(); ++i) {
        const QString t = collapseSpaces(screen.lines[i]);
        if (!t.isEmpty())
            return t;
    }
    return QString();
}

QString SessionRecorder::inferFieldLabel(const Screen5250 &screen, const Field5250 &field) {
    if (field.sflRrn > 0) {
        if (field.name.startsWith(QLatin1String("OPT"), Qt::CaseInsensitive))
            return QStringLiteral("Opt");
        return field.name;
    }
    if (field.row >= 1 && field.row <= screen.lines.size() && field.col > 1) {
        const QString left = screen.lines[field.row - 1].left(field.col - 1);
        static const QRegularExpression multiGap(QStringLiteral(R"re(\s{3,})re"));
        const QStringList chunks = left.split(multiGap, Qt::SkipEmptyParts);
        if (!chunks.isEmpty()) {
            QString cand = chunks.last().trimmed();
            static const QRegularExpression trailDots(QStringLiteral(R"re([\s.:]+$)re"));
            cand.remove(trailDots);
            cand = collapseSpaces(cand);
            if (!cand.isEmpty())
                return cand;
        }
    }
    return field.name;
}

void SessionRecorder::recordSubmit(const Screen5250 &screen, const QString &aidName) {
    if (!m_recording)
        return;

    RecordedStep step;
    step.stepNumber = m_steps.size() + 1;
    step.timestampIso = QDateTime::currentDateTimeUtc().toString(Qt::ISODate);
    const QString rawFmt = !screen.format.isEmpty() ? screen.format : screen.oia.format;
    step.format = rawFmt.isEmpty() ? QStringLiteral("SCREEN") : rawFmt;
    step.sflFormat = inferSflFormat(step.format);
    step.aid = aidName.trimmed().isEmpty() ? QStringLiteral("Enter") : aidName.trimmed();
    step.screenTitle = extractScreenTitle(screen);
    step.screenKeyLine = extractKeyLine(screen);

    for (const Field5250 &f : screen.fields) {
        if (!f.isEditable())
            continue;
        const bool dirty = f.modified || (f.value != f.originalValue);
        if (!dirty)
            continue;
        RecordedFieldEdit edit;
        edit.name = f.name;
        edit.label = inferFieldLabel(screen, f);
        edit.row = f.row;
        edit.col = f.col;
        edit.value = f.value;
        edit.sflRrn = f.sflRrn;
        edit.hidden = f.hidden;
        step.edits.append(edit);
    }

    m_steps.append(step);
    m_pendingResultIndex = m_steps.size() - 1;
    flushOutputFile();
    emit stateChanged();
}

void SessionRecorder::recordResultScreen(const Screen5250 &screen) {
    if (!m_recording || m_pendingResultIndex < 0 || m_pendingResultIndex >= m_steps.size())
        return;

    RecordedStep &step = m_steps[m_pendingResultIndex];
    step.hasResult = true;
    step.resultStatus = QStringLiteral("screen");
    step.resultFormat = !screen.format.isEmpty() ? screen.format : screen.oia.format;
    step.resultTitle = extractScreenTitle(screen);
    step.resultKeyLine = extractKeyLine(screen);
    m_pendingResultIndex = -1;
    flushOutputFile();
    emit stateChanged();
}

void SessionRecorder::recordResultError(const QString &message) {
    if (!m_recording || m_pendingResultIndex < 0 || m_pendingResultIndex >= m_steps.size())
        return;

    RecordedStep &step = m_steps[m_pendingResultIndex];
    step.hasResult = true;
    step.resultStatus = QStringLiteral("error");
    step.resultKeyLine = sanitizeComment(message);
    m_pendingResultIndex = -1;
    flushOutputFile();
    emit stateChanged();
}

void SessionRecorder::recordResultExit(const QString &program, int status, const QString &reason) {
    if (!m_recording || m_pendingResultIndex < 0 || m_pendingResultIndex >= m_steps.size())
        return;

    RecordedStep &step = m_steps[m_pendingResultIndex];
    step.hasResult = true;
    step.resultStatus = QStringLiteral("exit");
    step.resultFormat = program;
    step.resultKeyLine = sanitizeComment(
        reason.isEmpty() ? QStringLiteral("status=%1").arg(status)
                         : QStringLiteral("status=%1 reason=%2").arg(status).arg(reason));
    m_pendingResultIndex = -1;
    flushOutputFile();
    emit stateChanged();
}

QString SessionRecorder::exportScript() const {
    QStringList out;
    out.append(QStringLiteral("# IBM i 5250 Recorded Session (.script for ppcrun --dspf-script)"));
    out.append(QStringLiteral("# Generated: %1  Steps: %2")
                   .arg(QDateTime::currentDateTimeUtc().toString(Qt::ISODate))
                   .arg(m_steps.size()));

    for (const RecordedStep &step : m_steps) {
        out.append(QStringLiteral("#"));
        out.append(QStringLiteral("# Step %1: format=%2 aid=%3 title=%4")
                       .arg(step.stepNumber)
                       .arg(step.format, step.aid, quoteScriptValue(sanitizeComment(step.screenTitle))));
        if (!step.screenKeyLine.isEmpty()) {
            out.append(QStringLiteral("#   screen-line: %1")
                           .arg(quoteScriptValue(sanitizeComment(step.screenKeyLine))));
        }

        // Partition edits into subfile rows (RRN > 0) and regular format fields.
        QMap<int, QVector<RecordedFieldEdit>> sflRows;
        QVector<RecordedFieldEdit> regularEdits;
        for (const RecordedFieldEdit &edit : step.edits) {
            out.append(QStringLiteral("#   field: %1@%2,%3 (%4)=%5%6")
                           .arg(edit.name.isEmpty() ? QStringLiteral("FIELD") : edit.name)
                           .arg(edit.row)
                           .arg(edit.col)
                           .arg(sanitizeComment(edit.label))
                           .arg(quoteScriptValue(edit.value))
                           .arg(edit.sflRrn > 0 ? QStringLiteral(" [RRN=%1]").arg(edit.sflRrn) : QString()));
            if (edit.sflRrn > 0)
                sflRows[edit.sflRrn].append(edit);
            else
                regularEdits.append(edit);
        }

        const QString sflFmt = sanitizeScriptName(step.sflFormat, QStringLiteral("SFL01"));
        for (auto it = sflRows.constBegin(); it != sflRows.constEnd(); ++it) {
            QStringList tokens;
            tokens.append(QStringLiteral("input"));
            tokens.append(sflFmt);
            tokens.append(QStringLiteral("RRN=%1").arg(it.key()));
            for (const RecordedFieldEdit &edit : it.value()) {
                if (edit.name.isEmpty())
                    continue;
                const QString fname = sanitizeScriptName(edit.name, QString());
                if (fname.isEmpty())
                    continue;
                tokens.append(QStringLiteral("%1=%2").arg(fname, quoteScriptValue(edit.value)));
            }
            out.append(tokens.join(QLatin1Char(' ')));
        }

        // Emit expect immediately before exfmt (never before input or at EOF,
        // matching ibmi_dsp_script_load() and ibmi_dsp_script_step_exfmt()).
        const QString fmt = sanitizeScriptName(step.format, QStringLiteral("SCREEN"));
        out.append(QStringLiteral("expect %1").arg(fmt));

        QStringList exfmtTokens;
        exfmtTokens.append(QStringLiteral("exfmt"));
        exfmtTokens.append(fmt);
        exfmtTokens.append(QStringLiteral("AID=%1").arg(sanitizeScriptName(step.aid, QStringLiteral("Enter"))));
        for (const RecordedFieldEdit &edit : regularEdits) {
            if (edit.name.isEmpty())
                continue;
            const QString fname = sanitizeScriptName(edit.name, QString());
            if (fname.isEmpty())
                continue;
            exfmtTokens.append(QStringLiteral("%1=%2").arg(fname, quoteScriptValue(edit.value)));
        }
        out.append(exfmtTokens.join(QLatin1Char(' ')));

        if (step.hasResult) {
            QStringList resParts;
            resParts.append(QStringLiteral("status=%1").arg(step.resultStatus));
            if (!step.resultFormat.isEmpty())
                resParts.append(QStringLiteral("format=%1").arg(step.resultFormat));
            if (!step.resultTitle.isEmpty())
                resParts.append(QStringLiteral("title=%1").arg(quoteScriptValue(sanitizeComment(step.resultTitle))));
            if (!step.resultKeyLine.isEmpty())
                resParts.append(QStringLiteral("line=%1").arg(quoteScriptValue(sanitizeComment(step.resultKeyLine))));
            out.append(QStringLiteral("#   assert-result: %1").arg(resParts.join(QLatin1Char(' '))));
        }
    }

    return out.join(QLatin1Char('\n')) + QLatin1Char('\n');
}

QString SessionRecorder::exportNdjson() const {
    QStringList lines;
    for (const RecordedStep &step : m_steps) {
        QJsonObject root;
        root.insert(QStringLiteral("schema"), QStringLiteral("ibmi-5250-ndjson/1"));
        root.insert(QStringLiteral("type"), QStringLiteral("input"));
        root.insert(QStringLiteral("step"), step.stepNumber);
        root.insert(QStringLiteral("timestamp"), step.timestampIso);
        root.insert(QStringLiteral("format"), step.format);
        root.insert(QStringLiteral("aid"), step.aid);

        QJsonObject regularFields;
        QMap<int, QJsonObject> sflMap;
        QJsonArray modifiedArr;

        for (const RecordedFieldEdit &edit : step.edits) {
            if (!edit.name.isEmpty()) {
                if (edit.sflRrn > 0)
                    sflMap[edit.sflRrn].insert(edit.name, edit.value);
                else
                    regularFields.insert(edit.name, edit.value);
            }

            QJsonObject modObj;
            modObj.insert(QStringLiteral("name"), edit.name);
            modObj.insert(QStringLiteral("label"), edit.label);
            modObj.insert(QStringLiteral("row"), edit.row);
            modObj.insert(QStringLiteral("col"), edit.col);
            modObj.insert(QStringLiteral("value"), edit.value);
            modObj.insert(QStringLiteral("sfl_rrn"), edit.sflRrn);
            modifiedArr.append(modObj);
        }

        root.insert(QStringLiteral("fields"), regularFields);
        if (!sflMap.isEmpty()) {
            QJsonArray sflArr;
            for (auto it = sflMap.constBegin(); it != sflMap.constEnd(); ++it) {
                QJsonObject rowObj;
                rowObj.insert(QStringLiteral("rrn"), it.key());
                rowObj.insert(QStringLiteral("fields"), it.value());
                sflArr.append(rowObj);
            }
            root.insert(QStringLiteral("sfl"), sflArr);
        }
        if (!modifiedArr.isEmpty())
            root.insert(QStringLiteral("modified"), modifiedArr);

        QJsonObject screenSummary;
        screenSummary.insert(QStringLiteral("format"), step.format);
        screenSummary.insert(QStringLiteral("title"), step.screenTitle);
        screenSummary.insert(QStringLiteral("key_line"), step.screenKeyLine);
        root.insert(QStringLiteral("screen"), screenSummary);

        if (step.hasResult) {
            QJsonObject resObj;
            resObj.insert(QStringLiteral("status"), step.resultStatus);
            if (!step.resultFormat.isEmpty())
                resObj.insert(QStringLiteral("format"), step.resultFormat);
            if (!step.resultTitle.isEmpty())
                resObj.insert(QStringLiteral("title"), step.resultTitle);
            if (!step.resultKeyLine.isEmpty())
                resObj.insert(QStringLiteral("key_line"), step.resultKeyLine);
            root.insert(QStringLiteral("result"), resObj);
        }

        lines.append(QString::fromUtf8(QJsonDocument(root).toJson(QJsonDocument::Compact)));
    }

    if (lines.isEmpty())
        return QString();
    return lines.join(QLatin1Char('\n')) + QLatin1Char('\n');
}

QString SessionRecorder::defaultFilename(const QString &ext) const {
    const QString stamp = QDateTime::currentDateTime().toString(QStringLiteral("yyyyMMdd-HHmmss"));
    const QString cleanExt = ext.startsWith(QLatin1Char('.')) ? ext.mid(1) : ext;
    return QStringLiteral("session-%1.%2").arg(stamp, cleanExt.isEmpty() ? QStringLiteral("script") : cleanExt);
}

bool SessionRecorder::saveToFile(const QString &pathOrUrl, const QString &formatHint) const {
    QString localPath = pathOrUrl.trimmed();
    if (localPath.isEmpty()) {
        m_lastError = QStringLiteral("Empty export file path");
        return false;
    }

    if (localPath.startsWith(QLatin1String("file://"), Qt::CaseInsensitive)) {
        localPath = QUrl(localPath).toLocalFile();
    }

    QString fmt = formatHint.trimmed().toLower();
    if (fmt.isEmpty()) {
        if (localPath.endsWith(QLatin1String(".ndjson"), Qt::CaseInsensitive) ||
            localPath.endsWith(QLatin1String(".json"), Qt::CaseInsensitive)) {
            fmt = QStringLiteral("ndjson");
        } else {
            fmt = QStringLiteral("script");
        }
    }

    const QString content = (fmt == QLatin1String("ndjson")) ? exportNdjson() : exportScript();
    QFile file(localPath);
    if (!file.open(QIODevice::WriteOnly | QIODevice::Truncate | QIODevice::Text)) {
        m_lastError = QStringLiteral("Cannot write %1: %2").arg(localPath, file.errorString());
        return false;
    }
    const QByteArray bytes = content.toUtf8();
    if (file.write(bytes) != bytes.size()) {
        m_lastError = QStringLiteral("Short write on %1: %2").arg(localPath, file.errorString());
        return false;
    }
    file.close();
    m_lastError.clear();
    return true;
}

void SessionRecorder::copyToClipboard(const QString &formatHint) const {
    if (QClipboard *cb = QGuiApplication::clipboard()) {
        const QString fmt = formatHint.trimmed().toLower();
        cb->setText((fmt == QLatin1String("ndjson")) ? exportNdjson() : exportScript());
    }
}

bool SessionRecorder::flushOutputFile() const {
    if (m_outputPath.isEmpty() || m_steps.isEmpty())
        return true;
    return saveToFile(m_outputPath);
}
