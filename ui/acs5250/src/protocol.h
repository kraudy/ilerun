#pragma once

#include <QByteArray>
#include <QString>
#include <QStringList>
#include <QVector>
#include <cstdint>

struct Span5250 {
    int row = 1; // 1-based row (1..24)
    int col = 1; // 1-based col (1..80)
    int len = 0;
    QString attrName; // e.g. "white", "green", "turquoise", "blue", "yellow", "red", "pink"
    uint8_t attrByte = 0;
    bool underline = false;
    bool reverse = false;
};

struct Field5250 {
    QString name;
    int row = 1;           // 1-based row (1..24)
    int col = 1;           // 1-based col (1..80)
    int len = 0;           // character width on screen
    QChar usage = 'O';     // 'B', 'I', 'O', 'H'
    QChar fieldType = 'A'; // DDS field type: 'A' alpha, 'S'/'P'/'Y' numeric
    QString value;         // current display/edit value
    QString originalValue;
    bool hidden = false;
    bool modified = false;
    bool numeric = false;
    bool upper = false;
    int sflRrn = 0;        // 0 = normal format field; >0 = subfile row RRN
    uint8_t attr = 0;      // optional 5250 display attribute byte (0x20..0x3F)
    QString attrName;      // optional named attribute ("green"|"white"|"turquoise"|"blue"|"yellow"|"red"|"pink")
    bool hasUnderline = false;
    bool underline = false;
    bool reverse = false;

    bool isEditable() const {
        return (usage == QLatin1Char('B') || usage == QLatin1Char('I')) && len > 0;
    }

    bool shouldUnderline() const {
        return hasUnderline ? underline : isEditable();
    }
};

struct Key5250 {
    QString name; // e.g. "F3", "F12", "Enter", "PageUp"
    QString kind; // "CF", "CA", "AID"
    QString aid;  // e.g. "0x33"
    QString text; // optional DDS key legend text, e.g. "Exit"
    bool active = true;
};

struct Oia5250 {
    QString system = QStringLiteral("LINUXIBMI");
    QString format;
    QString status = QStringLiteral("DISCONNECTED");
    QString message;
    int cursorRow = 1;
    int cursorCol = 1;
    QVector<int> indOn;
};

struct Screen5250 {
    QString schema = QStringLiteral("ibmi-5250-ndjson/1");
    QString op = QStringLiteral("exfmt");
    QString format;
    int rows = 24;
    int cols = 80;
    QStringList lines;     // exact `rows` lines padded/truncated to `cols`
    QStringList lineAttrs; // optional per-row 5250 color names
    QVector<Span5250> spans;
    QVector<Field5250> fields;
    QVector<Key5250> keys;
    Oia5250 oia;
    bool valid = false;
};

struct WireMessage5250 {
    enum class Kind {
        Invalid,
        Screen,
        Error,
        Exit
    };

    Kind kind = Kind::Invalid;
    QString schema;
    Screen5250 screen;
    QString errorMessage;
    QString exitProgram;
    int exitStatus = 0;
    qint64 exitSteps = 0;
    QString exitReason;
};

namespace Protocol5250 {

bool parseWireLine(const QByteArray &line, WireMessage5250 *out, QString *errOut = nullptr);
bool parseScreenLine(const QByteArray &line, Screen5250 *out, QString *errOut = nullptr);

QByteArray buildInputLine(const QString &aidName, const QVector<Field5250> &fields,
                          bool includeUnmodifiedEditable = false);
QByteArray buildSnapshotLine();
QByteArray buildQuitLine();
QByteArray buildCommandLine(const QString &command);

void normalizeLines(Screen5250 *screen);

// Built-in authentic IBM i / PUB400 demo screens (MAIN, WRKLIBPDM, WRKOBJPDM, DEPTS, NEWEMP)
QByteArray demoMainScreenJson(const QString &statusMsg = {});
QByteArray demoDeptsScreenJson(const QString &statusMsg = {});
QByteArray demoNewEmpScreenJson(const QString &deptCode, const QString &statusMsg = {});

} // namespace Protocol5250
