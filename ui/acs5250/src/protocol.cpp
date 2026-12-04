#include "protocol.h"

#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QMap>

namespace Protocol5250 {

static uint8_t parseAttrByte(const QJsonValue &val) {
    if (val.isDouble()) {
        int v = val.toInt(0);
        return (v >= 0 && v <= 0xFF) ? static_cast<uint8_t>(v) : 0;
    }
    if (val.isString()) {
        QString s = val.toString().trimmed();
        bool ok = false;
        uint v = s.startsWith(QLatin1String("0x"), Qt::CaseInsensitive)
                     ? s.mid(2).toUInt(&ok, 16)
                     : s.toUInt(&ok, 0);
        if (ok && v <= 0xFF)
            return static_cast<uint8_t>(v);
    }
    return 0;
}

static QString parseAttrName(const QJsonValue &val) {
    if (!val.isString())
        return QString();
    const QString s = val.toString().trimmed().toLower();
    if (s.startsWith(QLatin1String("0x")))
        return QString();
    return s;
}

void normalizeLines(Screen5250 *screen) {
    if (!screen)
        return;
    if (screen->rows <= 0 || screen->rows > 48)
        screen->rows = 24;
    if (screen->cols <= 0 || screen->cols > 160)
        screen->cols = 80;
    while (screen->lines.size() < screen->rows)
        screen->lines.append(QString(screen->cols, QLatin1Char(' ')));
    if (screen->lines.size() > screen->rows)
        screen->lines.resize(screen->rows);
    for (int r = 0; r < screen->rows; ++r) {
        QString &ln = screen->lines[r];
        if (ln.size() < screen->cols)
            ln.append(QString(screen->cols - ln.size(), QLatin1Char(' ')));
        else if (ln.size() > screen->cols)
            ln.truncate(screen->cols);
    }
}

bool parseWireLine(const QByteArray &line, WireMessage5250 *out, QString *errOut) {
    if (!out)
        return false;
    *out = WireMessage5250{};

    QJsonParseError perr{};
    const QJsonDocument doc = QJsonDocument::fromJson(line.trimmed(), &perr);
    if (perr.error != QJsonParseError::NoError || !doc.isObject()) {
        if (errOut)
            *errOut = QStringLiteral("Invalid JSON: %1").arg(perr.errorString());
        return false;
    }

    const QJsonObject root = doc.object();
    out->schema = root.value(QStringLiteral("schema")).toString(QStringLiteral("ibmi-5250-ndjson/1"));
    const QString type = root.value(QStringLiteral("type")).toString();

    if (type == QLatin1String("error")) {
        out->kind = WireMessage5250::Kind::Error;
        out->errorMessage = root.value(QStringLiteral("message")).toString(QStringLiteral("Unknown host error"));
        return true;
    }

    if (type == QLatin1String("exit")) {
        out->kind = WireMessage5250::Kind::Exit;
        out->exitProgram = root.value(QStringLiteral("program")).toString();
        out->exitStatus = root.value(QStringLiteral("status")).toInt(0);
        out->exitSteps = static_cast<qint64>(root.value(QStringLiteral("steps")).toDouble(0));
        out->exitReason = root.value(QStringLiteral("reason")).toString();
        return true;
    }

    if (!type.isEmpty() && type != QLatin1String("screen")) {
        if (errOut)
            *errOut = QStringLiteral("Unsupported message type: %1").arg(type);
        return false;
    }

    Screen5250 scr;
    scr.schema = out->schema;
    scr.op = root.value(QStringLiteral("op")).toString(QStringLiteral("exfmt"));
    scr.format = root.value(QStringLiteral("format")).toString();
    scr.rows = root.value(QStringLiteral("rows")).toInt(24);
    scr.cols = root.value(QStringLiteral("cols")).toInt(80);

    const QJsonArray linesArr = root.contains(QStringLiteral("lines"))
                                    ? root.value(QStringLiteral("lines")).toArray()
                                    : root.value(QStringLiteral("text")).toArray();
    scr.lines.reserve(scr.rows);
    for (const QJsonValue &v : linesArr)
        scr.lines.append(v.toString());
    normalizeLines(&scr);

    if (root.contains(QStringLiteral("line_attrs"))) {
        const QJsonArray la = root.value(QStringLiteral("line_attrs")).toArray();
        scr.lineAttrs.reserve(la.size());
        for (const QJsonValue &v : la)
            scr.lineAttrs.append(v.toString().trimmed().toLower());
    }

    if (root.contains(QStringLiteral("spans"))) {
        const QJsonArray spArr = root.value(QStringLiteral("spans")).toArray();
        scr.spans.reserve(spArr.size());
        for (const QJsonValue &sv : spArr) {
            if (!sv.isObject())
                continue;
            const QJsonObject so = sv.toObject();
            Span5250 sp;
            sp.row = so.value(QStringLiteral("row")).toInt(1);
            sp.col = so.value(QStringLiteral("col")).toInt(1);
            sp.len = so.value(QStringLiteral("len")).toInt(0);
            sp.attrByte = parseAttrByte(so.value(QStringLiteral("attr")));
            sp.attrName = parseAttrName(so.value(QStringLiteral("attr")));
            sp.underline = so.value(QStringLiteral("underline")).toBool(false);
            sp.reverse = so.value(QStringLiteral("reverse")).toBool(false);
            if (sp.len > 0)
                scr.spans.append(sp);
        }
    }

    const QJsonArray fieldsArr = root.value(QStringLiteral("fields")).toArray();
    scr.fields.reserve(fieldsArr.size());
    for (const QJsonValue &fv : fieldsArr) {
        if (!fv.isObject())
            continue;
        const QJsonObject fo = fv.toObject();
        Field5250 f;
        f.name = fo.value(QStringLiteral("name")).toString();
        f.row = fo.value(QStringLiteral("row")).toInt(1);
        f.col = fo.value(QStringLiteral("col")).toInt(1);
        f.len = fo.value(QStringLiteral("len")).toInt(0);

        const QString u = fo.value(QStringLiteral("usage")).toString();
        if (!u.isEmpty())
            f.usage = u.at(0).toUpper();
        else if (fo.value(QStringLiteral("input")).toBool(false))
            f.usage = QLatin1Char('B');

        const QString t = fo.value(QStringLiteral("type")).toString();
        if (!t.isEmpty())
            f.fieldType = t.at(0).toUpper();

        f.value = fo.value(QStringLiteral("value")).toString();
        if (f.len > 0 && f.value.size() > f.len)
            f.value.truncate(f.len);
        f.originalValue = f.value;
        f.hidden = fo.value(QStringLiteral("hidden")).toBool(false);
        f.numeric = fo.value(QStringLiteral("numeric")).toBool(
            f.fieldType == QLatin1Char('S') || f.fieldType == QLatin1Char('P') ||
            f.fieldType == QLatin1Char('Y'));
        f.upper = fo.value(QStringLiteral("upper")).toBool(false);
        f.sflRrn = fo.value(QStringLiteral("sfl_rrn")).toInt(0);
        f.attr = parseAttrByte(fo.value(QStringLiteral("attr")));
        f.attrName = parseAttrName(fo.value(QStringLiteral("attr")));
        if (fo.contains(QStringLiteral("underline"))) {
            f.hasUnderline = true;
            f.underline = fo.value(QStringLiteral("underline")).toBool(false);
        }
        f.reverse = fo.value(QStringLiteral("reverse")).toBool(false);
        scr.fields.append(f);
    }

    const QJsonArray keysArr = root.value(QStringLiteral("keys")).toArray();
    scr.keys.reserve(keysArr.size());
    for (const QJsonValue &kv : keysArr) {
        if (!kv.isObject())
            continue;
        const QJsonObject ko = kv.toObject();
        Key5250 k;
        k.name = ko.value(QStringLiteral("name")).toString();
        k.kind = ko.value(QStringLiteral("kind")).toString(QStringLiteral("CF"));
        k.aid = ko.value(QStringLiteral("aid")).toString();
        k.text = ko.value(QStringLiteral("text")).toString();
        k.active = ko.value(QStringLiteral("active")).toBool(true);
        if (!k.name.isEmpty())
            scr.keys.append(k);
    }

    const QJsonObject oiaObj = root.value(QStringLiteral("oia")).toObject();
    scr.oia.system = oiaObj.value(QStringLiteral("system")).toString(QStringLiteral("LINUXIBMI"));
    scr.oia.format = oiaObj.value(QStringLiteral("format")).toString(scr.format);
    scr.oia.status = oiaObj.value(QStringLiteral("status")).toString(
        scr.op == QLatin1String("write") ? QStringLiteral("DISPLAY")
                                         : QStringLiteral("INPUT_READY"));
    scr.oia.message = oiaObj.value(QStringLiteral("message")).toString();
    scr.oia.cursorRow = oiaObj.value(QStringLiteral("cursor_row")).toInt(1);
    scr.oia.cursorCol = oiaObj.value(QStringLiteral("cursor_col")).toInt(1);
    const QJsonArray inds = oiaObj.value(QStringLiteral("ind_on")).toArray();
    for (const QJsonValue &iv : inds) {
        if (iv.isDouble())
            scr.oia.indOn.append(iv.toInt());
    }

    scr.valid = true;
    out->kind = WireMessage5250::Kind::Screen;
    out->screen = scr;
    return true;
}

bool parseScreenLine(const QByteArray &line, Screen5250 *out, QString *errOut) {
    WireMessage5250 msg;
    if (!parseWireLine(line, &msg, errOut))
        return false;
    if (msg.kind != WireMessage5250::Kind::Screen) {
        if (errOut)
            *errOut = QStringLiteral("Wire message is not a screen frame");
        return false;
    }
    if (out)
        *out = msg.screen;
    return true;
}

QByteArray buildInputLine(const QString &aidName, const QVector<Field5250> &fields,
                          bool includeUnmodifiedEditable) {
    QJsonObject root;
    root.insert(QStringLiteral("type"), QStringLiteral("input"));
    root.insert(QStringLiteral("aid"), aidName.isEmpty() ? QStringLiteral("Enter") : aidName);

    QJsonObject regularFields;
    QMap<int, QJsonObject> sflMap;

    for (const Field5250 &f : fields) {
        if (!f.isEditable() || f.name.isEmpty())
            continue;
        const bool dirty = f.modified || (f.value != f.originalValue);
        if (!dirty && !includeUnmodifiedEditable)
            continue;
        if (f.sflRrn > 0) {
            sflMap[f.sflRrn].insert(f.name, f.value);
        } else {
            regularFields.insert(f.name, f.value);
        }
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

    QByteArray out = QJsonDocument(root).toJson(QJsonDocument::Compact);
    out.append('\n');
    return out;
}

QByteArray buildSnapshotLine() {
    return QByteArrayLiteral("{\"type\":\"snapshot\"}\n");
}

QByteArray buildQuitLine() {
    return QByteArrayLiteral("{\"type\":\"quit\"}\n");
}

QByteArray buildCommandLine(const QString &command) {
    QJsonObject root;
    root.insert(QStringLiteral("type"), QStringLiteral("cmd"));
    root.insert(QStringLiteral("command"), command);
    return QJsonDocument(root).toJson(QJsonDocument::Compact) + '\n';
}

static QString padLine(const QString &s) {
    if (s.size() >= 80)
        return s.left(80);
    return s + QString(80 - s.size(), QLatin1Char(' '));
}

QByteArray demoMainScreenJson(const QString &statusMsg) {
    QStringList lines = {
        padLine(QStringLiteral(" MAIN                         IBM i Main Menu                        LINUXIBMI")),
        padLine(QStringLiteral("                                                            System:   LINUXIBMI")),
        padLine(QStringLiteral(" Select one of the following:")),
        padLine(QStringLiteral("")),
        padLine(QStringLiteral("      1. Work with departments (COMPANY_SYS DEPTS)")),
        padLine(QStringLiteral("      2. Add new employee (COMPANY_SYS NEWEMP)")),
        padLine(QStringLiteral("      3. Work with libraries (WRKLIBPDM)")),
        padLine(QStringLiteral("      4. Work with objects (WRKOBJPDM)")),
        padLine(QStringLiteral("      5. Interactive SQL (STRSQL)")),
        padLine(QStringLiteral("")),
        padLine(QStringLiteral("     90. Sign off")),
        padLine(QStringLiteral("")),
        padLine(QStringLiteral("")),
        padLine(QStringLiteral("")),
        padLine(QStringLiteral("")),
        padLine(QStringLiteral("")),
        padLine(QStringLiteral("")),
        padLine(QStringLiteral(" Selection or command")),
        padLine(QStringLiteral(" ===>")),
        padLine(QStringLiteral("")),
        padLine(QStringLiteral("")),
        padLine(QStringLiteral(" F3=Exit   F4=Prompt   F9=Retrieve   F12=Cancel")),
        padLine(QStringLiteral("")),
        padLine(statusMsg.isEmpty()
                    ? QStringLiteral(" Demo mode active — enter 1 or 2, or connect to ibmitermd --tcp 5250")
                    : QStringLiteral(" ") + statusMsg)
    };

    QJsonArray linesArr;
    for (const QString &l : lines)
        linesArr.append(l);

    QJsonArray lineAttrs = {
        QStringLiteral("white"), QStringLiteral("turquoise"), QStringLiteral("turquoise"),
        QStringLiteral("green"), QStringLiteral("green"), QStringLiteral("green"),
        QStringLiteral("green"), QStringLiteral("green"), QStringLiteral("green"),
        QStringLiteral("green"), QStringLiteral("green"), QStringLiteral("green"),
        QStringLiteral("green"), QStringLiteral("green"), QStringLiteral("green"),
        QStringLiteral("green"), QStringLiteral("green"), QStringLiteral("turquoise"),
        QStringLiteral("white"), QStringLiteral("green"), QStringLiteral("green"),
        QStringLiteral("blue"), QStringLiteral("green"), QStringLiteral("yellow")
    };

    QJsonObject cmdField;
    cmdField.insert(QStringLiteral("name"), QStringLiteral("CMD"));
    cmdField.insert(QStringLiteral("row"), 19);
    cmdField.insert(QStringLiteral("col"), 7);
    cmdField.insert(QStringLiteral("len"), 70);
    cmdField.insert(QStringLiteral("usage"), QStringLiteral("B"));
    cmdField.insert(QStringLiteral("type"), QStringLiteral("A"));
    cmdField.insert(QStringLiteral("value"), QString());
    cmdField.insert(QStringLiteral("hidden"), false);
    cmdField.insert(QStringLiteral("sfl_rrn"), 0);
    cmdField.insert(QStringLiteral("attr"), QStringLiteral("green"));
    cmdField.insert(QStringLiteral("underline"), true);

    auto makeKey = [](const QString &name, const QString &kind, const QString &aid, const QString &text) {
        QJsonObject k;
        k.insert(QStringLiteral("name"), name);
        k.insert(QStringLiteral("kind"), kind);
        k.insert(QStringLiteral("aid"), aid);
        k.insert(QStringLiteral("active"), true);
        k.insert(QStringLiteral("text"), text);
        return k;
    };

    QJsonArray keys;
    keys.append(makeKey(QStringLiteral("F3"), QStringLiteral("CF"), QStringLiteral("0x33"), QStringLiteral("Exit")));
    keys.append(makeKey(QStringLiteral("F4"), QStringLiteral("CF"), QStringLiteral("0x34"), QStringLiteral("Prompt")));
    keys.append(makeKey(QStringLiteral("F9"), QStringLiteral("CF"), QStringLiteral("0x39"), QStringLiteral("Retrieve")));
    keys.append(makeKey(QStringLiteral("F12"), QStringLiteral("CA"), QStringLiteral("0x3C"), QStringLiteral("Cancel")));

    QJsonObject oia;
    oia.insert(QStringLiteral("system"), QStringLiteral("LINUXIBMI"));
    oia.insert(QStringLiteral("format"), QStringLiteral("MAIN"));
    oia.insert(QStringLiteral("status"), QStringLiteral("INPUT_READY"));
    oia.insert(QStringLiteral("cursor_row"), 19);
    oia.insert(QStringLiteral("cursor_col"), 7);
    oia.insert(QStringLiteral("ind_on"), QJsonArray{});

    QJsonObject root;
    root.insert(QStringLiteral("schema"), QStringLiteral("ibmi-5250-ndjson/1"));
    root.insert(QStringLiteral("type"), QStringLiteral("screen"));
    root.insert(QStringLiteral("op"), QStringLiteral("exfmt"));
    root.insert(QStringLiteral("format"), QStringLiteral("MAIN"));
    root.insert(QStringLiteral("rows"), 24);
    root.insert(QStringLiteral("cols"), 80);
    root.insert(QStringLiteral("lines"), linesArr);
    root.insert(QStringLiteral("line_attrs"), lineAttrs);
    root.insert(QStringLiteral("fields"), QJsonArray{cmdField});
    root.insert(QStringLiteral("keys"), keys);
    root.insert(QStringLiteral("oia"), oia);
    return QJsonDocument(root).toJson(QJsonDocument::Compact) + '\n';
}

QByteArray demoDeptsScreenJson(const QString &statusMsg) {
    QStringList lines = {
        padLine(QStringLiteral(" DEPTS             IBM i Cloud Runtime - Work with Departments       26/11/25")),
        padLine(QStringLiteral(" System: LINUXIBMI     Library: COMPANY_SYS      Store: PostgreSQL 17")),
        padLine(QStringLiteral("")),
        padLine(QStringLiteral(" Position to department . . . . . . . . :             (Code)")),
        padLine(QStringLiteral("")),
        padLine(QStringLiteral(" Type options, press Enter.")),
        padLine(QStringLiteral("   2=Change   4=Delete   5=Employees   6=New Employee")),
        padLine(QStringLiteral("")),
        padLine(QStringLiteral(" Opt  Dept   Department Name                  Manager            Location")),
        padLine(QStringLiteral("      A00    SPIFFY COMPUTER SERVICE DIV.     000010             ROCHESTER MN")),
        padLine(QStringLiteral("      B01    PLANNING                         000020             AUSTIN TX")),
        padLine(QStringLiteral("      C01    INFORMATION CENTER               000030             TORONTO ON")),
        padLine(QStringLiteral("      D11    MANUFACTURING SYSTEMS            000060             MINNEAPOLIS")),
        padLine(QStringLiteral("      E01    SUPPORT SERVICES                 000050             NEW YORK NY")),
        padLine(QStringLiteral("")),
        padLine(QStringLiteral("")),
        padLine(QStringLiteral("")),
        padLine(QStringLiteral("")),
        padLine(QStringLiteral("")),
        padLine(QStringLiteral("")),
        padLine(QStringLiteral("                                                                       Bottom")),
        padLine(QStringLiteral("")),
        padLine(QStringLiteral(" F3=Exit   F5=Refresh   F6=Add Employee   F12=Cancel")),
        padLine(statusMsg.isEmpty()
                    ? QStringLiteral(" Demo session active — type Option 5/6 or connect to ppcrun --dspf-tcp 5250")
                    : QStringLiteral(" ") + statusMsg)
    };

    QJsonArray linesArr;
    for (const QString &l : lines)
        linesArr.append(l);

    auto makeField = [](const QString &name, int row, int col, int len, const QString &usage,
                        const QString &ftype, const QString &val, int sflRrn, const QString &attr) {
        QJsonObject o;
        o.insert(QStringLiteral("name"), name);
        o.insert(QStringLiteral("row"), row);
        o.insert(QStringLiteral("col"), col);
        o.insert(QStringLiteral("len"), len);
        o.insert(QStringLiteral("usage"), usage);
        o.insert(QStringLiteral("type"), ftype);
        o.insert(QStringLiteral("value"), val);
        o.insert(QStringLiteral("hidden"), false);
        o.insert(QStringLiteral("sfl_rrn"), sflRrn);
        if (!attr.isEmpty())
            o.insert(QStringLiteral("attr"), attr);
        if (usage == QLatin1String("B") || usage == QLatin1String("I"))
            o.insert(QStringLiteral("underline"), true);
        return o;
    };

    QJsonArray fields;
    fields.append(makeField(QStringLiteral("POSDEPT"), 4, 43, 6, QStringLiteral("B"), QStringLiteral("A"), QString(), 0, QStringLiteral("0x24")));
    fields.append(makeField(QStringLiteral("OPT"), 10, 3, 2, QStringLiteral("B"), QStringLiteral("A"), QString(), 1, QStringLiteral("0x24")));
    fields.append(makeField(QStringLiteral("DEPTNO"), 10, 7, 3, QStringLiteral("O"), QStringLiteral("A"), QStringLiteral("A00"), 1, QStringLiteral("0x22")));
    fields.append(makeField(QStringLiteral("OPT"), 11, 3, 2, QStringLiteral("B"), QStringLiteral("A"), QString(), 2, QStringLiteral("0x24")));
    fields.append(makeField(QStringLiteral("DEPTNO"), 11, 7, 3, QStringLiteral("O"), QStringLiteral("A"), QStringLiteral("B01"), 2, QStringLiteral("0x22")));
    fields.append(makeField(QStringLiteral("OPT"), 12, 3, 2, QStringLiteral("B"), QStringLiteral("A"), QString(), 3, QStringLiteral("0x24")));
    fields.append(makeField(QStringLiteral("DEPTNO"), 12, 7, 3, QStringLiteral("O"), QStringLiteral("A"), QStringLiteral("C01"), 3, QStringLiteral("0x22")));
    fields.append(makeField(QStringLiteral("OPT"), 13, 3, 2, QStringLiteral("B"), QStringLiteral("A"), QString(), 4, QStringLiteral("0x24")));
    fields.append(makeField(QStringLiteral("DEPTNO"), 13, 7, 3, QStringLiteral("O"), QStringLiteral("A"), QStringLiteral("D11"), 4, QStringLiteral("0x22")));
    fields.append(makeField(QStringLiteral("OPT"), 14, 3, 2, QStringLiteral("B"), QStringLiteral("A"), QString(), 5, QStringLiteral("0x24")));
    fields.append(makeField(QStringLiteral("DEPTNO"), 14, 7, 3, QStringLiteral("O"), QStringLiteral("A"), QStringLiteral("E01"), 5, QStringLiteral("0x22")));

    auto makeKey = [](const QString &name, const QString &kind, const QString &aid, const QString &text) {
        QJsonObject k;
        k.insert(QStringLiteral("name"), name);
        k.insert(QStringLiteral("kind"), kind);
        k.insert(QStringLiteral("aid"), aid);
        k.insert(QStringLiteral("active"), true);
        k.insert(QStringLiteral("text"), text);
        return k;
    };

    QJsonArray keys;
    keys.append(makeKey(QStringLiteral("F3"), QStringLiteral("CF"), QStringLiteral("0x33"), QStringLiteral("Exit")));
    keys.append(makeKey(QStringLiteral("F5"), QStringLiteral("CF"), QStringLiteral("0x35"), QStringLiteral("Refresh")));
    keys.append(makeKey(QStringLiteral("F6"), QStringLiteral("CF"), QStringLiteral("0x36"), QStringLiteral("Add Emp")));
    keys.append(makeKey(QStringLiteral("F12"), QStringLiteral("CA"), QStringLiteral("0x3C"), QStringLiteral("Cancel")));

    QJsonObject oia;
    oia.insert(QStringLiteral("system"), QStringLiteral("LINUXIBMI"));
    oia.insert(QStringLiteral("format"), QStringLiteral("SFLCTL01"));
    oia.insert(QStringLiteral("status"), QStringLiteral("INPUT_READY"));
    oia.insert(QStringLiteral("cursor_row"), 10);
    oia.insert(QStringLiteral("cursor_col"), 3);
    oia.insert(QStringLiteral("ind_on"), QJsonArray{31, 32});

    QJsonObject root;
    root.insert(QStringLiteral("schema"), QStringLiteral("ibmi-5250-ndjson/1"));
    root.insert(QStringLiteral("type"), QStringLiteral("screen"));
    root.insert(QStringLiteral("op"), QStringLiteral("exfmt"));
    root.insert(QStringLiteral("format"), QStringLiteral("SFLCTL01"));
    root.insert(QStringLiteral("rows"), 24);
    root.insert(QStringLiteral("cols"), 80);
    root.insert(QStringLiteral("lines"), linesArr);
    root.insert(QStringLiteral("fields"), fields);
    root.insert(QStringLiteral("keys"), keys);
    root.insert(QStringLiteral("oia"), oia);
    return QJsonDocument(root).toJson(QJsonDocument::Compact) + '\n';
}

QByteArray demoNewEmpScreenJson(const QString &deptCode, const QString &statusMsg) {
    const QString dept = deptCode.isEmpty() ? QStringLiteral("A00") : deptCode;
    QStringList lines = {
        padLine(QStringLiteral(" NEWEMP             IBM i Cloud Runtime - Add New Employee           26/11/25")),
        padLine(QStringLiteral(" System: LINUXIBMI     Library: COMPANY_SYS      Format: NEWEMPR")),
        padLine(QStringLiteral("")),
        padLine(QStringLiteral(" Type employee details below, then press Enter to commit to PostgreSQL.")),
        padLine(QStringLiteral("")),
        padLine(QStringLiteral("   Employee Number . . . . . . . . : ")),
        padLine(QStringLiteral("   First Name  . . . . . . . . . . : ")),
        padLine(QStringLiteral("   Last Name . . . . . . . . . . . : ")),
        padLine(QStringLiteral("   Department Code . . . . . . . . : ") + dept),
        padLine(QStringLiteral("   Job Title . . . . . . . . . . . : ")),
        padLine(QStringLiteral("   Annual Salary (USD) . . . . . . : ")),
        padLine(QStringLiteral("   Security PIN (Non-Display)  . . : ")),
        padLine(QStringLiteral("")),
        padLine(QStringLiteral("")),
        padLine(QStringLiteral("")),
        padLine(QStringLiteral("")),
        padLine(QStringLiteral("")),
        padLine(QStringLiteral("")),
        padLine(QStringLiteral("")),
        padLine(QStringLiteral("")),
        padLine(QStringLiteral("")),
        padLine(QStringLiteral("")),
        padLine(QStringLiteral(" F3=Exit   F4=Prompt   F12=Previous")),
        padLine(statusMsg.isEmpty()
                    ? QStringLiteral(" Ready for employee entry — Tab moves between fields, F12 returns to DEPTS")
                    : QStringLiteral(" ") + statusMsg)
    };

    QJsonArray linesArr;
    for (const QString &l : lines)
        linesArr.append(l);

    auto makeField = [](const QString &name, int row, int col, int len, const QString &usage,
                        const QString &ftype, const QString &val, bool hidden, const QString &attr) {
        QJsonObject o;
        o.insert(QStringLiteral("name"), name);
        o.insert(QStringLiteral("row"), row);
        o.insert(QStringLiteral("col"), col);
        o.insert(QStringLiteral("len"), len);
        o.insert(QStringLiteral("usage"), usage);
        o.insert(QStringLiteral("type"), ftype);
        o.insert(QStringLiteral("value"), val);
        o.insert(QStringLiteral("hidden"), hidden);
        o.insert(QStringLiteral("sfl_rrn"), 0);
        if (!attr.isEmpty())
            o.insert(QStringLiteral("attr"), attr);
        o.insert(QStringLiteral("underline"), true);
        return o;
    };

    QJsonArray fields;
    fields.append(makeField(QStringLiteral("EMPNO"), 6, 38, 6, QStringLiteral("B"), QStringLiteral("A"), QStringLiteral("000390"), false, QStringLiteral("0x24")));
    fields.append(makeField(QStringLiteral("FIRSTNME"), 7, 38, 15, QStringLiteral("B"), QStringLiteral("A"), QString(), false, QStringLiteral("0x24")));
    fields.append(makeField(QStringLiteral("LASTNAME"), 8, 38, 15, QStringLiteral("B"), QStringLiteral("A"), QString(), false, QStringLiteral("0x24")));
    fields.append(makeField(QStringLiteral("WORKDEPT"), 9, 38, 3, QStringLiteral("B"), QStringLiteral("A"), dept, false, QStringLiteral("0x24")));
    fields.append(makeField(QStringLiteral("JOB"), 10, 38, 12, QStringLiteral("B"), QStringLiteral("A"), QStringLiteral("DESIGNER"), false, QStringLiteral("0x24")));
    fields.append(makeField(QStringLiteral("SALARY"), 11, 38, 10, QStringLiteral("B"), QStringLiteral("S"), QStringLiteral("85000.00"), false, QStringLiteral("0x24")));
    fields.append(makeField(QStringLiteral("SECPIN"), 12, 38, 8, QStringLiteral("I"), QStringLiteral("A"), QString(), true, QStringLiteral("0x27")));

    auto makeKey = [](const QString &name, const QString &kind, const QString &aid, const QString &text) {
        QJsonObject k;
        k.insert(QStringLiteral("name"), name);
        k.insert(QStringLiteral("kind"), kind);
        k.insert(QStringLiteral("aid"), aid);
        k.insert(QStringLiteral("active"), true);
        k.insert(QStringLiteral("text"), text);
        return k;
    };

    QJsonArray keys;
    keys.append(makeKey(QStringLiteral("F3"), QStringLiteral("CF"), QStringLiteral("0x33"), QStringLiteral("Exit")));
    keys.append(makeKey(QStringLiteral("F4"), QStringLiteral("CF"), QStringLiteral("0x34"), QStringLiteral("Prompt")));
    keys.append(makeKey(QStringLiteral("F12"), QStringLiteral("CA"), QStringLiteral("0x3C"), QStringLiteral("Previous")));

    QJsonObject oia;
    oia.insert(QStringLiteral("system"), QStringLiteral("LINUXIBMI"));
    oia.insert(QStringLiteral("format"), QStringLiteral("NEWEMPR"));
    oia.insert(QStringLiteral("status"), QStringLiteral("INPUT_READY"));
    oia.insert(QStringLiteral("cursor_row"), 6);
    oia.insert(QStringLiteral("cursor_col"), 38);
    oia.insert(QStringLiteral("ind_on"), QJsonArray{10});

    QJsonObject root;
    root.insert(QStringLiteral("schema"), QStringLiteral("ibmi-5250-ndjson/1"));
    root.insert(QStringLiteral("type"), QStringLiteral("screen"));
    root.insert(QStringLiteral("op"), QStringLiteral("exfmt"));
    root.insert(QStringLiteral("format"), QStringLiteral("NEWEMPR"));
    root.insert(QStringLiteral("rows"), 24);
    root.insert(QStringLiteral("cols"), 80);
    root.insert(QStringLiteral("lines"), linesArr);
    root.insert(QStringLiteral("fields"), fields);
    root.insert(QStringLiteral("keys"), keys);
    root.insert(QStringLiteral("oia"), oia);
    return QJsonDocument(root).toJson(QJsonDocument::Compact) + '\n';
}

} // namespace Protocol5250
