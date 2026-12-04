#include "screen5250_view.h"

#include <QFontDatabase>
#include <QFontMetricsF>
#include <QKeyEvent>
#include <QMouseEvent>
#include <QPainter>
#include <QRegularExpression>
#include <QtMath>

Screen5250View::Screen5250View(QQuickItem *parent) : QQuickPaintedItem(parent) {
    setFlag(ItemAcceptsInputMethod, true);
    setAcceptedMouseButtons(Qt::LeftButton);
    setActiveFocusOnTab(true);
    setRenderTarget(QQuickPaintedItem::FramebufferObject);
    setAntialiasing(true);

    m_blinkTimer.setInterval(530);
    connect(&m_blinkTimer, &QTimer::timeout, this, [this] {
        m_cursorVisible = !m_cursorVisible;
        update();
    });
    m_blinkTimer.start();
}

void Screen5250View::setBackend(SessionBackend *b) {
    if (m_backend == b)
        return;
    if (m_backend)
        disconnect(m_backend, nullptr, this, nullptr);
    m_backend = b;
    if (m_backend) {
        connect(m_backend, &SessionBackend::screenChanged, this, [this] {
            m_cursorVisible = true;
            update();
        });
        connect(m_backend, &SessionBackend::cursorChanged, this, [this] {
            m_cursorVisible = true;
            update();
        });
    }
    emit backendChanged();
    update();
}

void Screen5250View::setAccentColor(const QString &hex) {
    const QColor c(hex);
    if (c.isValid() && c != m_accent) {
        m_accent = c;
        emit accentColorChanged();
        update();
    }
}

void Screen5250View::setClassicTheme(bool on) {
    if (m_classicTheme != on) {
        m_classicTheme = on;
        emit classicThemeChanged();
        update();
    }
}

void Screen5250View::setShowGridGuides(bool on) {
    if (m_showGridGuides != on) {
        m_showGridGuides = on;
        emit showGridGuidesChanged();
        update();
    }
}

Screen5250View::Palette Screen5250View::activePalette() const {
    Palette p;
    if (m_classicTheme) {
        p.outerBg = QColor(QStringLiteral("#000000"));
        p.screenBg = QColor(QStringLiteral("#000000"));
        p.bezelBorder = QColor(QStringLiteral("#1B2A22"));
        p.green = QColor(QStringLiteral("#33FF66"));
        p.white = QColor(QStringLiteral("#FFFFFF"));
        p.turquoise = QColor(QStringLiteral("#38E8FF"));
        p.blue = QColor(QStringLiteral("#5CA4FF"));
        p.yellow = QColor(QStringLiteral("#FFE14D"));
        p.red = QColor(QStringLiteral("#FF5252"));
        p.pink = QColor(QStringLiteral("#FF7AD9"));
        p.fieldText = QColor(QStringLiteral("#33FF66"));
        p.fieldBg = QColor(51, 255, 102, 10);
        p.fieldFocusBg = QColor(56, 232, 255, 28);
        p.fieldUnderline = QColor(QStringLiteral("#28C758"));
        p.fieldFocusUnderline = QColor(QStringLiteral("#38E8FF"));
        p.cursor = QColor(QStringLiteral("#33FF66"));
        p.oiaRule = QColor(QStringLiteral("#1C402A"));
        p.oiaText = QColor(QStringLiteral("#33FF66"));
    } else {
        p.outerBg = QColor(QStringLiteral("#070B11"));
        p.screenBg = QColor(QStringLiteral("#090E16"));
        p.bezelBorder = QColor(QStringLiteral("#1A2433"));
        p.green = QColor(QStringLiteral("#4ADE80"));
        p.white = QColor(QStringLiteral("#F1F5F9"));
        p.turquoise = QColor(QStringLiteral("#38BDF8"));
        p.blue = QColor(QStringLiteral("#60A5FA"));
        p.yellow = QColor(QStringLiteral("#FACC15"));
        p.red = QColor(QStringLiteral("#F87171"));
        p.pink = QColor(QStringLiteral("#F472B6"));
        p.fieldText = QColor(QStringLiteral("#E2F8EC"));
        p.fieldBg = QColor(56, 189, 248, 16);
        p.fieldFocusBg = m_accent;
        p.fieldFocusBg.setAlpha(42);
        p.fieldUnderline = QColor(QStringLiteral("#3B7A62"));
        p.fieldFocusUnderline = m_accent;
        p.cursor = m_accent;
        p.oiaRule = QColor(QStringLiteral("#1E293B"));
        p.oiaText = m_accent;
    }
    return p;
}

Screen5250View::GridMetrics Screen5250View::computeMetrics() const {
    GridMetrics m;
    const int rows = m_backend ? qMax(1, m_backend->screenRows()) : 24;
    const int cols = m_backend ? qMax(1, m_backend->screenCols()) : 80;

    const qreal padX = 16.0;
    const qreal padY = 10.0;
    const qreal oiaReserve = 26.0;
    const qreal availW = qMax(160.0, width() - 2.0 * padX);
    const qreal availH = qMax(120.0, height() - 2.0 * padY - oiaReserve);

    QFont baseFont = QFontDatabase::systemFont(QFontDatabase::FixedFont);
    const QStringList preferred = {
        QStringLiteral("JetBrainsMono Nerd Font"),
        QStringLiteral("JetBrains Mono"),
        QStringLiteral("Cascadia Mono"),
        QStringLiteral("Consolas"),
        QStringLiteral("Adwaita Mono"),
        QStringLiteral("Liberation Mono"),
        QStringLiteral("Noto Sans Mono")
    };
    for (const QString &fam : preferred) {
        if (QFontDatabase::families().contains(fam)) {
            baseFont.setFamily(fam);
            break;
        }
    }
    baseFont.setStyleHint(QFont::Monospace);
    baseFont.setFixedPitch(true);

    const qreal maxCellW = availW / cols;
    const qreal maxCellH = availH / rows;
    int px = qBound(10, static_cast<int>(qFloor(qMin(maxCellH * 0.78, maxCellW / 0.60))), 26);

    baseFont.setPixelSize(px);
    QFontMetricsF fm(baseFont);
    while (px > 9 && (fm.horizontalAdvance(QLatin1Char('M')) * cols > availW ||
                      (fm.height() + 3.0) * rows > availH)) {
        --px;
        baseFont.setPixelSize(px);
        fm = QFontMetricsF(baseFont);
    }

    m.font = baseFont;
    m.cellW = qMax(fm.horizontalAdvance(QLatin1Char('M')), 6.0);
    m.cellH = qMax(fm.height() + 3.5, 12.0);
    m.gridW = m.cellW * cols;
    m.gridH = m.cellH * rows;
    m.originX = qFloor((width() - m.gridW) * 0.5);
    m.originY = qFloor((height() - oiaReserve - m.gridH) * 0.5);
    m.oiaY = m.originY + m.gridH + 5.0;
    return m;
}

QColor Screen5250View::colorForAttr(const QString &attrName, uint8_t attrByte, const Palette &pal,
                                    bool isEditable, int row1, const QString &lineText) const {
    if (!attrName.isEmpty()) {
        if (attrName == QLatin1String("green") || attrName == QLatin1String("grn")) return pal.green;
        if (attrName == QLatin1String("white") || attrName == QLatin1String("wht") || attrName == QLatin1String("hi")) return pal.white;
        if (attrName == QLatin1String("turquoise") || attrName == QLatin1String("cyan") || attrName == QLatin1String("trq")) return pal.turquoise;
        if (attrName == QLatin1String("blue") || attrName == QLatin1String("blu")) return pal.blue;
        if (attrName == QLatin1String("yellow") || attrName == QLatin1String("ylw") || attrName == QLatin1String("amber")) return pal.yellow;
        if (attrName == QLatin1String("red")) return pal.red;
        if (attrName == QLatin1String("pink") || attrName == QLatin1String("pnk")) return pal.pink;
    }
    if (attrByte >= 0x20 && attrByte <= 0x3F) {
        switch (attrByte & 0x3E) {
        case 0x22: return pal.white;
        case 0x28: case 0x2A: return pal.red;
        case 0x30: return pal.turquoise;
        case 0x32: return pal.yellow;
        case 0x38: return pal.pink;
        case 0x3A: return pal.blue;
        default: break;
        }
    }
    if (isEditable)
        return pal.fieldText;
    if (row1 == 1)
        return pal.white;
    const QString trimmed = lineText.trimmed();
    if (row1 == 2 && (trimmed.contains(QLatin1String("System:")) || trimmed.contains(QLatin1String("Library"))))
        return pal.turquoise;
    if (row1 >= 21 && trimmed.startsWith(QLatin1String("F")) && trimmed.contains(QLatin1Char('=')))
        return pal.blue;
    if (row1 == 24 && !trimmed.isEmpty()) {
        const QString low = trimmed.toLower();
        if (low.contains(QLatin1String("error")) || low.contains(QLatin1String("invalid")) ||
            low.contains(QLatin1String("not found")) || low.contains(QLatin1String("failed")))
            return pal.red;
        return pal.yellow;
    }
    if (trimmed.startsWith(QLatin1String("Opt ")) || trimmed.startsWith(QLatin1String("Type options")) ||
        trimmed.startsWith(QLatin1String("Select one of the following")))
        return pal.turquoise;
    if (trimmed.startsWith(QLatin1String("===>")) || trimmed.contains(QLatin1String("Selection or command")))
        return pal.white;
    return pal.green;
}

QString Screen5250View::findOnScreenFkey(int row1, int col1) const {
    if (!m_backend)
        return QString();
    const Screen5250 &scr = m_backend->screen();
    if (row1 < 1 || row1 > scr.lines.size())
        return QString();
    const QString &line = scr.lines[row1 - 1];
    static const QRegularExpression re(QStringLiteral(R"(\bF(\d{1,2})=[^\s]+(?:\s+[a-z][^\s]*)?)"));
    auto it = re.globalMatch(line);
    while (it.hasNext()) {
        const auto m = it.next();
        const int cStart = static_cast<int>(m.capturedStart()) + 1;
        const int cEnd = static_cast<int>(m.capturedEnd());
        if (col1 >= cStart && col1 <= cEnd) {
            const int fn = m.captured(1).toInt();
            if (fn >= 1 && fn <= 24)
                return QStringLiteral("F%1").arg(fn);
        }
    }
    return QString();
}

void Screen5250View::paint(QPainter *painter) {
    painter->setRenderHint(QPainter::TextAntialiasing, true);
    painter->setRenderHint(QPainter::Antialiasing, true);

    const Palette pal = activePalette();
    painter->fillRect(boundingRect(), pal.outerBg);

    if (!m_backend)
        return;

    const Screen5250 &scr = m_backend->screen();
    const GridMetrics gm = computeMetrics();
    const QFontMetricsF fm(gm.font);

    // Subtle terminal bezel
    painter->setPen(QPen(pal.bezelBorder, 1.0));
    painter->setBrush(pal.screenBg);
    painter->drawRoundedRect(QRectF(gm.originX - 10, gm.originY - 6, gm.gridW + 20, gm.gridH + 30), 3, 3);

    if (m_showGridGuides) {
        painter->setPen(QPen(QColor(255, 255, 255, 16), 1.0));
        for (int r = 1; r < scr.rows; ++r) {
            const qreal y = gm.originY + r * gm.cellH;
            painter->drawLine(QPointF(gm.originX, y), QPointF(gm.originX + gm.gridW, y));
        }
    }

    // 1. Editable field wells, reverse backgrounds, and full-width underlines
    const int activeIdx = m_backend->activeFieldIndex();
    for (int i = 0; i < scr.fields.size(); ++i) {
        const Field5250 &f = scr.fields[i];
        if (f.row < 1 || f.row > scr.rows || f.col < 1 || f.len <= 0)
            continue;

        const qreal fx = gm.originX + (f.col - 1) * gm.cellW;
        const qreal fy = gm.originY + (f.row - 1) * gm.cellH;
        const qreal fw = qMin(f.len, scr.cols - (f.col - 1)) * gm.cellW;
        const QRectF fieldRect(fx, fy + 1.0, fw, gm.cellH - 2.0);

        const bool isFocused = (i == activeIdx) && f.isEditable();
        const bool isReverse = f.reverse || (f.attr >= 0x20 && ((f.attr & 0x01) != 0) && f.attr != 0x27);

        if (isReverse) {
            painter->fillRect(fieldRect, colorForAttr(f.attrName, f.attr, pal, f.isEditable(), f.row, QString()));
        } else if (f.isEditable()) {
            painter->fillRect(fieldRect, isFocused ? pal.fieldFocusBg : pal.fieldBg);
            if (f.shouldUnderline()) {
                QColor ul = isFocused ? pal.fieldFocusUnderline : pal.fieldUnderline;
                painter->setPen(QPen(ul, isFocused ? 2.0 : 1.5));
                painter->drawLine(QPointF(fx, fy + gm.cellH - 1.5),
                                  QPointF(fx + fw, fy + gm.cellH - 1.5));
            }
        }
    }

    // 2. Base 24x80 character matrix
    const qreal baselineOffset = (gm.cellH - fm.height()) * 0.5 + fm.ascent();

    for (int r = 0; r < scr.rows && r < scr.lines.size(); ++r) {
        const QString &line = scr.lines[r];
        const qreal y = gm.originY + r * gm.cellH + baselineOffset;
        const QString explicitRowAttr = (r < scr.lineAttrs.size()) ? scr.lineAttrs[r] : QString();
        const QColor rowColor = colorForAttr(explicitRowAttr, 0, pal, false, r + 1, line);
        QFont rowFont = gm.font;
        if (r == 0 || explicitRowAttr == QLatin1String("white"))
            rowFont.setBold(true);
        painter->setFont(rowFont);

        for (int c = 0; c < scr.cols && c < line.size(); ++c) {
            const QChar ch = line.at(c);
            if (ch == QLatin1Char(' '))
                continue;
            if (r == 0 && c >= 60 && explicitRowAttr.isEmpty())
                painter->setPen(pal.turquoise);
            else
                painter->setPen(rowColor);
            painter->drawText(QPointF(gm.originX + c * gm.cellW, y), QString(ch));
        }
    }

    // 2b. Fine-grained additive spans[] overrides
    for (const Span5250 &sp : scr.spans) {
        if (sp.row < 1 || sp.row > scr.rows || sp.col < 1 || sp.len <= 0)
            continue;
        const int maxLen = qMin(sp.len, scr.cols - (sp.col - 1));
        const qreal sx = gm.originX + (sp.col - 1) * gm.cellW;
        const qreal sy = gm.originY + (sp.row - 1) * gm.cellH;
        const qreal sw = maxLen * gm.cellW;
        const QColor spCol = colorForAttr(sp.attrName, sp.attrByte, pal, false, sp.row, QString());

        painter->fillRect(QRectF(sx, sy + 1.0, sw, gm.cellH - 2.0), sp.reverse ? spCol : pal.screenBg);
        if (sp.underline) {
            painter->setPen(QPen(sp.reverse ? pal.screenBg : spCol, 1.5));
            painter->drawLine(QPointF(sx, sy + gm.cellH - 1.5), QPointF(sx + sw, sy + gm.cellH - 1.5));
        }
        QFont spFont = gm.font;
        if (sp.attrName == QLatin1String("white") || sp.attrByte == 0x22)
            spFont.setBold(true);
        painter->setFont(spFont);
        painter->setPen(sp.reverse ? pal.screenBg : spCol);

        const QString &ln = scr.lines[sp.row - 1];
        for (int k = 0; k < maxLen && (sp.col - 1 + k) < ln.size(); ++k) {
            const QChar ch = ln.at(sp.col - 1 + k);
            if (ch != QLatin1Char(' '))
                painter->drawText(QPointF(sx + k * gm.cellW, sy + baselineOffset), QString(ch));
        }
    }

    // 3. Styled fields on top (editable values, HI bold, reverse text, non-display bullets)
    for (int i = 0; i < scr.fields.size(); ++i) {
        const Field5250 &f = scr.fields[i];
        if (f.row < 1 || f.row > scr.rows || f.col < 1 || f.len <= 0)
            continue;

        const qreal fx = gm.originX + (f.col - 1) * gm.cellW;
        const qreal fy = gm.originY + (f.row - 1) * gm.cellH;
        const qreal fw = qMin(f.len, scr.cols - (f.col - 1)) * gm.cellW;
        const bool isFocused = (i == activeIdx) && f.isEditable();
        const bool isReverse = f.reverse || (f.attr >= 0x20 && ((f.attr & 0x01) != 0) && f.attr != 0x27);
        const bool isHi = (f.attrName == QLatin1String("white") || f.attr == 0x22 || f.attr == 0x23 || f.attr == 0x2A);

        if (!isReverse && f.isEditable()) {
            painter->fillRect(QRectF(fx, fy + 1.0, fw, gm.cellH - 3.5), pal.screenBg);
            painter->fillRect(QRectF(fx, fy + 1.0, fw, gm.cellH - 3.5),
                              isFocused ? pal.fieldFocusBg : pal.fieldBg);
        }

        QFont fieldFont = gm.font;
        if (isHi)
            fieldFont.setBold(true);
        painter->setFont(fieldFont);

        QColor fg = isReverse ? pal.screenBg
                              : colorForAttr(f.attrName, f.attr, pal, f.isEditable(), f.row, QString());
        if (f.hidden)
            fg = QColor(QStringLiteral("#64748B"));
        painter->setPen(fg);

        const qreal y = fy + baselineOffset;
        const int maxChars = qMin(f.len, scr.cols - (f.col - 1));
        for (int k = 0; k < f.value.size() && k < maxChars; ++k) {
            const QChar drawCh = f.hidden ? QChar(0x2022) : f.value.at(k);
            if (drawCh == QLatin1Char(' '))
                continue;
            painter->drawText(QPointF(fx + k * gm.cellW, y), QString(drawCh));
        }
    }

    // 4. Blinking 5250 cursor
    const int cr = m_backend->cursorRow();
    const int cc = m_backend->cursorCol();
    if (m_cursorVisible && cr >= 1 && cr <= scr.rows && cc >= 1 && cc <= scr.cols) {
        const qreal cx = gm.originX + (cc - 1) * gm.cellW;
        const qreal cy = gm.originY + (cr - 1) * gm.cellH;
        QColor curColor = m_backend->inputInhibited() ? pal.yellow : pal.cursor;

        if (m_backend->insertMode()) {
            painter->fillRect(QRectF(cx, cy + 2.0, 2.5, gm.cellH - 4.0), curColor);
            painter->fillRect(QRectF(cx, cy + gm.cellH - 3.0, gm.cellW, 2.0), curColor);
        } else {
            QColor block = curColor;
            block.setAlpha(110);
            painter->fillRect(QRectF(cx, cy + 1.0, gm.cellW, gm.cellH - 2.0), block);
            painter->fillRect(QRectF(cx, cy + gm.cellH - 3.0, gm.cellW, 2.5), curColor);
        }
    }

    // 5. Authentic in-canvas 5250 OIA separator rule & status markers
    painter->fillRect(QRectF(gm.originX, gm.oiaY, gm.gridW, 1.5), pal.oiaRule);
    QFont oiaFont = gm.font;
    oiaFont.setPixelSize(qMax(10, gm.font.pixelSize() - 3));
    oiaFont.setBold(true);
    painter->setFont(oiaFont);
    const qreal oiaTextY = gm.oiaY + 15.0;

    painter->setPen(pal.oiaText);
    painter->drawText(QPointF(gm.originX, oiaTextY), QStringLiteral("4-001"));
    painter->setPen(m_backend->inputInhibited() ? pal.yellow : pal.turquoise);
    painter->drawText(QPointF(gm.originX + gm.cellW * 8.0, oiaTextY),
                      m_backend->inputInhibited() ? QStringLiteral("X SYSTEM") : m_backend->systemName());
    if (m_backend->insertMode()) {
        painter->setPen(pal.white);
        painter->drawText(QPointF(gm.originX + gm.cellW * 44.0, oiaTextY), QStringLiteral("INS"));
    }
    const QString pos = QStringLiteral("%1/%2")
                            .arg(cr, 2, 10, QLatin1Char('0'))
                            .arg(cc, 2, 10, QLatin1Char('0'));
    painter->setPen(pal.white);
    painter->drawText(QPointF(gm.originX + gm.gridW - gm.cellW * pos.size(), oiaTextY), pos);
}

void Screen5250View::mousePressEvent(QMouseEvent *event) {
    forceActiveFocus();
    if (!m_backend)
        return;

    const GridMetrics gm = computeMetrics();
    const QPointF p = event->position();
    const int col1 = static_cast<int>(qFloor((p.x() - gm.originX) / gm.cellW)) + 1;
    const int row1 = static_cast<int>(qFloor((p.y() - gm.originY) / gm.cellH)) + 1;

    const QString clickedFkey = findOnScreenFkey(row1, col1);
    if (!clickedFkey.isEmpty()) {
        m_backend->sendAid(clickedFkey);
        event->accept();
        return;
    }

    m_backend->focusCell(row1, col1);
    event->accept();
}

void Screen5250View::mouseDoubleClickEvent(QMouseEvent *event) {
    forceActiveFocus();
    if (!m_backend)
        return;
    const GridMetrics gm = computeMetrics();
    const int row1 = static_cast<int>(qFloor((event->position().y() - gm.originY) / gm.cellH)) + 1;
    if (m_backend->activateSubfileRow(row1)) {
        event->accept();
        return;
    }
    event->ignore();
}

void Screen5250View::keyPressEvent(QKeyEvent *event) {
    if (!m_backend) {
        event->ignore();
        return;
    }

    const int key = event->key();
    const Qt::KeyboardModifiers mods = event->modifiers();

    // F1..F12 and Shift+F1..Shift+F12 (F13..F24)
    if (key >= Qt::Key_F1 && key <= Qt::Key_F12) {
        const int base = (key - Qt::Key_F1) + 1;
        const int fn = (mods & Qt::ShiftModifier) ? (base + 12) : base;
        m_backend->sendAid(QStringLiteral("F%1").arg(fn));
        event->accept();
        return;
    }

    // Field Exit: Ctrl+Enter or Ctrl+E
    if ((mods & Qt::ControlModifier) &&
        (key == Qt::Key_Return || key == Qt::Key_Enter || key == Qt::Key_E)) {
        m_backend->eraseToEndOfField();
        event->accept();
        return;
    }

    // Reset input / clear error: Escape or Ctrl+R
    if (key == Qt::Key_Escape || ((mods & Qt::ControlModifier) && key == Qt::Key_R)) {
        m_backend->resetErrorState();
        event->accept();
        return;
    }

    switch (key) {
    case Qt::Key_Return:
    case Qt::Key_Enter:
        m_backend->sendAid(QStringLiteral("Enter"));
        event->accept();
        return;
    case Qt::Key_PageUp:
        m_backend->sendAid(QStringLiteral("PageUp"));
        event->accept();
        return;
    case Qt::Key_PageDown:
        m_backend->sendAid(QStringLiteral("PageDown"));
        event->accept();
        return;
    case Qt::Key_Tab:
        m_backend->nextField();
        event->accept();
        return;
    case Qt::Key_Backtab:
        m_backend->prevField();
        event->accept();
        return;
    case Qt::Key_Backspace:
        m_backend->backspace();
        event->accept();
        return;
    case Qt::Key_Delete:
        m_backend->deleteChar();
        event->accept();
        return;
    case Qt::Key_Insert:
        m_backend->toggleInsert();
        event->accept();
        return;
    case Qt::Key_Left:
        m_backend->moveLeft();
        event->accept();
        return;
    case Qt::Key_Right:
        m_backend->moveRight();
        event->accept();
        return;
    case Qt::Key_Up:
        m_backend->moveUp();
        event->accept();
        return;
    case Qt::Key_Down:
        m_backend->moveDown();
        event->accept();
        return;
    case Qt::Key_Home:
        m_backend->moveHome();
        event->accept();
        return;
    case Qt::Key_End:
        m_backend->moveEnd();
        event->accept();
        return;
    default:
        break;
    }

    const QString text = event->text();
    if (!text.isEmpty() && !(mods & (Qt::ControlModifier | Qt::AltModifier | Qt::MetaModifier))) {
        m_backend->insertText(text);
        event->accept();
        return;
    }

    event->ignore();
}
