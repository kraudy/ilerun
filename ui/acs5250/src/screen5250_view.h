#pragma once

#include "session_backend.h"

#include <QColor>
#include <QFont>
#include <QQuickPaintedItem>
#include <QTimer>

// Razor-sharp 24x80 IBM i 5250 renderer supporting both Classic 5250
// (PUB400 Black/Green/Cyan) and Modern ACS Slate themes, additive line_attrs/
// spans[]/field attributes, clickable on-screen Fn= labels, double-click
// subfile rows, and authentic in-canvas OIA separator rule.
class Screen5250View : public QQuickPaintedItem {
    Q_OBJECT
    Q_PROPERTY(SessionBackend *backend READ backend WRITE setBackend NOTIFY backendChanged)
    Q_PROPERTY(QString accentColor READ accentColor WRITE setAccentColor NOTIFY accentColorChanged)
    Q_PROPERTY(bool classicTheme READ classicTheme WRITE setClassicTheme NOTIFY classicThemeChanged)
    Q_PROPERTY(bool showGridGuides READ showGridGuides WRITE setShowGridGuides NOTIFY showGridGuidesChanged)

public:
    explicit Screen5250View(QQuickItem *parent = nullptr);

    SessionBackend *backend() const { return m_backend; }
    void setBackend(SessionBackend *b);

    QString accentColor() const { return m_accent.name(); }
    void setAccentColor(const QString &hex);

    bool classicTheme() const { return m_classicTheme; }
    void setClassicTheme(bool on);

    bool showGridGuides() const { return m_showGridGuides; }
    void setShowGridGuides(bool on);

    void paint(QPainter *painter) override;

signals:
    void backendChanged();
    void accentColorChanged();
    void classicThemeChanged();
    void showGridGuidesChanged();

protected:
    void mousePressEvent(QMouseEvent *event) override;
    void mouseDoubleClickEvent(QMouseEvent *event) override;
    void keyPressEvent(QKeyEvent *event) override;

private:
    struct GridMetrics {
        qreal cellW = 10.0;
        qreal cellH = 20.0;
        qreal originX = 0.0;
        qreal originY = 0.0;
        qreal gridW = 800.0;
        qreal gridH = 480.0;
        qreal oiaY = 490.0;
        QFont font;
    };

    struct Palette {
        QColor outerBg;
        QColor screenBg;
        QColor bezelBorder;
        QColor green;
        QColor white;
        QColor turquoise;
        QColor blue;
        QColor yellow;
        QColor red;
        QColor pink;
        QColor fieldText;
        QColor fieldBg;
        QColor fieldFocusBg;
        QColor fieldUnderline;
        QColor fieldFocusUnderline;
        QColor cursor;
        QColor oiaRule;
        QColor oiaText;
    };

    Palette activePalette() const;
    GridMetrics computeMetrics() const;
    QColor colorForAttr(const QString &attrName, uint8_t attrByte, const Palette &pal,
                        bool isEditable, int row1, const QString &lineText) const;
    QString findOnScreenFkey(int row1, int col1) const;

    SessionBackend *m_backend = nullptr;
    QColor m_accent = QColor(QStringLiteral("#38BDF8"));
    bool m_classicTheme = true; // Default: authentic PUB400 Classic 5250 Black/Green/Cyan
    bool m_showGridGuides = false;
    bool m_cursorVisible = true;
    QTimer m_blinkTimer;
};
