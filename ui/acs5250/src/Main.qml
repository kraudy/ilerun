import QtQuick
import QtQuick.Controls
import QtQuick.Controls.Material
import QtQuick.Dialogs
import QtQuick.Layouts
import IbmiAcs 1.0

ApplicationWindow {
    id: win
    width: 1140
    height: 780
    minimumWidth: 820
    minimumHeight: 560
    visible: true
    title: "IBM i 5250 — " + (backend.formatName.length > 0 ? backend.formatName : backend.mode)
    color: screenView.classicTheme ? "#030507" : "#0A0F18"

    Material.theme: Material.Dark
    Material.accent: screenView.classicTheme ? "#33FF66" : theme.accent
    Material.roundedScale: Math.min(4, theme.radius)

    property bool quickBarVisible: true
    property bool wireInspectorVisible: false
    property bool helpVisible: false
    property bool recorderPreviewVisible: false
    property string previewFormat: "script"
    property string pendingExportFormat: "script"
    property string previewStatus: ""
    property int cornerR: Math.min(6, Math.max(2, theme.radius))
    property string uiAccent: screenView.classicTheme ? "#33FF66" : theme.accent
    property string uiAccentFg: screenView.classicTheme ? "#030A05" : theme.accentForeground
    property string chromeBg: screenView.classicTheme ? "#0A0F14" : "#111824"
    property string stripBg: screenView.classicTheme ? "#070B0F" : "#0D131E"
    property string borderCol: screenView.classicTheme ? "#1B2A22" : "#1E293B"

    function pad2(n) {
        return n < 10 ? "0" + n : "" + n
    }

    function sendKeyAndRefocus(aid) {
        backend.sendAid(aid)
        screenView.forceActiveFocus()
    }

    function launchCmdAndRefocus(cmd, promptWithF4) {
        backend.launchCommand(cmd, promptWithF4)
        screenView.forceActiveFocus()
    }

    function openExportDialog(fmt) {
        win.pendingExportFormat = fmt
        exportDialog.title = fmt === "ndjson"
            ? "Export 5250 Session as NDJSON"
            : "Export 5250 Session as .script"
        exportDialog.nameFilters = fmt === "ndjson"
            ? ["NDJSON Replay (*.ndjson)", "All files (*)"]
            : ["DSPF Script (*.script)", "All files (*)"]
        exportDialog.open()
    }

    FileDialog {
        id: exportDialog
        fileMode: FileDialog.SaveFile
        onAccepted: {
            const ok = backend.recorder.saveToFile(selectedFile.toString(), win.pendingExportFormat)
            win.previewStatus = ok ? "Saved " + selectedFile.toString() : backend.recorder.lastError
            screenView.forceActiveFocus()
        }
        onRejected: screenView.forceActiveFocus()
    }

    Shortcut {
        sequence: "Ctrl+J"
        context: Qt.ApplicationShortcut
        onActivated: win.wireInspectorVisible = !win.wireInspectorVisible
    }
    Shortcut {
        sequence: "Ctrl+Shift+C"
        context: Qt.ApplicationShortcut
        onActivated: backend.copyScreenText()
    }
    Shortcut {
        sequence: "Ctrl+Q"
        context: Qt.ApplicationShortcut
        onActivated: Qt.quit()
    }

    ColumnLayout {
        anchors.fill: parent
        spacing: 0

        // 1. Compact Top Session Chrome Bar
        Rectangle {
            Layout.fillWidth: true
            Layout.preferredHeight: 42
            color: win.chromeBg

            RowLayout {
                anchors.fill: parent
                anchors.leftMargin: 10
                anchors.rightMargin: 10
                spacing: 7

                Rectangle {
                    radius: win.cornerR
                    color: win.uiAccent
                    Layout.preferredHeight: 24
                    Layout.preferredWidth: 46

                    Label {
                        anchors.centerIn: parent
                        text: "5250"
                        font.pixelSize: 11
                        font.bold: true
                        font.family: "monospace"
                        color: win.uiAccentFg
                    }
                }

                Label {
                    text: "IBM i Terminal"
                    font.pixelSize: 13
                    font.bold: true
                    color: "#E2E8F0"
                }

                Rectangle {
                    width: 1
                    Layout.preferredHeight: 18
                    color: win.borderCol
                }

                TextField {
                    id: hostField
                    text: backend.host
                    placeholderText: "Host"
                    Layout.preferredWidth: 135
                    Layout.preferredHeight: 30
                    font.pixelSize: 11
                    font.family: "monospace"
                    topPadding: 3
                    bottomPadding: 3
                    background: Rectangle {
                        radius: win.cornerR
                        color: "#04070A"
                        border.color: hostField.activeFocus ? win.uiAccent : win.borderCol
                        border.width: 1
                    }
                    onAccepted: {
                        backend.connectTcp(hostField.text, parseInt(portField.text) || 5250)
                        screenView.forceActiveFocus()
                    }
                }

                TextField {
                    id: portField
                    text: "" + backend.port
                    placeholderText: "Port"
                    Layout.preferredWidth: 60
                    Layout.preferredHeight: 30
                    font.pixelSize: 11
                    font.family: "monospace"
                    topPadding: 3
                    bottomPadding: 3
                    background: Rectangle {
                        radius: win.cornerR
                        color: "#04070A"
                        border.color: portField.activeFocus ? win.uiAccent : win.borderCol
                        border.width: 1
                    }
                    onAccepted: {
                        backend.connectTcp(hostField.text, parseInt(portField.text) || 5250)
                        screenView.forceActiveFocus()
                    }
                }

                Button {
                    text: backend.mode === "NDJSON/TCP" && backend.connected ? "Reconnect" : "Connect"
                    Layout.preferredHeight: 28
                    font.pixelSize: 11
                    Material.background: "#16212C"
                    Material.foreground: "#E2E8F0"
                    onClicked: {
                        backend.connectTcp(hostField.text, parseInt(portField.text) || 5250)
                        screenView.forceActiveFocus()
                    }
                }

                Button {
                    text: "Demo"
                    Layout.preferredHeight: 28
                    font.pixelSize: 11
                    flat: true
                    Material.foreground: backend.mode === "DEMO" ? win.uiAccent : "#94A3B8"
                    onClicked: {
                        backend.startDemo()
                        screenView.forceActiveFocus()
                    }
                }

                Item { Layout.fillWidth: true }

                // Session Recorder controls: Rec/Stop + step badge + Export menu
                Rectangle {
                    radius: win.cornerR
                    color: backend.recorder.recording ? "#3B0D14" : (recMa.containsMouse ? "#1D2B40" : "#0F171C")
                    border.color: backend.recorder.recording ? "#EF4444" : (recMa.containsMouse ? win.uiAccent : win.borderCol)
                    border.width: 1
                    Layout.preferredHeight: 26
                    Layout.preferredWidth: recRow.implicitWidth + 14

                    Row {
                        id: recRow
                        anchors.centerIn: parent
                        spacing: 5

                        Rectangle {
                            width: 8
                            height: 8
                            radius: 4
                            anchors.verticalCenter: parent.verticalCenter
                            color: backend.recorder.recording ? "#FF5252" : "#EF4444"
                            opacity: backend.recorder.recording ? 1.0 : 0.75
                        }

                        Label {
                            anchors.verticalCenter: parent.verticalCenter
                            text: backend.recorder.recording ? "Stop" : "Rec"
                            font.pixelSize: 11
                            font.bold: true
                            color: backend.recorder.recording ? "#FCA5A5" : "#E2E8F0"
                        }

                        Rectangle {
                            radius: 8
                            height: 16
                            width: Math.max(18, stepBadgeLbl.implicitWidth + 8)
                            anchors.verticalCenter: parent.verticalCenter
                            color: backend.recorder.stepCount > 0 ? win.uiAccent : "#1E293B"

                            Label {
                                id: stepBadgeLbl
                                anchors.centerIn: parent
                                text: "" + backend.recorder.stepCount
                                font.pixelSize: 10
                                font.bold: true
                                font.family: "monospace"
                                color: backend.recorder.stepCount > 0 ? win.uiAccentFg : "#94A3B8"
                            }
                        }
                    }

                    MouseArea {
                        id: recMa
                        anchors.fill: parent
                        hoverEnabled: true
                        cursorShape: Qt.PointingHandCursor
                        onClicked: {
                            backend.recorder.toggle()
                            screenView.forceActiveFocus()
                        }
                    }
                }

                Button {
                    id: exportBtn
                    text: "Export ▾"
                    Layout.preferredHeight: 28
                    font.pixelSize: 11
                    flat: true
                    enabled: backend.recorder.stepCount > 0
                    Material.foreground: backend.recorder.stepCount > 0 ? win.uiAccent : "#64748B"
                    onClicked: exportMenu.open()

                    Menu {
                        id: exportMenu
                        y: exportBtn.height

                        MenuItem {
                            text: "Export .script (ppcrun --dspf-script)..."
                            onTriggered: win.openExportDialog("script")
                        }
                        MenuItem {
                            text: "Export NDJSON (ibmi-5250-ndjson/1)..."
                            onTriggered: win.openExportDialog("ndjson")
                        }
                        MenuSeparator {}
                        MenuItem {
                            text: "Preview / Copy to Clipboard..."
                            onTriggered: {
                                win.previewStatus = ""
                                win.recorderPreviewVisible = true
                            }
                        }
                        MenuItem {
                            text: "Clear Recording"
                            onTriggered: {
                                backend.recorder.clear()
                                screenView.forceActiveFocus()
                            }
                        }
                    }
                }

                Rectangle {
                    width: 1
                    Layout.preferredHeight: 18
                    color: win.borderCol
                }

                Button {
                    text: win.quickBarVisible ? "Toolbar ▲" : "Toolbar ▼"
                    Layout.preferredHeight: 28
                    font.pixelSize: 11
                    flat: true
                    Material.foreground: "#CBD5E1"
                    onClicked: {
                        win.quickBarVisible = !win.quickBarVisible
                        screenView.forceActiveFocus()
                    }
                }

                Button {
                    text: screenView.classicTheme ? "Theme: Classic 5250" : "Theme: ACS Slate"
                    Layout.preferredHeight: 28
                    font.pixelSize: 11
                    flat: true
                    Material.foreground: win.uiAccent
                    onClicked: {
                        screenView.classicTheme = !screenView.classicTheme
                        screenView.forceActiveFocus()
                    }
                }

                Button {
                    text: "Snapshot"
                    Layout.preferredHeight: 28
                    font.pixelSize: 11
                    flat: true
                    Material.foreground: "#CBD5E1"
                    onClicked: {
                        backend.requestSnapshot()
                        screenView.forceActiveFocus()
                    }
                }

                Button {
                    text: "Wire Log"
                    Layout.preferredHeight: 28
                    font.pixelSize: 11
                    flat: true
                    Material.foreground: win.wireInspectorVisible ? win.uiAccent : "#94A3B8"
                    onClicked: {
                        win.wireInspectorVisible = !win.wireInspectorVisible
                        screenView.forceActiveFocus()
                    }
                }

                Button {
                    text: "?"
                    Layout.preferredWidth: 28
                    Layout.preferredHeight: 28
                    font.pixelSize: 12
                    font.bold: true
                    flat: true
                    Material.foreground: win.helpVisible ? win.uiAccent : "#94A3B8"
                    onClicked: win.helpVisible = !win.helpVisible
                }
            }

            Rectangle {
                anchors.left: parent.left
                anchors.right: parent.right
                anchors.bottom: parent.bottom
                height: 1
                color: win.borderCol
            }
        }

        // 2. Collapsible ACS Quick-Launch Drawer (PDM / Work With + Compile F4 Prompt)
        Rectangle {
            visible: win.quickBarVisible
            Layout.fillWidth: true
            Layout.preferredHeight: 64
            color: win.stripBg

            ColumnLayout {
                anchors.fill: parent
                anchors.leftMargin: 10
                anchors.rightMargin: 10
                anchors.topMargin: 3
                anchors.bottomMargin: 3
                spacing: 3

                // Row 1: PDM / Work With (Enter) + Standard AIDs
                RowLayout {
                    Layout.fillWidth: true
                    Layout.preferredHeight: 26
                    spacing: 5

                    Label {
                        text: "PDM"
                        font.pixelSize: 10
                        font.bold: true
                        font.family: "monospace"
                        color: "#6C8776"
                    }

                    Repeater {
                        model: [
                            { label: "MAIN", cmd: "GO MAIN" },
                            { label: "WRKMBRPDM", cmd: "WRKMBRPDM" },
                            { label: "WRKLIBPDM", cmd: "WRKLIBPDM" },
                            { label: "WRKOBJPDM", cmd: "WRKOBJPDM" },
                            { label: "WRKACTJOB", cmd: "WRKACTJOB" },
                            { label: "DSPJOBLOG", cmd: "DSPJOBLOG" },
                            { label: "STRSQL", cmd: "STRSQL" }
                        ]

                        delegate: Rectangle {
                            required property var modelData
                            radius: win.cornerR
                            color: cmdMa.containsMouse ? "#17272E" : "#0F171C"
                            border.color: cmdMa.containsMouse ? win.uiAccent : win.borderCol
                            border.width: 1
                            Layout.preferredHeight: 23
                            Layout.preferredWidth: cmdLbl.implicitWidth + 12

                            Label {
                                id: cmdLbl
                                anchors.centerIn: parent
                                text: modelData.label
                                font.pixelSize: 11
                                font.family: "monospace"
                                font.bold: true
                                color: "#38E8FF"
                            }

                            MouseArea {
                                id: cmdMa
                                anchors.fill: parent
                                hoverEnabled: true
                                cursorShape: Qt.PointingHandCursor
                                onClicked: win.launchCmdAndRefocus(modelData.cmd, false)
                            }
                        }
                    }

                    Rectangle {
                        width: 1
                        Layout.preferredHeight: 16
                        color: win.borderCol
                    }

                    Repeater {
                        model: [
                            { label: "F4 Prompt", aid: "F4" },
                            { label: "F9 Retrieve", aid: "F9" },
                            { label: "F3 Exit", aid: "F3" },
                            { label: "F12 Cancel", aid: "F12" }
                        ]

                        delegate: Rectangle {
                            required property var modelData
                            radius: win.cornerR
                            color: fkMa.containsMouse ? "#1D2B40" : "#0F171C"
                            border.color: fkMa.containsMouse ? win.uiAccent : win.borderCol
                            border.width: 1
                            Layout.preferredHeight: 23
                            Layout.preferredWidth: fkLbl.implicitWidth + 12

                            Label {
                                id: fkLbl
                                anchors.centerIn: parent
                                text: modelData.label
                                font.pixelSize: 11
                                font.family: "monospace"
                                font.bold: true
                                color: "#7DB4FF"
                            }

                            MouseArea {
                                id: fkMa
                                anchors.fill: parent
                                hoverEnabled: true
                                cursorShape: Qt.PointingHandCursor
                                onClicked: win.sendKeyAndRefocus(modelData.aid)
                            }
                        }
                    }

                    Item { Layout.fillWidth: true }

                    Repeater {
                        model: [
                            { label: "PgUp", aid: "PageUp" },
                            { label: "PgDn", aid: "PageDown" },
                            { label: "Enter ↵", aid: "Enter" }
                        ]

                        delegate: Rectangle {
                            required property var modelData
                            radius: win.cornerR
                            color: modelData.aid === "Enter"
                                   ? (aidMa.containsMouse ? Qt.lighter(win.uiAccent, 1.1) : win.uiAccent)
                                   : (aidMa.containsMouse ? "#1D2B40" : "#0F171C")
                            border.color: modelData.aid === "Enter" ? win.uiAccent : win.borderCol
                            border.width: 1
                            Layout.preferredHeight: 23
                            Layout.preferredWidth: aidLbl.implicitWidth + 12

                            Label {
                                id: aidLbl
                                anchors.centerIn: parent
                                text: modelData.label
                                font.pixelSize: 11
                                font.family: "monospace"
                                font.bold: true
                                color: modelData.aid === "Enter" ? win.uiAccentFg : "#CBD5E1"
                            }

                            MouseArea {
                                id: aidMa
                                anchors.fill: parent
                                hoverEnabled: true
                                cursorShape: Qt.PointingHandCursor
                                onClicked: win.sendKeyAndRefocus(modelData.aid)
                            }
                        }
                    }
                }

                // Row 2: Compile (F4 Prompt) — pure 5250 command entry + F4
                RowLayout {
                    Layout.fillWidth: true
                    Layout.preferredHeight: 26
                    spacing: 5

                    Label {
                        text: "COMPILE (F4)"
                        font.pixelSize: 10
                        font.bold: true
                        font.family: "monospace"
                        color: "#FFE14D"
                    }

                    Repeater {
                        model: [
                            "CRTPF", "CRTLF", "CRTDSPF", "CRTDTAARA", "RUNSQLSTM"
                        ]

                        delegate: Rectangle {
                            required property string modelData
                            radius: win.cornerR
                            color: cmp1Ma.containsMouse ? "#252414" : "#0F171C"
                            border.color: cmp1Ma.containsMouse ? "#FFE14D" : win.borderCol
                            border.width: 1
                            Layout.preferredHeight: 22
                            Layout.preferredWidth: cmp1Lbl.implicitWidth + 12

                            Label {
                                id: cmp1Lbl
                                anchors.centerIn: parent
                                text: modelData
                                font.pixelSize: 11
                                font.family: "monospace"
                                font.bold: true
                                color: "#FFE14D"
                            }

                            MouseArea {
                                id: cmp1Ma
                                anchors.fill: parent
                                hoverEnabled: true
                                cursorShape: Qt.PointingHandCursor
                                onClicked: win.launchCmdAndRefocus(modelData, true)
                            }
                        }
                    }

                    Rectangle {
                        width: 1
                        Layout.preferredHeight: 15
                        color: win.borderCol
                    }

                    Repeater {
                        model: [
                            "CRTBNDRPG", "CRTSQLRPGI", "CRTBNDCL", "CRTBNDC", "CRTPGM", "CRTSRVPGM"
                        ]

                        delegate: Rectangle {
                            required property string modelData
                            radius: win.cornerR
                            color: cmp2Ma.containsMouse ? "#12291B" : "#0F171C"
                            border.color: cmp2Ma.containsMouse ? win.uiAccent : win.borderCol
                            border.width: 1
                            Layout.preferredHeight: 22
                            Layout.preferredWidth: cmp2Lbl.implicitWidth + 12

                            Label {
                                id: cmp2Lbl
                                anchors.centerIn: parent
                                text: modelData
                                font.pixelSize: 11
                                font.family: "monospace"
                                font.bold: true
                                color: "#33FF66"
                            }

                            MouseArea {
                                id: cmp2Ma
                                anchors.fill: parent
                                hoverEnabled: true
                                cursorShape: Qt.PointingHandCursor
                                onClicked: win.launchCmdAndRefocus(modelData, true)
                            }
                        }
                    }

                    Item { Layout.fillWidth: true }
                }
            }

            Rectangle {
                anchors.left: parent.left
                anchors.right: parent.right
                anchors.bottom: parent.bottom
                height: 1
                color: win.borderCol
            }
        }

        // 3. Centerpiece: Crisp 24x80 5250 Canvas (Classic 5250 default / ACS Slate toggle)
        Screen5250View {
            id: screenView
            Layout.fillWidth: true
            Layout.fillHeight: true
            backend: backend
            accentColor: theme.accent
            classicTheme: true
            focus: true
            Component.onCompleted: screenView.forceActiveFocus()
        }

        // 4. Collapsible NDJSON Wire Inspector
        Rectangle {
            visible: win.wireInspectorVisible
            Layout.fillWidth: true
            Layout.preferredHeight: 108
            color: "#05080C"

            Rectangle {
                anchors.left: parent.left
                anchors.right: parent.right
                anchors.top: parent.top
                height: 1
                color: win.borderCol
            }

            ColumnLayout {
                anchors.fill: parent
                anchors.margins: 8
                spacing: 4

                RowLayout {
                    Layout.fillWidth: true
                    Label {
                        text: "NDJSON WIRE LOG (ibmi-5250-ndjson/1)"
                        font.pixelSize: 10
                        font.bold: true
                        font.family: "monospace"
                        color: win.uiAccent
                    }
                    Item { Layout.fillWidth: true }
                    Label {
                        text: "Rev #" + backend.revision
                        font.pixelSize: 10
                        font.family: "monospace"
                        color: "#64748B"
                    }
                }

                ScrollView {
                    Layout.fillWidth: true
                    Layout.fillHeight: true
                    TextArea {
                        readOnly: true
                        wrapMode: TextEdit.WrapAnywhere
                        text: backend.lastWireJson
                        font.family: "monospace"
                        font.pixelSize: 11
                        color: "#94A3B8"
                        background: Rectangle { color: "transparent" }
                    }
                }
            }
        }

        // 5. Authentic IBM i Operator Information Area (OIA) Bottom Status Bar
        Rectangle {
            Layout.fillWidth: true
            Layout.preferredHeight: 28
            color: screenView.classicTheme ? "#05080B" : "#0C121D"

            Rectangle {
                anchors.left: parent.left
                anchors.right: parent.right
                anchors.top: parent.top
                height: 1
                color: win.uiAccent
            }

            RowLayout {
                anchors.fill: parent
                anchors.leftMargin: 12
                anchors.rightMargin: 12
                spacing: 10

                Label {
                    text: "4-001"
                    font.pixelSize: 11
                    font.bold: true
                    font.family: "monospace"
                    color: win.uiAccent
                }

                Label {
                    text: backend.systemName
                    font.pixelSize: 11
                    font.bold: true
                    font.family: "monospace"
                    color: "#38E8FF"
                }

                Rectangle {
                    radius: 2
                    Layout.preferredHeight: 18
                    Layout.preferredWidth: oiaLbl.implicitWidth + 10
                    color: backend.oiaStatus === "INPUT_READY" ? "#072013"
                           : (backend.inputInhibited ? "#2E1F06" : "#1E293B")
                    border.color: backend.oiaStatus === "INPUT_READY" ? "#22C55E"
                                  : (backend.inputInhibited ? "#F59E0B" : "#475569")
                    border.width: 1

                    Label {
                        id: oiaLbl
                        anchors.centerIn: parent
                        text: backend.oiaStatus === "INPUT_READY" ? "READY" : backend.oiaStatus
                        font.pixelSize: 10
                        font.bold: true
                        font.family: "monospace"
                        color: backend.oiaStatus === "INPUT_READY" ? "#33FF66"
                               : (backend.inputInhibited ? "#FFE14D" : "#CBD5E1")
                    }
                }

                Rectangle {
                    visible: backend.insertMode
                    radius: 2
                    Layout.preferredHeight: 18
                    Layout.preferredWidth: 32
                    color: "#082330"
                    border.color: "#38E8FF"
                    border.width: 1
                    Label {
                        anchors.centerIn: parent
                        text: "INS"
                        font.pixelSize: 10
                        font.bold: true
                        font.family: "monospace"
                        color: "#38E8FF"
                    }
                }

                Label {
                    visible: backend.formatName.length > 0
                    text: backend.formatName
                    font.pixelSize: 11
                    font.family: "monospace"
                    font.bold: true
                    color: "#FFFFFF"
                }

                Label {
                    visible: backend.oiaIndicators.length > 0
                    text: backend.oiaIndicators
                    font.pixelSize: 11
                    font.family: "monospace"
                    color: "#94A3B8"
                }

                Label {
                    Layout.fillWidth: true
                    elide: Text.ElideRight
                    text: backend.statusBanner
                    font.pixelSize: 11
                    color: "#6C8776"
                }

                Label {
                    text: backend.mode
                    font.pixelSize: 11
                    font.family: "monospace"
                    color: "#5CA4FF"
                }

                Label {
                    text: win.pad2(backend.cursorRow) + "/" + win.pad2(backend.cursorCol)
                    font.pixelSize: 12
                    font.bold: true
                    font.family: "monospace"
                    color: "#FFFFFF"
                }

                Label {
                    text: backend.screenRows + "x" + backend.screenCols
                    font.pixelSize: 11
                    font.family: "monospace"
                    color: "#6C8776"
                }
            }
        }
    }

    // Session Recorder Preview & Copy-to-Clipboard Modal
    Rectangle {
        visible: win.recorderPreviewVisible
        anchors.fill: parent
        color: "#AA030507"

        MouseArea {
            anchors.fill: parent
            onClicked: {
                win.recorderPreviewVisible = false
                screenView.forceActiveFocus()
            }
        }

        Rectangle {
            anchors.centerIn: parent
            width: Math.min(760, parent.width - 60)
            height: Math.min(520, parent.height - 60)
            radius: win.cornerR + 2
            color: win.chromeBg
            border.color: win.borderCol
            border.width: 1

            MouseArea { anchors.fill: parent }

            ColumnLayout {
                anchors.fill: parent
                anchors.margins: 16
                spacing: 10

                RowLayout {
                    Layout.fillWidth: true
                    spacing: 8

                    Label {
                        text: "5250 Session Recording (" + backend.recorder.stepCount + " steps)"
                        font.pixelSize: 14
                        font.bold: true
                        color: "#FFFFFF"
                    }

                    Item { Layout.fillWidth: true }

                    Button {
                        text: ".script (ppcrun)"
                        Layout.preferredHeight: 28
                        font.pixelSize: 11
                        flat: win.previewFormat !== "script"
                        Material.background: win.previewFormat === "script" ? win.uiAccent : "transparent"
                        Material.foreground: win.previewFormat === "script" ? win.uiAccentFg : "#CBD5E1"
                        onClicked: win.previewFormat = "script"
                    }

                    Button {
                        text: "NDJSON Replay"
                        Layout.preferredHeight: 28
                        font.pixelSize: 11
                        flat: win.previewFormat !== "ndjson"
                        Material.background: win.previewFormat === "ndjson" ? win.uiAccent : "transparent"
                        Material.foreground: win.previewFormat === "ndjson" ? win.uiAccentFg : "#CBD5E1"
                        onClicked: win.previewFormat = "ndjson"
                    }
                }

                Rectangle {
                    Layout.fillWidth: true
                    Layout.fillHeight: true
                    radius: win.cornerR
                    color: "#04070A"
                    border.color: win.borderCol
                    border.width: 1

                    ScrollView {
                        anchors.fill: parent
                        anchors.margins: 6

                        TextArea {
                            readOnly: true
                            selectByMouse: true
                            wrapMode: TextEdit.NoWrap
                            text: win.previewFormat === "ndjson"
                                  ? backend.recorder.exportNdjson()
                                  : backend.recorder.exportScript()
                            font.family: "monospace"
                            font.pixelSize: 11
                            color: "#D8F5E0"
                            background: Rectangle { color: "transparent" }
                        }
                    }
                }

                RowLayout {
                    Layout.fillWidth: true
                    spacing: 8

                    Label {
                        Layout.fillWidth: true
                        elide: Text.ElideRight
                        text: win.previewStatus.length > 0
                              ? win.previewStatus
                              : ("Suggested file: " + backend.recorder.defaultFilename(win.previewFormat))
                        font.pixelSize: 11
                        font.family: "monospace"
                        color: "#6C8776"
                    }

                    Button {
                        text: "Copy to Clipboard"
                        Layout.preferredHeight: 30
                        font.pixelSize: 11
                        onClicked: {
                            backend.recorder.copyToClipboard(win.previewFormat)
                            win.previewStatus = "Copied " + win.previewFormat + " to clipboard."
                        }
                    }

                    Button {
                        text: "Save File..."
                        Layout.preferredHeight: 30
                        font.pixelSize: 11
                        Material.background: win.uiAccent
                        Material.foreground: win.uiAccentFg
                        onClicked: win.openExportDialog(win.previewFormat)
                    }

                    Button {
                        text: "Close"
                        Layout.preferredHeight: 30
                        font.pixelSize: 11
                        flat: true
                        onClicked: {
                            win.recorderPreviewVisible = false
                            screenView.forceActiveFocus()
                        }
                    }
                }
            }
        }
    }

    // Keyboard shortcuts overlay (? button)
    Rectangle {
        visible: win.helpVisible
        anchors.fill: parent
        color: "#AA030507"

        MouseArea {
            anchors.fill: parent
            onClicked: {
                win.helpVisible = false
                screenView.forceActiveFocus()
            }
        }

        Rectangle {
            anchors.centerIn: parent
            width: 480
            height: 330
            radius: win.cornerR + 2
            color: win.chromeBg
            border.color: win.borderCol
            border.width: 1

            ColumnLayout {
                anchors.fill: parent
                anchors.margins: 18
                spacing: 8

                Label {
                    text: "IBM i 5250 Keyboard & Mouse Ergonomics"
                    font.pixelSize: 15
                    font.bold: true
                    color: "#FFFFFF"
                }

                Label {
                    text: "Enter             Submit screen (AID Enter)\n"
                        + "F1 - F12          Send CF/CA function keys F1..F12\n"
                        + "Shift+F1 - F12    Send CF/CA function keys F13..F24\n"
                        + "Tab / Shift+Tab   Cycle editable fields (incl. subfile Opt)\n"
                        + "PageUp / PageDown Subfile Roll Down / Roll Up\n"
                        + "Insert            Toggle Overtype / Insert (INS)\n"
                        + "Ctrl+Enter/Ctrl+E Field Exit (erase to end & advance)\n"
                        + "Esc / Ctrl+R      Reset input / clear error\n"
                        + "Click Fn=Label    Trigger function key right on canvas\n"
                        + "Double-click Row  Auto-fill Opt 12 or 5 & submit\n"
                        + "Rec / Export      Record .script / NDJSON test fixtures\n"
                        + "PDM / Compile F4  Pure 5250 command entry + Enter / F4\n"
                        + "Ctrl+J / Ctrl+Q   Toggle Wire Log / Quit"
                    font.family: "monospace"
                    font.pixelSize: 11
                    color: "#CBD5E1"
                }

                Item { Layout.fillHeight: true }

                Button {
                    Layout.alignment: Qt.AlignRight
                    text: "Close"
                    onClicked: {
                        win.helpVisible = false
                        screenView.forceActiveFocus()
                    }
                }
            }
        }
    }
}
