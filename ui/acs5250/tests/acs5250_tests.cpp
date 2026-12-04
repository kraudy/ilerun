#include <QDir>
#include <QFile>
#include <QImage>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QPainter>
#include <QQmlApplicationEngine>
#include <QQmlContext>
#include <QQuickStyle>
#include <QTcpServer>
#include <QTcpSocket>
#include <QTemporaryDir>
#include <QtTest>

#include "cli_options.h"
#include "protocol.h"
#include "screen5250_view.h"
#include "session_backend.h"
#include "session_recorder.h"
#include "theme.h"

class Acs5250Tests : public QObject {
    Q_OBJECT

private slots:
    void parseCliOptionsHostSshAndExec() {
        LaunchConfig cfg;

        // --host / --port
        QVERIFY(CliOptions::parse({QStringLiteral("ibmi-acs"), QStringLiteral("--host"),
                                   QStringLiteral("10.0.0.5"), QStringLiteral("--port"),
                                   QStringLiteral("5255")},
                                  &cfg));
        QCOMPARE(cfg.mode, LaunchConfig::Mode::Tcp);
        QCOMPARE(cfg.host, QStringLiteral("10.0.0.5"));
        QCOMPARE(cfg.port, 5255);

        // --ssh with default remote command
        QVERIFY(CliOptions::parse({QStringLiteral("ibmi-acs"), QStringLiteral("--ssh"),
                                   QStringLiteral("dev@ibmi-vm")},
                                  &cfg));
        QCOMPARE(cfg.mode, LaunchConfig::Mode::Ssh);
        QCOMPARE(cfg.program, QStringLiteral("ssh"));
        QCOMPARE(cfg.arguments,
                 QStringList({QStringLiteral("-T"), QStringLiteral("dev@ibmi-vm"),
                              QStringLiteral("ibmitermd --headless")}));

        // --ssh with custom --ssh-port and --remote-cmd
        QVERIFY(CliOptions::parse({QStringLiteral("ibmi-acs"), QStringLiteral("--ssh"),
                                   QStringLiteral("dev@ibmi-vm"), QStringLiteral("--ssh-port"),
                                   QStringLiteral("2222"), QStringLiteral("--remote-cmd"),
                                   QStringLiteral("/opt/ibmi/ibmitermd --headless --curlib COMPANY")},
                                  &cfg));
        QCOMPARE(cfg.mode, LaunchConfig::Mode::Ssh);
        QCOMPARE(cfg.program, QStringLiteral("ssh"));
        QCOMPARE(cfg.arguments,
                 QStringList({QStringLiteral("-T"), QStringLiteral("-p"), QStringLiteral("2222"),
                              QStringLiteral("dev@ibmi-vm"),
                              QStringLiteral("/opt/ibmi/ibmitermd --headless --curlib COMPANY")}));

        // --exec single quoted string
        QVERIFY(CliOptions::parse({QStringLiteral("ibmi-acs"), QStringLiteral("--exec"),
                                   QStringLiteral("c/build/ppcrun --dspf-headless")},
                                  &cfg));
        QCOMPARE(cfg.mode, LaunchConfig::Mode::Exec);
        QCOMPARE(cfg.program, QStringLiteral("c/build/ppcrun"));
        QCOMPARE(cfg.arguments, QStringList({QStringLiteral("--dspf-headless")}));

        // --exec multi-token form
        QVERIFY(CliOptions::parse({QStringLiteral("ibmi-acs"), QStringLiteral("--exec"),
                                   QStringLiteral("c/build/ibmitermd"), QStringLiteral("--headless"),
                                   QStringLiteral("--curlib"), QStringLiteral("INVOICE")},
                                  &cfg));
        QCOMPARE(cfg.mode, LaunchConfig::Mode::Exec);
        QCOMPARE(cfg.program, QStringLiteral("c/build/ibmitermd"));
        QCOMPARE(cfg.arguments,
                 QStringList({QStringLiteral("--headless"), QStringLiteral("--curlib"),
                              QStringLiteral("INVOICE")}));

        // -- separator form
        QVERIFY(CliOptions::parse({QStringLiteral("ibmi-acs"), QStringLiteral("--"),
                                   QStringLiteral("c/build/ibmitermd"), QStringLiteral("--headless")},
                                  &cfg));
        QCOMPARE(cfg.mode, LaunchConfig::Mode::Exec);
        QCOMPARE(cfg.program, QStringLiteral("c/build/ibmitermd"));
        QCOMPARE(cfg.arguments, QStringList({QStringLiteral("--headless")}));

        // --record-out option parsing
        QVERIFY(CliOptions::parse({QStringLiteral("ibmi-acs"), QStringLiteral("--record-out"),
                                   QStringLiteral("/tmp/test-rec.script")},
                                  &cfg));
        QCOMPARE(cfg.mode, LaunchConfig::Mode::Demo);
        QCOMPARE(cfg.recordOut, QStringLiteral("/tmp/test-rec.script"));

        QVERIFY(CliOptions::parse({QStringLiteral("ibmi-acs"), QStringLiteral("--host"),
                                   QStringLiteral("10.0.0.5"), QStringLiteral("--record-out"),
                                   QStringLiteral("capture.ndjson")},
                                  &cfg));
        QCOMPARE(cfg.mode, LaunchConfig::Mode::Tcp);
        QCOMPARE(cfg.recordOut, QStringLiteral("capture.ndjson"));

        QVERIFY(!CliOptions::parse({QStringLiteral("ibmi-acs"), QStringLiteral("--record-out")}, &cfg));

        // Reject conflicting modes and invalid ports
        QVERIFY(!CliOptions::parse({QStringLiteral("ibmi-acs"), QStringLiteral("--host"),
                                    QStringLiteral("127.0.0.1"), QStringLiteral("--ssh"),
                                    QStringLiteral("dev@vm")},
                                   &cfg));
        QVERIFY(!CliOptions::parse({QStringLiteral("ibmi-acs"), QStringLiteral("--port"),
                                    QStringLiteral("99999")},
                                   &cfg));
    }

    void parseAdditiveVisualAttrsAndSpans() {
        const QByteArray json = QByteArrayLiteral(
            "{\"schema\":\"ibmi-5250-ndjson/1\",\"type\":\"screen\",\"op\":\"exfmt\","
            "\"format\":\"WRKLIBPDM\",\"rows\":24,\"cols\":80,"
            "\"lines\":[\" WRKLIBPDM Work with Libraries\",\"\",\"\",\"   5=Display  12=Work with objects\","
            "\"\",\" Opt Library\",\"     COMPANY\"],"
            "\"line_attrs\":[\"white\",\"green\",\"green\",\"blue\",\"green\",\"turquoise\",\"green\"],"
            "\"spans\":[{\"row\":1,\"col\":2,\"len\":9,\"attr\":\"turquoise\",\"underline\":false,\"reverse\":true}],"
            "\"fields\":[{\"name\":\"OPT\",\"row\":7,\"col\":2,\"len\":2,\"usage\":\"B\",\"type\":\"A\","
            "\"value\":\"\",\"hidden\":false,\"sfl_rrn\":1,\"attr\":\"green\",\"underline\":true,\"reverse\":false}],"
            "\"keys\":[{\"name\":\"F3\",\"kind\":\"CF\",\"aid\":\"0x33\",\"active\":true,\"text\":\"Exit\"}],"
            "\"oia\":{\"system\":\"LINUXIBMI\",\"format\":\"WRKLIBPDM\",\"status\":\"INPUT_READY\","
            "\"cursor_row\":7,\"cursor_col\":2,\"message\":\"Select option\",\"ind_on\":[31]}}\n");

        WireMessage5250 msg;
        QVERIFY(Protocol5250::parseWireLine(json, &msg));
        QCOMPARE(msg.kind, WireMessage5250::Kind::Screen);
        QCOMPARE(msg.screen.oia.system, QStringLiteral("LINUXIBMI"));
        QCOMPARE(msg.screen.oia.message, QStringLiteral("Select option"));
        QCOMPARE(msg.screen.lineAttrs.size(), 7);
        QCOMPARE(msg.screen.lineAttrs[0], QStringLiteral("white"));
        QCOMPARE(msg.screen.spans.size(), 1);
        QCOMPARE(msg.screen.spans[0].attrName, QStringLiteral("turquoise"));
        QCOMPARE(msg.screen.spans[0].reverse, true);
        QCOMPARE(msg.screen.fields.size(), 1);
        QCOMPARE(msg.screen.fields[0].attrName, QStringLiteral("green"));
        QCOMPARE(msg.screen.fields[0].shouldUnderline(), true);

        // Verify painting in both Classic 5250 and ACS Slate modes renders cleanly
        SessionBackend backend;
        QVERIFY(backend.applyNdjsonLine(json));
        QCOMPARE(backend.systemName(), QStringLiteral("LINUXIBMI"));

        Screen5250View view;
        view.setSize(QSizeF(960, 580));
        view.setBackend(&backend);
        QImage classicImg(960, 580, QImage::Format_ARGB32_Premultiplied);
        {
            QPainter p(&classicImg);
            view.setClassicTheme(true);
            view.paint(&p);
        }
        view.setClassicTheme(false);
        QImage acsImg(960, 580, QImage::Format_ARGB32_Premultiplied);
        {
            QPainter p(&acsImg);
            view.paint(&p);
        }
        QVERIFY(classicImg != acsImg);
    }

    void parseSchemaV1ScreenAndEmitInput() {
        const QByteArray sample = Protocol5250::demoDeptsScreenJson();
        WireMessage5250 msg;
        QString err;
        QVERIFY2(Protocol5250::parseWireLine(sample, &msg, &err), qPrintable(err));
        QCOMPARE(msg.kind, WireMessage5250::Kind::Screen);
        QCOMPARE(msg.schema, QStringLiteral("ibmi-5250-ndjson/1"));
        QCOMPARE(msg.screen.format, QStringLiteral("SFLCTL01"));
        QCOMPARE(msg.screen.rows, 24);
        QCOMPARE(msg.screen.cols, 80);
        QCOMPARE(msg.screen.lines.size(), 24);
        QVERIFY(msg.screen.fields.size() >= 6);
        QCOMPARE(msg.screen.keys.size(), 4);
        QCOMPARE(msg.screen.keys[0].name, QStringLiteral("F3"));
        QCOMPARE(msg.screen.keys[0].text, QStringLiteral("Exit"));

        // Edit both a regular field and a subfile field
        msg.screen.fields[0].value = QStringLiteral("B01");
        msg.screen.fields[0].modified = true;
        msg.screen.fields[1].value = QStringLiteral("5");
        msg.screen.fields[1].modified = true;

        const QByteArray out = Protocol5250::buildInputLine(QStringLiteral("Enter"), msg.screen.fields);
        QVERIFY(out.endsWith('\n'));
        const QJsonObject obj = QJsonDocument::fromJson(out.trimmed()).object();
        QCOMPARE(obj.value(QStringLiteral("type")).toString(), QStringLiteral("input"));
        QCOMPARE(obj.value(QStringLiteral("aid")).toString(), QStringLiteral("Enter"));
        QCOMPARE(obj.value(QStringLiteral("fields")).toObject().value(QStringLiteral("POSDEPT")).toString(),
                 QStringLiteral("B01"));

        const QJsonArray sfl = obj.value(QStringLiteral("sfl")).toArray();
        QCOMPARE(sfl.size(), 1);
        QCOMPARE(sfl[0].toObject().value(QStringLiteral("rrn")).toInt(), 1);
        QCOMPARE(sfl[0].toObject().value(QStringLiteral("fields")).toObject().value(QStringLiteral("OPT")).toString(),
                 QStringLiteral("5"));
    }

    void parseErrorAndExitWireFrames() {
        WireMessage5250 errMsg;
        QVERIFY(Protocol5250::parseWireLine(
            QByteArrayLiteral("{\"schema\":\"ibmi-5250-ndjson/1\",\"type\":\"error\",\"message\":\"Invalid AID\"}\n"),
            &errMsg));
        QCOMPARE(errMsg.kind, WireMessage5250::Kind::Error);
        QCOMPARE(errMsg.errorMessage, QStringLiteral("Invalid AID"));

        WireMessage5250 exitMsg;
        QVERIFY(Protocol5250::parseWireLine(
            QByteArrayLiteral("{\"schema\":\"ibmi-5250-ndjson/1\",\"type\":\"exit\",\"program\":\"DEPTS\",\"status\":0,\"steps\":42,\"reason\":\"F3\"}\n"),
            &exitMsg));
        QCOMPARE(exitMsg.kind, WireMessage5250::Kind::Exit);
        QCOMPARE(exitMsg.exitProgram, QStringLiteral("DEPTS"));
        QCOMPARE(exitMsg.exitStatus, 0);
        QCOMPARE(exitMsg.exitSteps, 42);
    }

    void loopbackTcpNdjsonRoundTrip() {
        QTcpServer server;
        QVERIFY(server.listen(QHostAddress::LocalHost, 0));

        QList<QByteArray> receivedFromClient;
        QTcpSocket *serverPeer = nullptr;
        QObject::connect(&server, &QTcpServer::newConnection, &server, [&] {
            serverPeer = server.nextPendingConnection();
            serverPeer->write(Protocol5250::demoNewEmpScreenJson(QStringLiteral("C01")));
            serverPeer->flush();
            QObject::connect(serverPeer, &QTcpSocket::readyRead, serverPeer, [&] {
                while (serverPeer->canReadLine())
                    receivedFromClient.append(serverPeer->readLine().trimmed());
            });
        });

        SessionBackend backend;
        backend.connectTcp(QStringLiteral("127.0.0.1"), server.serverPort());

        QTRY_COMPARE_WITH_TIMEOUT(backend.formatName(), QStringLiteral("NEWEMPR"), 2000);
        QCOMPARE(backend.oiaStatus(), QStringLiteral("INPUT_READY"));
        QCOMPARE(backend.cursorRow(), 6);
        QCOMPARE(backend.cursorCol(), 38);

        // Move to FIRSTNME field (row 7, col 38), type name, press Enter
        backend.nextField();
        QCOMPARE(backend.cursorRow(), 7);
        backend.insertText(QStringLiteral("GRACE"));
        backend.sendAid(QStringLiteral("Enter"));

        QTRY_VERIFY_WITH_TIMEOUT(receivedFromClient.size() >= 2, 2000);
        // First line from client on connect is {"type":"snapshot"}, second is our input!
        const QJsonObject inputObj = QJsonDocument::fromJson(receivedFromClient.last()).object();
        QCOMPARE(inputObj.value(QStringLiteral("type")).toString(), QStringLiteral("input"));
        QCOMPARE(inputObj.value(QStringLiteral("aid")).toString(), QStringLiteral("Enter"));
        QCOMPARE(inputObj.value(QStringLiteral("fields")).toObject().value(QStringLiteral("FIRSTNME")).toString(),
                 QStringLiteral("GRACE"));
    }

    void offscreenPaintAndThemeCheck() {
        QTemporaryDir dir;
        QDir(dir.path()).mkpath(QStringLiteral("theme"));
        QFile colors(dir.path() + QStringLiteral("/theme/colors.toml"));
        QVERIFY(colors.open(QIODevice::WriteOnly));
        colors.write("accent = \"#22D3EE\"\n");
        colors.close();

        Theme theme(dir.path());
        QCOMPARE(theme.accent(), QStringLiteral("#22D3EE"));

        SessionBackend backend;
        Screen5250View view;
        view.setSize(QSizeF(960, 580));
        view.setBackend(&backend);
        view.setAccentColor(theme.accent());

        QImage img(960, 580, QImage::Format_ARGB32_Premultiplied);
        img.fill(Qt::black);
        QPainter painter(&img);
        view.paint(&painter);
        painter.end();

        // Confirm crisp non-black pixels (5250 text, underlines, OIA) were drawn
        int litPixels = 0;
        for (int y = 0; y < img.height(); y += 4) {
            for (int x = 0; x < img.width(); x += 4) {
                if (img.pixelColor(x, y) != QColor(0, 0, 0))
                    ++litPixels;
            }
        }
        QVERIFY(litPixels > 100);
    }

    void sessionRecorderQuotingAndScriptGeneration() {
        // Verify dsp_split_tokens()-compatible quoting across edge cases
        QCOMPARE(SessionRecorder::quoteScriptValue(QStringLiteral("")), QStringLiteral("\"\""));
        QCOMPARE(SessionRecorder::quoteScriptValue(QStringLiteral("B01")), QStringLiteral("\"B01\""));
        QCOMPARE(SessionRecorder::quoteScriptValue(QStringLiteral("MEXICO #1")),
                 QStringLiteral("\"MEXICO #1\""));
        QCOMPARE(SessionRecorder::quoteScriptValue(QStringLiteral("SAY \"HI\"")),
                 QStringLiteral("'SAY \"HI\"'"));
        QCOMPARE(SessionRecorder::quoteScriptValue(QStringLiteral("O'BRIEN \"JR\"")),
                 QStringLiteral("\"O'BRIEN \"'\"'\"JR\"'\"'"));
        QCOMPARE(SessionRecorder::quoteScriptValue(QStringLiteral("LINE1\r\nLINE2")),
                 QStringLiteral("\"LINE1  LINE2\""));

        // Mirror dsp_split_tokens() from c/src/ibmi_dsp.c to prove exact round-trip decoding
        auto decodeScriptToken = [](const QString &tok) -> QString {
            QString out;
            QChar quote;
            for (const QChar ch : tok) {
                if (quote.isNull() && (ch == QLatin1Char('"') || ch == QLatin1Char('\''))) {
                    quote = ch;
                    continue;
                }
                if (!quote.isNull() && ch == quote) {
                    quote = QChar();
                    continue;
                }
                out.append(ch);
            }
            return out;
        };

        const QStringList samples = {
            QStringLiteral(""),
            QStringLiteral("PLAIN"),
            QStringLiteral("TWO WORDS #TAG"),
            QStringLiteral("IT'S OK"),
            QStringLiteral("SAY \"HELLO\""),
            QStringLiteral("O'BRIEN \"JR\" #9"),
        };
        for (const QString &s : samples) {
            const QString encoded = QStringLiteral("FLD=") + SessionRecorder::quoteScriptValue(s);
            QCOMPARE(decodeScriptToken(encoded), QStringLiteral("FLD=") + s);
        }
    }

    void sessionRecorderMultiStepCaptureScriptAndNdjson() {
        QTemporaryDir dir;
        QVERIFY(dir.isValid());
        const QString autoPath = dir.path() + QStringLiteral("/auto-rec.script");

        SessionBackend backend;
        SessionRecorder *rec = backend.recorder();
        QVERIFY(rec != nullptr);
        rec->setOutputPath(autoPath);
        rec->start();
        QCOMPARE(rec->isRecording(), true);
        QCOMPARE(rec->stepCount(), 0);

        // Step 1: On MAIN, type "1" into CMD and press Enter -> opens SFLCTL01 (DEPTS)
        backend.insertText(QStringLiteral("1"));
        backend.sendAid(QStringLiteral("Enter"));
        QCOMPARE(backend.formatName(), QStringLiteral("SFLCTL01"));
        QCOMPARE(rec->stepCount(), 1);

        // Step 2: On SFLCTL01, edit POSDEPT ("B01") and subfile row 1 OPT ("6"), press Enter -> NEWEMPR
        backend.focusCell(4, 43);
        backend.insertText(QStringLiteral("B01"));
        backend.focusCell(10, 3);
        backend.insertText(QStringLiteral("6"));
        backend.sendAid(QStringLiteral("Enter"));
        QCOMPARE(backend.formatName(), QStringLiteral("NEWEMPR"));
        QCOMPARE(rec->stepCount(), 2);

        // Step 3: On NEWEMPR, edit FIRSTNME ("ADA") and LASTNAME with mixed quotes, press Enter -> SFLCTL01
        backend.focusCell(7, 38);
        backend.insertText(QStringLiteral("ADA"));
        backend.focusCell(8, 38);
        backend.insertText(QStringLiteral("O'CONNOR \"II\""));
        backend.sendAid(QStringLiteral("Enter"));
        QCOMPARE(backend.formatName(), QStringLiteral("SFLCTL01"));
        QCOMPARE(rec->stepCount(), 3);

        // Step 4: Press F3 -> back to MAIN
        backend.sendAid(QStringLiteral("F3"));
        QCOMPARE(backend.formatName(), QStringLiteral("MAIN"));
        QCOMPARE(rec->stepCount(), 4);

        rec->stop();
        QCOMPARE(rec->isRecording(), false);

        // Validate .script export matches ppcrun --dspf-script grammar
        const QString script = rec->exportScript();
        QVERIFY(script.contains(QStringLiteral("expect MAIN\nexfmt MAIN AID=Enter CMD=\"1\"")));
        const int inputPos = script.indexOf(QStringLiteral("input SFL01 RRN=1 OPT=\"6\""));
        const int expectCtlPos = script.indexOf(QStringLiteral("expect SFLCTL01\nexfmt SFLCTL01 AID=Enter POSDEPT=\"B01\""));
        QVERIFY(inputPos >= 0);
        QVERIFY(expectCtlPos > inputPos);
        QVERIFY(script.contains(QStringLiteral("expect NEWEMPR\nexfmt NEWEMPR AID=Enter FIRSTNME=\"ADA\" LASTNAME=\"O'CONNOR \"'\"'\"II\"'\"'")));
        QVERIFY(script.contains(QStringLiteral("expect SFLCTL01\nexfmt SFLCTL01 AID=F3")));
        QVERIFY(script.contains(QStringLiteral("#   assert-result: status=screen format=NEWEMPR")));
        QVERIFY(!script.trimmed().endsWith(QStringLiteral("expect MAIN")));

        // Verify --record-out auto-flushed to disk
        QFile autoFile(autoPath);
        QVERIFY(autoFile.open(QIODevice::ReadOnly | QIODevice::Text));
        QCOMPARE(QString::fromUtf8(autoFile.readAll()), script);
        autoFile.close();

        // Validate NDJSON export (4 compact JSON lines with schema, fields, sfl, modified, screen, result)
        const QString ndjson = rec->exportNdjson();
        const QStringList lines = ndjson.split(QLatin1Char('\n'), Qt::SkipEmptyParts);
        QCOMPARE(lines.size(), 4);

        QJsonParseError perr{};
        const QJsonObject s1 = QJsonDocument::fromJson(lines[0].toUtf8(), &perr).object();
        QCOMPARE(perr.error, QJsonParseError::NoError);
        QCOMPARE(s1.value(QStringLiteral("schema")).toString(), QStringLiteral("ibmi-5250-ndjson/1"));
        QCOMPARE(s1.value(QStringLiteral("type")).toString(), QStringLiteral("input"));
        QCOMPARE(s1.value(QStringLiteral("aid")).toString(), QStringLiteral("Enter"));
        QCOMPARE(s1.value(QStringLiteral("fields")).toObject().value(QStringLiteral("CMD")).toString(),
                 QStringLiteral("1"));
        QCOMPARE(s1.value(QStringLiteral("result")).toObject().value(QStringLiteral("format")).toString(),
                 QStringLiteral("SFLCTL01"));

        const QJsonObject s2 = QJsonDocument::fromJson(lines[1].toUtf8(), &perr).object();
        QCOMPARE(perr.error, QJsonParseError::NoError);
        QCOMPARE(s2.value(QStringLiteral("fields")).toObject().value(QStringLiteral("POSDEPT")).toString(),
                 QStringLiteral("B01"));
        const QJsonArray sfl2 = s2.value(QStringLiteral("sfl")).toArray();
        QCOMPARE(sfl2.size(), 1);
        QCOMPARE(sfl2[0].toObject().value(QStringLiteral("rrn")).toInt(), 1);
        QCOMPARE(sfl2[0].toObject().value(QStringLiteral("fields")).toObject().value(QStringLiteral("OPT")).toString(),
                 QStringLiteral("6"));

        const QJsonObject s3 = QJsonDocument::fromJson(lines[2].toUtf8(), &perr).object();
        QCOMPARE(perr.error, QJsonParseError::NoError);
        QCOMPARE(s3.value(QStringLiteral("fields")).toObject().value(QStringLiteral("FIRSTNME")).toString(),
                 QStringLiteral("ADA"));
        QCOMPARE(s3.value(QStringLiteral("fields")).toObject().value(QStringLiteral("LASTNAME")).toString(),
                 QStringLiteral("O'CONNOR \"II\""));
        const QJsonArray mods3 = s3.value(QStringLiteral("modified")).toArray();
        QCOMPARE(mods3.size(), 2);
        QCOMPARE(mods3[0].toObject().value(QStringLiteral("label")).toString(), QStringLiteral("First Name"));
        QCOMPARE(mods3[0].toObject().value(QStringLiteral("row")).toInt(), 7);
        QCOMPARE(mods3[0].toObject().value(QStringLiteral("col")).toInt(), 38);

        const QJsonObject s4 = QJsonDocument::fromJson(lines[3].toUtf8(), &perr).object();
        QCOMPARE(perr.error, QJsonParseError::NoError);
        QCOMPARE(s4.value(QStringLiteral("aid")).toString(), QStringLiteral("F3"));
        QCOMPARE(s4.value(QStringLiteral("result")).toObject().value(QStringLiteral("format")).toString(),
                 QStringLiteral("MAIN"));

        // Verify saveToFile with file:// URL (as returned by QML FileDialog)
        const QString ndjsonPath = dir.path() + QStringLiteral("/out.ndjson");
        QVERIFY(rec->saveToFile(QUrl::fromLocalFile(ndjsonPath).toString(), QStringLiteral("ndjson")));
        QFile ndFile(ndjsonPath);
        QVERIFY(ndFile.open(QIODevice::ReadOnly | QIODevice::Text));
        QCOMPARE(QString::fromUtf8(ndFile.readAll()), ndjson);
    }

    void pdmAndCompileQuickLaunchPure5250Wire() {
        QTcpServer server;
        QVERIFY(server.listen(QHostAddress::LocalHost, 0));

        QList<QByteArray> receivedFromClient;
        QTcpSocket *serverPeer = nullptr;
        QObject::connect(&server, &QTcpServer::newConnection, &server, [&] {
            serverPeer = server.nextPendingConnection();
            serverPeer->write(Protocol5250::demoMainScreenJson());
            serverPeer->flush();
            QObject::connect(serverPeer, &QTcpSocket::readyRead, serverPeer, [&] {
                while (serverPeer->canReadLine()) {
                    const QByteArray line = serverPeer->readLine().trimmed();
                    receivedFromClient.append(line);
                    const QJsonObject obj = QJsonDocument::fromJson(line).object();
                    if (obj.value(QStringLiteral("type")).toString() == QLatin1String("input")) {
                        // Echo fresh MAIN screen so next command can be launched
                        serverPeer->write(Protocol5250::demoMainScreenJson(QStringLiteral("Processed")));
                        serverPeer->flush();
                    }
                }
            });
        });

        SessionBackend backend;
        backend.recorder()->start();
        backend.connectTcp(QStringLiteral("127.0.0.1"), server.serverPort());
        QTRY_COMPARE_WITH_TIMEOUT(backend.formatName(), QStringLiteral("MAIN"), 2000);
        QTRY_VERIFY_WITH_TIMEOUT(receivedFromClient.size() >= 1, 2000); // initial snapshot

        // PDM button: types WRKMBRPDM into CMD field and sends Enter
        QVERIFY(backend.launchCommand(QStringLiteral("WRKMBRPDM"), false));
        QTRY_VERIFY_WITH_TIMEOUT(receivedFromClient.size() >= 2, 2000);
        const QJsonObject pdmObj = QJsonDocument::fromJson(receivedFromClient.last()).object();
        QCOMPARE(pdmObj.value(QStringLiteral("type")).toString(), QStringLiteral("input"));
        QCOMPARE(pdmObj.value(QStringLiteral("aid")).toString(), QStringLiteral("Enter"));
        QCOMPARE(pdmObj.value(QStringLiteral("fields")).toObject().value(QStringLiteral("CMD")).toString(),
                 QStringLiteral("WRKMBRPDM"));

        // Wait for server response so input is uninhibited
        QTRY_COMPARE_WITH_TIMEOUT(backend.inputInhibited(), false, 2000);

        // Compile button: types CRTBNDRPG into CMD field and sends F4
        QVERIFY(backend.launchCommand(QStringLiteral("CRTBNDRPG"), true));
        QTRY_VERIFY_WITH_TIMEOUT(receivedFromClient.size() >= 3, 2000);
        const QJsonObject cmpObj = QJsonDocument::fromJson(receivedFromClient.last()).object();
        QCOMPARE(cmpObj.value(QStringLiteral("type")).toString(), QStringLiteral("input"));
        QCOMPARE(cmpObj.value(QStringLiteral("aid")).toString(), QStringLiteral("F4"));
        QCOMPARE(cmpObj.value(QStringLiteral("fields")).toObject().value(QStringLiteral("CMD")).toString(),
                 QStringLiteral("CRTBNDRPG"));

        // Both pure-5250 quick-launch actions were captured by SessionRecorder
        QTRY_COMPARE_WITH_TIMEOUT(backend.recorder()->stepCount(), 2, 2000);
        const QString script = backend.recorder()->exportScript();
        QVERIFY(script.contains(QStringLiteral("exfmt MAIN AID=Enter CMD=\"WRKMBRPDM\"")));
        QVERIFY(script.contains(QStringLiteral("exfmt MAIN AID=F4 CMD=\"CRTBNDRPG\"")));

        // On a screen with no command line (NEWEMPR), launchCommand returns false cleanly
        QVERIFY(backend.applyNdjsonLine(Protocol5250::demoNewEmpScreenJson(QStringLiteral("A00"))));
        QVERIFY(!backend.launchCommand(QStringLiteral("CRTBNDRPG"), true));
        QVERIFY(backend.statusBanner().contains(QStringLiteral("No command line")));
    }

    void qmlLoadsCleanlyOffscreen() {
        QQuickStyle::setStyle(QStringLiteral("Material"));
        qmlRegisterType<Screen5250View>("IbmiAcs", 1, 0, "Screen5250View");
        qmlRegisterUncreatableType<SessionBackend>("IbmiAcs", 1, 0, "SessionBackend",
                                                   QStringLiteral("Provided as context property"));
        qmlRegisterUncreatableType<SessionRecorder>("IbmiAcs", 1, 0, "SessionRecorder",
                                                    QStringLiteral("Provided via SessionBackend"));

        Theme theme;
        SessionBackend backend;
        QQmlApplicationEngine engine;
        engine.rootContext()->setContextProperty(QStringLiteral("theme"), &theme);
        engine.rootContext()->setContextProperty(QStringLiteral("backend"), &backend);
        engine.load(QUrl(QStringLiteral("qrc:/Main.qml")));
        QVERIFY(!engine.rootObjects().isEmpty());
    }
};

QTEST_MAIN(Acs5250Tests)
#include "acs5250_tests.moc"
