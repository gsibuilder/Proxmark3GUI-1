#include <QtTest/QtTest>
#include <QTcpServer>
#include <QTcpSocket>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonArray>
#include <QSignalSpy>
#include <QTemporaryFile>

#include "agent/commandclassifier.h"
#include "agent/llmclient.h"
#include "agent/agentengine.h"
#include "agent/agenttab.h"
#include "module/iso14443_4tab.h"

namespace
{
class MockLLMServer : public QObject
{
    Q_OBJECT
public:
    struct RecordedRequest
    {
        QString requestLine;
        QMap<QString, QString> headers;
        QByteArray body;
    };

    explicit MockLLMServer(QObject* parent = nullptr)
        : QObject(parent)
        , server(new QTcpServer(this))
    {
        connect(server, &QTcpServer::newConnection, this, &MockLLMServer::onNewConnection);
    }

    bool start()
    {
        return server->listen(QHostAddress::LocalHost, 0);
    }

    quint16 port() const
    {
        return server->serverPort();
    }

    void enqueueJsonResponse(const QJsonObject& obj, int statusCode = 200)
    {
        queuedResponses.append({statusCode, QJsonDocument(obj).toJson(QJsonDocument::Compact)});
    }

    QList<RecordedRequest> recordedRequests;

private slots:
    void onNewConnection()
    {
        while(server->hasPendingConnections())
        {
            QTcpSocket* socket = server->nextPendingConnection();
            connect(socket, &QTcpSocket::readyRead, this, [this, socket]() {
                buffers[socket].append(socket->readAll());
                const QByteArray& buf = buffers[socket];
                const int headerEnd = buf.indexOf("\r\n\r\n");
                if(headerEnd < 0)
                    return;

                const QByteArray headerBlock = buf.left(headerEnd);
                const QList<QByteArray> lines = headerBlock.split('\n');
                int contentLength = 0;
                RecordedRequest rec;
                if(!lines.isEmpty())
                    rec.requestLine = QString::fromUtf8(lines.at(0)).trimmed();
                for(int i = 1; i < lines.size(); ++i)
                {
                    const QByteArray line = lines.at(i).trimmed();
                    const int colon = line.indexOf(':');
                    if(colon > 0)
                    {
                        const QString k = QString::fromUtf8(line.left(colon)).trimmed().toLower();
                        const QString v = QString::fromUtf8(line.mid(colon + 1)).trimmed();
                        rec.headers.insert(k, v);
                        if(k == "content-length")
                            contentLength = v.toInt();
                    }
                }

                const int bodyStart = headerEnd + 4;
                if(buf.size() - bodyStart < contentLength)
                    return;

                rec.body = buf.mid(bodyStart, contentLength);
                recordedRequests.append(rec);
                buffers.remove(socket);

                int statusCode = 200;
                QByteArray payload = "{}";
                if(!queuedResponses.isEmpty())
                {
                    const auto next = queuedResponses.takeFirst();
                    statusCode = next.first;
                    payload = next.second;
                }

                const QByteArray resp =
                    "HTTP/1.1 " + QByteArray::number(statusCode) + " OK\r\n"
                    "Content-Type: application/json\r\n"
                    "Content-Length: " + QByteArray::number(payload.size()) + "\r\n"
                    "Connection: close\r\n\r\n" + payload;
                socket->write(resp);
                socket->flush();
                socket->disconnectFromHost();
            });
            connect(socket, &QTcpSocket::disconnected, socket, &QTcpSocket::deleteLater);
        }
    }

private:
    QTcpServer* server;
    QHash<QTcpSocket*, QByteArray> buffers;
    QList<QPair<int, QByteArray>> queuedResponses;
};
}

class AgentTest : public QObject
{
    Q_OBJECT

private slots:
    void testCommandClassifierReadOnly();
    void testCommandClassifierMutatingAndInvalid();
    void testCommandClassifierPolicies();
    void testEndpointResolution();
    void testProviderRequestBuilders();
    void testProviderResponseParsers();
    void testAgentEngineOpenAIApprovalFlow();
    void testAgentEngineDenyFlow();
    void testAgentEngineAnthropicRoundTrip();
    void testAgentEngineGeminiRoundTrip();
    void testAgentTabSmoke();
    void testIso14443_4ParsersAndCommandBuilder();
    void testIso14443_4TabSmoke();
};

void AgentTest::testCommandClassifierReadOnly()
{
    const QStringList safeCommands = {
        "hw version",
        "hw status",
        "hw ping",
        "hf search",
        "hf 14a info -nsv",
        "hf mf chk --1k",
        "hf mf rdbl --blk 0 -a -k FFFFFFFFFFFF",
        "hf mf dump --1k",
        "lf search -u",
        "lf t55xx detect",
        "lf em 410x reader",
        "lf config",
        "prefs show",
        "trace list -t mf",
        "help",
        "auto"
    };

    for(const QString& cmd : safeCommands)
    {
        const CommandAssessment a = CommandClassifier::classify(cmd);
        QVERIFY2(a.isValid, qPrintable("Expected valid: " + cmd));
        QVERIFY2(a.risk == CommandRisk::ReadOnly, qPrintable("Expected ReadOnly for: " + cmd + " got " + CommandClassifier::riskToString(a.risk)));
    }
}

void AgentTest::testCommandClassifierMutatingAndInvalid()
{
    const QStringList mutatingCommands = {
        "hf mf wrbl --blk 1 -a -k FFFFFFFFFFFF -d 00112233445566778899AABBCCDDEEFF",
        "hf mf csetuid --uid 11223344",
        "hf mf cwipe",
        "hf mf restore --1k --force",
        "hf mf nested --1k --blk 0 -a -k FFFFFFFFFFFF",
        "hf 14a raw -a 52",
        "lf em 410x clone --id 0102030405",
        "lf t55xx wipe",
        "lf config --divisor 95",
        "hw setlfdivisor -d 95",
        "script run myscript",
        "hf search; hf mf cwipe"
    };

    for(const QString& cmd : mutatingCommands)
    {
        const CommandAssessment a = CommandClassifier::classify(cmd);
        QVERIFY2(a.isValid, qPrintable("Expected valid: " + cmd));
        QVERIFY2(a.risk == CommandRisk::Mutating, qPrintable("Expected Mutating for: " + cmd + " got " + CommandClassifier::riskToString(a.risk)));
    }

    const CommandAssessment multiLine = CommandClassifier::classify("hf search\nhf mf cwipe");
    QVERIFY(!multiLine.isValid);

    const CommandAssessment emptyCmd = CommandClassifier::classify("   ");
    QVERIFY(!emptyCmd.isValid);

    const CommandAssessment unknownCmd = CommandClassifier::classify("xyzzy unknownop");
    QVERIFY(unknownCmd.isValid);
    QCOMPARE(unknownCmd.risk, CommandRisk::Unknown);
}

void AgentTest::testCommandClassifierPolicies()
{
    const CommandAssessment ro = CommandClassifier::classify("hf search");
    const CommandAssessment mut = CommandClassifier::classify("hf mf cwipe");
    const CommandAssessment unk = CommandClassifier::classify("custom_cmd");

    QVERIFY(!CommandClassifier::requiresApproval(ro, SafetyPolicy::AskOnMutating));
    QVERIFY(CommandClassifier::requiresApproval(mut, SafetyPolicy::AskOnMutating));
    QVERIFY(CommandClassifier::requiresApproval(unk, SafetyPolicy::AskOnMutating));

    QVERIFY(CommandClassifier::requiresApproval(ro, SafetyPolicy::AlwaysAsk));
    QVERIFY(CommandClassifier::requiresApproval(mut, SafetyPolicy::AlwaysAsk));

    QVERIFY(!CommandClassifier::requiresApproval(ro, SafetyPolicy::AutoApproveAll));
    QVERIFY(!CommandClassifier::requiresApproval(mut, SafetyPolicy::AutoApproveAll));
    QVERIFY(!CommandClassifier::requiresApproval(unk, SafetyPolicy::AutoApproveAll));
}

void AgentTest::testEndpointResolution()
{
    LLMConfig cfg;
    cfg.provider = LLMProvider::OpenAICompatible;
    cfg.endpoint = "http://localhost:11434";
    QCOMPARE(LLMClient::resolveEndpoint(cfg), QStringLiteral("http://localhost:11434/v1/chat/completions"));

    cfg.endpoint = "https://openrouter.ai/api/v1";
    QCOMPARE(LLMClient::resolveEndpoint(cfg), QStringLiteral("https://openrouter.ai/api/v1/chat/completions"));

    cfg.provider = LLMProvider::Anthropic;
    cfg.endpoint = "https://api.anthropic.com";
    QCOMPARE(LLMClient::resolveEndpoint(cfg), QStringLiteral("https://api.anthropic.com/v1/messages"));

    cfg.provider = LLMProvider::Gemini;
    cfg.model = "gemini-2.5-flash";
    cfg.endpoint = "";
    QCOMPARE(LLMClient::resolveEndpoint(cfg),
             QStringLiteral("https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:generateContent"));
}

void AgentTest::testProviderRequestBuilders()
{
    QList<AgentMessage> msgs;
    AgentMessage u;
    u.role = AgentMessage::Role::User;
    u.text = "Identify tag";
    msgs.append(u);

    AgentMessage a;
    a.role = AgentMessage::Role::Assistant;
    a.text = "Checking...";
    AgentToolCall tc1;
    tc1.id = "call_1";
    tc1.name = "get_device_status";
    tc1.extraMetadata = "sig_abc";
    AgentToolCall tc2;
    tc2.id = "call_2";
    tc2.name = "run_pm3_command";
    tc2.arguments.insert("command", "hf search");
    a.toolCalls = {tc1, tc2};
    msgs.append(a);

    AgentMessage r1;
    r1.role = AgentMessage::Role::ToolResult;
    r1.toolCallId = "call_1";
    r1.toolName = "get_device_status";
    r1.text = "{\"connected\":true}";
    msgs.append(r1);

    AgentMessage r2;
    r2.role = AgentMessage::Role::ToolResult;
    r2.toolCallId = "call_2";
    r2.toolName = "run_pm3_command";
    r2.text = "UID: 11 22 33 44";
    msgs.append(r2);

    const auto tools = AgentEngine::toolDefinitions();

    // OpenAI
    LLMConfig oaiCfg;
    oaiCfg.provider = LLMProvider::OpenAICompatible;
    oaiCfg.model = "gpt-4.1-mini";
    const QJsonObject oaiBody = LLMClient::buildRequestBody(oaiCfg, "sys", msgs, tools);
    QCOMPARE(oaiBody.value("messages").toArray().size(), 5);
    QCOMPARE(oaiBody.value("tools").toArray().size(), tools.size());

    // Anthropic groups consecutive tool_result blocks into a single user message
    LLMConfig antCfg;
    antCfg.provider = LLMProvider::Anthropic;
    antCfg.model = "claude-sonnet-4-5";
    const QJsonObject antBody = LLMClient::buildRequestBody(antCfg, "sys", msgs, tools);
    QCOMPARE(antBody.value("messages").toArray().size(), 3);
    const QJsonObject groupedUser = antBody.value("messages").toArray().at(2).toObject();
    QCOMPARE(groupedUser.value("role").toString(), QStringLiteral("user"));
    QCOMPARE(groupedUser.value("content").toArray().size(), 2);

    // Gemini groups functionResponse parts and preserves thoughtSignature
    LLMConfig gemCfg;
    gemCfg.provider = LLMProvider::Gemini;
    gemCfg.model = "gemini-2.5-flash";
    const QJsonObject gemBody = LLMClient::buildRequestBody(gemCfg, "sys", msgs, tools);
    QCOMPARE(gemBody.value("contents").toArray().size(), 3);
    const QJsonArray modelParts = gemBody.value("contents").toArray().at(1).toObject().value("parts").toArray();
    QCOMPARE(modelParts.at(1).toObject().value("thoughtSignature").toString(), QStringLiteral("sig_abc"));
    const QJsonArray fnRespParts = gemBody.value("contents").toArray().at(2).toObject().value("parts").toArray();
    QCOMPARE(fnRespParts.size(), 2);
}

void AgentTest::testProviderResponseParsers()
{
    // OpenAI
    const QByteArray oaiJson = R"({
        "choices": [{
            "finish_reason": "tool_calls",
            "message": {
                "role": "assistant",
                "content": "Let me scan.",
                "tool_calls": [{
                    "id": "call_99",
                    "type": "function",
                    "function": {"name": "run_pm3_command", "arguments": "{\"command\":\"hf search\"}"}
                }]
            }
        }]
    })";
    const LLMResponse oaiResp = LLMClient::parseResponse(LLMProvider::OpenAICompatible, oaiJson, 200);
    QVERIFY(oaiResp.ok);
    QCOMPARE(oaiResp.assistantText, QStringLiteral("Let me scan."));
    QCOMPARE(oaiResp.toolCalls.size(), 1);
    QCOMPARE(oaiResp.toolCalls.at(0).arguments.value("command").toString(), QStringLiteral("hf search"));

    // Anthropic
    const QByteArray antJson = R"({
        "stop_reason": "tool_use",
        "content": [
            {"type": "text", "text": "Checking status."},
            {"type": "tool_use", "id": "toolu_1", "name": "get_device_status", "input": {}}
        ]
    })";
    const LLMResponse antResp = LLMClient::parseResponse(LLMProvider::Anthropic, antJson, 200);
    QVERIFY(antResp.ok);
    QCOMPARE(antResp.assistantText, QStringLiteral("Checking status."));
    QCOMPARE(antResp.toolCalls.size(), 1);
    QCOMPARE(antResp.toolCalls.at(0).id, QStringLiteral("toolu_1"));

    // Gemini (ignoring thought part, keeping thoughtSignature)
    const QByteArray gemJson = R"({
        "candidates": [{
            "finishReason": "STOP",
            "content": {
                "role": "model",
                "parts": [
                    {"text": "hidden thought", "thought": true},
                    {"text": "Scanning LF now."},
                    {"functionCall": {"name": "run_pm3_command", "args": {"command": "lf search"}}, "thoughtSignature": "ts_123"}
                ]
            }
        }]
    })";
    const LLMResponse gemResp = LLMClient::parseResponse(LLMProvider::Gemini, gemJson, 200);
    QVERIFY(gemResp.ok);
    QCOMPARE(gemResp.assistantText, QStringLiteral("Scanning LF now."));
    QCOMPARE(gemResp.toolCalls.size(), 1);
    QCOMPARE(gemResp.toolCalls.at(0).extraMetadata, QStringLiteral("ts_123"));
    QCOMPARE(gemResp.toolCalls.at(0).arguments.value("command").toString(), QStringLiteral("lf search"));
}

void AgentTest::testAgentEngineOpenAIApprovalFlow()
{
    MockLLMServer server;
    QVERIFY(server.start());

    // Turn 1: Read-only command (should auto-run)
    server.enqueueJsonResponse(QJsonDocument::fromJson(R"({
        "choices": [{
            "finish_reason": "tool_calls",
            "message": {
                "role": "assistant",
                "content": "Running safe HF search first.",
                "tool_calls": [{
                    "id": "call_ro",
                    "type": "function",
                    "function": {"name": "run_pm3_command", "arguments": "{\"command\":\"hf search\"}"}
                }]
            }
        }]
    })").object());

    // Turn 2: Mutating command (should pause for approval!)
    server.enqueueJsonResponse(QJsonDocument::fromJson(R"({
        "choices": [{
            "finish_reason": "tool_calls",
            "message": {
                "role": "assistant",
                "content": "Now proposing wipe.",
                "tool_calls": [{
                    "id": "call_mut",
                    "type": "function",
                    "function": {"name": "run_pm3_command", "arguments": "{\"command\":\"hf mf cwipe\"}"}
                }]
            }
        }]
    })").object());

    // Turn 3: Final text answer
    server.enqueueJsonResponse(QJsonDocument::fromJson(R"({
        "choices": [{
            "finish_reason": "stop",
            "message": {
                "role": "assistant",
                "content": "Card wiped successfully."
            }
        }]
    })").object());

    AgentEngine engine;
    LLMConfig cfg;
    cfg.provider = LLMProvider::OpenAICompatible;
    cfg.endpoint = QStringLiteral("http://127.0.0.1:%1/v1/chat/completions").arg(server.port());
    cfg.model = "test-model";
    engine.setLLMConfig(cfg);
    engine.setSafetyPolicy(SafetyPolicy::AskOnMutating);

    QStringList executedCommands;
    AgentBackend backend;
    backend.runPm3Command = [&executedCommands](const QString& cmd, int, const QString&, bool* okOut) {
        executedCommands.append(cmd);
        if(okOut) *okOut = true;
        return QStringLiteral("\x1b[32m[+]\x1b[0m OK: %1").arg(cmd);
    };
    engine.setBackend(backend);

    QSignalSpy turnSpy(&engine, &AgentEngine::turnFinished);
    QString lastAssistantMsg;
    connect(&engine, &AgentEngine::messageAppended, this, [&](const QString& role, const QString& text) {
        if(role == "assistant")
            lastAssistantMsg = text;
    });

    engine.sendUserPrompt("Scan and wipe my test magic card");

    // Wait until AwaitingApproval is reached (after hf search auto-runs!)
    QTRY_COMPARE_WITH_TIMEOUT(engine.state(), AgentState::AwaitingApproval, 3000);
    QCOMPARE(executedCommands, QStringList({"hf search"}));

    // Approve with edited command
    engine.approvePendingTool("hf mf cwipe");

    QTRY_COMPARE_WITH_TIMEOUT(turnSpy.count(), 1, 3000);
    QCOMPARE(engine.state(), AgentState::Idle);
    QCOMPARE(executedCommands, QStringList({"hf search", "hf mf cwipe"}));
    QCOMPARE(lastAssistantMsg, QStringLiteral("Card wiped successfully."));
    QCOMPARE(server.recordedRequests.size(), 3);
}

void AgentTest::testAgentEngineDenyFlow()
{
    MockLLMServer server;
    QVERIFY(server.start());

    server.enqueueJsonResponse(QJsonDocument::fromJson(R"({
        "choices": [{
            "finish_reason": "tool_calls",
            "message": {
                "role": "assistant",
                "content": "Attempting write.",
                "tool_calls": [{
                    "id": "call_deny",
                    "type": "function",
                    "function": {"name": "run_pm3_command", "arguments": "{\"command\":\"lf t55xx wipe\"}"}
                }]
            }
        }]
    })").object());

    server.enqueueJsonResponse(QJsonDocument::fromJson(R"({
        "choices": [{
            "finish_reason": "stop",
            "message": {
                "role": "assistant",
                "content": "Understood, I did not wipe the T55xx tag."
            }
        }]
    })").object());

    AgentEngine engine;
    LLMConfig cfg;
    cfg.provider = LLMProvider::OpenAICompatible;
    cfg.endpoint = QStringLiteral("http://127.0.0.1:%1/v1/chat/completions").arg(server.port());
    cfg.model = "test-model";
    engine.setLLMConfig(cfg);
    engine.setSafetyPolicy(SafetyPolicy::AskOnMutating);

    int runCount = 0;
    AgentBackend backend;
    backend.runPm3Command = [&runCount](const QString&, int, const QString&, bool* okOut) {
        ++runCount;
        if(okOut) *okOut = true;
        return QStringLiteral("should not run");
    };
    engine.setBackend(backend);

    QSignalSpy turnSpy(&engine, &AgentEngine::turnFinished);
    engine.sendUserPrompt("Wipe tag");

    QTRY_COMPARE_WITH_TIMEOUT(engine.state(), AgentState::AwaitingApproval, 3000);
    engine.denyPendingTool("Do not erase");

    QTRY_COMPARE_WITH_TIMEOUT(turnSpy.count(), 1, 3000);
    QCOMPARE(runCount, 0);
    QCOMPARE(server.recordedRequests.size(), 2);
    QVERIFY(server.recordedRequests.at(1).body.contains("User denied execution"));
}

void AgentTest::testAgentEngineAnthropicRoundTrip()
{
    MockLLMServer server;
    QVERIFY(server.start());

    server.enqueueJsonResponse(QJsonDocument::fromJson(R"({
        "stop_reason": "tool_use",
        "content": [
            {"type": "tool_use", "id": "toolu_status", "name": "get_device_status", "input": {}}
        ]
    })").object());

    server.enqueueJsonResponse(QJsonDocument::fromJson(R"({
        "stop_reason": "end_turn",
        "content": [
            {"type": "text", "text": "Device is connected running Iceman."}
        ]
    })").object());

    AgentEngine engine;
    LLMConfig cfg;
    cfg.provider = LLMProvider::Anthropic;
    cfg.endpoint = QStringLiteral("http://127.0.0.1:%1/v1/messages").arg(server.port());
    cfg.apiKey = "sk-ant-test";
    cfg.model = "claude-sonnet-4-5";
    engine.setLLMConfig(cfg);

    AgentBackend backend;
    backend.getDeviceStatus = []() {
        QJsonObject o;
        o.insert("connected", true);
        o.insert("client_type", "iceman");
        return o;
    };
    engine.setBackend(backend);

    QSignalSpy turnSpy(&engine, &AgentEngine::turnFinished);
    engine.sendUserPrompt("Status?");

    QTRY_COMPARE_WITH_TIMEOUT(turnSpy.count(), 1, 3000);
    QCOMPARE(server.recordedRequests.size(), 2);
    QCOMPARE(server.recordedRequests.at(0).headers.value("x-api-key"), QStringLiteral("sk-ant-test"));
    QCOMPARE(server.recordedRequests.at(0).headers.value("anthropic-version"), QStringLiteral("2023-06-01"));
    QVERIFY(server.recordedRequests.at(1).body.contains("tool_result"));
}

void AgentTest::testAgentEngineGeminiRoundTrip()
{
    MockLLMServer server;
    QVERIFY(server.start());

    server.enqueueJsonResponse(QJsonDocument::fromJson(R"({
        "candidates": [{
            "finishReason": "STOP",
            "content": {
                "role": "model",
                "parts": [
                    {"functionCall": {"name": "get_recent_output", "args": {"max_lines": 10}}}
                ]
            }
        }]
    })").object());

    server.enqueueJsonResponse(QJsonDocument::fromJson(R"({
        "candidates": [{
            "finishReason": "STOP",
            "content": {
                "role": "model",
                "parts": [{"text": "Found Mifare Classic 1K in logs."}]
            }
        }]
    })").object());

    AgentEngine engine;
    LLMConfig cfg;
    cfg.provider = LLMProvider::Gemini;
    cfg.endpoint = QStringLiteral("http://127.0.0.1:%1/v1beta/models/{model}:generateContent").arg(server.port());
    cfg.apiKey = "gem-test-key";
    cfg.model = "gemini-2.5-flash";
    engine.setLLMConfig(cfg);

    AgentBackend backend;
    backend.getRecentOutput = [](int) { return QStringLiteral("[+] MIFARE Classic 1K detected"); };
    engine.setBackend(backend);

    QSignalSpy turnSpy(&engine, &AgentEngine::turnFinished);
    engine.sendUserPrompt("Analyze logs");

    QTRY_COMPARE_WITH_TIMEOUT(turnSpy.count(), 1, 3000);
    QCOMPARE(server.recordedRequests.size(), 2);
    QCOMPARE(server.recordedRequests.at(0).headers.value("x-goog-api-key"), QStringLiteral("gem-test-key"));
    QVERIFY(server.recordedRequests.at(0).requestLine.contains("gemini-2.5-flash:generateContent"));
    QVERIFY(server.recordedRequests.at(1).body.contains("functionResponse"));
}

void AgentTest::testAgentTabSmoke()
{
    QTemporaryFile iniFile;
    QVERIFY(iniFile.open());
    QSettings settings(iniFile.fileName(), QSettings::IniFormat);

    AgentTab tab(&settings);
    tab.setPM3Connected(true);
    QVERIFY(tab.engine() != nullptr);
    tab.stopAgent();
    QCOMPARE(tab.engine()->state(), AgentState::Idle);
}

void AgentTest::testIso14443_4ParsersAndCommandBuilder()
{
    const QString sampleInfo = QStringLiteral(
        "\x1B[32m[+]\x1B[0m  UID: 04 11 22 33 44 55 66\n"
        "[+] ATQA: 03 44\n"
        "[+]  SAK: 20 [2]\n"
        "[+]  ATS: 06 75 77 81 02 80 [ 02 F0 ]\n"
        "[+] Historical bytes: 80\n"
        "[+] Card supports ISO/IEC 14443-4\n");

    const Iso14aInfo info = Iso14443_4Tab::parse14aInfo(sampleInfo);
    QCOMPARE(info.uid, QStringLiteral("04 11 22 33 44 55 66"));
    QCOMPARE(info.atqa, QStringLiteral("03 44"));
    QCOMPARE(info.sak, QStringLiteral("20"));
    QCOMPARE(info.ats, QStringLiteral("06 75 77 81 02 80"));
    QCOMPARE(info.historicalBytes, QStringLiteral("80"));
    QVERIFY(info.supportsIso14443_4);

    QString err;
    QCOMPARE(Iso14443_4Tab::buildApduCommand("00 a4 04 00 0e 32504159", true, true, true, &err),
             QStringLiteral("hf 14a apdu -s -k -t -d 00A404000E32504159"));
    QVERIFY(Iso14443_4Tab::buildApduCommand("00A4", true, false, false, &err).isEmpty());
    QVERIFY(!err.isEmpty());
    QVERIFY(Iso14443_4Tab::buildApduCommand("00A4ZZZZ", true, false, false, &err).isEmpty());

    const ApduResponse resp = Iso14443_4Tab::parseApduResponse("[+] <<< 6F 10 84 0E 90 00\n");
    QVERIFY(resp.parsed);
    QCOMPARE(resp.dataHex, QStringLiteral("6F10840E"));
    QCOMPARE(resp.swHex, QStringLiteral("9000"));
    QCOMPARE(resp.swMeaning, QStringLiteral("Success"));

    const ApduResponse errResp = Iso14443_4Tab::parseApduResponse("[+] <<< 6A 82\n");
    QVERIFY(errResp.parsed);
    QCOMPARE(errResp.dataHex, QString());
    QCOMPARE(errResp.swHex, QStringLiteral("6A82"));
    QVERIFY(errResp.swMeaning.contains("not found", Qt::CaseInsensitive));

    const QStringList apps = Iso14443_4Tab::parseDesfireApps(
        "[+] AID: 001122\n[+] 0xAABBCC\n[+] AID: 001122\n");
    QCOMPARE(apps, QStringList({"001122", "AABBCC"}));
}

void AgentTest::testIso14443_4TabSmoke()
{
    Iso14443_4Tab tab;
    QStringList executed;
    tab.setCommandRunners(
        [&executed](const QString& cmd, int) -> QString {
            executed.append(cmd);
            return QStringLiteral("[+] UID: 04 AA BB CC\n[+] ATQA: 03 44\n[+] SAK: 20 [2]\n");
        },
        [&executed](const QString& cmd) {
            executed.append(cmd);
        });
    tab.setControlsEnabled(true);
    QVERIFY(executed.isEmpty());
}

QTEST_MAIN(AgentTest)
#include "tst_agent.moc"
