#include "agentengine.h"

#include <QJsonArray>
#include <QJsonDocument>
#include <QRegularExpression>
#include <QTimer>

AgentEngine::AgentEngine(QObject* parent)
    : QObject(parent)
    , llmClient(new LLMClient(this))
    , policy(SafetyPolicy::AskOnMutating)
    , maxStepsPerTurn(12)
    , autoApproveSession(false)
    , currentState(AgentState::Idle)
    , stopRequested(false)
    , currentStepCount(0)
{
    connect(llmClient, &LLMClient::requestFinished, this, &AgentEngine::onLLMFinished);
}

AgentEngine::~AgentEngine()
{
    stop();
}

void AgentEngine::setBackend(const AgentBackend& newBackend)
{
    backend = newBackend;
}

void AgentEngine::setLLMConfig(const LLMConfig& newConfig)
{
    config = newConfig;
}

LLMConfig AgentEngine::llmConfig() const
{
    return config;
}

void AgentEngine::setSafetyPolicy(SafetyPolicy newPolicy)
{
    policy = newPolicy;
}

SafetyPolicy AgentEngine::safetyPolicy() const
{
    return policy;
}

void AgentEngine::setMaxSteps(int steps)
{
    maxStepsPerTurn = qBound(1, steps, 30);
}

int AgentEngine::maxSteps() const
{
    return maxStepsPerTurn;
}

void AgentEngine::setSessionAutoApprove(bool enabled)
{
    autoApproveSession = enabled;
}

bool AgentEngine::sessionAutoApprove() const
{
    return autoApproveSession;
}

AgentState AgentEngine::state() const
{
    return currentState;
}

const QList<AgentMessage>& AgentEngine::conversation() const
{
    return messages;
}

QString AgentEngine::stripAnsiCodes(const QString& input)
{
    static const QRegularExpression ansiRegex(QStringLiteral("\\x1B\\[[0-9;?]*[ -/]*[@-~]"));
    QString cleaned = input;
    cleaned.remove(ansiRegex);
    cleaned.replace("\r\n", "\n");
    cleaned.replace('\r', '\n');
    return cleaned;
}

QList<LLMToolDefinition> AgentEngine::toolDefinitions()
{
    QList<LLMToolDefinition> tools;

    // 1. run_pm3_command
    {
        LLMToolDefinition def;
        def.name = QStringLiteral("run_pm3_command");
        def.description = QStringLiteral(
            "Execute a single Proxmark3 client CLI command and capture its console output. "
            "Read-only inspection commands may run automatically depending on user safety settings; "
            "mutating, write, clone, wipe, or attack commands require user confirmation.");

        QJsonObject props;
        QJsonObject cmdProp;
        cmdProp.insert("type", "string");
        cmdProp.insert("description", "Single Proxmark3 CLI command (no newlines), e.g. 'hf search', 'hf 14a info', 'lf search', 'hw status'.");
        props.insert("command", cmdProp);

        QJsonObject timeoutProp;
        timeoutProp.insert("type", "integer");
        timeoutProp.insert("description", "Maximum wait time in milliseconds (default 8000, min 1000, max 60000). Use higher values for slow operations like key checks or dumps.");
        props.insert("timeout_ms", timeoutProp);

        QJsonObject expectedProp;
        expectedProp.insert("type", "string");
        expectedProp.insert("description", "Optional regular expression; if matched in command output, returns early.");
        props.insert("expected_output", expectedProp);

        QJsonArray required;
        required.append("command");

        QJsonObject schema;
        schema.insert("type", "object");
        schema.insert("properties", props);
        schema.insert("required", required);
        def.parametersSchema = schema;
        tools.append(def);
    }

    // 2. get_device_status
    {
        LLMToolDefinition def;
        def.name = QStringLiteral("get_device_status");
        def.description = QStringLiteral(
            "Inspect current Proxmark3GUI connection status, client flavor (iceman or official), "
            "hardware OS version, available serial ports, and client working directory.");
        QJsonObject schema;
        schema.insert("type", "object");
        schema.insert("properties", QJsonObject());
        def.parametersSchema = schema;
        tools.append(def);
    }

    // 3. get_recent_output
    {
        LLMToolDefinition def;
        def.name = QStringLiteral("get_recent_output");
        def.description = QStringLiteral(
            "Read the most recent lines from the Proxmark3GUI Raw console output pane so you can inspect "
            "commands and results that were already run.");
        QJsonObject props;
        QJsonObject maxLinesProp;
        maxLinesProp.insert("type", "integer");
        maxLinesProp.insert("description", "Number of recent console lines to retrieve (default 80, max 300).");
        props.insert("max_lines", maxLinesProp);

        QJsonObject schema;
        schema.insert("type", "object");
        schema.insert("properties", props);
        def.parametersSchema = schema;
        tools.append(def);
    }

    // 4. get_mifare_state
    {
        LLMToolDefinition def;
        def.name = QStringLiteral("get_mifare_state");
        def.description = QStringLiteral(
            "Inspect the current state of the Mifare Classic tab in Proxmark3GUI, including selected card size "
            "(MINI/1K/2K/4K), discovered keys per sector, non-empty block count, and UID if loaded.");
        QJsonObject schema;
        schema.insert("type", "object");
        schema.insert("properties", QJsonObject());
        def.parametersSchema = schema;
        tools.append(def);
    }

    // 5. get_command_config
    {
        LLMToolDefinition def;
        def.name = QStringLiteral("get_command_config");
        def.description = QStringLiteral(
            "Inspect the active Proxmark3GUI command configuration templates for the currently loaded "
            "Official or Iceman (RRG) client version so commands match the exact syntax of this client.");
        QJsonObject schema;
        schema.insert("type", "object");
        schema.insert("properties", QJsonObject());
        def.parametersSchema = schema;
        tools.append(def);
    }

    return tools;
}

QString AgentEngine::defaultSystemPrompt()
{
    return QStringLiteral(
        "You are an expert RFID/NFC security & diagnostics AI agent embedded inside Proxmark3GUI. "
        "You help the user inspect, analyze, test, and manage HF (ISO14443A/B, ISO15693, Mifare Classic/Ultralight/DESFire, FeliCa, iCLASS) "
        "and LF (EM410x, HID Prox, T55xx, Indala, etc.) tags using a connected Proxmark3 device.\n\n"
        "Operating rules:\n"
        "1. Always verify state first: call get_device_status (and get_recent_output or get_command_config when helpful) before running device commands.\n"
        "2. If Proxmark3 is not connected, clearly inform the user, list any detected serial ports from get_device_status, and still help analyze console logs or Mifare tab data offline.\n"
        "3. Prefer safe read-only discovery commands first (e.g. 'hf search', 'lf search', 'hf 14a info', 'lf t55xx detect', 'hw status') before proposing writes, clones, wipes, locks, or active attacks.\n"
        "4. Match command syntax to the active client flavor (Iceman/RRG vs Official) using get_device_status and get_command_config.\n"
        "5. Run one command per run_pm3_command call. Never chain commands with newlines or semicolons.\n"
        "6. If the user denies a command, respect that decision immediately and do not re-run it unless they ask.\n"
        "7. Summarize technical findings concisely (Card type, UID/ID, ATQA, SAK, keys/sectors, errors, and clear recommended next steps). "
        "Remind the user to only test tags and systems they own or have explicit authorization to test.");
}

void AgentEngine::setState(AgentState newState, const QString& statusText)
{
    currentState = newState;
    emit stateChanged(currentState, statusText);
}

void AgentEngine::sendUserPrompt(const QString& prompt)
{
    const QString trimmed = prompt.trimmed();
    if(trimmed.isEmpty())
        return;

    if(currentState != AgentState::Idle)
    {
        emit errorOccurred(QStringLiteral("Agent is currently busy. Click Stop before starting a new request."));
        return;
    }

    stopRequested = false;
    currentStepCount = 0;
    pendingToolQueue.clear();

    AgentMessage userMsg;
    userMsg.role = AgentMessage::Role::User;
    userMsg.text = trimmed;
    messages.append(userMsg);
    emit messageAppended(QStringLiteral("user"), trimmed);

    requestNextLLMResponse();
}

void AgentEngine::requestNextLLMResponse()
{
    if(stopRequested)
    {
        setState(AgentState::Idle, QStringLiteral("Stopped"));
        return;
    }

    setState(AgentState::Thinking, QStringLiteral("Thinking..."));
    llmClient->sendRequest(config, defaultSystemPrompt(), messages, toolDefinitions());
}

void AgentEngine::onLLMFinished(const LLMResponse& response)
{
    if(stopRequested)
    {
        setState(AgentState::Idle, QStringLiteral("Stopped"));
        return;
    }

    if(!response.ok)
    {
        setState(AgentState::Idle, QStringLiteral("Error"));
        emit errorOccurred(response.error);
        emit turnFinished();
        return;
    }

    AgentMessage assistantMsg;
    assistantMsg.role = AgentMessage::Role::Assistant;
    assistantMsg.text = response.assistantText;
    assistantMsg.toolCalls = response.toolCalls;
    messages.append(assistantMsg);

    if(!response.assistantText.trimmed().isEmpty())
        emit messageAppended(QStringLiteral("assistant"), response.assistantText);

    if(response.toolCalls.isEmpty())
    {
        setState(AgentState::Idle, QStringLiteral("Idle"));
        emit turnFinished();
        return;
    }

    ++currentStepCount;
    if(currentStepCount > maxStepsPerTurn)
    {
        const QString msg = QStringLiteral("Stopped after reaching max agent steps (%1). You can send a follow-up prompt to continue.")
                                .arg(maxStepsPerTurn);
        setState(AgentState::Idle, QStringLiteral("Step limit reached"));
        emit errorOccurred(msg);
        emit turnFinished();
        return;
    }

    pendingToolQueue = response.toolCalls;
    processNextToolCall();
}

void AgentEngine::processNextToolCall()
{
    if(stopRequested)
    {
        pendingToolQueue.clear();
        setState(AgentState::Idle, QStringLiteral("Stopped"));
        return;
    }

    if(pendingToolQueue.isEmpty())
    {
        requestNextLLMResponse();
        return;
    }

    const AgentToolCall call = pendingToolQueue.takeFirst();

    if(call.name == QStringLiteral("run_pm3_command"))
    {
        const QString rawCmd = call.arguments.value("command").toString();
        const CommandAssessment assessment = CommandClassifier::classify(rawCmd);

        if(!assessment.isValid)
        {
            emit toolCallRequested(call.id, call.name, call.arguments, assessment.risk, assessment.reason, false);
            finishToolCall(call, QStringLiteral("Command rejected: %1").arg(assessment.reason), false);
            return;
        }

        const bool needsApproval = !autoApproveSession && CommandClassifier::requiresApproval(assessment, policy);
        emit toolCallRequested(call.id, call.name, call.arguments, assessment.risk, assessment.reason, needsApproval);

        if(needsApproval)
        {
            awaitingCall = call;
            awaitingAssessment = assessment;
            setState(AgentState::AwaitingApproval,
                     QStringLiteral("Waiting for approval: %1").arg(assessment.normalizedCommand));
            return;
        }

        executingCall = call;
        const QString cmd = assessment.normalizedCommand;
        setState(AgentState::ExecutingTool, QStringLiteral("Running: %1").arg(cmd));
        QTimer::singleShot(0, this, [this, call, cmd]() {
            if(!stopRequested)
                executeToolCall(call, cmd);
        });
        return;
    }

    // Read-only context tools
    emit toolCallRequested(call.id,
                           call.name,
                           call.arguments,
                           CommandRisk::ReadOnly,
                           QStringLiteral("Read-only GUI context tool"),
                           false);
    executingCall = call;
    setState(AgentState::ExecutingTool, QStringLiteral("Inspecting: %1").arg(call.name));
    QTimer::singleShot(0, this, [this, call]() {
        if(!stopRequested)
            executeToolCall(call, QString());
    });
}

void AgentEngine::approvePendingTool(const QString& editedCommand)
{
    if(currentState != AgentState::AwaitingApproval)
        return;

    const QString candidate = editedCommand.trimmed().isEmpty()
                                  ? awaitingAssessment.normalizedCommand
                                  : editedCommand.trimmed();
    const CommandAssessment recheck = CommandClassifier::classify(candidate);
    if(!recheck.isValid)
    {
        finishToolCall(awaitingCall, QStringLiteral("Invalid edited command: %1").arg(recheck.reason), false);
        return;
    }

    const AgentToolCall callToRun = awaitingCall;
    awaitingCall = AgentToolCall();
    awaitingAssessment = CommandAssessment();
    executingCall = callToRun;

    const QString cmd = recheck.normalizedCommand;
    setState(AgentState::ExecutingTool, QStringLiteral("Running: %1").arg(cmd));
    QTimer::singleShot(0, this, [this, callToRun, cmd]() {
        if(!stopRequested)
            executeToolCall(callToRun, cmd);
    });
}

void AgentEngine::denyPendingTool(const QString& reason)
{
    if(currentState != AgentState::AwaitingApproval)
        return;

    const AgentToolCall deniedCall = awaitingCall;
    const QString cmd = awaitingAssessment.normalizedCommand;
    awaitingCall = AgentToolCall();
    awaitingAssessment = CommandAssessment();

    const QString cleanReason = reason.trimmed().isEmpty() ? QStringLiteral("Denied by user") : reason.trimmed();
    const QString msg = QStringLiteral("User denied execution of '%1' (%2). Do not re-run this command unless requested.")
                            .arg(cmd, cleanReason);
    finishToolCall(deniedCall, msg, false);
}

void AgentEngine::executeToolCall(const AgentToolCall& call, const QString& resolvedPm3Command)
{
    if(stopRequested)
    {
        setState(AgentState::Idle, QStringLiteral("Stopped"));
        return;
    }

    bool ok = true;
    QString resultText;

    if(call.name == QStringLiteral("run_pm3_command"))
    {
        if(!backend.runPm3Command)
        {
            ok = false;
            resultText = QStringLiteral("Proxmark3 execution backend is not configured.");
        }
        else
        {
            int timeoutMs = call.arguments.value("timeout_ms").toInt(8000);
            timeoutMs = qBound(1000, timeoutMs, 60000);
            const QString expectedRegex = call.arguments.value("expected_output").toString();

            bool execOk = true;
            const QString rawOutput = backend.runPm3Command(resolvedPm3Command, timeoutMs, expectedRegex, &execOk);
            ok = execOk;
            const QString cleaned = stripAnsiCodes(rawOutput).trimmed();
            if(cleaned.isEmpty())
            {
                resultText = ok
                                 ? QStringLiteral("(Command '%1' produced no output within timeout.)").arg(resolvedPm3Command)
                                 : QStringLiteral("Command '%1' could not run (Proxmark3 not connected or aborted).").arg(resolvedPm3Command);
            }
            else
            {
                resultText = truncateOutput(cleaned);
            }
        }
    }
    else if(call.name == QStringLiteral("get_device_status"))
    {
        if(backend.getDeviceStatus)
        {
            const QJsonObject obj = backend.getDeviceStatus();
            resultText = QString::fromUtf8(QJsonDocument(obj).toJson(QJsonDocument::Indented));
        }
        else
        {
            ok = false;
            resultText = QStringLiteral("Device status backend is not configured.");
        }
    }
    else if(call.name == QStringLiteral("get_recent_output"))
    {
        if(backend.getRecentOutput)
        {
            int maxLines = call.arguments.value("max_lines").toInt(80);
            maxLines = qBound(1, maxLines, 300);
            const QString output = stripAnsiCodes(backend.getRecentOutput(maxLines)).trimmed();
            resultText = output.isEmpty() ? QStringLiteral("(Console output is currently empty.)") : truncateOutput(output);
        }
        else
        {
            ok = false;
            resultText = QStringLiteral("Console output backend is not configured.");
        }
    }
    else if(call.name == QStringLiteral("get_mifare_state"))
    {
        if(backend.getMifareState)
        {
            const QJsonObject obj = backend.getMifareState();
            resultText = QString::fromUtf8(QJsonDocument(obj).toJson(QJsonDocument::Indented));
        }
        else
        {
            ok = false;
            resultText = QStringLiteral("Mifare state backend is not configured.");
        }
    }
    else if(call.name == QStringLiteral("get_command_config"))
    {
        if(backend.getCommandConfig)
        {
            const QJsonObject obj = backend.getCommandConfig();
            resultText = truncateOutput(QString::fromUtf8(QJsonDocument(obj).toJson(QJsonDocument::Indented)));
        }
        else
        {
            ok = false;
            resultText = QStringLiteral("Command config backend is not configured.");
        }
    }
    else
    {
        ok = false;
        resultText = QStringLiteral("Unknown tool: %1").arg(call.name);
    }

    if(stopRequested)
    {
        setState(AgentState::Idle, QStringLiteral("Stopped"));
        return;
    }

    finishToolCall(call, resultText, ok);
}

void AgentEngine::finishToolCall(const AgentToolCall& call, const QString& resultText, bool ok)
{
    executingCall = AgentToolCall();

    AgentMessage trMsg;
    trMsg.role = AgentMessage::Role::ToolResult;
    trMsg.toolCallId = call.id;
    trMsg.toolName = call.name;
    trMsg.text = resultText;
    trMsg.isError = !ok;
    messages.append(trMsg);

    emit toolCallCompleted(call.id, call.name, resultText, ok);
    processNextToolCall();
}

QString AgentEngine::truncateOutput(const QString& text, int maxChars) const
{
    if(text.size() <= maxChars)
        return text;
    const int head = maxChars / 3;
    const int tail = maxChars - head;
    return text.left(head)
           + QStringLiteral("\n\n... [truncated %1 characters] ...\n\n").arg(text.size() - maxChars)
           + text.right(tail);
}

void AgentEngine::stop()
{
    stopRequested = true;
    llmClient->abort();
    if(backend.abortPm3Command)
        backend.abortPm3Command();

    // If stopped mid-tool-batch, ensure conversation does not end with dangling tool_calls
    // so subsequent user turns remain valid for strict APIs like OpenAI/Anthropic/Gemini.
    if(currentState == AgentState::AwaitingApproval || currentState == AgentState::ExecutingTool)
    {
        if(!awaitingCall.id.isEmpty())
        {
            AgentMessage aborted;
            aborted.role = AgentMessage::Role::ToolResult;
            aborted.toolCallId = awaitingCall.id;
            aborted.toolName = awaitingCall.name;
            aborted.text = QStringLiteral("Aborted by user.");
            aborted.isError = true;
            messages.append(aborted);
        }
        if(!executingCall.id.isEmpty())
        {
            AgentMessage aborted;
            aborted.role = AgentMessage::Role::ToolResult;
            aborted.toolCallId = executingCall.id;
            aborted.toolName = executingCall.name;
            aborted.text = QStringLiteral("Aborted by user.");
            aborted.isError = true;
            messages.append(aborted);
        }
        for(const AgentToolCall& remaining : pendingToolQueue)
        {
            AgentMessage aborted;
            aborted.role = AgentMessage::Role::ToolResult;
            aborted.toolCallId = remaining.id;
            aborted.toolName = remaining.name;
            aborted.text = QStringLiteral("Skipped because agent run was stopped by user.");
            aborted.isError = true;
            messages.append(aborted);
        }
    }

    awaitingCall = AgentToolCall();
    executingCall = AgentToolCall();
    awaitingAssessment = CommandAssessment();
    pendingToolQueue.clear();

    if(currentState != AgentState::Idle)
    {
        setState(AgentState::Idle, QStringLiteral("Stopped"));
        emit turnFinished();
    }
}

void AgentEngine::clearConversation()
{
    stop();
    messages.clear();
    autoApproveSession = false;
    setState(AgentState::Idle, QStringLiteral("Idle"));
}
