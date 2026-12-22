#ifndef AGENTENGINE_H
#define AGENTENGINE_H

#include "commandclassifier.h"
#include "llmclient.h"

#include <QObject>
#include <QList>
#include <QJsonObject>
#include <QString>
#include <functional>

enum class AgentState
{
    Idle = 0,
    Thinking = 1,
    AwaitingApproval = 2,
    ExecutingTool = 3
};

struct AgentBackend
{
    std::function<QJsonObject()> getDeviceStatus;
    std::function<QString(int maxLines)> getRecentOutput;
    std::function<QJsonObject()> getMifareState;
    std::function<QJsonObject()> getCommandConfig;
    std::function<QString(const QString& cmd, int timeoutMs, const QString& expectedRegex, bool* okOut)> runPm3Command;
    std::function<void()> abortPm3Command;
};

class AgentEngine : public QObject
{
    Q_OBJECT
public:
    explicit AgentEngine(QObject* parent = nullptr);
    ~AgentEngine() override;

    void setBackend(const AgentBackend& backend);
    void setLLMConfig(const LLMConfig& config);
    LLMConfig llmConfig() const;

    void setSafetyPolicy(SafetyPolicy policy);
    SafetyPolicy safetyPolicy() const;

    void setMaxSteps(int steps);
    int maxSteps() const;

    void setSessionAutoApprove(bool enabled);
    bool sessionAutoApprove() const;

    AgentState state() const;
    const QList<AgentMessage>& conversation() const;

    static QList<LLMToolDefinition> toolDefinitions();
    static QString defaultSystemPrompt();
    static QString stripAnsiCodes(const QString& input);

public slots:
    void sendUserPrompt(const QString& prompt);
    void approvePendingTool(const QString& editedCommand = QString());
    void denyPendingTool(const QString& reason = QString());
    void stop();
    void clearConversation();

signals:
    void stateChanged(AgentState state, const QString& statusText);
    void messageAppended(const QString& role, const QString& content);
    void toolCallRequested(const QString& callId,
                           const QString& toolName,
                           const QJsonObject& arguments,
                           CommandRisk risk,
                           const QString& riskReason,
                           bool needsApproval);
    void toolCallCompleted(const QString& callId,
                           const QString& toolName,
                           const QString& result,
                           bool ok);
    void errorOccurred(const QString& error);
    void turnFinished();

private slots:
    void onLLMFinished(const LLMResponse& response);

private:
    void setState(AgentState newState, const QString& statusText);
    void requestNextLLMResponse();
    void processNextToolCall();
    void executeToolCall(const AgentToolCall& call, const QString& resolvedPm3Command);
    void finishToolCall(const AgentToolCall& call, const QString& resultText, bool ok);
    QString truncateOutput(const QString& text, int maxChars = 12000) const;

    LLMClient* llmClient;
    AgentBackend backend;
    LLMConfig config;
    SafetyPolicy policy;
    int maxStepsPerTurn;
    bool autoApproveSession;

    AgentState currentState;
    bool stopRequested;
    int currentStepCount;

    QList<AgentMessage> messages;
    QList<AgentToolCall> pendingToolQueue;
    AgentToolCall awaitingCall;
    AgentToolCall executingCall;
    CommandAssessment awaitingAssessment;
};

#endif // AGENTENGINE_H
