#ifndef LLMCLIENT_H
#define LLMCLIENT_H

#include <QObject>
#include <QString>
#include <QStringList>
#include <QList>
#include <QJsonObject>
#include <QJsonArray>
#include <QNetworkAccessManager>
#include <QNetworkReply>
#include <QTimer>

enum class LLMProvider
{
    OpenAICompatible = 0,
    Anthropic = 1,
    Gemini = 2
};

struct LLMToolDefinition
{
    QString name;
    QString description;
    QJsonObject parametersSchema;
};

struct AgentToolCall
{
    QString id;
    QString name;
    QJsonObject arguments;
    QString extraMetadata; // e.g., Gemini thoughtSignature if present
};

struct AgentMessage
{
    enum class Role
    {
        User,
        Assistant,
        ToolResult
    };

    Role role = Role::User;
    QString text;
    QList<AgentToolCall> toolCalls;
    QString toolCallId;
    QString toolName;
    bool isError = false;
};

struct LLMConfig
{
    LLMProvider provider = LLMProvider::OpenAICompatible;
    QString endpoint;
    QString apiKey;
    QString model;
    double temperature = 0.2;
    int maxTokens = 2048;
    int timeoutMs = 90000;
};

struct LLMResponse
{
    bool ok = false;
    QString error;
    QString assistantText;
    QList<AgentToolCall> toolCalls;
    QString stopReason;
    int httpStatus = 0;
};

Q_DECLARE_METATYPE(LLMResponse)

class LLMClient : public QObject
{
    Q_OBJECT
public:
    explicit LLMClient(QObject* parent = nullptr);
    ~LLMClient() override;

    void sendRequest(const LLMConfig& config,
                     const QString& systemPrompt,
                     const QList<AgentMessage>& messages,
                     const QList<LLMToolDefinition>& tools);
    void abort();
    bool isBusy() const;

    static QString providerToKey(LLMProvider provider);
    static LLMProvider providerFromKey(const QString& key);
    static QString defaultEndpoint(LLMProvider provider);
    static QString defaultModel(LLMProvider provider);
    static QStringList suggestedModels(LLMProvider provider);
    static QString envApiKey(LLMProvider provider);
    static QString resolveEndpoint(const LLMConfig& config);
    static QJsonObject buildRequestBody(const LLMConfig& config,
                                        const QString& systemPrompt,
                                        const QList<AgentMessage>& messages,
                                        const QList<LLMToolDefinition>& tools);
    static LLMResponse parseResponse(LLMProvider provider, const QByteArray& rawBody, int httpStatus = 200);

signals:
    void requestFinished(const LLMResponse& response);

private slots:
    void onReplyFinished();
    void onTimeout();

private:
    static QJsonObject buildOpenAIBody(const LLMConfig& config,
                                       const QString& systemPrompt,
                                       const QList<AgentMessage>& messages,
                                       const QList<LLMToolDefinition>& tools);
    static QJsonObject buildAnthropicBody(const LLMConfig& config,
                                          const QString& systemPrompt,
                                          const QList<AgentMessage>& messages,
                                          const QList<LLMToolDefinition>& tools);
    static QJsonObject buildGeminiBody(const LLMConfig& config,
                                       const QString& systemPrompt,
                                       const QList<AgentMessage>& messages,
                                       const QList<LLMToolDefinition>& tools);

    static LLMResponse parseOpenAIResponse(const QJsonObject& root, int httpStatus);
    static LLMResponse parseAnthropicResponse(const QJsonObject& root, int httpStatus);
    static LLMResponse parseGeminiResponse(const QJsonObject& root, int httpStatus);

    QNetworkAccessManager* networkManager;
    QNetworkReply* activeReply;
    QTimer* timeoutTimer;
    LLMProvider activeProvider;
    bool abortedByUser;
};

#endif // LLMCLIENT_H
