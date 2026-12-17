#include "llmclient.h"

#include <QJsonDocument>
#include <QNetworkRequest>
#include <QUrl>

namespace
{
QString extractApiError(const QJsonObject& root, const QByteArray& rawBody, int httpStatus)
{
    if(root.contains("error"))
    {
        const QJsonValue errVal = root.value("error");
        if(errVal.isObject())
        {
            const QJsonObject errObj = errVal.toObject();
            const QString msg = errObj.value("message").toString();
            const QString type = errObj.value("type").toString();
            if(!msg.isEmpty())
                return type.isEmpty() ? msg : QStringLiteral("%1: %2").arg(type, msg);
        }
        else if(errVal.isString() && !errVal.toString().isEmpty())
        {
            return errVal.toString();
        }
    }
    const QString snippet = QString::fromUtf8(rawBody.left(400)).trimmed();
    if(!snippet.isEmpty())
        return QStringLiteral("HTTP %1: %2").arg(httpStatus).arg(snippet);
    return QStringLiteral("HTTP %1 request failed").arg(httpStatus);
}

QJsonObject parseArgumentsJson(const QString& rawArgs)
{
    if(rawArgs.trimmed().isEmpty())
        return QJsonObject();
    QJsonParseError err;
    const QJsonDocument doc = QJsonDocument::fromJson(rawArgs.toUtf8(), &err);
    if(err.error == QJsonParseError::NoError && doc.isObject())
        return doc.object();
    QJsonObject fallback;
    fallback.insert("raw_arguments", rawArgs);
    return fallback;
}
}

LLMClient::LLMClient(QObject* parent)
    : QObject(parent)
    , networkManager(new QNetworkAccessManager(this))
    , activeReply(nullptr)
    , timeoutTimer(new QTimer(this))
    , activeProvider(LLMProvider::OpenAICompatible)
    , abortedByUser(false)
{
    qRegisterMetaType<LLMResponse>("LLMResponse");
    timeoutTimer->setSingleShot(true);
    connect(timeoutTimer, &QTimer::timeout, this, &LLMClient::onTimeout);
}

LLMClient::~LLMClient()
{
    abort();
}

bool LLMClient::isBusy() const
{
    return activeReply != nullptr;
}

QString LLMClient::providerToKey(LLMProvider provider)
{
    switch(provider)
    {
    case LLMProvider::Anthropic:
        return QStringLiteral("anthropic");
    case LLMProvider::Gemini:
        return QStringLiteral("gemini");
    case LLMProvider::OpenAICompatible:
    default:
        return QStringLiteral("openai");
    }
}

LLMProvider LLMClient::providerFromKey(const QString& key)
{
    const QString lower = key.trimmed().toLower();
    if(lower == "anthropic")
        return LLMProvider::Anthropic;
    if(lower == "gemini")
        return LLMProvider::Gemini;
    return LLMProvider::OpenAICompatible;
}

QString LLMClient::defaultEndpoint(LLMProvider provider)
{
    switch(provider)
    {
    case LLMProvider::Anthropic:
        return QStringLiteral("https://api.anthropic.com/v1/messages");
    case LLMProvider::Gemini:
        return QStringLiteral("https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent");
    case LLMProvider::OpenAICompatible:
    default:
        return QStringLiteral("https://api.openai.com/v1/chat/completions");
    }
}

QString LLMClient::defaultModel(LLMProvider provider)
{
    switch(provider)
    {
    case LLMProvider::Anthropic:
        return QStringLiteral("claude-sonnet-4-5");
    case LLMProvider::Gemini:
        return QStringLiteral("gemini-2.5-flash");
    case LLMProvider::OpenAICompatible:
    default:
        return QStringLiteral("gpt-4.1-mini");
    }
}

QStringList LLMClient::suggestedModels(LLMProvider provider)
{
    switch(provider)
    {
    case LLMProvider::Anthropic:
        return {
            QStringLiteral("claude-sonnet-4-5"),
            QStringLiteral("claude-haiku-4-5"),
            QStringLiteral("claude-opus-4-1")
        };
    case LLMProvider::Gemini:
        return {
            QStringLiteral("gemini-2.5-flash"),
            QStringLiteral("gemini-2.5-pro"),
            QStringLiteral("gemini-2.0-flash")
        };
    case LLMProvider::OpenAICompatible:
    default:
        return {
            QStringLiteral("gpt-4.1-mini"),
            QStringLiteral("gpt-4.1"),
            QStringLiteral("gpt-4o-mini"),
            QStringLiteral("qwen2.5:14b"),
            QStringLiteral("llama3.1:8b")
        };
    }
}

QString LLMClient::envApiKey(LLMProvider provider)
{
    switch(provider)
    {
    case LLMProvider::Anthropic:
        return qEnvironmentVariable("ANTHROPIC_API_KEY");
    case LLMProvider::Gemini:
    {
        const QString k = qEnvironmentVariable("GEMINI_API_KEY");
        return k.isEmpty() ? qEnvironmentVariable("GOOGLE_API_KEY") : k;
    }
    case LLMProvider::OpenAICompatible:
    default:
        return qEnvironmentVariable("OPENAI_API_KEY");
    }
}

QString LLMClient::resolveEndpoint(const LLMConfig& config)
{
    QString url = config.endpoint.trimmed();
    if(url.isEmpty())
        url = defaultEndpoint(config.provider);

    if(config.provider == LLMProvider::OpenAICompatible)
    {
        if(!url.endsWith("/chat/completions") && !url.contains("/chat/completions?"))
        {
            while(url.endsWith('/'))
                url.chop(1);
            if(url.endsWith("/v1"))
                url += QStringLiteral("/chat/completions");
            else if(!url.contains("/chat/completions"))
                url += QStringLiteral("/v1/chat/completions");
        }
    }
    else if(config.provider == LLMProvider::Anthropic)
    {
        if(!url.endsWith("/messages") && !url.contains("/messages?"))
        {
            while(url.endsWith('/'))
                url.chop(1);
            if(url.endsWith("/v1"))
                url += QStringLiteral("/messages");
            else
                url += QStringLiteral("/v1/messages");
        }
    }
    else if(config.provider == LLMProvider::Gemini)
    {
        const QString modelName = config.model.trimmed().isEmpty() ? defaultModel(LLMProvider::Gemini) : config.model.trimmed();
        if(url.contains("{model}"))
        {
            url.replace("{model}", modelName);
        }
        else if(!url.contains(":generateContent"))
        {
            while(url.endsWith('/'))
                url.chop(1);
            if(url.endsWith("/models"))
                url += QStringLiteral("/%1:generateContent").arg(modelName);
            else
                url += QStringLiteral("/models/%1:generateContent").arg(modelName);
        }
    }

    return url;
}

QJsonObject LLMClient::buildRequestBody(const LLMConfig& config,
                                        const QString& systemPrompt,
                                        const QList<AgentMessage>& messages,
                                        const QList<LLMToolDefinition>& tools)
{
    switch(config.provider)
    {
    case LLMProvider::Anthropic:
        return buildAnthropicBody(config, systemPrompt, messages, tools);
    case LLMProvider::Gemini:
        return buildGeminiBody(config, systemPrompt, messages, tools);
    case LLMProvider::OpenAICompatible:
    default:
        return buildOpenAIBody(config, systemPrompt, messages, tools);
    }
}

QJsonObject LLMClient::buildOpenAIBody(const LLMConfig& config,
                                       const QString& systemPrompt,
                                       const QList<AgentMessage>& messages,
                                       const QList<LLMToolDefinition>& tools)
{
    QJsonObject body;
    body.insert("model", config.model.trimmed().isEmpty() ? defaultModel(LLMProvider::OpenAICompatible) : config.model.trimmed());
    body.insert("temperature", config.temperature);
    if(config.maxTokens > 0)
        body.insert("max_tokens", config.maxTokens);

    QJsonArray msgArray;
    if(!systemPrompt.isEmpty())
    {
        QJsonObject sysMsg;
        sysMsg.insert("role", "system");
        sysMsg.insert("content", systemPrompt);
        msgArray.append(sysMsg);
    }

    for(const AgentMessage& msg : messages)
    {
        if(msg.role == AgentMessage::Role::User)
        {
            QJsonObject obj;
            obj.insert("role", "user");
            obj.insert("content", msg.text);
            msgArray.append(obj);
        }
        else if(msg.role == AgentMessage::Role::Assistant)
        {
            QJsonObject obj;
            obj.insert("role", "assistant");
            if(!msg.text.isEmpty() || msg.toolCalls.isEmpty())
                obj.insert("content", msg.text);
            else
                obj.insert("content", QJsonValue::Null);

            if(!msg.toolCalls.isEmpty())
            {
                QJsonArray tcArray;
                for(const AgentToolCall& tc : msg.toolCalls)
                {
                    QJsonObject fn;
                    fn.insert("name", tc.name);
                    fn.insert("arguments", QString::fromUtf8(QJsonDocument(tc.arguments).toJson(QJsonDocument::Compact)));

                    QJsonObject tcObj;
                    tcObj.insert("id", tc.id);
                    tcObj.insert("type", "function");
                    tcObj.insert("function", fn);
                    tcArray.append(tcObj);
                }
                obj.insert("tool_calls", tcArray);
            }
            msgArray.append(obj);
        }
        else if(msg.role == AgentMessage::Role::ToolResult)
        {
            QJsonObject obj;
            obj.insert("role", "tool");
            obj.insert("tool_call_id", msg.toolCallId);
            if(!msg.toolName.isEmpty())
                obj.insert("name", msg.toolName);
            obj.insert("content", msg.text);
            msgArray.append(obj);
        }
    }
    body.insert("messages", msgArray);

    if(!tools.isEmpty())
    {
        QJsonArray toolsArray;
        for(const LLMToolDefinition& tool : tools)
        {
            QJsonObject fn;
            fn.insert("name", tool.name);
            fn.insert("description", tool.description);
            fn.insert("parameters", tool.parametersSchema);

            QJsonObject wrapper;
            wrapper.insert("type", "function");
            wrapper.insert("function", fn);
            toolsArray.append(wrapper);
        }
        body.insert("tools", toolsArray);
        body.insert("tool_choice", "auto");
    }

    return body;
}

QJsonObject LLMClient::buildAnthropicBody(const LLMConfig& config,
                                          const QString& systemPrompt,
                                          const QList<AgentMessage>& messages,
                                          const QList<LLMToolDefinition>& tools)
{
    QJsonObject body;
    body.insert("model", config.model.trimmed().isEmpty() ? defaultModel(LLMProvider::Anthropic) : config.model.trimmed());
    body.insert("max_tokens", config.maxTokens > 0 ? config.maxTokens : 2048);
    body.insert("temperature", config.temperature);
    if(!systemPrompt.isEmpty())
        body.insert("system", systemPrompt);

    QJsonArray msgArray;
    int i = 0;
    while(i < messages.size())
    {
        const AgentMessage& msg = messages.at(i);
        if(msg.role == AgentMessage::Role::User)
        {
            QJsonObject obj;
            obj.insert("role", "user");
            obj.insert("content", msg.text);
            msgArray.append(obj);
            ++i;
        }
        else if(msg.role == AgentMessage::Role::Assistant)
        {
            QJsonObject obj;
            obj.insert("role", "assistant");
            QJsonArray blocks;
            if(!msg.text.isEmpty())
            {
                QJsonObject textBlock;
                textBlock.insert("type", "text");
                textBlock.insert("text", msg.text);
                blocks.append(textBlock);
            }
            for(const AgentToolCall& tc : msg.toolCalls)
            {
                QJsonObject toolBlock;
                toolBlock.insert("type", "tool_use");
                toolBlock.insert("id", tc.id);
                toolBlock.insert("name", tc.name);
                toolBlock.insert("input", tc.arguments);
                blocks.append(toolBlock);
            }
            obj.insert("content", blocks);
            msgArray.append(obj);
            ++i;
        }
        else if(msg.role == AgentMessage::Role::ToolResult)
        {
            // Group consecutive tool results into a single user message per Anthropic Messages API spec
            QJsonArray blocks;
            while(i < messages.size() && messages.at(i).role == AgentMessage::Role::ToolResult)
            {
                const AgentMessage& trMsg = messages.at(i);
                QJsonObject resBlock;
                resBlock.insert("type", "tool_result");
                resBlock.insert("tool_use_id", trMsg.toolCallId);
                resBlock.insert("content", trMsg.text);
                if(trMsg.isError)
                    resBlock.insert("is_error", true);
                blocks.append(resBlock);
                ++i;
            }
            QJsonObject obj;
            obj.insert("role", "user");
            obj.insert("content", blocks);
            msgArray.append(obj);
        }
    }
    body.insert("messages", msgArray);

    if(!tools.isEmpty())
    {
        QJsonArray toolsArray;
        for(const LLMToolDefinition& tool : tools)
        {
            QJsonObject toolObj;
            toolObj.insert("name", tool.name);
            toolObj.insert("description", tool.description);
            toolObj.insert("input_schema", tool.parametersSchema);
            toolsArray.append(toolObj);
        }
        body.insert("tools", toolsArray);
    }

    return body;
}

QJsonObject LLMClient::buildGeminiBody(const LLMConfig& config,
                                       const QString& systemPrompt,
                                       const QList<AgentMessage>& messages,
                                       const QList<LLMToolDefinition>& tools)
{
    QJsonObject body;

    if(!systemPrompt.isEmpty())
    {
        QJsonObject sysPart;
        sysPart.insert("text", systemPrompt);
        QJsonArray sysParts;
        sysParts.append(sysPart);
        QJsonObject sysInstruction;
        sysInstruction.insert("parts", sysParts);
        body.insert("systemInstruction", sysInstruction);
    }

    QJsonObject genConfig;
    genConfig.insert("temperature", config.temperature);
    if(config.maxTokens > 0)
        genConfig.insert("maxOutputTokens", config.maxTokens);
    body.insert("generationConfig", genConfig);

    QJsonArray contents;
    int i = 0;
    while(i < messages.size())
    {
        const AgentMessage& msg = messages.at(i);
        if(msg.role == AgentMessage::Role::User)
        {
            QJsonObject part;
            part.insert("text", msg.text);
            QJsonArray parts;
            parts.append(part);
            QJsonObject content;
            content.insert("role", "user");
            content.insert("parts", parts);
            contents.append(content);
            ++i;
        }
        else if(msg.role == AgentMessage::Role::Assistant)
        {
            QJsonArray parts;
            if(!msg.text.isEmpty())
            {
                QJsonObject textPart;
                textPart.insert("text", msg.text);
                parts.append(textPart);
            }
            for(const AgentToolCall& tc : msg.toolCalls)
            {
                QJsonObject fc;
                fc.insert("name", tc.name);
                fc.insert("args", tc.arguments);

                QJsonObject fcPart;
                fcPart.insert("functionCall", fc);
                if(!tc.extraMetadata.isEmpty())
                    fcPart.insert("thoughtSignature", tc.extraMetadata);
                parts.append(fcPart);
            }
            QJsonObject content;
            content.insert("role", "model");
            content.insert("parts", parts);
            contents.append(content);
            ++i;
        }
        else if(msg.role == AgentMessage::Role::ToolResult)
        {
            QJsonArray parts;
            while(i < messages.size() && messages.at(i).role == AgentMessage::Role::ToolResult)
            {
                const AgentMessage& trMsg = messages.at(i);
                QJsonObject respPayload;
                respPayload.insert("output", trMsg.text);
                respPayload.insert("ok", !trMsg.isError);

                QJsonObject fr;
                fr.insert("name", trMsg.toolName);
                fr.insert("response", respPayload);

                QJsonObject frPart;
                frPart.insert("functionResponse", fr);
                parts.append(frPart);
                ++i;
            }
            QJsonObject content;
            content.insert("role", "user");
            content.insert("parts", parts);
            contents.append(content);
        }
    }
    body.insert("contents", contents);

    if(!tools.isEmpty())
    {
        QJsonArray decls;
        for(const LLMToolDefinition& tool : tools)
        {
            QJsonObject decl;
            decl.insert("name", tool.name);
            decl.insert("description", tool.description);
            decl.insert("parameters", tool.parametersSchema);
            decls.append(decl);
        }
        QJsonObject toolWrapper;
        toolWrapper.insert("functionDeclarations", decls);
        QJsonArray toolsArray;
        toolsArray.append(toolWrapper);
        body.insert("tools", toolsArray);
    }

    return body;
}

LLMResponse LLMClient::parseResponse(LLMProvider provider, const QByteArray& rawBody, int httpStatus)
{
    QJsonParseError parseErr;
    const QJsonDocument doc = QJsonDocument::fromJson(rawBody, &parseErr);

    if(parseErr.error != QJsonParseError::NoError || !doc.isObject())
    {
        LLMResponse resp;
        resp.ok = false;
        resp.httpStatus = httpStatus;
        resp.error = extractApiError(QJsonObject(), rawBody, httpStatus);
        if(httpStatus >= 200 && httpStatus < 300)
            resp.error = QStringLiteral("Invalid JSON response from LLM: %1").arg(parseErr.errorString());
        return resp;
    }

    const QJsonObject root = doc.object();
    if(httpStatus < 200 || httpStatus >= 300 || root.contains("error"))
    {
        LLMResponse resp;
        resp.ok = false;
        resp.httpStatus = httpStatus;
        resp.error = extractApiError(root, rawBody, httpStatus);
        return resp;
    }

    switch(provider)
    {
    case LLMProvider::Anthropic:
        return parseAnthropicResponse(root, httpStatus);
    case LLMProvider::Gemini:
        return parseGeminiResponse(root, httpStatus);
    case LLMProvider::OpenAICompatible:
    default:
        return parseOpenAIResponse(root, httpStatus);
    }
}

LLMResponse LLMClient::parseOpenAIResponse(const QJsonObject& root, int httpStatus)
{
    LLMResponse resp;
    resp.httpStatus = httpStatus;

    const QJsonArray choices = root.value("choices").toArray();
    if(choices.isEmpty())
    {
        resp.ok = false;
        resp.error = QStringLiteral("LLM returned no choices");
        return resp;
    }

    const QJsonObject firstChoice = choices.at(0).toObject();
    resp.stopReason = firstChoice.value("finish_reason").toString();

    const QJsonObject message = firstChoice.value("message").toObject();
    if(message.value("content").isString())
        resp.assistantText = message.value("content").toString();

    const QJsonArray toolCalls = message.value("tool_calls").toArray();
    int idx = 0;
    for(const QJsonValue& val : toolCalls)
    {
        const QJsonObject tcObj = val.toObject();
        const QJsonObject fnObj = tcObj.value("function").toObject();
        AgentToolCall tc;
        tc.id = tcObj.value("id").toString();
        if(tc.id.isEmpty())
            tc.id = QStringLiteral("call_%1").arg(++idx);
        tc.name = fnObj.value("name").toString();
        const QJsonValue argsVal = fnObj.value("arguments");
        if(argsVal.isString())
            tc.arguments = parseArgumentsJson(argsVal.toString());
        else if(argsVal.isObject())
            tc.arguments = argsVal.toObject();
        if(!tc.name.isEmpty())
            resp.toolCalls.append(tc);
    }

    resp.ok = true;
    return resp;
}

LLMResponse LLMClient::parseAnthropicResponse(const QJsonObject& root, int httpStatus)
{
    LLMResponse resp;
    resp.httpStatus = httpStatus;
    resp.stopReason = root.value("stop_reason").toString();

    const QJsonArray content = root.value("content").toArray();
    QStringList textParts;
    int idx = 0;
    for(const QJsonValue& val : content)
    {
        const QJsonObject block = val.toObject();
        const QString type = block.value("type").toString();
        if(type == "text")
        {
            const QString t = block.value("text").toString();
            if(!t.isEmpty())
                textParts.append(t);
        }
        else if(type == "tool_use")
        {
            AgentToolCall tc;
            tc.id = block.value("id").toString();
            if(tc.id.isEmpty())
                tc.id = QStringLiteral("toolu_%1").arg(++idx);
            tc.name = block.value("name").toString();
            tc.arguments = block.value("input").toObject();
            if(!tc.name.isEmpty())
                resp.toolCalls.append(tc);
        }
    }

    resp.assistantText = textParts.join("\n");
    resp.ok = true;
    return resp;
}

LLMResponse LLMClient::parseGeminiResponse(const QJsonObject& root, int httpStatus)
{
    LLMResponse resp;
    resp.httpStatus = httpStatus;

    const QJsonArray candidates = root.value("candidates").toArray();
    if(candidates.isEmpty())
    {
        resp.ok = false;
        resp.error = QStringLiteral("Gemini returned no candidates");
        return resp;
    }

    const QJsonObject firstCand = candidates.at(0).toObject();
    resp.stopReason = firstCand.value("finishReason").toString();
    const QJsonArray parts = firstCand.value("content").toObject().value("parts").toArray();

    QStringList textParts;
    int idx = 0;
    for(const QJsonValue& val : parts)
    {
        const QJsonObject part = val.toObject();
        if(part.contains("text") && !part.value("thought").toBool(false))
        {
            const QString t = part.value("text").toString();
            if(!t.isEmpty())
                textParts.append(t);
        }
        if(part.contains("functionCall"))
        {
            const QJsonObject fc = part.value("functionCall").toObject();
            AgentToolCall tc;
            tc.id = QStringLiteral("gemini_call_%1").arg(++idx);
            tc.name = fc.value("name").toString();
            tc.arguments = fc.value("args").toObject();
            tc.extraMetadata = part.value("thoughtSignature").toString();
            if(!tc.name.isEmpty())
                resp.toolCalls.append(tc);
        }
    }

    resp.assistantText = textParts.join("\n");
    resp.ok = true;
    return resp;
}

void LLMClient::sendRequest(const LLMConfig& config,
                            const QString& systemPrompt,
                            const QList<AgentMessage>& messages,
                            const QList<LLMToolDefinition>& tools)
{
    abort();

    const QString endpointUrl = resolveEndpoint(config);
    const QUrl url(endpointUrl);
    if(!url.isValid() || (url.scheme() != "http" && url.scheme() != "https"))
    {
        LLMResponse resp;
        resp.ok = false;
        resp.error = QStringLiteral("Invalid endpoint URL: %1").arg(endpointUrl);
        emit requestFinished(resp);
        return;
    }

    QString effectiveKey = config.apiKey.trimmed();
    if(effectiveKey.isEmpty())
        effectiveKey = envApiKey(config.provider).trimmed();

    const bool isLocalHost = (url.host() == "localhost" || url.host() == "127.0.0.1" || url.host() == "::1");
    if(effectiveKey.isEmpty() && !(config.provider == LLMProvider::OpenAICompatible && isLocalHost))
    {
        LLMResponse resp;
        resp.ok = false;
        resp.error = QStringLiteral("API key is required for %1 (enter it in Agent settings or set the environment variable).")
                         .arg(providerToKey(config.provider));
        emit requestFinished(resp);
        return;
    }

    QNetworkRequest req(url);
    req.setHeader(QNetworkRequest::ContentTypeHeader, QStringLiteral("application/json"));
    req.setRawHeader("Accept", "application/json");

    if(config.provider == LLMProvider::OpenAICompatible)
    {
        if(!effectiveKey.isEmpty())
            req.setRawHeader("Authorization", QByteArray("Bearer ") + effectiveKey.toUtf8());
    }
    else if(config.provider == LLMProvider::Anthropic)
    {
        req.setRawHeader("x-api-key", effectiveKey.toUtf8());
        req.setRawHeader("anthropic-version", "2023-06-01");
    }
    else if(config.provider == LLMProvider::Gemini)
    {
        req.setRawHeader("x-goog-api-key", effectiveKey.toUtf8());
    }

    const QJsonObject payload = buildRequestBody(config, systemPrompt, messages, tools);
    const QByteArray bytes = QJsonDocument(payload).toJson(QJsonDocument::Compact);

    activeProvider = config.provider;
    abortedByUser = false;
    activeReply = networkManager->post(req, bytes);
    connect(activeReply, &QNetworkReply::finished, this, &LLMClient::onReplyFinished);

    timeoutTimer->start(config.timeoutMs > 0 ? config.timeoutMs : 90000);
}

void LLMClient::abort()
{
    timeoutTimer->stop();
    if(activeReply != nullptr)
    {
        abortedByUser = true;
        QNetworkReply* reply = activeReply;
        activeReply = nullptr;
        reply->disconnect(this);
        reply->abort();
        reply->deleteLater();
    }
}

void LLMClient::onTimeout()
{
    if(activeReply == nullptr)
        return;

    QNetworkReply* reply = activeReply;
    activeReply = nullptr;
    reply->disconnect(this);
    reply->abort();
    reply->deleteLater();

    LLMResponse resp;
    resp.ok = false;
    resp.error = QStringLiteral("LLM request timed out");
    emit requestFinished(resp);
}

void LLMClient::onReplyFinished()
{
    timeoutTimer->stop();
    if(activeReply == nullptr)
        return;

    QNetworkReply* reply = activeReply;
    activeReply = nullptr;

    const int httpStatus = reply->attribute(QNetworkRequest::HttpStatusCodeAttribute).toInt();
    const QByteArray body = reply->readAll();
    const QNetworkReply::NetworkError netErr = reply->error();
    const QString netErrStr = reply->errorString();
    reply->deleteLater();

    if(abortedByUser)
        return;

    if(netErr != QNetworkReply::NoError && body.isEmpty())
    {
        LLMResponse resp;
        resp.ok = false;
        resp.httpStatus = httpStatus;
        resp.error = QStringLiteral("Network error: %1").arg(netErrStr);
        emit requestFinished(resp);
        return;
    }

    const LLMResponse resp = parseResponse(activeProvider, body, httpStatus == 0 ? 200 : httpStatus);
    emit requestFinished(resp);
}
