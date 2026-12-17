#include "agenttab.h"

#include <QCheckBox>
#include <QComboBox>
#include <QFrame>
#include <QGridLayout>
#include <QGroupBox>
#include <QHBoxLayout>
#include <QJsonDocument>
#include <QKeyEvent>
#include <QLabel>
#include <QLineEdit>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QRegularExpression>
#include <QScrollBar>
#include <QSpinBox>
#include <QTextBrowser>
#include <QVBoxLayout>

AgentTab::AgentTab(QSettings* settings, QWidget* parent)
    : QWidget(parent)
    , appSettings(settings)
    , agentEngine(new AgentEngine(this))
    , loadingSettings(false)
{
    setObjectName(QStringLiteral("agentTab"));
    buildUI();
    loadSettings();
    syncEngineConfig();

    connect(agentEngine, &AgentEngine::stateChanged, this, &AgentTab::onEngineStateChanged);
    connect(agentEngine, &AgentEngine::messageAppended, this, &AgentTab::onMessageAppended);
    connect(agentEngine, &AgentEngine::toolCallRequested, this, &AgentTab::onToolCallRequested);
    connect(agentEngine, &AgentEngine::toolCallCompleted, this, &AgentTab::onToolCallCompleted);
    connect(agentEngine, &AgentEngine::errorOccurred, this, &AgentTab::onErrorOccurred);

    appendHtmlBlock(QStringLiteral(
        "<div style='margin:6px 0; padding:8px 10px; border-left:3px solid #3b82f6; background:rgba(59,130,246,0.08);'>"
        "<b>Proxmark3 AI Agent</b><br/>"
        "Ask me to identify tags, inspect console output, audit Mifare sectors, or plan Proxmark3 workflows. "
        "Read-only inspection commands can run automatically; mutating or unknown commands pause for your approval."
        "</div>"));
}

AgentTab::~AgentTab()
{
    stopAgent();
}

void AgentTab::setBackend(const AgentBackend& backend)
{
    agentEngine->setBackend(backend);
}

void AgentTab::setPM3Connected(bool connected)
{
    if(connected)
    {
        connectionBadge->setText(tr("PM3: Connected"));
        connectionBadge->setStyleSheet(QStringLiteral(
            "QLabel { padding: 2px 8px; border-radius: 3px; font-weight: bold; "
            "background: rgba(34, 197, 94, 0.20); color: #16a34a; border: 1px solid rgba(34, 197, 94, 0.45); }"));
    }
    else
    {
        connectionBadge->setText(tr("PM3: Disconnected"));
        connectionBadge->setStyleSheet(QStringLiteral(
            "QLabel { padding: 2px 8px; border-radius: 3px; "
            "background: rgba(148, 163, 184, 0.20); border: 1px solid rgba(148, 163, 184, 0.45); }"));
    }
}

AgentEngine* AgentTab::engine() const
{
    return agentEngine;
}

void AgentTab::stopAgent()
{
    agentEngine->stop();
}

void AgentTab::buildUI()
{
    QVBoxLayout* mainLayout = new QVBoxLayout(this);
    mainLayout->setContentsMargins(6, 6, 6, 6);
    mainLayout->setSpacing(6);

    // 1. Header row
    QHBoxLayout* headerLayout = new QHBoxLayout();
    connectionBadge = new QLabel(this);
    setPM3Connected(false);

    statusLabel = new QLabel(tr("State: Idle"), this);
    statusLabel->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Preferred);

    settingsToggleBtn = new QPushButton(tr("Agent Settings"), this);
    settingsToggleBtn->setCheckable(true);
    settingsToggleBtn->setChecked(true);
    connect(settingsToggleBtn, &QPushButton::toggled, this, &AgentTab::onToggleSettings);

    clearBtn = new QPushButton(tr("Clear Chat"), this);
    connect(clearBtn, &QPushButton::clicked, this, &AgentTab::onClearClicked);

    headerLayout->addWidget(connectionBadge);
    headerLayout->addWidget(statusLabel);
    headerLayout->addWidget(settingsToggleBtn);
    headerLayout->addWidget(clearBtn);
    mainLayout->addLayout(headerLayout);

    // 2. Collapsible LLM & Safety Settings group
    configGroup = new QGroupBox(tr("LLM Provider && Safety Settings"), this);
    QGridLayout* cfgLayout = new QGridLayout(configGroup);
    cfgLayout->setContentsMargins(8, 8, 8, 8);
    cfgLayout->setSpacing(6);

    providerBox = new QComboBox(configGroup);
    providerBox->addItem(tr("OpenAI-compatible (OpenAI / OpenRouter / Ollama)"), static_cast<int>(LLMProvider::OpenAICompatible));
    providerBox->addItem(tr("Anthropic (Claude)"), static_cast<int>(LLMProvider::Anthropic));
    providerBox->addItem(tr("Google Gemini"), static_cast<int>(LLMProvider::Gemini));

    endpointEdit = new QLineEdit(configGroup);
    endpointEdit->setPlaceholderText(LLMClient::defaultEndpoint(LLMProvider::OpenAICompatible));

    modelBox = new QComboBox(configGroup);
    modelBox->setEditable(true);
    modelBox->setInsertPolicy(QComboBox::NoInsert);

    apiKeyEdit = new QLineEdit(configGroup);
    apiKeyEdit->setEchoMode(QLineEdit::Password);
    apiKeyEdit->setPlaceholderText(tr("API key (or leave blank to use env var / local Ollama)"));

    showApiKeyBtn = new QPushButton(tr("Show"), configGroup);
    showApiKeyBtn->setCheckable(true);
    showApiKeyBtn->setMaximumWidth(64);
    connect(showApiKeyBtn, &QPushButton::toggled, this, &AgentTab::onShowApiKeyToggled);

    saveApiKeyBox = new QCheckBox(tr("Save key in GUIsettings.ini"), configGroup);
    saveApiKeyBox->setToolTip(tr("If unchecked, the key stays in memory for this session only (or is read from OPENAI_API_KEY / ANTHROPIC_API_KEY / GEMINI_API_KEY)."));

    safetyPolicyBox = new QComboBox(configGroup);
    safetyPolicyBox->addItem(tr("Ask before mutating/unknown; auto-run read-only"), static_cast<int>(SafetyPolicy::AskOnMutating));
    safetyPolicyBox->addItem(tr("Ask before every Proxmark3 command"), static_cast<int>(SafetyPolicy::AlwaysAsk));
    safetyPolicyBox->addItem(tr("Auto-approve all commands (use Stop to abort)"), static_cast<int>(SafetyPolicy::AutoApproveAll));

    maxStepsBox = new QSpinBox(configGroup);
    maxStepsBox->setRange(1, 30);
    maxStepsBox->setValue(12);
    maxStepsBox->setToolTip(tr("Maximum autonomous tool-calling iterations per user prompt"));

    cfgLayout->addWidget(new QLabel(tr("Provider:"), configGroup), 0, 0);
    cfgLayout->addWidget(providerBox, 0, 1);
    cfgLayout->addWidget(new QLabel(tr("Model:"), configGroup), 0, 2);
    cfgLayout->addWidget(modelBox, 0, 3, 1, 2);

    cfgLayout->addWidget(new QLabel(tr("Endpoint:"), configGroup), 1, 0);
    cfgLayout->addWidget(endpointEdit, 1, 1, 1, 4);

    cfgLayout->addWidget(new QLabel(tr("API Key:"), configGroup), 2, 0);
    cfgLayout->addWidget(apiKeyEdit, 2, 1, 1, 2);
    cfgLayout->addWidget(showApiKeyBtn, 2, 3);
    cfgLayout->addWidget(saveApiKeyBox, 2, 4);

    cfgLayout->addWidget(new QLabel(tr("Safety:"), configGroup), 3, 0);
    cfgLayout->addWidget(safetyPolicyBox, 3, 1, 1, 2);
    cfgLayout->addWidget(new QLabel(tr("Max Steps:"), configGroup), 3, 3);
    cfgLayout->addWidget(maxStepsBox, 3, 4);

    cfgLayout->setColumnStretch(1, 2);
    cfgLayout->setColumnStretch(2, 0);
    cfgLayout->setColumnStretch(3, 1);
    cfgLayout->setColumnStretch(4, 1);

    mainLayout->addWidget(configGroup);

    connect(providerBox, QOverload<int>::of(&QComboBox::currentIndexChanged), this, &AgentTab::onProviderChanged);
    connect(endpointEdit, &QLineEdit::editingFinished, this, &AgentTab::onSettingsChanged);
    connect(modelBox, &QComboBox::currentTextChanged, this, &AgentTab::onSettingsChanged);
    connect(apiKeyEdit, &QLineEdit::editingFinished, this, &AgentTab::onSettingsChanged);
    connect(saveApiKeyBox, &QCheckBox::toggled, this, &AgentTab::onSettingsChanged);
    connect(safetyPolicyBox, QOverload<int>::of(&QComboBox::currentIndexChanged), this, &AgentTab::onSettingsChanged);
    connect(maxStepsBox, QOverload<int>::of(&QSpinBox::valueChanged), this, &AgentTab::onSettingsChanged);

    // 3. Quick Agentic Workflows bar
    QHBoxLayout* quickLayout = new QHBoxLayout();
    quickLayout->setSpacing(6);
    QLabel* quickLabel = new QLabel(tr("Quick Tasks:"), this);
    quickLayout->addWidget(quickLabel);

    QPushButton* identifyBtn = new QPushButton(tr("Auto-Identify Card"), this);
    QPushButton* analyzeLogBtn = new QPushButton(tr("Analyze Console"), this);
    QPushButton* mifareAuditBtn = new QPushButton(tr("Mifare Audit"), this);
    QPushButton* lfInspectBtn = new QPushButton(tr("LF / T55xx Inspect"), this);

    connect(identifyBtn, &QPushButton::clicked, this, [this]() {
        runQuickWorkflow(tr("Check device status, then run safe read-only HF and LF discovery to identify whatever card is on the Proxmark3. Report the card type, UID/ID, parameters, and suggested next steps."));
    });
    connect(analyzeLogBtn, &QPushButton::clicked, this, [this]() {
        runQuickWorkflow(tr("Inspect the recent Proxmark3 console output and summarize what happened, explain any errors or anomalies, and recommend the next command(s) to run."));
    });
    connect(mifareAuditBtn, &QPushButton::clicked, this, [this]() {
        runQuickWorkflow(tr("Check device status, loaded Mifare tab state, and active command config. If connected, run safe read-only Mifare Classic identification and default key checking, then summarize discovered sectors and keys."));
    });
    connect(lfInspectBtn, &QPushButton::clicked, this, [this]() {
        runQuickWorkflow(tr("Check device status, then run safe read-only LF search and T55xx detection to identify any low-frequency tag present and summarize its details."));
    });

    quickLayout->addWidget(identifyBtn);
    quickLayout->addWidget(analyzeLogBtn);
    quickLayout->addWidget(mifareAuditBtn);
    quickLayout->addWidget(lfInspectBtn);
    quickLayout->addStretch(1);
    mainLayout->addLayout(quickLayout);

    // 4. Chat & Tool Transcript
    transcriptView = new QTextBrowser(this);
    transcriptView->setOpenExternalLinks(false);
    transcriptView->setReadOnly(true);
    transcriptView->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Expanding);
    mainLayout->addWidget(transcriptView, 1);

    // 5. Inline Command Approval Banner (hidden until needed)
    approvalFrame = new QFrame(this);
    approvalFrame->setFrameShape(QFrame::StyledPanel);
    approvalFrame->setStyleSheet(QStringLiteral(
        "QFrame { border: 1px solid #f59e0b; border-radius: 4px; background: rgba(245, 158, 11, 0.12); }"));
    QVBoxLayout* appLayout = new QVBoxLayout(approvalFrame);
    appLayout->setContentsMargins(8, 8, 8, 8);
    appLayout->setSpacing(6);

    QHBoxLayout* appHeader = new QHBoxLayout();
    approvalRiskLabel = new QLabel(tr("APPROVAL REQUIRED"), approvalFrame);
    approvalRiskLabel->setStyleSheet(QStringLiteral("QLabel { font-weight: bold; color: #d97706; border: none; background: transparent; }"));
    approvalReasonLabel = new QLabel(approvalFrame);
    approvalReasonLabel->setWordWrap(true);
    approvalReasonLabel->setStyleSheet(QStringLiteral("QLabel { border: none; background: transparent; }"));
    appHeader->addWidget(approvalRiskLabel);
    appHeader->addWidget(approvalReasonLabel, 1);
    appLayout->addLayout(appHeader);

    QHBoxLayout* appCmdRow = new QHBoxLayout();
    QLabel* cmdCaption = new QLabel(tr("Command:"), approvalFrame);
    cmdCaption->setStyleSheet(QStringLiteral("QLabel { border: none; background: transparent; }"));
    approvalCommandEdit = new QLineEdit(approvalFrame);
    approvalCommandEdit->setToolTip(tr("You may review or edit the Proxmark3 command before approving it"));

    approveBtn = new QPushButton(tr("Approve && Run"), approvalFrame);
    denyBtn = new QPushButton(tr("Deny"), approvalFrame);
    approveAllBtn = new QPushButton(tr("Approve All (Session)"), approvalFrame);

    connect(approveBtn, &QPushButton::clicked, this, &AgentTab::onApproveClicked);
    connect(denyBtn, &QPushButton::clicked, this, &AgentTab::onDenyClicked);
    connect(approveAllBtn, &QPushButton::clicked, this, &AgentTab::onApproveAllSessionClicked);

    appCmdRow->addWidget(cmdCaption);
    appCmdRow->addWidget(approvalCommandEdit, 1);
    appCmdRow->addWidget(approveBtn);
    appCmdRow->addWidget(denyBtn);
    appCmdRow->addWidget(approveAllBtn);
    appLayout->addLayout(appCmdRow);

    approvalFrame->setVisible(false);
    mainLayout->addWidget(approvalFrame);

    // 6. Prompt Input Bar
    QHBoxLayout* inputLayout = new QHBoxLayout();
    promptInput = new QPlainTextEdit(this);
    promptInput->setPlaceholderText(tr("Ask the Proxmark3 Agent... (Enter to send, Shift+Enter for newline)"));
    promptInput->setMaximumHeight(74);
    promptInput->setMinimumHeight(44);
    promptInput->installEventFilter(this);

    QVBoxLayout* btnCol = new QVBoxLayout();
    btnCol->setSpacing(4);
    sendBtn = new QPushButton(tr("Send"), this);
    stopBtn = new QPushButton(tr("Stop"), this);
    stopBtn->setEnabled(false);

    connect(sendBtn, &QPushButton::clicked, this, &AgentTab::onSendClicked);
    connect(stopBtn, &QPushButton::clicked, this, &AgentTab::onStopClicked);

    btnCol->addWidget(sendBtn);
    btnCol->addWidget(stopBtn);

    inputLayout->addWidget(promptInput, 1);
    inputLayout->addLayout(btnCol);
    mainLayout->addLayout(inputLayout);
}

bool AgentTab::eventFilter(QObject* watched, QEvent* event)
{
    if(watched == promptInput && event->type() == QEvent::KeyPress)
    {
        QKeyEvent* keyEvent = static_cast<QKeyEvent*>(event);
        if((keyEvent->key() == Qt::Key_Return || keyEvent->key() == Qt::Key_Enter)
           && !(keyEvent->modifiers() & Qt::ShiftModifier))
        {
            onSendClicked();
            return true;
        }
    }
    return QWidget::eventFilter(watched, event);
}

void AgentTab::loadSettings()
{
    loadingSettings = true;

    LLMProvider provider = LLMProvider::OpenAICompatible;
    QString savedEndpoint;
    QString savedModel;
    QString savedKey;
    bool saveKey = false;
    int savedSafety = static_cast<int>(SafetyPolicy::AskOnMutating);
    int savedSteps = 12;

    if(appSettings != nullptr)
    {
        appSettings->beginGroup(QStringLiteral("AI_Agent"));
        provider = LLMClient::providerFromKey(appSettings->value("provider", "openai").toString());
        savedEndpoint = appSettings->value("endpoint", "").toString();
        savedModel = appSettings->value("model", "").toString();
        saveKey = appSettings->value("save_api_key", false).toBool();
        if(saveKey)
            savedKey = appSettings->value("api_key", "").toString();
        savedSafety = appSettings->value("safety_policy", static_cast<int>(SafetyPolicy::AskOnMutating)).toInt();
        savedSteps = appSettings->value("max_steps", 12).toInt();
        appSettings->endGroup();
    }

    const int provIdx = providerBox->findData(static_cast<int>(provider));
    providerBox->setCurrentIndex(provIdx >= 0 ? provIdx : 0);

    lastDefaultEndpoint = LLMClient::defaultEndpoint(provider);
    endpointEdit->setText(savedEndpoint.isEmpty() ? lastDefaultEndpoint : savedEndpoint);
    endpointEdit->setPlaceholderText(lastDefaultEndpoint);

    modelBox->clear();
    modelBox->addItems(LLMClient::suggestedModels(provider));
    modelBox->setCurrentText(savedModel.isEmpty() ? LLMClient::defaultModel(provider) : savedModel);

    saveApiKeyBox->setChecked(saveKey);
    apiKeyEdit->setText(savedKey);

    const int safetyIdx = safetyPolicyBox->findData(savedSafety);
    safetyPolicyBox->setCurrentIndex(safetyIdx >= 0 ? safetyIdx : 0);
    maxStepsBox->setValue(qBound(1, savedSteps, 30));

    // Collapse settings automatically if credentials or local endpoint are already ready
    const bool hasReadyAuth = !savedKey.isEmpty()
                              || !LLMClient::envApiKey(provider).isEmpty()
                              || endpointEdit->text().contains("localhost")
                              || endpointEdit->text().contains("127.0.0.1");
    settingsToggleBtn->setChecked(!hasReadyAuth);
    configGroup->setVisible(!hasReadyAuth);

    loadingSettings = false;
}

void AgentTab::saveSettings()
{
    if(appSettings == nullptr || loadingSettings)
        return;

    const LLMProvider provider = static_cast<LLMProvider>(providerBox->currentData().toInt());
    appSettings->beginGroup(QStringLiteral("AI_Agent"));
    appSettings->setValue("provider", LLMClient::providerToKey(provider));
    appSettings->setValue("endpoint", endpointEdit->text().trimmed());
    appSettings->setValue("model", modelBox->currentText().trimmed());
    appSettings->setValue("save_api_key", saveApiKeyBox->isChecked());
    if(saveApiKeyBox->isChecked())
        appSettings->setValue("api_key", apiKeyEdit->text().trimmed());
    else
        appSettings->remove("api_key");
    appSettings->setValue("safety_policy", safetyPolicyBox->currentData().toInt());
    appSettings->setValue("max_steps", maxStepsBox->value());
    appSettings->endGroup();
    appSettings->sync();
}

void AgentTab::syncEngineConfig()
{
    LLMConfig cfg;
    cfg.provider = static_cast<LLMProvider>(providerBox->currentData().toInt());
    cfg.endpoint = endpointEdit->text().trimmed();
    cfg.model = modelBox->currentText().trimmed();
    cfg.apiKey = apiKeyEdit->text().trimmed();
    cfg.temperature = 0.2;
    cfg.maxTokens = 2048;

    agentEngine->setLLMConfig(cfg);
    agentEngine->setSafetyPolicy(static_cast<SafetyPolicy>(safetyPolicyBox->currentData().toInt()));
    agentEngine->setMaxSteps(maxStepsBox->value());
}

void AgentTab::onProviderChanged(int)
{
    if(loadingSettings)
        return;

    loadingSettings = true;
    const LLMProvider provider = static_cast<LLMProvider>(providerBox->currentData().toInt());
    const QString newDefaultEp = LLMClient::defaultEndpoint(provider);
    if(endpointEdit->text().trimmed().isEmpty() || endpointEdit->text().trimmed() == lastDefaultEndpoint)
        endpointEdit->setText(newDefaultEp);
    endpointEdit->setPlaceholderText(newDefaultEp);
    lastDefaultEndpoint = newDefaultEp;

    modelBox->clear();
    modelBox->addItems(LLMClient::suggestedModels(provider));
    modelBox->setCurrentText(LLMClient::defaultModel(provider));
    loadingSettings = false;

    onSettingsChanged();
}

void AgentTab::onSettingsChanged()
{
    if(loadingSettings)
        return;
    syncEngineConfig();
    saveSettings();
}

void AgentTab::onToggleSettings(bool checked)
{
    configGroup->setVisible(checked);
}

void AgentTab::onShowApiKeyToggled(bool checked)
{
    apiKeyEdit->setEchoMode(checked ? QLineEdit::Normal : QLineEdit::Password);
    showApiKeyBtn->setText(checked ? tr("Hide") : tr("Show"));
}

void AgentTab::runQuickWorkflow(const QString& prompt)
{
    if(agentEngine->state() != AgentState::Idle)
        return;
    syncEngineConfig();
    saveSettings();
    agentEngine->sendUserPrompt(prompt);
}

void AgentTab::onSendClicked()
{
    const QString prompt = promptInput->toPlainText().trimmed();
    if(prompt.isEmpty())
        return;

    promptInput->clear();
    syncEngineConfig();
    saveSettings();
    agentEngine->sendUserPrompt(prompt);
}

void AgentTab::onStopClicked()
{
    agentEngine->stop();
}

void AgentTab::onClearClicked()
{
    agentEngine->clearConversation();
    approvalFrame->setVisible(false);
    transcriptView->clear();
    appendHtmlBlock(QStringLiteral(
        "<div style='margin:6px 0; padding:6px 10px; border-left:3px solid #64748b; background:rgba(100,116,139,0.10);'>"
        "Conversation cleared. Session auto-approve reset."
        "</div>"));
}

void AgentTab::onApproveClicked()
{
    const QString editedCmd = approvalCommandEdit->text().trimmed();
    approvalFrame->setVisible(false);
    agentEngine->approvePendingTool(editedCmd);
}

void AgentTab::onDenyClicked()
{
    approvalFrame->setVisible(false);
    agentEngine->denyPendingTool(tr("User clicked Deny"));
}

void AgentTab::onApproveAllSessionClicked()
{
    const QString editedCmd = approvalCommandEdit->text().trimmed();
    approvalFrame->setVisible(false);
    agentEngine->setSessionAutoApprove(true);
    appendHtmlBlock(QStringLiteral(
        "<div style='margin:4px 0; color:#d97706;'><i>Auto-approve enabled for the rest of this chat session.</i></div>"));
    agentEngine->approvePendingTool(editedCmd);
}

void AgentTab::onEngineStateChanged(AgentState state, const QString& statusText)
{
    statusLabel->setText(tr("State: %1").arg(statusText));

    const bool busy = (state != AgentState::Idle);
    sendBtn->setEnabled(!busy);
    stopBtn->setEnabled(busy);
    promptInput->setEnabled(!busy);

    if(state != AgentState::AwaitingApproval)
        approvalFrame->setVisible(false);
}

void AgentTab::onMessageAppended(const QString& role, const QString& content)
{
    if(role == QStringLiteral("user"))
    {
        appendHtmlBlock(QStringLiteral(
            "<div style='margin:8px 0; padding:8px 10px; border-left:3px solid #2563eb; background:rgba(37,99,235,0.10);'>"
            "<b>You</b><br/>%1"
            "</div>").arg(content.toHtmlEscaped().replace("\n", "<br/>")));
    }
    else if(role == QStringLiteral("assistant"))
    {
        appendHtmlBlock(QStringLiteral(
            "<div style='margin:8px 0; padding:8px 10px; border-left:3px solid #10b981; background:rgba(16,185,129,0.08);'>"
            "<b>Agent</b><br/>%1"
            "</div>").arg(renderBasicMarkdown(content)));
    }
}

void AgentTab::onToolCallRequested(const QString&,
                                   const QString& toolName,
                                   const QJsonObject& arguments,
                                   CommandRisk risk,
                                   const QString& riskReason,
                                   bool needsApproval)
{
    QString badgeColor = QStringLiteral("#16a34a");
    if(risk == CommandRisk::Mutating)
        badgeColor = QStringLiteral("#dc2626");
    else if(risk == CommandRisk::Unknown)
        badgeColor = QStringLiteral("#d97706");

    QString summary;
    if(toolName == QStringLiteral("run_pm3_command"))
    {
        const QString cmd = arguments.value("command").toString();
        summary = QStringLiteral("<code>%1</code>").arg(cmd.toHtmlEscaped());
        if(needsApproval)
        {
            approvalRiskLabel->setText(QStringLiteral("[%1] APPROVAL REQUIRED").arg(CommandClassifier::riskToString(risk)));
            approvalReasonLabel->setText(riskReason);
            approvalCommandEdit->setText(cmd);
            approvalFrame->setVisible(true);
            approvalCommandEdit->setFocus();
        }
    }
    else
    {
        const QString argsJson = QString::fromUtf8(QJsonDocument(arguments).toJson(QJsonDocument::Compact));
        summary = QStringLiteral("<code>%1(%2)</code>").arg(toolName.toHtmlEscaped(), argsJson.toHtmlEscaped());
    }

    appendHtmlBlock(QStringLiteral(
        "<div style='margin:6px 0 2px 12px; padding:6px 8px; border-left:3px solid %1; background:rgba(148,163,184,0.10);'>"
        "<span style='font-weight:bold; color:%1;'>[%2]</span> <b>Tool:</b> %3 %4<br/>"
        "<span style='font-size:small; opacity:0.85;'>%5</span>"
        "</div>")
        .arg(badgeColor,
             CommandClassifier::riskToString(risk),
             summary,
             needsApproval ? QStringLiteral("<i>(awaiting your approval)</i>") : QString(),
             riskReason.toHtmlEscaped()));
}

void AgentTab::onToolCallCompleted(const QString&,
                                   const QString& toolName,
                                   const QString& result,
                                   bool ok)
{
    const QString border = ok ? QStringLiteral("#64748b") : QStringLiteral("#dc2626");
    const QString display = result.size() > 2500
                                ? result.left(2500) + QStringLiteral("\n... [display truncated; full summary sent to agent]")
                                : result;

    appendHtmlBlock(QStringLiteral(
        "<div style='margin:2px 0 6px 12px; padding:6px 8px; border-left:3px solid %1; background:rgba(15,23,42,0.06);'>"
        "<b>Result (%2%3):</b>"
        "<pre style='margin:4px 0 0 0; white-space:pre-wrap; font-family:monospace;'>%4</pre>"
        "</div>")
        .arg(border,
             toolName.toHtmlEscaped(),
             ok ? QString() : QStringLiteral(" - failed/denied"),
             display.toHtmlEscaped()));
}

void AgentTab::onErrorOccurred(const QString& error)
{
    appendHtmlBlock(QStringLiteral(
        "<div style='margin:6px 0; padding:8px 10px; border-left:3px solid #dc2626; background:rgba(220,38,38,0.12);'>"
        "<b>Error:</b> %1"
        "</div>").arg(error.toHtmlEscaped().replace("\n", "<br/>")));
}

void AgentTab::appendHtmlBlock(const QString& html)
{
    transcriptView->append(html);
    QScrollBar* sb = transcriptView->verticalScrollBar();
    if(sb != nullptr)
        sb->setValue(sb->maximum());
}

QString AgentTab::renderBasicMarkdown(const QString& text)
{
    const QStringList lines = text.split('\n');
    QString out;
    bool inCodeBlock = false;

    for(int i = 0; i < lines.size(); ++i)
    {
        const QString& line = lines.at(i);
        if(line.trimmed().startsWith(QStringLiteral("```")))
        {
            if(!inCodeBlock)
            {
                inCodeBlock = true;
                out += QStringLiteral("<pre style='margin:6px 0; padding:6px; background:rgba(15,23,42,0.12); white-space:pre-wrap; font-family:monospace;'>");
            }
            else
            {
                inCodeBlock = false;
                out += QStringLiteral("</pre>");
            }
            continue;
        }

        if(inCodeBlock)
        {
            out += line.toHtmlEscaped() + QStringLiteral("\n");
            continue;
        }

        QString escaped = line.toHtmlEscaped();
        // Inline code `...`
        escaped.replace(QRegularExpression(QStringLiteral("`([^`]+)`")), QStringLiteral("<code>\\1</code>"));
        // Bold **...**
        escaped.replace(QRegularExpression(QStringLiteral("\\*\\*([^*]+)\\*\\*")), QStringLiteral("<b>\\1</b>"));

        if(escaped.startsWith(QStringLiteral("### ")))
            out += QStringLiteral("<div style='font-weight:bold; margin-top:6px;'>%1</div>").arg(escaped.mid(4));
        else if(escaped.startsWith(QStringLiteral("## ")))
            out += QStringLiteral("<div style='font-weight:bold; font-size:1.05em; margin-top:6px;'>%1</div>").arg(escaped.mid(3));
        else if(escaped.startsWith(QStringLiteral("# ")))
            out += QStringLiteral("<div style='font-weight:bold; font-size:1.1em; margin-top:6px;'>%1</div>").arg(escaped.mid(2));
        else
            out += escaped + QStringLiteral("<br/>");
    }

    if(inCodeBlock)
        out += QStringLiteral("</pre>");

    return out;
}
