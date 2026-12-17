#ifndef AGENTTAB_H
#define AGENTTAB_H

#include "agentengine.h"

#include <QWidget>
#include <QSettings>

class QComboBox;
class QLineEdit;
class QCheckBox;
class QSpinBox;
class QPushButton;
class QLabel;
class QTextBrowser;
class QPlainTextEdit;
class QFrame;
class QGroupBox;

class AgentTab : public QWidget
{
    Q_OBJECT
public:
    explicit AgentTab(QSettings* settings, QWidget* parent = nullptr);
    ~AgentTab() override;

    void setBackend(const AgentBackend& backend);
    void setPM3Connected(bool connected);
    AgentEngine* engine() const;

public slots:
    void stopAgent();

protected:
    bool eventFilter(QObject* watched, QEvent* event) override;

private slots:
    void onProviderChanged(int index);
    void onSettingsChanged();
    void onToggleSettings(bool checked);
    void onSendClicked();
    void onStopClicked();
    void onClearClicked();
    void onApproveClicked();
    void onDenyClicked();
    void onApproveAllSessionClicked();
    void onShowApiKeyToggled(bool checked);

    void onEngineStateChanged(AgentState state, const QString& statusText);
    void onMessageAppended(const QString& role, const QString& content);
    void onToolCallRequested(const QString& callId,
                             const QString& toolName,
                             const QJsonObject& arguments,
                             CommandRisk risk,
                             const QString& riskReason,
                             bool needsApproval);
    void onToolCallCompleted(const QString& callId,
                             const QString& toolName,
                             const QString& result,
                             bool ok);
    void onErrorOccurred(const QString& error);

private:
    void buildUI();
    void loadSettings();
    void saveSettings();
    void syncEngineConfig();
    void appendHtmlBlock(const QString& html);
    void runQuickWorkflow(const QString& prompt);
    static QString renderBasicMarkdown(const QString& text);

    QSettings* appSettings;
    AgentEngine* agentEngine;

    // Top bar
    QLabel* statusLabel;
    QLabel* connectionBadge;
    QPushButton* settingsToggleBtn;
    QPushButton* clearBtn;

    // Collapsible config panel
    QGroupBox* configGroup;
    QComboBox* providerBox;
    QLineEdit* endpointEdit;
    QComboBox* modelBox;
    QLineEdit* apiKeyEdit;
    QPushButton* showApiKeyBtn;
    QCheckBox* saveApiKeyBox;
    QComboBox* safetyPolicyBox;
    QSpinBox* maxStepsBox;

    // Transcript
    QTextBrowser* transcriptView;

    // Inline approval banner
    QFrame* approvalFrame;
    QLabel* approvalRiskLabel;
    QLabel* approvalReasonLabel;
    QLineEdit* approvalCommandEdit;
    QPushButton* approveBtn;
    QPushButton* denyBtn;
    QPushButton* approveAllBtn;

    // Prompt input
    QPlainTextEdit* promptInput;
    QPushButton* sendBtn;
    QPushButton* stopBtn;

    QString lastDefaultEndpoint;
    bool loadingSettings;
};

#endif // AGENTTAB_H
