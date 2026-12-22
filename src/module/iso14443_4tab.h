#ifndef ISO14443_4TAB_H
#define ISO14443_4TAB_H

#include <QString>
#include <QStringList>
#include <QWidget>
#include <functional>

class QCheckBox;
class QComboBox;
class QLineEdit;
class QLabel;
class QPlainTextEdit;
class QPushButton;

struct Iso14aInfo
{
    QString uid;
    QString atqa;
    QString sak;
    QString ats;
    QString historicalBytes;
    bool supportsIso14443_4 = false;
    QString rawOutput;
};

struct ApduResponse
{
    QString dataHex;
    QString sw1;
    QString sw2;
    QString swHex;
    QString swMeaning;
    bool parsed = false;
    QString rawOutput;
};

class Iso14443_4Tab : public QWidget
{
    Q_OBJECT

public:
    using RunWithOutputFn = std::function<QString(const QString&, int)>;
    using RunAsyncFn = std::function<void(const QString&)>;

    explicit Iso14443_4Tab(QWidget* parent = nullptr);

    void setCommandRunners(RunWithOutputFn withOutputFn, RunAsyncFn asyncFn);
    void setControlsEnabled(bool enabled);

    static QString stripAnsiCodes(const QString& text);
    static Iso14aInfo parse14aInfo(const QString& output);
    static QString buildApduCommand(const QString& apduHex,
                                    bool selectCard,
                                    bool keepField,
                                    bool decodeTlv,
                                    QString* errorOut = nullptr);
    static ApduResponse parseApduResponse(const QString& output);
    static QString describeStatusWord(const QString& swHex);
    static QStringList parseDesfireApps(const QString& output);

signals:
    void setParentGUIState(bool st);

private slots:
    void onReadInfoClicked();
    void onReaderClicked();
    void onSniffClicked();
    void onTraceListClicked();
    void onSendApduClicked();
    void onPresetChanged(int index);
    void onDesfireInfoClicked();
    void onDesfireListAppsClicked();
    void onDesfireFreeMemClicked();
    void onClearLogClicked();

private:
    QString runCommandWithOutput(const QString& cmd, int timeoutMs = 4000);
    void runFireAndForgetCommand(const QString& cmd);
    void appendLog(const QString& heading, const QString& body);
    void updateInfoFields(const Iso14aInfo& info);

    RunWithOutputFn runWithOutputFn;
    RunAsyncFn runAsyncFn;

    // Card & ATS Info widgets
    QPushButton* readInfoButton;
    QPushButton* readerButton;
    QPushButton* sniffButton;
    QPushButton* traceListButton;
    QLineEdit* uidEdit;
    QLineEdit* atqaEdit;
    QLineEdit* sakEdit;
    QLineEdit* iso4Edit;
    QLineEdit* atsEdit;
    QLineEdit* histBytesEdit;

    // APDU Exchange widgets
    QComboBox* presetBox;
    QLineEdit* apduInput;
    QCheckBox* selectCheck;
    QCheckBox* keepFieldCheck;
    QCheckBox* decodeTlvCheck;
    QPushButton* sendApduButton;
    QLabel* apduStatusLabel;
    QLineEdit* apduResponseEdit;

    // DESFire Inspector widgets
    QPushButton* desfireInfoButton;
    QPushButton* desfireAppsButton;
    QPushButton* desfireFreeMemButton;
    QLineEdit* desfireAppsEdit;

    // Log widgets
    QPlainTextEdit* outputLog;
    QPushButton* clearLogButton;
};

#endif // ISO14443_4TAB_H
