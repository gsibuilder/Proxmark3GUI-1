#include "module/iso14443_4tab.h"

#include <QCheckBox>
#include <QComboBox>
#include <QFontDatabase>
#include <QGridLayout>
#include <QGroupBox>
#include <QHBoxLayout>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QRegularExpression>
#include <QVBoxLayout>
#include <utility>

Iso14443_4Tab::Iso14443_4Tab(QWidget* parent)
    : QWidget(parent)
{
    QVBoxLayout* mainLayout = new QVBoxLayout(this);
    mainLayout->setContentsMargins(6, 6, 6, 6);
    mainLayout->setSpacing(6);

    // 1. Card & ATS Info Group
    QGroupBox* infoGroup = new QGroupBox(tr("ISO 14443-4 / ISO-DEP Card Info"), this);
    QVBoxLayout* infoVBox = new QVBoxLayout(infoGroup);

    QHBoxLayout* infoBtnRow = new QHBoxLayout();
    readInfoButton = new QPushButton(tr("Read 14A Info"), infoGroup);
    readerButton = new QPushButton(tr("Reader (Fast)"), infoGroup);
    sniffButton = new QPushButton(tr("Sniff 14A"), infoGroup);
    traceListButton = new QPushButton(tr("Decode 14A Trace"), infoGroup);
    infoBtnRow->addWidget(readInfoButton);
    infoBtnRow->addWidget(readerButton);
    infoBtnRow->addWidget(sniffButton);
    infoBtnRow->addWidget(traceListButton);
    infoBtnRow->addStretch();
    infoVBox->addLayout(infoBtnRow);

    QGridLayout* infoGrid = new QGridLayout();
    uidEdit = new QLineEdit(infoGroup);
    atqaEdit = new QLineEdit(infoGroup);
    sakEdit = new QLineEdit(infoGroup);
    iso4Edit = new QLineEdit(infoGroup);
    atsEdit = new QLineEdit(infoGroup);
    histBytesEdit = new QLineEdit(infoGroup);

    for(QLineEdit* edit : {uidEdit, atqaEdit, sakEdit, iso4Edit, atsEdit, histBytesEdit})
    {
        edit->setReadOnly(true);
    }

    infoGrid->addWidget(new QLabel(tr("UID:"), infoGroup), 0, 0);
    infoGrid->addWidget(uidEdit, 0, 1);
    infoGrid->addWidget(new QLabel(tr("ATQA:"), infoGroup), 0, 2);
    infoGrid->addWidget(atqaEdit, 0, 3);
    infoGrid->addWidget(new QLabel(tr("SAK:"), infoGroup), 0, 4);
    infoGrid->addWidget(sakEdit, 0, 5);

    infoGrid->addWidget(new QLabel(tr("ISO 14443-4:"), infoGroup), 1, 0);
    infoGrid->addWidget(iso4Edit, 1, 1);
    infoGrid->addWidget(new QLabel(tr("ATS:"), infoGroup), 1, 2);
    infoGrid->addWidget(atsEdit, 1, 3, 1, 3);

    infoGrid->addWidget(new QLabel(tr("Historical Bytes:"), infoGroup), 2, 0);
    infoGrid->addWidget(histBytesEdit, 2, 1, 1, 5);

    infoVBox->addLayout(infoGrid);
    mainLayout->addWidget(infoGroup);

    // 2. APDU Exchange Group
    QGroupBox* apduGroup = new QGroupBox(tr("ISO 7816-4 APDU Exchange (hf 14a apdu)"), this);
    QVBoxLayout* apduVBox = new QVBoxLayout(apduGroup);

    QHBoxLayout* presetRow = new QHBoxLayout();
    presetRow->addWidget(new QLabel(tr("Preset:"), apduGroup));
    presetBox = new QComboBox(apduGroup);
    presetBox->addItem(tr("(Custom APDU)"), QString());
    presetBox->addItem(tr("Select PSE (1PAY.SYS.DDF01)"), "00A404000E315041592E5359532E444446303100");
    presetBox->addItem(tr("Select PPSE (2PAY.SYS.DDF01)"), "00A404000E325041592E5359532E444446303100");
    presetBox->addItem(tr("Select NDEF Tag Application"), "00A4040007D276000085010100");
    presetBox->addItem(tr("DESFire GetVersion (0x60)"), "9060000000");
    presetBox->addItem(tr("DESFire GetApplicationIDs (0x6A)"), "906A000000");
    presetRow->addWidget(presetBox, 1);
    apduVBox->addLayout(presetRow);

    QHBoxLayout* apduInputRow = new QHBoxLayout();
    apduInputRow->addWidget(new QLabel(tr("APDU Hex:"), apduGroup));
    apduInput = new QLineEdit(apduGroup);
    apduInput->setPlaceholderText(tr("e.g. 00 A4 04 00 0E 32 50 41 59 2E 53 59 53 2E 44 44 46 30 31 00"));
    sendApduButton = new QPushButton(tr("Send APDU"), apduGroup);
    apduInputRow->addWidget(apduInput, 1);
    apduInputRow->addWidget(sendApduButton);
    apduVBox->addLayout(apduInputRow);

    QHBoxLayout* flagsRow = new QHBoxLayout();
    selectCheck = new QCheckBox(tr("Select card (-s)"), apduGroup);
    selectCheck->setChecked(true);
    keepFieldCheck = new QCheckBox(tr("Keep field active (-k)"), apduGroup);
    decodeTlvCheck = new QCheckBox(tr("Decode TLV (-t)"), apduGroup);
    flagsRow->addWidget(selectCheck);
    flagsRow->addWidget(keepFieldCheck);
    flagsRow->addWidget(decodeTlvCheck);
    flagsRow->addStretch();
    apduVBox->addLayout(flagsRow);

    QHBoxLayout* apduRespRow = new QHBoxLayout();
    apduStatusLabel = new QLabel(tr("SW: -"), apduGroup);
    apduResponseEdit = new QLineEdit(apduGroup);
    apduResponseEdit->setReadOnly(true);
    apduResponseEdit->setPlaceholderText(tr("Response data (hex)"));
    apduRespRow->addWidget(apduStatusLabel);
    apduRespRow->addWidget(apduResponseEdit, 1);
    apduVBox->addLayout(apduRespRow);

    mainLayout->addWidget(apduGroup);

    // 3. MIFARE DESFire Inspector Group
    QGroupBox* desfireGroup = new QGroupBox(tr("MIFARE DESFire Inspector"), this);
    QVBoxLayout* desfireVBox = new QVBoxLayout(desfireGroup);

    QHBoxLayout* desfireBtnRow = new QHBoxLayout();
    desfireInfoButton = new QPushButton(tr("DESFire Info"), desfireGroup);
    desfireAppsButton = new QPushButton(tr("List Applications"), desfireGroup);
    desfireFreeMemButton = new QPushButton(tr("Free Memory"), desfireGroup);
    desfireBtnRow->addWidget(desfireInfoButton);
    desfireBtnRow->addWidget(desfireAppsButton);
    desfireBtnRow->addWidget(desfireFreeMemButton);
    desfireBtnRow->addStretch();
    desfireVBox->addLayout(desfireBtnRow);

    QHBoxLayout* desfireAppsRow = new QHBoxLayout();
    desfireAppsRow->addWidget(new QLabel(tr("Application IDs:"), desfireGroup));
    desfireAppsEdit = new QLineEdit(desfireGroup);
    desfireAppsEdit->setReadOnly(true);
    desfireAppsEdit->setPlaceholderText(tr("Parsed 3-byte AIDs from hf mfdes lsapp"));
    desfireAppsRow->addWidget(desfireAppsEdit, 1);
    desfireVBox->addLayout(desfireAppsRow);

    mainLayout->addWidget(desfireGroup);

    // 4. Output Log
    QGroupBox* logGroup = new QGroupBox(tr("ISO 14443-4 Output Log"), this);
    QVBoxLayout* logVBox = new QVBoxLayout(logGroup);
    outputLog = new QPlainTextEdit(logGroup);
    outputLog->setReadOnly(true);
    outputLog->setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
    logVBox->addWidget(outputLog, 1);

    QHBoxLayout* logBtnRow = new QHBoxLayout();
    logBtnRow->addStretch();
    clearLogButton = new QPushButton(tr("Clear Log"), logGroup);
    logBtnRow->addWidget(clearLogButton);
    logVBox->addLayout(logBtnRow);

    mainLayout->addWidget(logGroup, 1);

    connect(readInfoButton, &QPushButton::clicked, this, &Iso14443_4Tab::onReadInfoClicked);
    connect(readerButton, &QPushButton::clicked, this, &Iso14443_4Tab::onReaderClicked);
    connect(sniffButton, &QPushButton::clicked, this, &Iso14443_4Tab::onSniffClicked);
    connect(traceListButton, &QPushButton::clicked, this, &Iso14443_4Tab::onTraceListClicked);
    connect(sendApduButton, &QPushButton::clicked, this, &Iso14443_4Tab::onSendApduClicked);
    connect(apduInput, &QLineEdit::returnPressed, this, &Iso14443_4Tab::onSendApduClicked);
    connect(presetBox, QOverload<int>::of(&QComboBox::currentIndexChanged), this, &Iso14443_4Tab::onPresetChanged);
    connect(desfireInfoButton, &QPushButton::clicked, this, &Iso14443_4Tab::onDesfireInfoClicked);
    connect(desfireAppsButton, &QPushButton::clicked, this, &Iso14443_4Tab::onDesfireListAppsClicked);
    connect(desfireFreeMemButton, &QPushButton::clicked, this, &Iso14443_4Tab::onDesfireFreeMemClicked);
    connect(clearLogButton, &QPushButton::clicked, this, &Iso14443_4Tab::onClearLogClicked);

    setControlsEnabled(false);
}

void Iso14443_4Tab::setControlsEnabled(bool enabled)
{
    readInfoButton->setEnabled(enabled);
    readerButton->setEnabled(enabled);
    sniffButton->setEnabled(enabled);
    traceListButton->setEnabled(enabled);
    sendApduButton->setEnabled(enabled);
    desfireInfoButton->setEnabled(enabled);
    desfireAppsButton->setEnabled(enabled);
    desfireFreeMemButton->setEnabled(enabled);
}

QString Iso14443_4Tab::stripAnsiCodes(const QString& text)
{
    QString cleaned = text;
    static const QRegularExpression ansiRe("\\x1B\\[[0-9;]*[A-Za-z]");
    cleaned.remove(ansiRe);
    return cleaned;
}

Iso14aInfo Iso14443_4Tab::parse14aInfo(const QString& output)
{
    Iso14aInfo info;
    info.rawOutput = stripAnsiCodes(output);

    const QRegularExpression uidRe("UID\\s*:\\s*([0-9A-Fa-f ]+)", QRegularExpression::CaseInsensitiveOption);
    const QRegularExpression atqaRe("ATQA\\s*:\\s*([0-9A-Fa-f ]+)", QRegularExpression::CaseInsensitiveOption);
    const QRegularExpression sakRe("SAK\\s*:\\s*([0-9A-Fa-f]{2})", QRegularExpression::CaseInsensitiveOption);
    const QRegularExpression atsRe("ATS\\s*:\\s*([0-9A-Fa-f ]+?)(?:\\s*\\[|\\r|\\n|$)", QRegularExpression::CaseInsensitiveOption);
    const QRegularExpression histRe("Historical\\s+bytes\\s*:\\s*([0-9A-Fa-f ]+)", QRegularExpression::CaseInsensitiveOption);

    QRegularExpressionMatch m;
    if((m = uidRe.match(info.rawOutput)).hasMatch())
        info.uid = m.captured(1).simplified().toUpper();
    if((m = atqaRe.match(info.rawOutput)).hasMatch())
        info.atqa = m.captured(1).simplified().toUpper();
    if((m = sakRe.match(info.rawOutput)).hasMatch())
        info.sak = m.captured(1).trimmed().toUpper();
    if((m = atsRe.match(info.rawOutput)).hasMatch())
        info.ats = m.captured(1).simplified().toUpper();
    if((m = histRe.match(info.rawOutput)).hasMatch())
        info.historicalBytes = m.captured(1).simplified().toUpper();

    bool sakOk = false;
    const uint sakVal = info.sak.toUInt(&sakOk, 16);
    const bool sakIso4 = sakOk && ((sakVal & 0x20u) != 0u);
    info.supportsIso14443_4 = sakIso4 || !info.ats.isEmpty() ||
                              info.rawOutput.contains("ISO/IEC 14443-4", Qt::CaseInsensitive) ||
                              info.rawOutput.contains("ISO 14443-4", Qt::CaseInsensitive);
    return info;
}

QString Iso14443_4Tab::buildApduCommand(const QString& apduHex,
                                        bool selectCard,
                                        bool keepField,
                                        bool decodeTlv,
                                        QString* errorOut)
{
    QString normalized = apduHex;
    normalized.remove(QRegularExpression("\\s+"));
    normalized = normalized.toUpper();

    if(normalized.isEmpty())
    {
        if(errorOut != nullptr)
            *errorOut = QObject::tr("APDU hex input cannot be empty.");
        return QString();
    }

    static const QRegularExpression hexRe("^[0-9A-F]+$");
    if(!hexRe.match(normalized).hasMatch() || (normalized.length() % 2) != 0)
    {
        if(errorOut != nullptr)
            *errorOut = QObject::tr("APDU must contain an even number of hexadecimal characters.");
        return QString();
    }

    if(normalized.length() < 8)
    {
        if(errorOut != nullptr)
            *errorOut = QObject::tr("APDU must be at least 4 bytes (CLA INS P1 P2).");
        return QString();
    }

    QStringList parts;
    parts << "hf" << "14a" << "apdu";
    if(selectCard)
        parts << "-s";
    if(keepField)
        parts << "-k";
    if(decodeTlv)
        parts << "-t";
    parts << "-d" << normalized;
    return parts.join(' ');
}

QString Iso14443_4Tab::describeStatusWord(const QString& swHex)
{
    const QString sw = swHex.trimmed().toUpper();
    if(sw.length() != 4)
        return QObject::tr("Unknown");

    if(sw == "9000")
        return QObject::tr("Success");
    if(sw.startsWith("61"))
        return QObject::tr("More data available (%1 bytes)").arg(sw.mid(2, 2));
    if(sw.startsWith("6C"))
        return QObject::tr("Wrong Le length (exact length %1)").arg(sw.mid(2, 2));
    if(sw.startsWith("63C"))
        return QObject::tr("Verification failed (%1 retries remaining)").arg(sw.mid(3, 1));
    if(sw == "6700")
        return QObject::tr("Wrong length");
    if(sw == "6982")
        return QObject::tr("Security status not satisfied");
    if(sw == "6983")
        return QObject::tr("Authentication method blocked");
    if(sw == "6985")
        return QObject::tr("Conditions of use not satisfied");
    if(sw == "6A80")
        return QObject::tr("Incorrect parameters in data field");
    if(sw == "6A81")
        return QObject::tr("Function not supported");
    if(sw == "6A82")
        return QObject::tr("File or application not found");
    if(sw == "6A86")
        return QObject::tr("Incorrect P1 or P2");
    if(sw == "6D00")
        return QObject::tr("Instruction (INS) not supported");
    if(sw == "6E00")
        return QObject::tr("Class (CLA) not supported");
    if(sw == "6F00")
        return QObject::tr("Internal error (no precise diagnosis)");
    if(sw.startsWith("91"))
        return QObject::tr("DESFire status (0x%1)").arg(sw.mid(2, 2));

    return QObject::tr("Status 0x%1").arg(sw);
}

ApduResponse Iso14443_4Tab::parseApduResponse(const QString& output)
{
    ApduResponse resp;
    resp.rawOutput = stripAnsiCodes(output);

    // Match lines like:
    // <<< 6F 1E 84 0E ... 90 00
    // or: [+] <<< 6F1E...9000
    const QRegularExpression respRe("<<<\\s*([0-9A-Fa-f ]+)");
    QRegularExpressionMatch m = respRe.match(resp.rawOutput);
    if(m.hasMatch())
    {
        QString hex = m.captured(1);
        hex.remove(QRegularExpression("\\s+"));
        hex = hex.toUpper();
        if(hex.length() >= 4 && (hex.length() % 2) == 0)
        {
            resp.swHex = hex.right(4);
            resp.sw1 = resp.swHex.left(2);
            resp.sw2 = resp.swHex.right(2);
            resp.dataHex = hex.left(hex.length() - 4);
            resp.swMeaning = describeStatusWord(resp.swHex);
            resp.parsed = true;
            return resp;
        }
    }

    // Fallback: match explicit "APDU response status: 90 00" or "SW: 9000"
    const QRegularExpression swRe("(?:status|SW)\\s*:\\s*([0-9A-Fa-f]{2})\\s*([0-9A-Fa-f]{2})",
                                  QRegularExpression::CaseInsensitiveOption);
    m = swRe.match(resp.rawOutput);
    if(m.hasMatch())
    {
        resp.sw1 = m.captured(1).toUpper();
        resp.sw2 = m.captured(2).toUpper();
        resp.swHex = resp.sw1 + resp.sw2;
        resp.swMeaning = describeStatusWord(resp.swHex);
        resp.parsed = true;
    }

    return resp;
}

QStringList Iso14443_4Tab::parseDesfireApps(const QString& output)
{
    const QString cleaned = stripAnsiCodes(output);
    QStringList apps;

    // Match lines containing AID like: [+] 0x001122 or AID: 001122 or [+]  001122
    const QRegularExpression aidRe("(?:AID\\s*[:=]\\s*|0x)([0-9A-Fa-f]{6})\\b",
                                   QRegularExpression::CaseInsensitiveOption);
    QRegularExpressionMatchIterator it = aidRe.globalMatch(cleaned);
    while(it.hasNext())
    {
        const QString aid = it.next().captured(1).toUpper();
        if(!apps.contains(aid))
            apps.append(aid);
    }
    return apps;
}

void Iso14443_4Tab::setCommandRunners(RunWithOutputFn withOutputFn, RunAsyncFn asyncFn)
{
    runWithOutputFn = std::move(withOutputFn);
    runAsyncFn = std::move(asyncFn);
}

QString Iso14443_4Tab::runCommandWithOutput(const QString& cmd, int timeoutMs)
{
    if(!runWithOutputFn)
        return QString();

    emit setParentGUIState(false);
    const QString result = runWithOutputFn(cmd, timeoutMs);
    emit setParentGUIState(true);
    return result;
}

void Iso14443_4Tab::runFireAndForgetCommand(const QString& cmd)
{
    if(!runAsyncFn)
        return;

    runAsyncFn(cmd);
}

void Iso14443_4Tab::appendLog(const QString& heading, const QString& body)
{
    outputLog->appendPlainText(QString("=== %1 ===").arg(heading));
    const QString cleaned = stripAnsiCodes(body).trimmed();
    if(!cleaned.isEmpty())
        outputLog->appendPlainText(cleaned);
    outputLog->appendPlainText(QString());
}

void Iso14443_4Tab::updateInfoFields(const Iso14aInfo& info)
{
    uidEdit->setText(info.uid);
    atqaEdit->setText(info.atqa);
    sakEdit->setText(info.sak);
    iso4Edit->setText(info.supportsIso14443_4 ? tr("Yes (ISO-DEP)") : tr("No / Unknown"));
    atsEdit->setText(info.ats);
    histBytesEdit->setText(info.historicalBytes);
}

void Iso14443_4Tab::onReadInfoClicked()
{
    const QString cmd = "hf 14a info";
    const QString out = runCommandWithOutput(cmd, 4000);
    updateInfoFields(parse14aInfo(out));
    appendLog(cmd, out);
}

void Iso14443_4Tab::onReaderClicked()
{
    const QString cmd = "hf 14a reader";
    const QString out = runCommandWithOutput(cmd, 3000);
    updateInfoFields(parse14aInfo(out));
    appendLog(cmd, out);
}

void Iso14443_4Tab::onSniffClicked()
{
    const QString cmd = "hf 14a sniff";
    runFireAndForgetCommand(cmd);
    appendLog(cmd, tr("Started 14A sniff. Press the button on your Proxmark3 to stop sniffing, then click 'Decode 14A Trace'."));
}

void Iso14443_4Tab::onTraceListClicked()
{
    const QString cmd = "trace list -t 14a";
    const QString out = runCommandWithOutput(cmd, 4000);
    appendLog(cmd, out);
}

void Iso14443_4Tab::onPresetChanged(int index)
{
    const QString hex = presetBox->itemData(index).toString();
    if(!hex.isEmpty())
        apduInput->setText(hex);
}

void Iso14443_4Tab::onSendApduClicked()
{
    QString err;
    const QString cmd = buildApduCommand(apduInput->text(),
                                         selectCheck->isChecked(),
                                         keepFieldCheck->isChecked(),
                                         decodeTlvCheck->isChecked(),
                                         &err);
    if(cmd.isEmpty())
    {
        QMessageBox::warning(this, tr("Invalid APDU"), err);
        return;
    }

    const QString out = runCommandWithOutput(cmd, 4000);
    const ApduResponse resp = parseApduResponse(out);
    if(resp.parsed)
    {
        apduStatusLabel->setText(QString("SW: %1 (%2)").arg(resp.swHex, resp.swMeaning));
        apduResponseEdit->setText(resp.dataHex);
    }
    else
    {
        apduStatusLabel->setText(tr("SW: (unparsed)"));
        apduResponseEdit->clear();
    }
    appendLog(cmd, out);
}

void Iso14443_4Tab::onDesfireInfoClicked()
{
    const QString cmd = "hf mfdes info";
    const QString out = runCommandWithOutput(cmd, 4000);
    appendLog(cmd, out);
}

void Iso14443_4Tab::onDesfireListAppsClicked()
{
    const QString cmd = "hf mfdes lsapp";
    const QString out = runCommandWithOutput(cmd, 4000);
    const QStringList apps = parseDesfireApps(out);
    desfireAppsEdit->setText(apps.isEmpty() ? tr("(none detected)") : apps.join(", "));
    appendLog(cmd, out);
}

void Iso14443_4Tab::onDesfireFreeMemClicked()
{
    const QString cmd = "hf mfdes freemem";
    const QString out = runCommandWithOutput(cmd, 4000);
    appendLog(cmd, out);
}

void Iso14443_4Tab::onClearLogClicked()
{
    outputLog->clear();
}
