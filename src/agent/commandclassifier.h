#ifndef COMMANDCLASSIFIER_H
#define COMMANDCLASSIFIER_H

#include <QString>
#include <QStringList>

enum class CommandRisk
{
    ReadOnly,
    Mutating,
    Unknown
};

enum class SafetyPolicy
{
    AskOnMutating = 0, // Auto-run ReadOnly; ask before Mutating or Unknown
    AlwaysAsk = 1,     // Ask before every Proxmark3 command
    AutoApproveAll = 2 // Run all valid commands without prompting
};

struct CommandAssessment
{
    CommandRisk risk = CommandRisk::Unknown;
    QString normalizedCommand;
    QString reason;
    bool isValid = true;
};

class CommandClassifier
{
public:
    static CommandAssessment classify(const QString& rawCommand);
    static bool requiresApproval(const CommandAssessment& assessment, SafetyPolicy policy);
    static QString riskToString(CommandRisk risk);
};

#endif // COMMANDCLASSIFIER_H
