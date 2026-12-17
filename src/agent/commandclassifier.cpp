#include "commandclassifier.h"

#include <QRegularExpression>

namespace
{
QStringList tokenize(const QString& cmd)
{
    QStringList tokens;
    QString current;
    bool inSingleQuote = false;
    bool inDoubleQuote = false;

    for(int i = 0; i < cmd.size(); ++i)
    {
        const QChar c = cmd.at(i);
        if(c == '\'' && !inDoubleQuote)
        {
            inSingleQuote = !inSingleQuote;
            continue;
        }
        if(c == '"' && !inSingleQuote)
        {
            inDoubleQuote = !inDoubleQuote;
            continue;
        }
        if(c.isSpace() && !inSingleQuote && !inDoubleQuote)
        {
            if(!current.isEmpty())
            {
                tokens.append(current.toLower());
                current.clear();
            }
        }
        else
        {
            current.append(c);
        }
    }
    if(!current.isEmpty())
        tokens.append(current.toLower());
    return tokens;
}

bool containsAnyToken(const QStringList& tokens, const QStringList& needles)
{
    for(const QString& token : tokens)
    {
        if(needles.contains(token))
            return true;
    }
    return false;
}

bool hasMutatingFlag(const QStringList& tokens)
{
    // Flags that trigger writes, flashing, configuration mutations, or cloning
    static const QStringList mutatingFlags = {
        "--write", "-w", "--force", "--clone", "--wipe", "--lock",
        "--set", "--divisor", "--bps", "--dec", "--avg", "--trig", "--skip",
        "--uid", "--atqa", "--sak", "--clear", "--reset"
    };
    return containsAnyToken(tokens, mutatingFlags);
}
}

CommandAssessment CommandClassifier::classify(const QString& rawCommand)
{
    CommandAssessment result;
    const QString trimmed = rawCommand.trimmed();
    result.normalizedCommand = trimmed;

    if(trimmed.isEmpty())
    {
        result.isValid = false;
        result.risk = CommandRisk::Unknown;
        result.reason = QStringLiteral("Empty command");
        return result;
    }

    // Reject multi-line or control characters to prevent command chaining injection
    if(trimmed.contains('\n') || trimmed.contains('\r') || trimmed.contains('\0'))
    {
        result.isValid = false;
        result.risk = CommandRisk::Mutating;
        result.reason = QStringLiteral("Multi-line commands are not allowed; run one command per tool call");
        return result;
    }

    // Reject semicolon-chained commands as mutating/requiring review
    if(trimmed.contains(';'))
    {
        result.risk = CommandRisk::Mutating;
        result.reason = QStringLiteral("Chained commands (';') require manual review");
        return result;
    }

    const QStringList tokens = tokenize(trimmed);
    if(tokens.isEmpty())
    {
        result.isValid = false;
        result.risk = CommandRisk::Unknown;
        result.reason = QStringLiteral("Empty command");
        return result;
    }

    const QString t0 = tokens.at(0);
    const QString t1 = tokens.size() > 1 ? tokens.at(1) : QString();
    const QString t2 = tokens.size() > 2 ? tokens.at(2) : QString();

    // Help / comments / read-only meta commands
    if(t0 == "help" || t0 == "rem" || t0 == "clear" || t0 == "hints" || tokens.contains("-h") || tokens.contains("--help"))
    {
        if(t0 == "clear" && tokens.size() == 1)
        {
            result.risk = CommandRisk::ReadOnly;
            result.reason = QStringLiteral("Clears local console display only");
            return result;
        }
        if(t0 == "help" || t0 == "rem" || tokens.contains("-h") || tokens.contains("--help"))
        {
            result.risk = CommandRisk::ReadOnly;
            result.reason = QStringLiteral("Help or comment command (read-only)");
            return result;
        }
    }

    // Explicit high-risk / mutating command families and verbs
    static const QStringList mutatingTopLevel = {
        "script", "flash", "mem", "wiegand", "smart", "usart"
    };
    if(mutatingTopLevel.contains(t0))
    {
        // Exceptions: purely read-only subcommands like "script list" or "mem info"
        if((t0 == "script" && t1 == "list") || (t0 == "mem" && (t1 == "info" || (t1 == "spiffs" && t2 == "tree"))))
        {
            result.risk = CommandRisk::ReadOnly;
            result.reason = QStringLiteral("Lists scripts or device memory metadata (read-only)");
            return result;
        }
        result.risk = CommandRisk::Mutating;
        result.reason = QStringLiteral("Executes scripts, memory, or low-level hardware operations");
        return result;
    }

    // Verbs anywhere in subcommand path that mutate card, emulator, hardware, or files
    static const QStringList mutatingSubcommands = {
        "wrbl", "write", "wr", "clone", "restore", "wipe", "cwipe", "eclr",
        "csetblk", "csetuid", "esetblk", "elabel", "eload", "esave", "sim",
        "lock", "unlock", "format", "init", "setuid", "setconfig", "setlfdivisor",
        "set", "reset", "tearoff", "bruteforce", "brute", "raw", "apdu",
        "darkside", "nested", "staticnested", "hardnested", "autopwn", "fchk",
        "chk_magic", "gen1a", "gen2", "gen3", "gen4", "gdm", "magic",
        "save", "load", "delete", "remove", "rm", "flash", "boot", "connect", "disconnect",
        "quit", "exit", "shutdown", "poweroff", "standby", "standalone"
    };
    for(int i = 0; i < qMin(tokens.size(), 4); ++i)
    {
        if(mutatingSubcommands.contains(tokens.at(i)))
        {
            // Allow read-only prefs show or trace list even if other words appear later
            if(t0 == "prefs" && t1 == "show")
                break;
            if(t0 == "trace" && t1 == "list")
                break;
            if(t0 == "lf" && t1 == "t55xx" && (t2 == "detect" || t2 == "info" || t2 == "dump" || t2 == "chk"))
                break;
            if(t0 == "hf" && t1 == "mf" && (t2 == "info" || t2 == "chk" || t2 == "rdbl" || t2 == "rdsc" || t2 == "dump" || t2 == "cgetblk" || t2 == "cgetsc" || t2 == "egetblk"))
                break;

            result.risk = CommandRisk::Mutating;
            result.reason = QStringLiteral("Potentially mutates tag/hardware/emulator state or runs active attack ('%1')").arg(tokens.at(i));
            return result;
        }
    }

    // Hardware commands
    if(t0 == "hw")
    {
        if(t1 == "version" || t1 == "status" || t1 == "ping" || t1 == "tune")
        {
            result.risk = CommandRisk::ReadOnly;
            result.reason = QStringLiteral("Read-only hardware diagnostic command");
            return result;
        }
        result.risk = CommandRisk::Mutating;
        result.reason = QStringLiteral("Modifies hardware state or configuration");
        return result;
    }

    // Prefs & trace & data inspection
    if(t0 == "prefs")
    {
        if(t1 == "show" || t1 == "get")
        {
            result.risk = CommandRisk::ReadOnly;
            result.reason = QStringLiteral("Reads client preferences");
            return result;
        }
        result.risk = CommandRisk::Mutating;
        result.reason = QStringLiteral("Modifies client preferences");
        return result;
    }

    if(t0 == "trace")
    {
        if(t1 == "list" || t1 == "extract")
        {
            result.risk = CommandRisk::ReadOnly;
            result.reason = QStringLiteral("Inspects trace buffer (read-only)");
            return result;
        }
        result.risk = CommandRisk::Mutating;
        result.reason = QStringLiteral("Modifies trace files or buffer");
        return result;
    }

    if(t0 == "data")
    {
        static const QStringList dataReadOnly = {
            "plot", "hide", "print", "samples", "detectclock", "askedgedetect",
            "fskrawdemod", "askrawdemod", "pskrawdemod", "nrzrawdemod", "biphaserawdecode",
            "manrawdecode", "hexsamples", "mtrim", "autocorr", "dirthreshold"
        };
        if(dataReadOnly.contains(t1))
        {
            result.risk = CommandRisk::ReadOnly;
            result.reason = QStringLiteral("Analyzes/displays local signal buffer (read-only)");
            return result;
        }
    }

    // Top-level auto / search
    if(t0 == "auto")
    {
        result.risk = CommandRisk::ReadOnly;
        result.reason = QStringLiteral("Auto-detects HF/LF tags (read-only)");
        return result;
    }

    // HF read-only commands
    if(t0 == "hf")
    {
        if(t1 == "search" || t1 == "tune" || t1 == "sniff")
        {
            result.risk = CommandRisk::ReadOnly;
            result.reason = QStringLiteral("Read-only HF discovery/inspection");
            return result;
        }
        if(t1 == "14a" || t1 == "14b" || t1 == "15" || t1 == "felica" || t1 == "iclass" || t1 == "legic" || t1 == "topaz" || t1 == "emv" || t1 == "fido")
        {
            static const QStringList isoReadOnly = {
                "info", "reader", "list", "sniff", "snoop", "dump", "rdbl", "read", "scan", "search"
            };
            if(isoReadOnly.contains(t2) && !hasMutatingFlag(tokens))
            {
                result.risk = CommandRisk::ReadOnly;
                result.reason = QStringLiteral("Read-only HF tag inspection ('hf %1 %2')").arg(t1, t2);
                return result;
            }
        }
        if(t1 == "mf" || t1 == "mfu" || t1 == "mfdes" || t1 == "mfp")
        {
            static const QStringList mfReadOnly = {
                "info", "chk", "rdbl", "rdsc", "dump", "cgetblk", "cgetsc", "egetblk",
                "egetsc", "mad", "ndefread", "value", "list", "sniff", "view", "get"
            };
            if(mfReadOnly.contains(t2) && !hasMutatingFlag(tokens))
            {
                // Special check: "hf mf value" can debit/credit/transfer if --dec/--inc/--transfer used
                if(t2 == "value" && !tokens.contains("--get"))
                {
                    result.risk = CommandRisk::Mutating;
                    result.reason = QStringLiteral("Mifare value block modification requires confirmation");
                    return result;
                }
                result.risk = CommandRisk::ReadOnly;
                result.reason = QStringLiteral("Read-only Mifare inspection/read ('hf %1 %2')").arg(t1, t2);
                return result;
            }
        }
    }

    // LF read-only commands
    if(t0 == "lf")
    {
        if(t1 == "search" || t1 == "read" || t1 == "sniff" || t1 == "tune")
        {
            result.risk = CommandRisk::ReadOnly;
            result.reason = QStringLiteral("Read-only LF discovery/capture ('lf %1')").arg(t1);
            return result;
        }
        if(t1 == "config")
        {
            if(tokens.size() == 2 && !hasMutatingFlag(tokens))
            {
                result.risk = CommandRisk::ReadOnly;
                result.reason = QStringLiteral("Reads current LF sampling configuration");
                return result;
            }
            result.risk = CommandRisk::Mutating;
            result.reason = QStringLiteral("Changes LF sampling hardware configuration");
            return result;
        }
        if(t1 == "t55xx")
        {
            static const QStringList t55ReadOnly = {"detect", "info", "dump", "read", "chk", "trace"};
            if(t55ReadOnly.contains(t2) && !hasMutatingFlag(tokens))
            {
                result.risk = CommandRisk::ReadOnly;
                result.reason = QStringLiteral("Read-only T55xx inspection ('lf t55xx %1')").arg(t2);
                return result;
            }
            result.risk = CommandRisk::Mutating;
            result.reason = QStringLiteral("T55xx write/wipe/config operation requires confirmation");
            return result;
        }
        if(t1 == "em")
        {
            const QString t3 = tokens.size() > 3 ? tokens.at(3) : QString();
            if((t2 == "410x" || t2 == "4x05" || t2 == "4x50" || t2 == "4x70") &&
               (t3 == "reader" || t3 == "read" || t3 == "info" || t3 == "dump" || t3 == "demod" || t3 == "watch"))
            {
                result.risk = CommandRisk::ReadOnly;
                result.reason = QStringLiteral("Read-only LF EM tag read");
                return result;
            }
        }
        static const QStringList lfTagFamilies = {
            "hid", "indala", "io", "awid", "fdx", "gproxii", "hitag", "jablotron",
            "keri", "motorola", "nedap", "nexwatch", "noralsy", "pac", "paradox",
            "pcf7931", "presco", "pyramid", "securakey", "ti", "verichip", "viking", "visa2000"
        };
        if(lfTagFamilies.contains(t1))
        {
            static const QStringList lfReadVerbs = {"reader", "read", "demod", "info", "dump", "watch", "list"};
            if(lfReadVerbs.contains(t2) && !hasMutatingFlag(tokens))
            {
                result.risk = CommandRisk::ReadOnly;
                result.reason = QStringLiteral("Read-only LF tag read ('lf %1 %2')").arg(t1, t2);
                return result;
            }
        }
    }

    // Default fail-safe: Unknown
    result.risk = CommandRisk::Unknown;
    result.reason = QStringLiteral("Unrecognized Proxmark3 command — requires confirmation before execution");
    return result;
}

bool CommandClassifier::requiresApproval(const CommandAssessment& assessment, SafetyPolicy policy)
{
    if(!assessment.isValid)
        return true;

    switch(policy)
    {
    case SafetyPolicy::AlwaysAsk:
        return true;
    case SafetyPolicy::AutoApproveAll:
        return false;
    case SafetyPolicy::AskOnMutating:
    default:
        return assessment.risk != CommandRisk::ReadOnly;
    }
}

QString CommandClassifier::riskToString(CommandRisk risk)
{
    switch(risk)
    {
    case CommandRisk::ReadOnly:
        return QStringLiteral("READ-ONLY");
    case CommandRisk::Mutating:
        return QStringLiteral("MUTATING");
    case CommandRisk::Unknown:
    default:
        return QStringLiteral("UNKNOWN");
    }
}
