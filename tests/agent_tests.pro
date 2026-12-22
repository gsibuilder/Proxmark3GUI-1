QT += core gui widgets network testlib
CONFIG += c++17 testcase console
CONFIG -= app_bundle

DEFINES += QT_DEPRECATED_WARNINGS

INCLUDEPATH += ../src

SOURCES += \
    tst_agent.cpp \
    ../src/agent/commandclassifier.cpp \
    ../src/agent/llmclient.cpp \
    ../src/agent/agentengine.cpp \
    ../src/agent/agenttab.cpp \
    ../src/module/iso14443_4tab.cpp

HEADERS += \
    ../src/agent/commandclassifier.h \
    ../src/agent/llmclient.h \
    ../src/agent/agentengine.h \
    ../src/agent/agenttab.h \
    ../src/module/iso14443_4tab.h
