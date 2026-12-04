QT += core gui qml quick quickcontrols2 network

CONFIG += c++17 release warn_on
!msvc {
    QMAKE_CXXFLAGS += -Wall -Wextra
} else {
    QMAKE_CXXFLAGS += /W4
}

win32 {
    CONFIG += windows
}

TARGET = ibmi-acs
TEMPLATE = app

HEADERS += \
    src/cli_options.h \
    src/protocol.h \
    src/session_backend.h \
    src/session_recorder.h \
    src/screen5250_view.h \
    src/theme.h

SOURCES += \
    src/main.cpp \
    src/cli_options.cpp \
    src/protocol.cpp \
    src/session_backend.cpp \
    src/session_recorder.cpp \
    src/screen5250_view.cpp \
    src/theme.cpp

RESOURCES += src/resources.qrc
