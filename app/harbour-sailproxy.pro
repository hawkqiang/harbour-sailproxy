TARGET = harbour-sailproxy
CONFIG += sailfishapp c++11
QT += network
YAML_DIR = $$PWD/third_party/libyaml-0.2.5
INCLUDEPATH += $$YAML_DIR/include
DEFINES += YAML_VERSION_MAJOR=0 YAML_VERSION_MINOR=2 YAML_VERSION_PATCH=5 YAML_VERSION_STRING=\\\"0.2.5\\\"
SOURCES += main.cpp profile.cpp cipher.cpp networkstate.cpp coreupdate.cpp $$files($$YAML_DIR/src/*.c)
HEADERS += profile.h cipher.h networkstate.h coreupdate.h
DISTFILES += qml/harbour-sailproxy.qml harbour-sailproxy.desktop
