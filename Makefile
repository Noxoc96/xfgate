include $(THEOS)/makefiles/common.mk

TWEAK_NAME = XFGate

XFGate_FILES = Tweak.xm
XFGate_FRAMEWORKS = UIKit Foundation
XFGate_CFLAGS = -fobjc-arc -Wno-objc-root-class -Wno-unused-function -Wno-unused-variable
XFGate_LIBRARIES = objc

ARCHS = arm64
TARGET = iphone:clang:latest:13.0

include $(THEOS_MAKE_PATH)/tweak.mk
