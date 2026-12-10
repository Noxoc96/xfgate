include $(THEOS)/makefiles/common.mk

TWEAK_NAME = XFGate

XFGate_FILES = Tweak.xm
XFGate_FRAMEWORKS = UIKit Foundation
XFGate_CFLAGS = -fobjc-arc -Wno-objc-root-class -Wno-unused-function -Wno-unused-variable -fvisibility=hidden -fvisibility-inlines-hidden $(XF_EXTRA_CFLAGS)
XFGate_LIBRARIES = objc
XFGate_STRIP = strip-all

ARCHS = arm64
TARGET = iphone:clang:latest:13.0

include $(THEOS_MAKE_PATH)/tweak.mk

