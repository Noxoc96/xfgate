include $(THEOS)/makefiles/common.mk

TWEAK_NAME = XFGate

XFGate_FILES = Tweak.xm
XFGate_FRAMEWORKS = UIKit Foundation
XFGate_CFLAGS = -fobjc-arc -Wno-objc-root-class
XFGate_LIBRARIES = objc

# 只编译 arm64（现代 iOS 设备），避免 armv7 链接错误
ARCHS = arm64
TARGET = iphone:clang:latest:13.0

include $(THEOS_MAKE_PATH)/tweak.mk
