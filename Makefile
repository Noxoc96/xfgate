include $(THEOS)/makefiles/common.mk

TWEAK_NAME = XFGate

XFGate_FILES = Tweak.xm
XFGate_FRAMEWORKS = UIKit Foundation
XFGate_CFLAGS = -fobjc-arc -Wno-objc-root-class

include $(THEOS_MAKE_PATH)/tweak.mk
