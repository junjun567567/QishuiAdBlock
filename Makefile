TARGET := QishuiAdBlock
THEOS_PACKAGE_SCHEME := rootless
ARCHS := arm64

include $(THEOS)/makefiles/common.mk

TWEAK_NAME := $(TARGET)
$(TARGET)_FILES := Tweak.xm AntiDetect.xm FishHook.c
$(TARGET)_FRAMEWORKS := UIKit Foundation
$(TARGET)_CFLAGS := -Wno-unused-parameter -Wno-unused-function

include $(THEOS_MAKE_PATH)/tweak.mk

after-install::
	install.exec "killall -9 QishuiMusic 2>/dev/null; killall -9 '汽水音乐' 2>/dev/null || true"
