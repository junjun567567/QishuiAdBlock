TARGET := iphone:clang:latest:14.0
ARCHS := arm64
THEOS_PACKAGE_SCHEME := rootless

include $(THEOS)/makefiles/common.mk

TWEAK_NAME := QishuiAdBlock
QishuiAdBlock_FILES := Tweak.xm AntiDetect.xm FishHook.c
QishuiAdBlock_FRAMEWORKS := UIKit Foundation
QishuiAdBlock_CFLAGS := -Wno-unused-parameter -Wno-unused-function -fobjc-arc
QishuiAdBlock_LDFLAGS := -undefined dynamic_lookup

include $(THEOS_MAKE_PATH)/tweak.mk
