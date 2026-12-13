TARGET := iphone:clang:latest:13.0
ARCHS = arm64

include $(THEOS)/makefiles/common.mk

LIBRARY_NAME = ProxyMenu

ProxyMenu_FILES = ProxyMenu.m fishhook.c
ProxyMenu_FRAMEWORKS = UIKit Foundation
ProxyMenu_CFLAGS = -fobjc-arc -Wno-deprecated-declarations
ProxyMenu_INSTALL_PATH = @rpath

include $(THEOS_MAKE_PATH)/library.mk

# Không dùng Theos? Build thẳng bằng clang (macOS + Xcode):
#   xcrun -sdk iphoneos clang -arch arm64 -miphoneos-version-min=13.0 -dynamiclib -fobjc-arc \
#     -framework UIKit -framework Foundation ProxyMenu.m fishhook.c \
#     -install_name @rpath/ProxyMenu.dylib -o ProxyMenu.dylib
