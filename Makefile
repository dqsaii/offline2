# Jalanin di Mac (butuh Xcode command line tools). Source cuma satu file: httpblock.m
SDK  := $(shell xcrun --sdk iphoneos --show-sdk-path)
OUT  := httpblock.dylib

all:
	xcrun --sdk iphoneos clang -arch arm64 -isysroot $(SDK) -miphoneos-version-min=12.0 \
	  -dynamiclib -fobjc-arc -O2 -Wall \
	  -framework Foundation -framework UIKit -framework WebKit \
	  -install_name @rpath/$(OUT) \
	  -o $(OUT) httpblock.m
	codesign -f -s - $(OUT)   # atau: ldid -S $(OUT)

clean:
	rm -f $(OUT)
