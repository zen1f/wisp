SHELL := /bin/bash

APP_NAME       := Wisp
UI_BIN         := wisp
HELPER_BIN     := wisp-helper
DIST_DIR       := target/dist
ICNS_FILE      := target/icons/AppIcon.icns
TRAY_ICONS     := assets/icon_off.rgba assets/icon_connecting.rgba assets/icon_connected_udp.rgba assets/icon_connected_ws.rgba

MACOSX_DEPLOYMENT_TARGET ?= 12.0
export MACOSX_DEPLOYMENT_TARGET

CODESIGN_IDENTITY ?= -
TARGET            ?=

ifneq ($(TARGET),)
CARGO_TARGET_FLAG := --target $(TARGET)
RELEASE_DIR       := target/$(TARGET)/release
APP_DIR           := target/$(TARGET)/$(APP_NAME).app
ifeq ($(TARGET),aarch64-apple-darwin)
ARCH_LABEL        := arm64
else ifeq ($(TARGET),x86_64-apple-darwin)
ARCH_LABEL        := x86_64
else
ARCH_LABEL        := $(TARGET)
endif
else
CARGO_TARGET_FLAG :=
RELEASE_DIR       := target/release
APP_DIR           := target/$(APP_NAME).app
ARCH_LABEL        := $(shell uname -m)
endif

APP_VERSION    := $(shell awk -F'"' '/^\[package\]/{s=1;next} /^\[/{s=0} s&&/^version[[:space:]]*=/{print $$2;exit}' wisp-app/Cargo.toml)
HELPER_VERSION := $(shell awk -F'"' '/^\[package\]/{s=1;next} /^\[/{s=0} s&&/^version[[:space:]]*=/{print $$2;exit}' wisp-helper/Cargo.toml)
BUILD_NUMBER   := $(shell git rev-list --count HEAD 2>/dev/null || echo 1)

DMG_NAME  := $(APP_NAME)-v$(APP_VERSION)-macos-$(ARCH_LABEL).dmg
DMG_PATH  := $(DIST_DIR)/$(DMG_NAME)
SHA_PATH  := $(DMG_PATH).sha256
DMG_STAGE := target/dmg-stage-$(ARCH_LABEL)

SIGN_FLAGS := --force --sign "$(CODESIGN_IDENTITY)"
ifneq ($(CODESIGN_IDENTITY),-)
SIGN_FLAGS += --options runtime --timestamp
endif

define INFO_PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleExecutable</key>
    <string>$(APP_NAME)</string>
    <key>CFBundleIdentifier</key>
    <string>io.github.zen1f.wisp</string>
    <key>CFBundleName</key>
    <string>$(APP_NAME)</string>
    <key>CFBundleDisplayName</key>
    <string>$(APP_NAME)</string>
    <key>CFBundleIconFile</key>
    <string>AppIcon</string>
    <key>CFBundleVersion</key>
    <string>$(BUILD_NUMBER)</string>
    <key>CFBundleShortVersionString</key>
    <string>$(APP_VERSION)</string>
    <key>LSMinimumSystemVersion</key>
    <string>$(MACOSX_DEPLOYMENT_TARGET)</string>
    <key>LSUIElement</key>
    <true/>
    <key>NSHighResolutionCapable</key>
    <true/>
</dict>
</plist>
endef
export INFO_PLIST

.DEFAULT_GOAL := help
.PHONY: help lint test icons check-target build app dmg dmg-all run clean

help: ## Show available make targets
	@echo "Usage: make <target> [TARGET=<triple>] [CODESIGN_IDENTITY=<id>]"
	@echo ""
	@awk 'BEGIN {FS = ":.*## "} /^[a-zA-Z0-9_-]+:.*## / {printf "  %-12s %s\n", $$1, $$2}' $(MAKEFILE_LIST)

lint: ## Run clippy across all workspace crates with warnings denied
	cargo clippy -p wisp-helper-ctl --all-targets -- -D warnings
	cargo clippy -p wisp-helper-ctl --features server --all-targets -- -D warnings
	cargo clippy -p wisp-helper --all-targets -- -D warnings
	cargo clippy -p wisp-app --all-targets -- -D warnings

test: ## Run unit tests across all workspace crates
	cargo test -p wisp-helper-ctl
	cargo test -p wisp-helper-ctl --features server
	cargo test -p wisp-helper
	cargo test -p wisp-app

icons: $(TRAY_ICONS) $(ICNS_FILE) ## Rasterize tray SVG icons and build AppIcon.icns

assets/%.rgba: assets/%.svg
	@swift -e 'import AppKit; let args = CommandLine.arguments; let url = URL(fileURLWithPath: args[1]); guard let img = NSImage(contentsOf: url) else { exit(1) }; let rep = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: 44, pixelsHigh: 44, bitsPerSample: 8, samplesPerPixel: 4, hasAlpha: true, isPlanar: false, colorSpaceName: .deviceRGB, bytesPerRow: 44 * 4, bitsPerPixel: 32)!; NSGraphicsContext.saveGraphicsState(); NSGraphicsContext.current = NSGraphicsContext(bitmapImageRep: rep); img.draw(in: NSRect(x: 0, y: 0, width: 44, height: 44), from: .zero, operation: .copy, fraction: 1.0); NSGraphicsContext.restoreGraphicsState(); try! Data(bytes: rep.bitmapData!, count: 44 * 44 * 4).write(to: URL(fileURLWithPath: args[2]))' "$<" "$@"

$(ICNS_FILE): assets/AppIcon.png
	@set -euo pipefail; \
	ICONSET_DIR="target/icons/AppIcon.iconset"; \
	rm -rf "$$ICONSET_DIR" "$@"; \
	mkdir -p "$$ICONSET_DIR"; \
	for sz in 16 32 128 256 512; do \
		sips -z $$sz $$sz "$<" --out "$$ICONSET_DIR/icon_$${sz}x$${sz}.png" >/dev/null 2>&1; \
		sz2=$$((sz * 2)); \
		sips -z $$sz2 $$sz2 "$<" --out "$$ICONSET_DIR/icon_$${sz}x$${sz}@2x.png" >/dev/null 2>&1; \
	done; \
	iconutil -c icns "$$ICONSET_DIR" -o "$@"; \
	rm -rf "$$ICONSET_DIR"

check-target:
	@if [ -n "$(TARGET)" ] && command -v rustup >/dev/null 2>&1; then \
		if ! rustup target list --installed | grep -qx "$(TARGET)"; then \
			echo "Rust target '$(TARGET)' is not installed. Run: rustup target add $(TARGET)" >&2; \
			exit 1; \
		fi; \
	fi

build: check-target $(TRAY_ICONS)
	@# Build UI and helper separately so Cargo feature unification does not pull server/tokio into wisp-app
	cargo build --release $(CARGO_TARGET_FLAG) -p wisp-app
	cargo build --release $(CARGO_TARGET_FLAG) -p wisp-helper

app: build $(ICNS_FILE) ## Build release binaries and assemble signed Wisp.app bundle
	@test -n "$(APP_VERSION)" && test -n "$(HELPER_VERSION)" || { echo "Failed to parse crate versions" >&2; exit 1; }
	@rm -rf "$(APP_DIR)"
	@mkdir -p "$(APP_DIR)/Contents/MacOS" "$(APP_DIR)/Contents/Resources"
	@cp "$(RELEASE_DIR)/$(UI_BIN)" "$(APP_DIR)/Contents/MacOS/$(APP_NAME)"
	@cp "$(RELEASE_DIR)/$(HELPER_BIN)" "$(APP_DIR)/Contents/MacOS/$(HELPER_BIN)"
	@cp "$(ICNS_FILE)" "$(APP_DIR)/Contents/Resources/AppIcon.icns"
	@printf '%s\n' "$$INFO_PLIST" > "$(APP_DIR)/Contents/Info.plist"
	@# Sign nested helper first, then seal the outer .app bundle
	codesign $(SIGN_FLAGS) "$(APP_DIR)/Contents/MacOS/$(HELPER_BIN)"
	codesign $(SIGN_FLAGS) "$(APP_DIR)"
	codesign --verify --deep --strict "$(APP_DIR)"
	@touch "$(APP_DIR)"
	@echo "Bundle created: $(APP_DIR) (v$(APP_VERSION), build $(BUILD_NUMBER), helper v$(HELPER_VERSION))"
	@echo "App binary size: $$(du -h "$(APP_DIR)/Contents/MacOS/$(APP_NAME)" | awk '{print $$1}')"
	@echo "Helper binary size: $$(du -h "$(APP_DIR)/Contents/MacOS/$(HELPER_BIN)" | awk '{print $$1}')"

dmg: app ## Build host (or TARGET) Wisp.app and package into .dmg + .sha256
	@set -euo pipefail; \
	rm -rf "$(DMG_STAGE)" "$(DMG_PATH)" "$(SHA_PATH)"; \
	mkdir -p "$(DMG_STAGE)" "$(DIST_DIR)"; \
	ditto "$(APP_DIR)" "$(DMG_STAGE)/$(APP_NAME).app"; \
	ln -s /Applications "$(DMG_STAGE)/Applications"; \
	hdiutil create -volname "$(APP_NAME)" -srcfolder "$(DMG_STAGE)" -ov -format UDZO "$(DMG_PATH)" >/dev/null; \
	rm -rf "$(DMG_STAGE)"
ifneq ($(CODESIGN_IDENTITY),-)
	codesign --force --sign "$(CODESIGN_IDENTITY)" --timestamp "$(DMG_PATH)"
endif
	@cd "$(DIST_DIR)" && shasum -a 256 "$(DMG_NAME)" > "$(DMG_NAME).sha256" && shasum -a 256 -c "$(DMG_NAME).sha256" >/dev/null
	@echo "DMG created: $(DMG_PATH) ($$(du -h "$(DMG_PATH)" | awk '{print $$1}'))"
	@echo "SHA-256: $$(awk '{print $$1}' "$(SHA_PATH)")"

dmg-all: ## Build and package both arm64 and x86_64 .dmg images
	$(MAKE) dmg TARGET=aarch64-apple-darwin
	$(MAKE) dmg TARGET=x86_64-apple-darwin

run: app ## Build and launch Wisp.app
	open "$(APP_DIR)"

clean: ## Remove packaged bundles, DMGs, and temporary icon caches
	rm -rf target/$(APP_NAME).app target/*/$(APP_NAME).app $(DIST_DIR) target/icons target/dmg-stage-*
