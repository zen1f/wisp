use std::path::PathBuf;
use std::process::Command;

use objc2::rc::Retained;
use objc2::runtime::{AnyClass, AnyObject, Bool, Sel};
use objc2::{msg_send, sel};
use objc2_foundation::{NSPoint, NSRect, NSSize, NSString};

pub(super) const NS_ALERT_FIRST_BUTTON_RETURN: isize = 1000;
pub(super) const NS_ALERT_SECOND_BUTTON_RETURN: isize = 1001;
pub(super) const NS_CONTROL_STATE_VALUE_ON: isize = 1;
pub(super) const NS_CONTROL_STATE_VALUE_OFF: isize = 0;
pub(super) const NS_BUTTON_TYPE_RADIO: usize = 4;
pub(super) const NS_RADIO_MODE_MATRIX: usize = 0;

const NS_BUTTON_TYPE_SWITCH: usize = 3;
const NS_BEZEL_STYLE_ROUNDED: usize = 1;
const NS_BOX_CUSTOM: usize = 4;
const NS_BORDER_LINE: usize = 1;
const NS_MODAL_RESPONSE_OK: isize = 1;
const NS_EVENT_MODIFIER_FLAG_COMMAND: usize = 1 << 20;

/// Native AppKit frosted-glass form container assembling translucent boxes, labels, text fields, and checkboxes
pub(super) struct FormView {
    pub(super) raw: *mut AnyObject,
}

impl FormView {
    /// Creates an `NSView` form container with the given dimensions in points
    pub(super) unsafe fn new(width: f64, height: f64) -> Option<Self> {
        unsafe {
            let view_cls = AnyClass::get(c"NSView")?;
            let frame = NSRect::new(NSPoint::new(0.0, 0.0), NSSize::new(width, height));
            let raw: *mut AnyObject = msg_send![view_cls, alloc];
            let raw: *mut AnyObject = msg_send![raw, initWithFrame: frame];
            Some(Self { raw })
        }
    }

    /// Adds a translucent rounded `NSBox` matching macOS modal alert material
    pub(super) unsafe fn add_glass_box(&self, frame: NSRect, radius: f64) {
        unsafe {
            let Some(box_cls) = AnyClass::get(c"NSBox") else {
                return;
            };
            let bg_box: *mut AnyObject = msg_send![box_cls, alloc];
            let bg_box: *mut AnyObject = msg_send![bg_box, initWithFrame: frame];
            let _: () = msg_send![bg_box, setBoxType: NS_BOX_CUSTOM];
            let _: () = msg_send![bg_box, setBorderType: NS_BORDER_LINE];
            let _: () = msg_send![bg_box, setCornerRadius: radius];
            let _: () = msg_send![bg_box, setBorderWidth: 0.5f64];
            let empty = NSString::from_str("");
            let _: () = msg_send![bg_box, setTitle: &*empty];

            if let Some(color_cls) = AnyClass::get(c"NSColor") {
                let fill_color: *mut AnyObject = msg_send![color_cls, quaternaryLabelColor];
                let border_color: *mut AnyObject = msg_send![color_cls, separatorColor];
                if !fill_color.is_null() {
                    let _: () = msg_send![bg_box, setFillColor: fill_color];
                }
                if !border_color.is_null() {
                    let _: () = msg_send![bg_box, setBorderColor: border_color];
                }
            }
            let _: () = msg_send![self.raw, addSubview: bg_box];
        }
    }

    /// Adds a non-editable static label with the requested text alignment
    pub(super) unsafe fn add_label(&self, text: &str, frame: NSRect, alignment: usize) {
        unsafe {
            let Some(tf_cls) = AnyClass::get(c"NSTextField") else {
                return;
            };
            let label: *mut AnyObject = msg_send![tf_cls, alloc];
            let label: *mut AnyObject = msg_send![label, initWithFrame: frame];
            let ns_text = NSString::from_str(text);
            let _: () = msg_send![label, setStringValue: &*ns_text];
            let _: () = msg_send![label, setBezeled: Bool::NO];
            let _: () = msg_send![label, setDrawsBackground: Bool::NO];
            let _: () = msg_send![label, setEditable: Bool::NO];
            let _: () = msg_send![label, setSelectable: Bool::NO];
            let _: () = msg_send![label, setAlignment: alignment];
            if let Some(font_cls) = AnyClass::get(c"NSFont") {
                let font: *mut AnyObject = msg_send![font_cls, systemFontOfSize: 12.5f64];
                if !font.is_null() {
                    let _: () = msg_send![label, setFont: font];
                }
            }
            if let Some(color_cls) = AnyClass::get(c"NSColor") {
                let secondary: *mut AnyObject = msg_send![color_cls, secondaryLabelColor];
                if !secondary.is_null() {
                    let _: () = msg_send![label, setTextColor: secondary];
                }
            }
            let _: () = msg_send![self.raw, addSubview: label];
        }
    }

    /// Adds a translucent rounded-capsule text input field
    pub(super) unsafe fn add_glass_input(&self, initial: &str, placeholder: &str, box_frame: NSRect) -> Option<*mut AnyObject> {
        unsafe {
            self.add_glass_box(box_frame, 7.0);

            let tf_cls = AnyClass::get(c"NSTextField")?;
            let inner_frame = NSRect::new(NSPoint::new(box_frame.origin.x + 8.0, box_frame.origin.y + 4.5), NSSize::new(box_frame.size.width - 16.0, 19.0));
            let field: *mut AnyObject = msg_send![tf_cls, alloc];
            let field: *mut AnyObject = msg_send![field, initWithFrame: inner_frame];
            let ns_val = NSString::from_str(initial);
            let ns_ph = NSString::from_str(placeholder);
            let _: () = msg_send![field, setStringValue: &*ns_val];
            let _: () = msg_send![field, setPlaceholderString: &*ns_ph];
            let _: () = msg_send![field, setEditable: Bool::YES];
            let _: () = msg_send![field, setSelectable: Bool::YES];
            let _: () = msg_send![field, setBezeled: Bool::NO];
            let _: () = msg_send![field, setBordered: Bool::NO];
            let _: () = msg_send![field, setDrawsBackground: Bool::NO];
            let _: () = msg_send![field, setFocusRingType: 1usize];

            if let Some(font_cls) = AnyClass::get(c"NSFont") {
                let font: *mut AnyObject = msg_send![font_cls, systemFontOfSize: 13.0f64];
                if !font.is_null() {
                    let _: () = msg_send![field, setFont: font];
                }
            }
            if let Some(color_cls) = AnyClass::get(c"NSColor") {
                let text_color: *mut AnyObject = msg_send![color_cls, labelColor];
                if !text_color.is_null() {
                    let _: () = msg_send![field, setTextColor: text_color];
                }
            }
            let cell: *mut AnyObject = msg_send![field, cell];
            if !cell.is_null() {
                let _: () = msg_send![cell, setWraps: Bool::NO];
                let _: () = msg_send![cell, setScrollable: Bool::YES];
            }

            let _: () = msg_send![self.raw, addSubview: field];
            Some(field)
        }
    }

    /// Adds a native switch checkbox control
    pub(super) unsafe fn add_checkbox(&self, title: &str, checked: bool, frame: NSRect) -> Option<*mut AnyObject> {
        unsafe {
            let btn_cls = AnyClass::get(c"NSButton")?;
            let check: *mut AnyObject = msg_send![btn_cls, alloc];
            let check: *mut AnyObject = msg_send![check, initWithFrame: frame];
            let _: () = msg_send![check, setButtonType: NS_BUTTON_TYPE_SWITCH];
            let _: () = msg_send![check, setBezelStyle: NS_BEZEL_STYLE_ROUNDED];
            let ns_title = NSString::from_str(title);
            let _: () = msg_send![check, setTitle: &*ns_title];
            if let Some(font_cls) = AnyClass::get(c"NSFont") {
                let font: *mut AnyObject = msg_send![font_cls, systemFontOfSize: 12.5f64];
                if !font.is_null() {
                    let _: () = msg_send![check, setFont: font];
                }
            }
            let state_val = if checked { NS_CONTROL_STATE_VALUE_ON } else { NS_CONTROL_STATE_VALUE_OFF };
            let _: () = msg_send![check, setState: state_val];
            let _: () = msg_send![self.raw, addSubview: check];
            Some(check)
        }
    }

    /// Reads the current UTF-8 text value from an `NSTextField`
    pub(super) unsafe fn read_field_text(field: *mut AnyObject) -> String {
        unsafe {
            let ns_str_ptr: *mut NSString = msg_send![field, stringValue];
            if ns_str_ptr.is_null() {
                return String::new();
            }
            match Retained::retain(ns_str_ptr) {
                Some(retained) => retained.to_string(),
                None => String::new(),
            }
        }
    }
}

/// Facade for native macOS modal alerts, open-file panels, and banner notifications
pub(super) struct NativeDialog;

impl NativeDialog {
    /// Activates the application and constructs an `NSAlert` with the given title and body
    pub(super) unsafe fn create_alert(title: &str, informative_text: &str) -> Option<*mut AnyObject> {
        unsafe {
            let app_cls = AnyClass::get(c"NSApplication")?;
            let app: *mut AnyObject = msg_send![app_cls, sharedApplication];
            let _: () = msg_send![app, activateIgnoringOtherApps: Bool::YES];

            let alert_cls = AnyClass::get(c"NSAlert")?;
            let alert: *mut AnyObject = msg_send![alert_cls, new];
            let t = NSString::from_str(title);
            let info = NSString::from_str(informative_text);
            let _: () = msg_send![alert, setMessageText: &*t];
            let _: () = msg_send![alert, setInformativeText: &*info];
            Some(alert)
        }
    }

    /// Displays a single-button modal alert dialog
    pub(super) fn alert(title: &str, message: &str, ok_label: &str) {
        unsafe {
            if let Some(alert) = Self::create_alert(title, message) {
                let ok = NSString::from_str(ok_label);
                let _: *mut AnyObject = msg_send![alert, addButtonWithTitle: &*ok];
                let _: isize = msg_send![alert, runModal];
            }
        }
    }

    /// Posts a macOS banner notification via AppleScript
    pub(super) fn notify(title: &str, message: &str) {
        let t = title.replace('\\', "\\\\").replace('"', "\\\"");
        let m = message.replace('\\', "\\\\").replace('"', "\\\"");
        let script = format!(r#"display notification "{m}" with title "Wisp - {t}""#);
        let _ = Command::new("osascript").arg("-e").arg(script).spawn();
    }

    /// Opens a native `NSOpenPanel` to select a single configuration file
    pub(super) fn pick_file(panel_title: &str) -> Option<PathBuf> {
        unsafe {
            let panel_cls = AnyClass::get(c"NSOpenPanel")?;
            let panel: *mut AnyObject = msg_send![panel_cls, openPanel];
            if panel.is_null() {
                return None;
            }
            let title = NSString::from_str(panel_title);
            let _: () = msg_send![panel, setTitle: &*title];
            let _: () = msg_send![panel, setCanChooseFiles: Bool::YES];
            let _: () = msg_send![panel, setCanChooseDirectories: Bool::NO];
            let _: () = msg_send![panel, setAllowsMultipleSelection: Bool::NO];

            let resp: isize = msg_send![panel, runModal];
            if resp != NS_MODAL_RESPONSE_OK {
                return None;
            }

            let url: *mut AnyObject = msg_send![panel, URL];
            if url.is_null() {
                return None;
            }
            let path_ns: *mut NSString = msg_send![url, path];
            if path_ns.is_null() {
                return None;
            }
            let retained = Retained::retain(path_ns)?;
            let s = retained.to_string();
            if s.is_empty() { None } else { Some(PathBuf::from(s)) }
        }
    }

    /// Installs a hidden Edit menu on the accessory `NSApplication` so `⌘C`, `⌘V`, `⌘X`, `⌘A`, and `⌘Z` work inside text fields
    pub(super) fn install_edit_menu() {
        unsafe {
            let Some(app_cls) = AnyClass::get(c"NSApplication") else {
                return;
            };
            let app: *mut AnyObject = msg_send![app_cls, sharedApplication];
            if app.is_null() {
                return;
            }
            let Some(menu_cls) = AnyClass::get(c"NSMenu") else {
                return;
            };
            let Some(item_cls) = AnyClass::get(c"NSMenuItem") else {
                return;
            };

            let main_menu: *mut AnyObject = msg_send![menu_cls, new];
            let edit_bar_item: *mut AnyObject = msg_send![item_cls, new];
            let _: () = msg_send![main_menu, addItem: edit_bar_item];

            let edit_title = NSString::from_str("Edit");
            let edit_menu: *mut AnyObject = msg_send![menu_cls, alloc];
            let edit_menu: *mut AnyObject = msg_send![edit_menu, initWithTitle: &*edit_title];

            Self::add_shortcut(edit_menu, item_cls, "Undo", sel!(undo:), "z");
            Self::add_shortcut(edit_menu, item_cls, "Cut", sel!(cut:), "x");
            Self::add_shortcut(edit_menu, item_cls, "Copy", sel!(copy:), "c");
            Self::add_shortcut(edit_menu, item_cls, "Paste", sel!(paste:), "v");
            Self::add_shortcut(edit_menu, item_cls, "Select All", sel!(selectAll:), "a");

            let _: () = msg_send![edit_bar_item, setSubmenu: edit_menu];
            let _: () = msg_send![app, setMainMenu: main_menu];
        }
    }

    unsafe fn add_shortcut(menu: *mut AnyObject, item_cls: &AnyClass, title: &str, action: Sel, key: &str) {
        unsafe {
            let t = NSString::from_str(title);
            let k = NSString::from_str(key);
            let item: *mut AnyObject = msg_send![item_cls, alloc];
            let item: *mut AnyObject = msg_send![item, initWithTitle: &*t, action: action, keyEquivalent: &*k];
            let _: () = msg_send![item, setKeyEquivalentModifierMask: NS_EVENT_MODIFIER_FLAG_COMMAND];
            let _: () = msg_send![menu, addItem: item];
        }
    }
}
