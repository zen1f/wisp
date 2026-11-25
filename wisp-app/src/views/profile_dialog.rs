use std::collections::BTreeMap;
use std::path::Path;

use anyhow::Result;
use objc2::msg_send;
use objc2::runtime::{AnyClass, AnyObject, Bool};
use objc2_foundation::{NSPoint, NSRect, NSSize, NSString};

use super::form::{FormView, NS_ALERT_FIRST_BUTTON_RETURN, NS_ALERT_SECOND_BUTTON_RETURN, NS_BUTTON_TYPE_RADIO, NS_RADIO_MODE_MATRIX, NativeDialog};
use super::i18n::Messages;
use crate::config::AppConfig;

/// Profile listing, import, and activation contract implemented by the controller for [`ProfileDialog`]
pub trait WireGuardHandler: 'static {
    /// Returns the active profile name alongside all saved profiles sorted by name
    fn list_profiles(&self) -> (&str, &BTreeMap<String, AppConfig>);
    /// Imports a WireGuard configuration file from `path` and returns the imported profile name
    fn import_profile(&mut self, path: &Path) -> Result<String>;
    /// Activates the saved profile identified by `name`
    fn apply_profile(&mut self, name: &str) -> Result<()>;
}

/// Modal WireGuard profile manager dialog backed solely by [`WireGuardHandler`]
pub struct ProfileDialog;

impl ProfileDialog {
    /// Presents the modal WireGuard profile management dialog and dispatches import or apply actions to `handler`
    pub fn show(handler: &mut impl WireGuardHandler, msg: &Messages) {
        let mut focus_override: Option<String> = None;

        loop {
            let (current_name, profiles_map) = handler.list_profiles();
            let selected_name = focus_override.as_deref().unwrap_or(current_name);
            let profiles: Vec<&AppConfig> = profiles_map.values().collect();

            unsafe {
                let Some(alert) = NativeDialog::create_alert(msg.profile_dialog_title, msg.profile_dialog_info) else {
                    return;
                };

                let apply_btn = NSString::from_str(msg.btn_apply);
                let import_btn = NSString::from_str(msg.btn_import_conf);
                let cancel_btn = NSString::from_str(msg.btn_cancel);
                let first_button: *mut AnyObject = msg_send![alert, addButtonWithTitle: &*apply_btn];
                let _: *mut AnyObject = msg_send![alert, addButtonWithTitle: &*import_btn];
                let _: *mut AnyObject = msg_send![alert, addButtonWithTitle: &*cancel_btn];

                if profiles.is_empty() && !first_button.is_null() {
                    let _: () = msg_send![first_button, setEnabled: Bool::NO];
                }

                let Some(form) = FormView::new(282.0, 154.0) else {
                    return;
                };
                form.add_glass_box(NSRect::new(NSPoint::new(0.0, 4.0), NSSize::new(282.0, 146.0)), 8.0);

                let matrix_ptr = if profiles.is_empty() {
                    form.add_label(msg.profile_list_empty, NSRect::new(NSPoint::new(16.0, 56.0), NSSize::new(250.0, 44.0)), 1);
                    std::ptr::null_mut()
                } else {
                    Self::build_radio_list(&form, &profiles, selected_name, msg.endpoint_none).unwrap_or(std::ptr::null_mut())
                };

                let _: () = msg_send![alert, setAccessoryView: form.raw];
                let resp: isize = msg_send![alert, runModal];

                if resp == NS_ALERT_SECOND_BUTTON_RETURN {
                    if let Some(picked_path) = NativeDialog::pick_file(msg.picker_title) {
                        match handler.import_profile(&picked_path) {
                            Ok(imported_name) => {
                                focus_override = Some(imported_name);
                            }
                            Err(e) => {
                                NativeDialog::alert(msg.alert_import_failed, &format!("{e:#}"), msg.btn_ok);
                            }
                        }
                    }
                    continue;
                } else if resp == NS_ALERT_FIRST_BUTTON_RETURN && !matrix_ptr.is_null() {
                    let row: isize = msg_send![matrix_ptr, selectedRow];
                    let idx = if row >= 0 && (row as usize) < profiles.len() { row as usize } else { 0 };
                    let chosen_name = profiles[idx].wireguard.name.clone();
                    if let Err(e) = handler.apply_profile(&chosen_name) {
                        NativeDialog::alert(msg.alert_apply_failed, &format!("{e:#}"), msg.btn_ok);
                    } else {
                        NativeDialog::notify(msg.notify_profile_applied_title, &format!("{}: {chosen_name}", msg.notify_profile_applied_prefix));
                    }
                    return;
                } else {
                    return;
                }
            }
        }
    }

    unsafe fn build_radio_list(form: &FormView, profiles: &[&AppConfig], selected_name: &str, no_endpoint_label: &str) -> Option<*mut AnyObject> {
        unsafe {
            let matrix_cls = AnyClass::get(c"NSMatrix")?;
            let cell_cls = AnyClass::get(c"NSButtonCell")?;
            let count = profiles.len();
            let row_h = 24.0f64;
            let spacing_y = 4.0f64;
            let total_h = (count as f64) * row_h + ((count.saturating_sub(1)) as f64) * spacing_y;

            let scroll_w = 262.0f64;
            let scroll_h = 126.0f64;
            let matrix_frame = NSRect::new(NSPoint::new(0.0, 0.0), NSSize::new(scroll_w - 8.0, total_h));

            let matrix: *mut AnyObject = msg_send![matrix_cls, alloc];
            let matrix: *mut AnyObject = msg_send![
                matrix,
                initWithFrame: matrix_frame,
                mode: NS_RADIO_MODE_MATRIX,
                cellClass: cell_cls,
                numberOfRows: count as isize,
                numberOfColumns: 1isize
            ];
            let _: () = msg_send![matrix, setCellSize: NSSize::new(scroll_w - 8.0, row_h)];
            let _: () = msg_send![matrix, setIntercellSpacing: NSSize::new(0.0, spacing_y)];
            let _: () = msg_send![matrix, setDrawsBackground: Bool::NO];

            let font = AnyClass::get(c"NSFont").map(|cls| -> *mut AnyObject { msg_send![cls, systemFontOfSize: 12.5f64] });

            let mut active_idx: isize = 0;
            for (i, prof) in profiles.iter().enumerate() {
                if prof.wireguard.name == selected_name {
                    active_idx = i as isize;
                }
                let cell: *mut AnyObject = msg_send![matrix, cellAtRow: i as isize, column: 0isize];
                if !cell.is_null() {
                    let _: () = msg_send![cell, setButtonType: NS_BUTTON_TYPE_RADIO];
                    let ep = prof.wireguard.endpoint.as_deref().filter(|s| !s.is_empty()).unwrap_or(no_endpoint_label);
                    let row_label = format!(" {}   ({} · {ep})", prof.wireguard.name, prof.wireguard.address);
                    let ns_title = NSString::from_str(&row_label);
                    let _: () = msg_send![cell, setTitle: &*ns_title];
                    let _: () = msg_send![cell, setLineBreakMode: 4usize];
                    if let Some(f) = font
                        && !f.is_null()
                    {
                        let _: () = msg_send![cell, setFont: f];
                    }
                }
            }

            let _: () = msg_send![matrix, selectCellAtRow: active_idx, column: 0isize];

            if total_h <= scroll_h {
                let top_y = 14.0 + (scroll_h - total_h);
                let pinned_frame = NSRect::new(NSPoint::new(12.0, top_y), NSSize::new(scroll_w - 4.0, total_h));
                let _: () = msg_send![matrix, setFrame: pinned_frame];
                let _: () = msg_send![form.raw, addSubview: matrix];
            } else if let Some(sv_cls) = AnyClass::get(c"NSScrollView") {
                let scroll_frame = NSRect::new(NSPoint::new(10.0, 14.0), NSSize::new(scroll_w, scroll_h));
                let sv: *mut AnyObject = msg_send![sv_cls, alloc];
                let sv: *mut AnyObject = msg_send![sv, initWithFrame: scroll_frame];
                let _: () = msg_send![sv, setDrawsBackground: Bool::NO];
                let _: () = msg_send![sv, setHasVerticalScroller: Bool::YES];
                let _: () = msg_send![sv, setAutohidesScrollers: Bool::YES];
                let _: () = msg_send![sv, setDocumentView: matrix];
                let _: () = msg_send![form.raw, addSubview: sv];
            }

            Some(matrix)
        }
    }
}
