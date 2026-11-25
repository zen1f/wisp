use anyhow::Result;
use objc2::msg_send;
use objc2::runtime::AnyObject;
use objc2_foundation::{NSPoint, NSRect, NSSize, NSString};

use super::form::{FormView, NS_ALERT_FIRST_BUTTON_RETURN, NS_CONTROL_STATE_VALUE_ON, NativeDialog};
use super::i18n::Messages;
use crate::config::WstunnelConfig;

/// WebSocket tunnel toggle and configuration contract implemented by the controller for [`WstunnelDialog`]
pub trait WstunnelHandler: 'static {
    /// Returns the active WebSocket tunnel configuration
    fn read_wstunnel_config(&self) -> &WstunnelConfig;
    /// Toggles WebSocket tunneling and reconnects automatically when a session is active
    fn toggle_wstunnel(&mut self, enabled: bool) -> Result<()>;
    /// Persists updated WebSocket tunnel parameters
    fn save_wstunnel_config(&mut self, cfg: WstunnelConfig) -> Result<()>;
}

/// Modal WebSocket tunnel settings dialog backed solely by [`WstunnelHandler`]
pub struct WstunnelDialog;

impl WstunnelDialog {
    /// Presents the modal WebSocket settings form and persists changes through `handler`
    pub fn show(handler: &mut impl WstunnelHandler, msg: &Messages) {
        NativeDialog::install_edit_menu();
        let current = handler.read_wstunnel_config().clone();

        unsafe {
            let Some(alert) = NativeDialog::create_alert(msg.ws_dialog_title, msg.ws_dialog_info) else {
                return;
            };

            let save_btn = NSString::from_str(msg.btn_save);
            let cancel_btn = NSString::from_str(msg.btn_cancel);
            let _: *mut AnyObject = msg_send![alert, addButtonWithTitle: &*save_btn];
            let _: *mut AnyObject = msg_send![alert, addButtonWithTitle: &*cancel_btn];

            let Some(form) = FormView::new(282.0, 142.0) else {
                return;
            };

            form.add_label(msg.label_server_url, NSRect::new(NSPoint::new(0.0, 111.0), NSSize::new(82.0, 20.0)), 2);
            let Some(url_field) =
                form.add_glass_input(&current.server_url, "wss://your.ddns.com:8443", NSRect::new(NSPoint::new(88.0, 108.0), NSSize::new(192.0, 28.0)))
            else {
                return;
            };

            form.add_label(msg.label_path_prefix, NSRect::new(NSPoint::new(0.0, 73.0), NSSize::new(82.0, 20.0)), 2);
            let Some(prefix_field) =
                form.add_glass_input(&current.path_prefix, msg.placeholder_path_prefix, NSRect::new(NSPoint::new(88.0, 70.0), NSSize::new(192.0, 28.0)))
            else {
                return;
            };

            form.add_label(msg.label_remote_wg_addr, NSRect::new(NSPoint::new(0.0, 35.0), NSSize::new(82.0, 20.0)), 2);
            let Some(remote_addr_field) =
                form.add_glass_input(&current.remote_wg_addr, msg.placeholder_remote_wg_addr, NSRect::new(NSPoint::new(88.0, 32.0), NSSize::new(192.0, 28.0)))
            else {
                return;
            };

            let Some(tls_check) =
                form.add_checkbox(msg.label_tls_verify, current.tls_verify_certificate, NSRect::new(NSPoint::new(86.0, 2.0), NSSize::new(196.0, 22.0)))
            else {
                return;
            };

            let _: () = msg_send![url_field, setNextKeyView: prefix_field];
            let _: () = msg_send![prefix_field, setNextKeyView: remote_addr_field];
            let _: () = msg_send![remote_addr_field, setNextKeyView: url_field];

            let _: () = msg_send![alert, setAccessoryView: form.raw];
            let window: *mut AnyObject = msg_send![alert, window];
            if !window.is_null() {
                let _: () = msg_send![window, setInitialFirstResponder: url_field];
            }

            let resp: isize = msg_send![alert, runModal];
            if resp != NS_ALERT_FIRST_BUTTON_RETURN {
                return;
            }

            let server_url = FormView::read_field_text(url_field).trim().to_string();
            let path_prefix = FormView::read_field_text(prefix_field).trim().to_string();
            let raw_remote_addr = FormView::read_field_text(remote_addr_field).trim().to_string();
            let tls_state: isize = msg_send![tls_check, state];

            if server_url.is_empty() {
                return;
            }

            let mut updated = current;
            updated.server_url = server_url;
            if !path_prefix.is_empty() {
                updated.path_prefix = path_prefix;
            }
            if !raw_remote_addr.is_empty() {
                if let Ok(port_only) = raw_remote_addr.parse::<u16>() {
                    updated.remote_wg_addr = format!("127.0.0.1:{port_only}");
                } else {
                    updated.remote_wg_addr = raw_remote_addr;
                }
            }
            updated.tls_verify_certificate = tls_state == NS_CONTROL_STATE_VALUE_ON;

            if let Err(e) = handler.save_wstunnel_config(updated) {
                NativeDialog::alert(msg.alert_save_failed, &format!("{e:#}"), msg.btn_ok);
            }
        }
    }
}
