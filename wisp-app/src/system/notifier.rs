//! Cross-platform desktop notification adapter backed by a single worker thread and bounded queue

use std::sync::mpsc::{self, SyncSender};

use crate::ui::menu::Notifier;

const QUEUE_CAPACITY: usize = 16;
#[cfg(target_os = "macos")]
const MACOS_BUNDLE_ID: &str = "io.github.zen1f.wisp";

struct NotificationMessage {
    body: String,
    summary: String,
}

/// Asynchronous desktop notification adapter serializing delivery on a dedicated background worker
pub struct SystemNotifier {
    sender: SyncSender<NotificationMessage>,
}

impl SystemNotifier {
    /// Initializes host notification state and spawns the background delivery worker
    pub fn new() -> Self {
        #[cfg(target_os = "macos")]
        {
            // Setting the bundle ID before entering the event loop avoids mac-notification-sys's `use_default` AppleScript lookup
            let _ = notify_rust::set_application(MACOS_BUNDLE_ID);
        }

        let (sender, receiver) = mpsc::sync_channel::<NotificationMessage>(QUEUE_CAPACITY);
        let _ = std::thread::Builder::new().name("wisp-notifier".into()).spawn(move || {
            while let Ok(msg) = receiver.recv() {
                if let Err(err) = notify_rust::Notification::new().summary(&msg.summary).body(&msg.body).show() {
                    log::warn!("failed to send desktop notification: {err}");
                }
            }
        });

        Self { sender }
    }
}

impl Notifier for SystemNotifier {
    fn notify(&self, title: &str, body: &str) {
        let msg = NotificationMessage {
            body: body.to_owned(),
            summary: format!("Wisp - {title}"),
        };
        if let Err(err) = self.sender.try_send(msg) {
            log::warn!("failed to enqueue desktop notification: {err}");
        }
    }
}

impl Default for SystemNotifier {
    fn default() -> Self {
        Self::new()
    }
}
