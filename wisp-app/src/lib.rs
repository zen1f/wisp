//! Cross-platform desktop status bar and settings client for Wisp
//!
//! Dependency direction: `controller` / `storage` / `system` -> `ui` (defines inbound domain controller traits) -> `config` (pure domain models).

pub mod config;
pub mod controller;
pub mod storage;
pub mod system;
pub mod ui;
