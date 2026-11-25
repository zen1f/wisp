//! Control plane for the Wisp privileged helper daemon
//!
//! Encapsulates Unix domain socket transport, JSON framing, and version handshake inside private modules;
//! default features build only the lightweight synchronous [`Client`], while the `server` feature exposes the async [`Server`] and [`SessionHandler`]

mod client;
mod model;
#[cfg(feature = "server")]
mod server;
mod wire;

pub use self::client::Client;
pub use self::model::{ServerStatus, ServiceStatus, SessionSpec, Snapshot, TrafficSpeed, WireGuardSpec, WstunnelSpec};
#[cfg(feature = "server")]
pub use self::server::{Server, SessionHandler};
