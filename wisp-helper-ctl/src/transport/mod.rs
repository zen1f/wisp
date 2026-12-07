#[cfg(unix)]
mod unix;
#[cfg(windows)]
mod windows;

use std::sync::Arc;

#[cfg(feature = "server")]
use anyhow::Result;

use crate::client;
#[cfg(feature = "server")]
use crate::owner::OwnerPrincipal;
#[cfg(feature = "server")]
use crate::server;

pub(crate) fn default_client() -> Arc<dyn client::Transport> {
    #[cfg(unix)]
    {
        Arc::new(unix::UnixClientTransport::default_socket())
    }

    #[cfg(windows)]
    {
        Arc::new(windows::PipeClientTransport::default_pipe())
    }
}

#[cfg(feature = "server")]
pub(crate) fn bind_server(allowed_owner: Option<&OwnerPrincipal>) -> Result<impl server::Transport + use<>> {
    #[cfg(unix)]
    {
        unix::UnixServerTransport::bind(allowed_owner)
    }

    #[cfg(windows)]
    {
        windows::PipeServerTransport::bind(allowed_owner)
    }
}
