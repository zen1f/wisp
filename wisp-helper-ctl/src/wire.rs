use anyhow::{Result, anyhow};
use serde::{Deserialize, Serialize};

use crate::model::{SessionSpec, Snapshot, TrafficSpeed};

pub(crate) const CONTROL_SOCKET: &str = "/var/run/wisp.sock";
pub(crate) const HELPER_LABEL: &str = "io.github.zen1f.wisp.helper";
pub(crate) const HELPER_BIN: &str = "/Library/PrivilegedHelperTools/io.github.zen1f.wisp.helper";
pub(crate) const HELPER_PLIST: &str = "/Library/LaunchDaemons/io.github.zen1f.wisp.helper.plist";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct HelperInfo {
    pub(crate) version: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub(crate) enum ControlCmd {
    Start(Box<SessionSpec>),
    Stop,
    QueryStatus,
    QuerySpeed,
    QueryInfo,
}

#[derive(Debug, Serialize, Deserialize)]
pub(crate) enum ControlResponse {
    Ok,
    Err(String),
    Status(Option<Snapshot>),
    Speed(Option<TrafficSpeed>),
    Info(HelperInfo),
}

impl ControlResponse {
    pub(crate) fn into_result(self) -> Result<()> {
        match self {
            Self::Ok | Self::Status(_) | Self::Speed(_) | Self::Info(_) => Ok(()),
            Self::Err(msg) => Err(anyhow!("{msg}")),
        }
    }
}
