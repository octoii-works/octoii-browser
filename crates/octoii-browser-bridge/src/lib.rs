//! Native Messaging and same-user Unix-socket transport for explicitly leased Chromium tabs.

mod audit_fanout;
mod audit_log;
mod client;
mod control;
mod control_contract;
mod daemon;
mod grants;
mod lease;
mod protocol;
mod socket;

pub use audit_fanout::AuditFanout;
pub use audit_log::JsonlAuditSink;
pub use client::BridgeClient;
pub use control::{CONTROL_MAX_FRAME, ControlClient, ControlServer};
pub use control_contract::*;
pub use daemon::BridgeDaemon;
pub use grants::OriginGrants;
pub use protocol::{
    BRIDGE_MAX_FRAME, BridgeEvent, BridgeFrame, BridgeMethod, EXTENSION_MAX_FRAME, PROTOCOL_VERSION, Selection, read_frame, write_frame,
};
pub use socket::socket_path;
