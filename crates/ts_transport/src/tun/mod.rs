mod async_tokio;
mod config;
#[cfg(any(target_os = "linux", test))]
mod linux_affinity;
#[cfg(any(target_os = "linux", test))]
mod offload;
mod sys;

pub use async_tokio::{AsyncTunTransport, select_tun_tx_queue};
pub use config::Config;
pub use sys::{AsyncTunDevice, MAX_TUN_QUEUES, SyncTunDevice};

/// Errors that may be encountered during tun operations.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// An IO error was encountered.
    #[error(transparent)]
    IoError(#[from] std::io::Error),

    /// Tried to create a tun device without sufficient permissions.
    #[error("only root user can create a TUN interface")]
    RootUserRequired,
}
