pub use crate::netcore;

#[doc(inline)]
pub use crate::netcore::smoltcp::wire::IpProtocol;

/// Provide internal `request` and `request_async` helper methods for sockets, wrapping
/// [`crate::netcore::request_blocking`] and [`crate::netcore::request`]. Automatically passes
/// the internal socket `handle` and wraps/unwraps request and response types.
macro_rules! socket_requestor_impl {
    () => {
        fn request_blocking(
            &self,
            command: impl Into<$crate::netcore::Command>,
        ) -> Result<$crate::netcore::Response, $crate::netcore::ChannelClosedError> {
            $crate::netcore::HasChannel::request_blocking(&self.sender, Some(self.handle), command)
        }

        #[allow(dead_code)]
        async fn request(
            &self,
            command: impl Into<$crate::netcore::Command>,
        ) -> Result<$crate::netcore::Response, $crate::netcore::Error> {
            $crate::netcore::HasChannel::request(&self.sender, Some(self.handle), command).await
        }
    };
}

mod create_socket;
pub use create_socket::CreateSocket;

pub mod ping;
mod raw;
mod tcp;
mod udp;

pub use ping::PingError;
#[cfg(feature = "tokio")]
pub use ping::ping;
pub use raw::RawSocket;
pub use tcp::{TcpListener, TcpStream};
pub use udp::UdpSocket;
