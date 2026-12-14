use alloc::sync::Arc;
use core::{
    pin::Pin,
    task::{Context, Poll},
};

use bytes::BytesMut;
use ts_transport::tun::{AsyncTunDevice, SyncTunDevice};

use crate::netcore::{
    smoltcp,
    smoltcp::{phy::DeviceCapabilities, time::Instant},
};

/// TUN device implementing [`smoltcp::phy::Device`], wrapping [`SyncTunDevice`].
pub struct TunRsDevice {
    tun: Arc<SyncTunDevice>,
    mtu: u16,
}

/// Async TUN device implementing [`smoltcp::phy::Device`], wrapping [`AsyncTunDevice`].
pub struct TunRsDeviceAsync {
    tun: Arc<AsyncTunDevice>,
    mtu: u16,
}

impl TunRsDevice {
    /// Construct a new tun device with the given `mtu`.
    pub fn new(mtu: u16) -> Result<TunRsDevice, std::io::Error> {
        let dev = SyncTunDevice::open(None, mtu, false, None, None).map_err(|e| match e {
            ts_transport::tun::Error::IoError(io) => io,
            ts_transport::tun::Error::RootUserRequired => {
                std::io::Error::from(std::io::ErrorKind::PermissionDenied)
            }
        })?;
        dev.set_nonblocking(true)?;

        Ok(TunRsDevice {
            tun: Arc::new(dev),
            mtu,
        })
    }

    /// Get a reference to the inner device.
    pub fn inner(&self) -> &SyncTunDevice {
        &self.tun
    }
}

impl From<SyncTunDevice> for TunRsDevice {
    fn from(value: SyncTunDevice) -> Self {
        let mtu = value.mtu();

        Self {
            tun: Arc::new(value),
            mtu,
        }
    }
}

impl TunRsDeviceAsync {
    /// Construct a new tun device with the given `mtu`.
    pub fn new(mtu: u16) -> Result<TunRsDeviceAsync, std::io::Error> {
        let dev = AsyncTunDevice::open(None, mtu, false, None, None).map_err(|e| match e {
            ts_transport::tun::Error::IoError(io) => io,
            ts_transport::tun::Error::RootUserRequired => {
                std::io::Error::from(std::io::ErrorKind::PermissionDenied)
            }
        })?;

        Ok(TunRsDeviceAsync {
            tun: Arc::new(dev),
            mtu,
        })
    }

    /// Get a reference to the inner device.
    pub fn inner(&self) -> &AsyncTunDevice {
        &self.tun
    }
}

impl From<AsyncTunDevice> for TunRsDeviceAsync {
    fn from(value: AsyncTunDevice) -> Self {
        let mtu = value.mtu();

        Self {
            tun: Arc::new(value),
            mtu,
        }
    }
}

impl crate::netcore::AsyncWakeDevice for TunRsDeviceAsync {
    fn poll_rx<'cx>(self: Pin<&mut Self>, cx: &mut Context<'cx>) -> Poll<()> {
        self.tun.poll_read_ready(cx).map(|_| ())
    }

    fn poll_tx<'cx>(self: Pin<&mut Self>, _cx: &mut Context<'cx>) -> Poll<()> {
        // tun is always ready to accept packets
        Poll::Ready(())
    }
}

impl smoltcp::phy::Device for TunRsDevice {
    type RxToken<'a>
        = RxToken
    where
        Self: 'a;

    type TxToken<'a>
        = TxToken
    where
        Self: 'a;

    fn receive(&mut self, timestamp: Instant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let tx = self.transmit(timestamp)?;

        let mut buf = BytesMut::zeroed(self.mtu as _);
        let n = self.tun.try_recv(&mut buf).ok()?;
        buf.truncate(n);

        Some((RxToken(buf.freeze()), tx))
    }

    fn transmit(&mut self, _timestamp: Instant) -> Option<Self::TxToken<'_>> {
        Some(TxToken(self.tun.clone()))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.max_transmission_unit = self.mtu as _;

        caps
    }
}

impl smoltcp::phy::Device for TunRsDeviceAsync {
    type RxToken<'a>
        = RxToken
    where
        Self: 'a;

    type TxToken<'a>
        = TxTokenAsync
    where
        Self: 'a;

    fn receive(&mut self, timestamp: Instant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let tx = self.transmit(timestamp)?;

        let mut buf = BytesMut::zeroed(self.mtu as _);
        let n = self.tun.try_recv(&mut buf).ok()?;
        buf.truncate(n);

        Some((RxToken(buf.freeze()), tx))
    }

    fn transmit(&mut self, _timestamp: Instant) -> Option<Self::TxToken<'_>> {
        Some(TxTokenAsync(self.tun.clone()))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.max_transmission_unit = self.mtu as _;

        caps
    }
}

pub struct RxToken(bytes::Bytes);

impl smoltcp::phy::RxToken for RxToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.0)
    }
}

pub struct TxToken(Arc<SyncTunDevice>);

impl smoltcp::phy::TxToken for TxToken {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut b = BytesMut::zeroed(len);
        let ret = f(&mut b);

        if let Err(e) = self.0.try_send(&b) {
            tracing::error!(error = %e, "writing to tun");
        }

        ret
    }
}

pub struct TxTokenAsync(Arc<AsyncTunDevice>);

impl smoltcp::phy::TxToken for TxTokenAsync {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut b = BytesMut::zeroed(len);
        let ret = f(&mut b);

        if let Err(e) = self.0.try_send(&b) {
            tracing::error!(error = %e, "writing to tun");
        }

        ret
    }
}
