//! Helpers to simplify sending requests.

use alloc::sync::Arc;
use core::{
    borrow::Borrow,
    sync::atomic::{AtomicU8, Ordering},
};

use crate::netcore::{
    Error, SocketId,
    command::{Command, Request, Response},
};

const REPLY_WAITING: u8 = 0;
const REPLY_SENDING: u8 = 1;
const REPLY_SENT: u8 = 2;
const REPLY_CANCELLED: u8 = 3;
const REPLY_TAKEN: u8 = 4;

/// Shared state synchronizing [`ReplySlot::send`] with caller cancellation so a response
/// carrying a newly allocated socket can never be silently dropped in the channel (`[H-11]`).
#[derive(Debug)]
pub struct ReplyState {
    status: AtomicU8,
}

impl ReplyState {
    fn new() -> Self {
        Self {
            status: AtomicU8::new(REPLY_WAITING),
        }
    }

    /// Returns `true` if the caller dropped its receiver/future before consuming the reply.
    pub(crate) fn is_cancelled(&self) -> bool {
        self.status.load(Ordering::Acquire) == REPLY_CANCELLED
    }

    /// Returns `true` if the caller already took ownership of the delivered reply.
    pub(crate) fn is_taken(&self) -> bool {
        self.status.load(Ordering::Acquire) == REPLY_TAKEN
    }
}

fn cancel_reply(rx: &flume::Receiver<Response>, state: &ReplyState) {
    if state.is_taken() {
        return;
    }
    loop {
        match state.status.load(Ordering::Acquire) {
            REPLY_TAKEN | REPLY_CANCELLED => return,
            REPLY_WAITING => {
                if state
                    .status
                    .compare_exchange(
                        REPLY_WAITING,
                        REPLY_CANCELLED,
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    )
                    .is_ok()
                {
                    return;
                }
            }
            REPLY_SENDING => {
                // `ReplySlot::send` is executing a single non-blocking `try_send`; wait for
                // it to finish publishing `SENT` (or `CANCELLED`) before draining `rx`.
                core::hint::spin_loop();
            }
            REPLY_SENT => {
                state.status.store(REPLY_CANCELLED, Ordering::Release);
                drop(rx.try_recv());
                return;
            }
            _ => return,
        }
    }
}

/// Sender half of a race-free oneshot reply slot stored inside [`Request`].
#[derive(Debug)]
pub struct ReplySlot {
    tx: flume::Sender<Response>,
    state: Arc<ReplyState>,
}

/// Receiver half of a race-free oneshot reply slot held by the caller.
pub struct ReplyReceiver {
    rx: flume::Receiver<Response>,
    state: Arc<ReplyState>,
}

/// Construct a paired [`ReplySlot`] and [`ReplyReceiver`].
pub fn reply_pair() -> (ReplySlot, ReplyReceiver) {
    let (tx, rx) = flume::bounded(1);
    let state = Arc::new(ReplyState::new());
    (
        ReplySlot {
            tx,
            state: Arc::clone(&state),
        },
        ReplyReceiver { rx, state },
    )
}

impl ReplySlot {
    /// Returns `true` if the caller is no longer waiting for a response.
    pub fn is_disconnected(&self) -> bool {
        self.state.is_cancelled() || self.tx.is_disconnected()
    }

    /// Deliver `resp` to the waiting caller, or return `Err(resp)` if the caller already dropped.
    ///
    /// On `Ok(Some(state))`, the response was placed into the slot while the caller was still
    /// live; callers delivering resource-bearing responses retain `state` and reclaim the resource
    /// if `state` transitions to `CANCELLED` (dropped unread) instead of `TAKEN`.
    pub fn send(self, resp: Response) -> Result<Option<Arc<ReplyState>>, Response> {
        if self
            .state
            .status
            .compare_exchange(
                REPLY_WAITING,
                REPLY_SENDING,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_err()
        {
            return Err(resp);
        }
        match self.tx.try_send(resp) {
            Ok(()) => {
                // `try_send` succeeded; transition `SENDING -> SENT`. If `recv_async` already
                // raced ahead and marked `TAKEN`, we can skip tracking the entry completely.
                match self.state.status.compare_exchange(
                    REPLY_SENDING,
                    REPLY_SENT,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                ) {
                    Ok(_) => Ok(Some(self.state)),
                    Err(_) => Ok(None),
                }
            }
            Err(flume::TrySendError::Disconnected(resp)) | Err(flume::TrySendError::Full(resp)) => {
                self.state.status.store(REPLY_CANCELLED, Ordering::Release);
                Err(resp)
            }
        }
    }
}

impl ReplyReceiver {
    fn recv_blocking(self) -> Result<Response, ChannelClosedError> {
        let res = self.rx.recv().map_err(|_| ChannelClosedError);
        if res.is_ok() {
            self.state.status.store(REPLY_TAKEN, Ordering::Release);
        }
        res
    }

    #[cfg(test)]
    pub(crate) fn try_recv(&self) -> Result<Response, flume::TryRecvError> {
        let res = self.rx.try_recv();
        if res.is_ok() {
            self.state.status.store(REPLY_TAKEN, Ordering::Release);
        }
        res
    }

    #[cfg(test)]
    pub(crate) fn is_empty(&self) -> bool {
        self.rx.is_empty()
    }
}

impl Drop for ReplyReceiver {
    fn drop(&mut self) {
        cancel_reply(&self.rx, &self.state);
    }
}

/// Helper trait to abstract over [`flume::Sender`] and [`flume::WeakSender`].
pub trait UpgradableChannel {
    /// Attempt to upgrade this value to [`flume::Sender`].
    fn upgrade(&self) -> Result<impl Borrow<flume::Sender<Request>>, ChannelClosedError>;
}

/// An error signifying that the remote end of the channel has closed.
#[derive(Debug, thiserror::Error, Clone, Copy, Eq, PartialEq)]
#[error("the remote end of the channel has closed")]
pub struct ChannelClosedError;

impl From<ChannelClosedError> for Error {
    fn from(_: ChannelClosedError) -> Self {
        Error::Internal(crate::netcore::InternalErrorKind::InternalChannelClosed)
    }
}

#[cfg(feature = "std")]
impl From<ChannelClosedError> for std::io::Error {
    fn from(_: ChannelClosedError) -> Self {
        std::io::ErrorKind::BrokenPipe.into()
    }
}

impl UpgradableChannel for flume::Sender<Request> {
    fn upgrade(&self) -> Result<impl Borrow<flume::Sender<Request>>, ChannelClosedError> {
        Ok(self)
    }
}

impl UpgradableChannel for flume::WeakSender<Request> {
    fn upgrade(&self) -> Result<impl Borrow<flume::Sender<Request>>, ChannelClosedError> {
        flume::WeakSender::<Request>::upgrade(self).ok_or(ChannelClosedError)
    }
}

impl<T> UpgradableChannel for &T
where
    T: UpgradableChannel + ?Sized,
{
    fn upgrade(&self) -> Result<impl Borrow<flume::Sender<Request>>, ChannelClosedError> {
        T::upgrade(self)
    }
}

/// Synchronously make a request over the given command channel.
///
/// Blocks on command submission and on receipt of a [`Response`].
pub fn request_blocking(
    command_tx: impl UpgradableChannel,
    handle: Option<SocketId>,
    command: impl Into<Command>,
) -> Result<Response, ChannelClosedError> {
    // wrapper to minimize monomorphization impact
    fn _request_blocking(
        command_tx: &flume::Sender<Request>,
        handle: Option<SocketId>,
        command: Command,
    ) -> Result<Response, ChannelClosedError> {
        let (resp_tx, resp_rx) = reply_pair();

        command_tx
            .send(Request {
                handle,
                command,
                resp: resp_tx,
            })
            .map_err(|_| ChannelClosedError)?;

        resp_rx.recv_blocking()
    }

    let ch = command_tx.upgrade()?;
    let ch = ch.borrow();

    _request_blocking(ch, handle, command.into())
}

/// Make a request over the given command channel.
///
/// Blocks on command submission and the receipt of a [`Response`].
pub fn request(
    command_tx: impl UpgradableChannel,
    handle: Option<SocketId>,
    command: impl Into<Command>,
) -> impl Future<Output = Result<Response, Error>> + Send {
    // wrapper to minimize monomorphization impact
    async fn _request(
        command_tx: &flume::Sender<Request>,
        handle: Option<SocketId>,
        command: Command,
    ) -> Result<Response, Error> {
        let (resp_tx, resp_rx) = reply_pair();

        command_tx
            .send_async(Request {
                handle,
                command,
                resp: resp_tx,
            })
            .await?;

        let res = resp_rx.rx.recv_async().await.map_err(Error::from);
        if res.is_ok() {
            resp_rx.state.status.store(REPLY_TAKEN, Ordering::Release);
        }
        // If this future is cancelled before `Ok(resp)` is returned, `resp_rx` drops next and
        // `ReplyReceiver::drop` runs `cancel_reply`, setting `CANCELLED` and draining `rx`.
        res
    }

    // impl Future and the returned async block below are required to do this bit of work upgrading
    // the channel and converting the command outside the async context for lifetime reasons
    let ch = command_tx.upgrade().map(|x| x.borrow().clone());
    let command = command.into();

    async move {
        let ch = ch?;
        _request(&ch, handle, command).await
    }
}

/// Send a request without blocking on the response.
///
/// Returns an error only if the request can't be sent.
///
/// Mainly intended for use in [`Drop`] implementations, as they can't be `async`
/// and it would be frequently be surprising if they blocked the calling thread.
pub fn request_nonblocking(
    command_tx: impl UpgradableChannel,
    handle: Option<SocketId>,
    command: impl Into<Command>,
) -> Result<(), ChannelClosedError> {
    // wrapper to minimize monomorphization impact
    fn _request_nonblocking(
        command_tx: &flume::Sender<Request>,
        handle: Option<SocketId>,
        command: Command,
    ) -> Result<(), ChannelClosedError> {
        let (resp_tx, _resp_rx) = reply_pair();

        match command_tx.try_send(Request {
            handle,
            command,
            resp: resp_tx,
        }) {
            Ok(_) => Ok(()),
            // Only possible with an explicitly bounded channel (`Config::command_channel_capacity`).
            Err(flume::TrySendError::Full(request)) => {
                tracing::warn!(
                    command = ?request.command,
                    "netstack command channel full; dropping a fire-and-forget command"
                );
                Ok(())
            }
            Err(flume::TrySendError::Disconnected(_)) => Err(ChannelClosedError),
        }
    }

    let ch = command_tx.upgrade()?;
    let ch = ch.borrow();

    _request_nonblocking(ch, handle, command.into())
}
