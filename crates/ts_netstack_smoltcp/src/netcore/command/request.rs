//! Helpers to simplify sending requests.

use alloc::{boxed::Box, sync::Arc};
use core::{
    borrow::Borrow,
    cell::UnsafeCell,
    fmt::{Debug, Formatter},
    future::Future,
    pin::Pin,
    sync::atomic::{AtomicU8, Ordering},
    task::{Context, Poll},
};
use futures_util::task::AtomicWaker;

use crate::netcore::{
    Error, SocketId,
    command::{Command, Request, Response},
};

const REPLY_WAITING: u8 = 0;
const REPLY_SENDING: u8 = 1;
const REPLY_SENT: u8 = 2;
const REPLY_CANCELLED: u8 = 3;
const REPLY_TAKEN: u8 = 4;
const REPLY_CLOSED: u8 = 5;

/// Shared single-shot oneshot cell synchronizing [`ReplySlot::send`] with caller reception and
/// cancellation without allocating a secondary `flume` channel (`[H-11]`).
pub struct ReplyState {
    status: AtomicU8,
    waker: AtomicWaker,
    value: UnsafeCell<Option<Response>>,
    #[cfg(feature = "std")]
    blocking_waiter: core::sync::atomic::AtomicBool,
    #[cfg(feature = "std")]
    blocking_mu: std::sync::Mutex<()>,
    #[cfg(feature = "std")]
    blocking_cv: std::sync::Condvar,
}

// SAFETY: `Response` is `Send`, and access to `value` is strictly serialized by atomic `status`
// transitions:
// - Only the thread winning `CAS(WAITING -> SENDING)` writes `Some(resp)` into `value`, publishing
//   it via `Release`/`SeqCst` store of `REPLY_SENT`.
// - Only the single thread winning `CAS(SENT -> TAKEN)` or `CAS(SENT -> CANCELLED)` (with
//   `AcqRel` ordering) reads/takes `value`; both `TAKEN` and `CANCELLED` are terminal states.
unsafe impl Send for ReplyState {}
// SAFETY: See `Send` safety proof above; shared references only coordinate through atomic `status`
// transitions and `AtomicWaker` / `Mutex`+`Condvar`.
unsafe impl Sync for ReplyState {}

impl Debug for ReplyState {
    fn fmt(&self, f: &mut Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ReplyState")
            .field("status", &self.status.load(Ordering::Relaxed))
            .finish()
    }
}

impl ReplyState {
    fn new() -> Self {
        Self {
            status: AtomicU8::new(REPLY_WAITING),
            waker: AtomicWaker::new(),
            value: UnsafeCell::new(None),
            #[cfg(feature = "std")]
            blocking_waiter: core::sync::atomic::AtomicBool::new(false),
            #[cfg(feature = "std")]
            blocking_mu: std::sync::Mutex::new(()),
            #[cfg(feature = "std")]
            blocking_cv: std::sync::Condvar::new(),
        }
    }

    fn reset_exclusive(&mut self) {
        *self.value.get_mut() = None;
        *self.status.get_mut() = REPLY_WAITING;
        #[cfg(feature = "std")]
        {
            *self.blocking_waiter.get_mut() = false;
        }
    }

    #[inline]
    fn notify_waiters(&self) {
        self.waker.wake();
        #[cfg(feature = "std")]
        if self.blocking_waiter.load(Ordering::SeqCst) {
            let _guard = self
                .blocking_mu
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            self.blocking_cv.notify_all();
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

#[inline]
fn try_take_sent(state: &ReplyState) -> Option<Response> {
    if state
        .status
        .compare_exchange(REPLY_SENT, REPLY_TAKEN, Ordering::AcqRel, Ordering::Acquire)
        .is_ok()
    {
        // SAFETY: Winning `CAS(REPLY_SENT -> REPLY_TAKEN)` with `Acquire` synchronizes-with
        // `ReplySlot::send`'s publication of `REPLY_SENT` and grants unique ownership of `value`
        // (`REPLY_TAKEN` is terminal).
        unsafe { (*state.value.get()).take() }
    } else {
        None
    }
}

fn cancel_reply(state: &ReplyState) {
    if state.is_taken() {
        return;
    }
    loop {
        match state.status.load(Ordering::Acquire) {
            REPLY_TAKEN | REPLY_CANCELLED | REPLY_CLOSED => return,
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
                // `ReplySlot::send` is executing a single pointer write into `value`; spin until it
                // publishes `REPLY_SENT`.
                core::hint::spin_loop();
            }
            REPLY_SENT => {
                if state
                    .status
                    .compare_exchange(
                        REPLY_SENT,
                        REPLY_CANCELLED,
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    )
                    .is_ok()
                {
                    // SAFETY: Winning `CAS(REPLY_SENT -> REPLY_CANCELLED)` with `Acquire`
                    // synchronizes-with `ReplySlot::send` and grants unique ownership of `value`
                    // (`REPLY_CANCELLED` is terminal).
                    let dropped = unsafe { (*state.value.get()).take() };
                    drop(dropped);
                    return;
                }
            }
            _ => return,
        }
    }
}

#[inline]
fn poll_reply_slot(
    state: &ReplyState,
    cx: &mut Context<'_>,
) -> Poll<Result<Response, ChannelClosedError>> {
    match state.status.load(Ordering::Acquire) {
        REPLY_SENT => {
            return match try_take_sent(state) {
                Some(resp) => Poll::Ready(Ok(resp)),
                None => Poll::Ready(Err(ChannelClosedError)),
            };
        }
        REPLY_CLOSED | REPLY_CANCELLED => return Poll::Ready(Err(ChannelClosedError)),
        _ => {}
    }

    state.waker.register(cx.waker());

    match state.status.load(Ordering::Acquire) {
        REPLY_SENT => match try_take_sent(state) {
            Some(resp) => Poll::Ready(Ok(resp)),
            None => Poll::Ready(Err(ChannelClosedError)),
        },
        REPLY_CLOSED | REPLY_CANCELLED => Poll::Ready(Err(ChannelClosedError)),
        _ => Poll::Pending,
    }
}

fn recv_reply_blocking(state: &ReplyState) -> Result<Response, ChannelClosedError> {
    for _ in 0..32 {
        match state.status.load(Ordering::Acquire) {
            REPLY_SENT => return try_take_sent(state).ok_or(ChannelClosedError),
            REPLY_CLOSED | REPLY_CANCELLED => return Err(ChannelClosedError),
            _ => core::hint::spin_loop(),
        }
    }
    #[cfg(feature = "std")]
    {
        let mut guard = state
            .blocking_mu
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state.blocking_waiter.store(true, Ordering::SeqCst);
        loop {
            match state.status.load(Ordering::SeqCst) {
                REPLY_SENT => {
                    drop(guard);
                    return try_take_sent(state).ok_or(ChannelClosedError);
                }
                REPLY_CLOSED | REPLY_CANCELLED => return Err(ChannelClosedError),
                _ => {
                    guard = state
                        .blocking_cv
                        .wait(guard)
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                }
            }
        }
    }
    #[cfg(not(feature = "std"))]
    loop {
        match state.status.load(Ordering::Acquire) {
            REPLY_SENT => return try_take_sent(state).ok_or(ChannelClosedError),
            REPLY_CLOSED | REPLY_CANCELLED => return Err(ChannelClosedError),
            _ => core::hint::spin_loop(),
        }
    }
}

/// Sender half of a race-free oneshot reply slot stored inside [`Request`].
#[derive(Debug)]
pub struct ReplySlot {
    state: Option<Arc<ReplyState>>,
}

/// Receiver half of a race-free oneshot reply slot held by the caller.
pub struct ReplyReceiver {
    state: Arc<ReplyState>,
}

/// Construct a paired [`ReplySlot`] and [`ReplyReceiver`].
pub fn reply_pair() -> (ReplySlot, ReplyReceiver) {
    let state = Arc::new(ReplyState::new());
    (
        ReplySlot {
            state: Some(Arc::clone(&state)),
        },
        ReplyReceiver { state },
    )
}

impl ReplySlot {
    const fn cancelled() -> Self {
        Self { state: None }
    }

    /// Returns `true` if the caller is no longer waiting for a response.
    #[inline]
    pub fn is_disconnected(&self) -> bool {
        self.state.as_ref().is_none_or(|state| state.is_cancelled())
    }

    /// Deliver `resp` to the waiting caller, or return `Err(resp)` if the caller already dropped.
    ///
    /// On `Ok(Some(state))`, the response was placed into the slot while the caller was still
    /// live; callers delivering resource-bearing responses retain `state` and reclaim the resource
    /// if `state` transitions to `CANCELLED` (dropped unread) instead of `TAKEN`.
    #[inline]
    pub fn send(self, resp: Response) -> Result<Option<Arc<ReplyState>>, Response> {
        self.send_tracked(resp, true)
    }

    /// Deliver `resp` to the waiting caller, retaining `Arc<ReplyState>` only when `track_state`
    /// is `true`.
    ///
    /// When `track_state` is `false` (all steady-state `Send`/`Recv` commands), `ReplySlot` drops
    /// its `Arc<ReplyState>` reference *before* invoking `waker.wake()` so a woken caller on
    /// another core immediately observes `Arc::strong_count == 1` in [`ReusableReply`] without
    /// refcount contention or fallback reallocation.
    #[inline]
    pub fn send_tracked(
        mut self,
        resp: Response,
        track_state: bool,
    ) -> Result<Option<Arc<ReplyState>>, Response> {
        let Some(state) = self.state.take() else {
            return Err(resp);
        };
        if state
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
        // SAFETY: Winning `CAS(REPLY_WAITING -> REPLY_SENDING)` grants exclusive mutable access to
        // `state.value`; readers only access `value` after observing `REPLY_SENT` below.
        unsafe {
            *state.value.get() = Some(resp);
        }
        #[cfg(feature = "std")]
        state.status.store(REPLY_SENT, Ordering::SeqCst);
        #[cfg(not(feature = "std"))]
        state.status.store(REPLY_SENT, Ordering::Release);

        let waker = state.waker.take();
        #[cfg(feature = "std")]
        if state.blocking_waiter.load(Ordering::SeqCst) {
            let _guard = state
                .blocking_mu
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            state.blocking_cv.notify_all();
        }

        let tracked = if !track_state || state.is_taken() {
            drop(state);
            None
        } else {
            Some(state)
        };
        if let Some(waker) = waker {
            waker.wake();
        }
        Ok(tracked)
    }
}

impl Drop for ReplySlot {
    fn drop(&mut self) {
        let Some(state) = self.state.take() else {
            return;
        };
        if state.status.load(Ordering::Relaxed) == REPLY_WAITING
            && state
                .status
                .compare_exchange(
                    REPLY_WAITING,
                    REPLY_CLOSED,
                    Ordering::SeqCst,
                    Ordering::Acquire,
                )
                .is_ok()
        {
            state.notify_waiters();
        }
    }
}

impl ReplyReceiver {
    fn recv_blocking(self) -> Result<Response, ChannelClosedError> {
        recv_reply_blocking(&self.state)
    }

    async fn recv_async(self) -> Result<Response, ChannelClosedError> {
        core::future::poll_fn(|cx| poll_reply_slot(&self.state, cx)).await
    }

    #[cfg(test)]
    pub(crate) fn try_recv(&self) -> Result<Response, flume::TryRecvError> {
        match self.state.status.load(Ordering::Acquire) {
            REPLY_SENT => try_take_sent(&self.state).ok_or(flume::TryRecvError::Disconnected),
            REPLY_CLOSED | REPLY_CANCELLED => Err(flume::TryRecvError::Disconnected),
            _ => Err(flume::TryRecvError::Empty),
        }
    }

    #[cfg(test)]
    pub(crate) fn is_empty(&self) -> bool {
        self.state.status.load(Ordering::Acquire) != REPLY_SENT
    }
}

impl Drop for ReplyReceiver {
    fn drop(&mut self) {
        cancel_reply(&self.state);
    }
}

/// Reusable single-waiter reply slot avoiding per-packet `Arc<ReplyState>` heap allocations once
/// the previous request has settled.
#[derive(Debug)]
pub struct ReusableReply {
    state: Arc<ReplyState>,
}

impl Default for ReusableReply {
    fn default() -> Self {
        Self::new()
    }
}

impl ReusableReply {
    /// Allocate a new reusable reply slot.
    pub fn new() -> Self {
        Self {
            state: Arc::new(ReplyState::new()),
        }
    }

    #[inline]
    fn prepare_slot(&mut self) -> ReplySlot {
        if let Some(st) = Arc::get_mut(&mut self.state) {
            st.reset_exclusive();
        } else {
            *self = Self::new();
        }
        ReplySlot {
            state: Some(Arc::clone(&self.state)),
        }
    }

    /// Submit `command` asynchronously and await its response, reusing `self` with full drop/cancel
    /// safety and zero steady-state allocations.
    pub async fn request(
        &mut self,
        command_tx: impl UpgradableChannel,
        handle: Option<SocketId>,
        command: impl Into<Command>,
    ) -> Result<Response, Error> {
        struct CancelGuard<'a> {
            state: &'a ReplyState,
            armed: bool,
        }
        impl Drop for CancelGuard<'_> {
            fn drop(&mut self) {
                if self.armed {
                    cancel_reply(self.state);
                }
            }
        }

        let upgraded = command_tx.upgrade()?;
        let ch = upgraded.borrow();
        let resp = self.prepare_slot();
        let req = Request {
            handle,
            command: command.into(),
            resp,
        };
        let mut guard = CancelGuard {
            state: &self.state,
            armed: true,
        };
        match ch.try_send(req) {
            Ok(()) => {}
            Err(flume::TrySendError::Full(req)) => {
                ch.send_async(req).await?;
            }
            Err(flume::TrySendError::Disconnected(_)) => {
                return Err(ChannelClosedError.into());
            }
        }
        let res = core::future::poll_fn(|cx| poll_reply_slot(guard.state, cx))
            .await
            .map_err(Error::from);
        if res.is_ok() {
            guard.armed = false;
        }
        res
    }

    /// Start an unboxed pollable request (used by `TcpStream::poll_read` / `poll_write`).
    pub fn start_in_flight(
        mut self,
        command_tx: impl UpgradableChannel,
        handle: Option<SocketId>,
        command: impl Into<Command>,
    ) -> Result<InFlightRequest, (Self, Error)> {
        let ch = match command_tx.upgrade() {
            Ok(c) => c.borrow().clone(),
            Err(e) => return Err((self, e.into())),
        };
        let resp = self.prepare_slot();
        let req = Request {
            handle,
            command: command.into(),
            resp,
        };
        match ch.try_send(req) {
            Ok(()) => Ok(InFlightRequest {
                phase: InFlightPhase::Receiving,
                slot: Some(self),
            }),
            Err(flume::TrySendError::Full(req)) => Ok(InFlightRequest {
                phase: InFlightPhase::Sending(Box::new(ch.into_send_async(req))),
                slot: Some(self),
            }),
            Err(flume::TrySendError::Disconnected(_)) => {
                cancel_reply(&self.state);
                Err((self, ChannelClosedError.into()))
            }
        }
    }
}

const POOL_SLOT_EMPTY: u8 = 0;
const POOL_SLOT_BUSY: u8 = 1;
const POOL_SLOT_FULL: u8 = 2;
const REPLY_POOL_CAP: usize = 4;

struct ReplyPoolSlot {
    tag: AtomicU8,
    item: UnsafeCell<Option<ReusableReply>>,
}

impl ReplyPoolSlot {
    const fn new() -> Self {
        Self {
            tag: AtomicU8::new(POOL_SLOT_EMPTY),
            item: UnsafeCell::new(None),
        }
    }
}

/// Lock-free 4-slot [`ReusableReply`] cache for shared `&self` socket handles (`UdpSocket`).
pub struct ReplyPool {
    slots: [ReplyPoolSlot; REPLY_POOL_CAP],
}

// SAFETY: `ReusableReply` is `Send`, and each `ReplyPoolSlot` serializes access to `item` through
// `POOL_SLOT_EMPTY -> POOL_SLOT_BUSY -> POOL_SLOT_FULL` atomic `CAS`/`Release` transitions.
unsafe impl Send for ReplyPool {}
// SAFETY: Concurrent callers claim exclusive access to a slot via `CAS(_ -> POOL_SLOT_BUSY)` with
// `Acquire` ordering before touching `item` and release via `Release` store.
unsafe impl Sync for ReplyPool {}

impl Default for ReplyPool {
    fn default() -> Self {
        Self::new()
    }
}

impl ReplyPool {
    /// Construct an empty 4-slot reply pool (`0` heap allocations).
    pub const fn new() -> Self {
        Self {
            slots: [
                ReplyPoolSlot::new(),
                ReplyPoolSlot::new(),
                ReplyPoolSlot::new(),
                ReplyPoolSlot::new(),
            ],
        }
    }

    /// Pop a cached [`ReusableReply`], or allocate a fresh one if the pool is empty.
    #[inline]
    pub fn acquire(&self) -> ReusableReply {
        for slot in &self.slots {
            if slot.tag.load(Ordering::Relaxed) == POOL_SLOT_FULL
                && slot
                    .tag
                    .compare_exchange(
                        POOL_SLOT_FULL,
                        POOL_SLOT_BUSY,
                        Ordering::Acquire,
                        Ordering::Relaxed,
                    )
                    .is_ok()
            {
                // SAFETY: Winning `CAS(FULL -> BUSY)` with `Acquire` synchronizes-with `release`'s
                // `Release` store of `POOL_SLOT_FULL` and grants exclusive access until we store
                // `POOL_SLOT_EMPTY` below.
                let reply = unsafe { (*slot.item.get()).take() };
                slot.tag.store(POOL_SLOT_EMPTY, Ordering::Release);
                if let Some(reply) = reply {
                    return reply;
                }
            }
        }
        ReusableReply::new()
    }

    /// Return a settled [`ReusableReply`] to the pool if a slot is free.
    #[inline]
    pub fn release(&self, reply: ReusableReply) {
        for slot in &self.slots {
            if slot.tag.load(Ordering::Relaxed) == POOL_SLOT_EMPTY
                && slot
                    .tag
                    .compare_exchange(
                        POOL_SLOT_EMPTY,
                        POOL_SLOT_BUSY,
                        Ordering::Acquire,
                        Ordering::Relaxed,
                    )
                    .is_ok()
            {
                // SAFETY: Winning `CAS(EMPTY -> BUSY)` with `Acquire` synchronizes-with `acquire`'s
                // `Release` store of `POOL_SLOT_EMPTY` and grants exclusive access until we store
                // `POOL_SLOT_FULL` below.
                unsafe {
                    *slot.item.get() = Some(reply);
                }
                slot.tag.store(POOL_SLOT_FULL, Ordering::Release);
                return;
            }
        }
    }
}

#[derive(Debug)]
enum InFlightPhase {
    // Boxed so `InFlightRequest` stays 16 bytes (2 words) on the hot `Receiving` path instead of
    // inflating `TcpStream` by 2 × `sizeof(SendFut<Request>)`.
    Sending(Box<flume::r#async::SendFut<'static, Request>>),
    Receiving,
    Done,
}

/// Unboxed state machine for an in-flight netstack command, eliminating `Box::pin` and
/// `flume::RecvFut` hook allocations on `AsyncRead::poll_read` and `AsyncWrite::poll_write`.
#[derive(Debug)]
pub struct InFlightRequest {
    phase: InFlightPhase,
    slot: Option<ReusableReply>,
}

impl InFlightRequest {
    /// Poll the in-flight request toward completion.
    pub fn poll(&mut self, cx: &mut Context<'_>) -> Poll<Result<Response, Error>> {
        loop {
            match &mut self.phase {
                InFlightPhase::Sending(fut) => match Pin::new(&mut **fut).poll(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Ok(())) => {
                        self.phase = InFlightPhase::Receiving;
                    }
                    Poll::Ready(Err(_)) => {
                        self.phase = InFlightPhase::Done;
                        if let Some(slot) = self.slot.as_ref() {
                            cancel_reply(&slot.state);
                        }
                        return Poll::Ready(Err(ChannelClosedError.into()));
                    }
                },
                InFlightPhase::Receiving => {
                    let Some(slot) = self.slot.as_ref() else {
                        self.phase = InFlightPhase::Done;
                        return Poll::Ready(Err(ChannelClosedError.into()));
                    };
                    return match poll_reply_slot(&slot.state, cx) {
                        Poll::Pending => Poll::Pending,
                        Poll::Ready(Ok(resp)) => {
                            self.phase = InFlightPhase::Done;
                            Poll::Ready(Ok(resp))
                        }
                        Poll::Ready(Err(e)) => {
                            self.phase = InFlightPhase::Done;
                            cancel_reply(&slot.state);
                            Poll::Ready(Err(e.into()))
                        }
                    };
                }
                InFlightPhase::Done => {
                    return Poll::Ready(Err(ChannelClosedError.into()));
                }
            }
        }
    }

    /// Reclaim the underlying [`ReusableReply`] once [`Self::poll`] has returned `Poll::Ready`.
    pub fn into_reusable(mut self) -> Option<ReusableReply> {
        if !matches!(self.phase, InFlightPhase::Done) {
            self.phase = InFlightPhase::Done;
            if let Some(slot) = self.slot.take() {
                cancel_reply(&slot.state);
            }
            return None;
        }
        self.slot.take()
    }
}

impl Drop for InFlightRequest {
    fn drop(&mut self) {
        if !matches!(self.phase, InFlightPhase::Done) {
            self.phase = InFlightPhase::Done;
            if let Some(slot) = self.slot.take() {
                cancel_reply(&slot.state);
            }
        }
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
        let req = Request {
            handle,
            command,
            resp: resp_tx,
        };
        match command_tx.try_send(req) {
            Ok(()) => {}
            Err(flume::TrySendError::Full(req)) => {
                command_tx.send_async(req).await?;
            }
            Err(flume::TrySendError::Disconnected(_)) => {
                return Err(ChannelClosedError.into());
            }
        }

        // If this future is cancelled before `Ok(resp)` is returned, `resp_rx` drops next and
        // `ReplyReceiver::drop` runs `cancel_reply`, setting `CANCELLED` and dropping any unread value.
        resp_rx.recv_async().await.map_err(Error::from)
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
        match command_tx.try_send(Request {
            handle,
            command,
            resp: ReplySlot::cancelled(),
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::netcore::command::stack_control;
    use futures_util::task::noop_waker;

    #[test]
    fn reusable_reply_reuses_arc_state_and_isolates_cancelled_or_dropped_slots() {
        let (cmd_tx, cmd_rx) = flume::unbounded::<Request>();
        let reusable = ReusableReply::new();
        let first_ptr = Arc::as_ptr(&reusable.state);

        // 1) Completed in-flight request reuses the exact same `Arc<ReplyState>` on the next turn.
        let mut op1 = reusable
            .start_in_flight(
                &cmd_tx,
                None,
                stack_control::Command::SetAnyIp { enabled: true },
            )
            .expect("channel open");
        let waker = noop_waker();
        let mut cx = Context::from_waker(&waker);
        assert!(op1.poll(&mut cx).is_pending());

        let req1 = cmd_rx.try_recv().expect("req1 queued");
        assert!(req1.resp.send(Response::Ok).is_ok());
        assert!(matches!(op1.poll(&mut cx), Poll::Ready(Ok(Response::Ok))));

        let mut reusable = op1.into_reusable().expect("reusable recovered");
        let slot2 = reusable.prepare_slot();
        assert_eq!(
            Arc::as_ptr(&reusable.state),
            first_ptr,
            "settled ReusableReply must reuse its existing Arc<ReplyState> allocation in place"
        );
        drop(slot2);

        // 2) Dropping `InFlightRequest` mid-flight marks the live `ReplySlot` cancelled; if a new
        //    request starts while `Netstack` still holds the old `ReplySlot`, it isolates into a
        //    fresh `Arc<ReplyState>`.
        let mut op_cancel = reusable
            .start_in_flight(
                &cmd_tx,
                None,
                stack_control::Command::SetAnyIp { enabled: false },
            )
            .expect("channel open");
        assert!(op_cancel.poll(&mut cx).is_pending());
        let req_cancel = cmd_rx.try_recv().expect("cancelled req queued");
        drop(op_cancel);
        assert!(
            req_cancel.resp.is_disconnected(),
            "dropping InFlightRequest must cancel the outstanding ReplySlot"
        );
        assert!(
            req_cancel.resp.send(Response::Ok).is_err(),
            "sending to a cancelled ReplySlot must return Err(resp)"
        );

        // 3) Dropping `ReplySlot` without calling `send()` wakes a waiting `InFlightRequest` with
        //    `ChannelClosedError` instead of hanging forever.
        let pool = ReplyPool::new();
        let fresh = pool.acquire();
        let mut op_closed = fresh
            .start_in_flight(
                &cmd_tx,
                None,
                stack_control::Command::SetAnyIp { enabled: true },
            )
            .expect("channel open");
        assert!(op_closed.poll(&mut cx).is_pending());
        let req_closed = cmd_rx.try_recv().expect("closed req queued");
        drop(req_closed);
        assert!(matches!(
            op_closed.poll(&mut cx),
            Poll::Ready(Err(Error::Internal(
                crate::netcore::InternalErrorKind::InternalChannelClosed
            )))
        ));

        // 4) `ReplyPool` round-trips settled `ReusableReply` slots without reallocating.
        let r = ReusableReply::new();
        let p = Arc::as_ptr(&r.state);
        pool.release(r);
        let r2 = pool.acquire();
        assert_eq!(Arc::as_ptr(&r2.state), p);
    }

    #[test]
    fn concurrent_reply_pool_and_oneshot_races_are_data_race_free() {
        let pool = Arc::new(ReplyPool::new());
        let (cmd_tx, cmd_rx) = flume::unbounded::<Request>();
        let rounds: usize = if cfg!(miri) { 12 } else { 200 };

        let responder = std::thread::spawn(move || {
            while let Ok(req) = cmd_rx.recv() {
                drop(req.resp.send_tracked(Response::Ok, false));
            }
        });

        let mut workers = std::vec::Vec::new();
        for t in 0..3usize {
            let pool = Arc::clone(&pool);
            let tx = cmd_tx.clone();
            workers.push(std::thread::spawn(move || {
                let waker = noop_waker();
                let mut cx = Context::from_waker(&waker);
                for i in 0..rounds {
                    if (i + t) % 5 == 0 {
                        // Exercise cancellation racing with `send_tracked`.
                        let slot = pool.acquire();
                        if let Ok(mut op) = slot.start_in_flight(
                            &tx,
                            None,
                            stack_control::Command::SetAnyIp { enabled: true },
                        ) {
                            drop(op.poll(&mut cx));
                            drop(op);
                        }
                    } else if (i + t) % 7 == 0 {
                        // Exercise `request_blocking` across threads.
                        let resp = request_blocking(
                            &tx,
                            None,
                            stack_control::Command::SetAnyIp { enabled: false },
                        )
                        .expect("blocking reply");
                        assert!(matches!(resp, Response::Ok));
                    } else {
                        let slot = pool.acquire();
                        let mut op = slot
                            .start_in_flight(
                                &tx,
                                None,
                                stack_control::Command::SetAnyIp { enabled: true },
                            )
                            .expect("channel open");
                        loop {
                            match op.poll(&mut cx) {
                                Poll::Ready(Ok(Response::Ok)) => break,
                                Poll::Ready(other) => panic!("unexpected reply: {other:?}"),
                                Poll::Pending => std::thread::yield_now(),
                            }
                        }
                        if let Some(reused) = op.into_reusable() {
                            pool.release(reused);
                        }
                    }
                }
            }));
        }
        drop(cmd_tx);
        for w in workers {
            w.join().expect("worker panicked");
        }
        responder.join().expect("responder panicked");
    }
}
