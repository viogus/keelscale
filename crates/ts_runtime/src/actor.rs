//! Minimal, zero-external-dependency pure-Tokio actor and typed message bus runtime.
//!
//! Replaces `kameo` and `kameo_actors` inside `keelscale_runtime` using only `std` and `tokio::sync`
//! (`mpsc`, `oneshot`, `watch`) while preserving the exact bounded/unbounded mailbox backpressure,
//! weak-reference lifetime, startup/shutdown barrier, delegated-reply, stream-pump, and ordered
//! `MessageBus` semantics required by `SecurityGuard`.

use core::{
    any::{Any, TypeId},
    future::Future,
    marker::PhantomData,
    pin::Pin,
    sync::atomic::{AtomicU64, Ordering},
};
use std::{collections::HashMap, sync::Arc};

use futures::{Stream, StreamExt as _};
use tokio::{
    sync::{oneshot, watch},
    task::{AbortHandle, JoinHandle},
};

pub use actor_core::{Actor, ActorId, ActorRef, Spawn, StartupError, WeakActorRef};
pub use error::SendError;
pub use message::{Context, Message, StreamMessage};
pub use recipient::Recipient;
pub use reply::{DelegatedReply, Reply, ReplySender};

/// Error types for actor message delivery.
pub mod error {
    use core::convert::Infallible;

    /// Error returned when delivering or awaiting an actor message fails.
    #[derive(Clone, PartialEq, Eq)]
    pub enum SendError<M = (), E = Infallible> {
        /// The target actor is no longer running (mailbox closed before enqueue).
        ActorNotRunning(M),
        /// The actor stopped or dropped its reply channel before sending a response.
        ActorStopped,
        /// The target actor's bounded mailbox was full (`try_send`).
        MailboxFull(M),
        /// The actor's message handler returned an application-level `Err(E)`.
        HandlerError(E),
        /// The request timed out before completion.
        Timeout(Option<M>),
    }

    impl<M, E> core::fmt::Debug for SendError<M, E>
    where
        E: core::fmt::Debug,
    {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            match self {
                Self::ActorNotRunning(_) => f
                    .debug_tuple("ActorNotRunning")
                    .field(&core::any::type_name::<M>())
                    .finish(),
                Self::ActorStopped => f.write_str("ActorStopped"),
                Self::MailboxFull(_) => f
                    .debug_tuple("MailboxFull")
                    .field(&core::any::type_name::<M>())
                    .finish(),
                Self::HandlerError(err) => f.debug_tuple("HandlerError").field(err).finish(),
                Self::Timeout(_) => f
                    .debug_tuple("Timeout")
                    .field(&core::any::type_name::<M>())
                    .finish(),
            }
        }
    }

    impl<M, E> core::fmt::Display for SendError<M, E>
    where
        E: core::fmt::Display,
    {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            match self {
                Self::ActorNotRunning(_) => write!(f, "actor not running"),
                Self::ActorStopped => write!(f, "actor stopped before replying"),
                Self::MailboxFull(_) => write!(f, "actor mailbox full"),
                Self::HandlerError(err) => write!(f, "handler error: {err}"),
                Self::Timeout(_) => write!(f, "actor request timed out"),
            }
        }
    }

    impl<M, E> core::error::Error for SendError<M, E> where E: core::fmt::Debug + core::fmt::Display {}
}

/// Reply trait, delegated-reply channel, and infallibly-replied built-in types.
pub mod reply {
    use core::convert::Infallible;
    use std::{
        collections::{HashMap, HashSet},
        marker::PhantomData,
        sync::Arc,
    };

    use tokio::sync::oneshot;

    /// Outcome contract for [`Message::Reply`](super::Message::Reply).
    ///
    /// Fallible `Result<T, E>` replies split into [`Reply::Ok = T`] and [`Reply::Error = E`],
    /// surfacing `Err(E)` through [`SendError::HandlerError`](super::SendError::HandlerError).
    /// Infallible values (unit, structs, collections, watch receivers) yield `Error = Infallible`.
    pub trait Reply: Send + 'static {
        /// Value returned to callers on `ask` success.
        type Ok: Send + 'static;
        /// Error surfaced via [`SendError::HandlerError`](super::SendError::HandlerError).
        type Error: Send + 'static;

        /// Convert this reply into its wire result, or `None` if a spawned task holds the sender.
        fn into_reply_result(self) -> Option<Result<Self::Ok, Self::Error>>;
    }

    impl<T, E> Reply for Result<T, E>
    where
        T: Send + 'static,
        E: Send + 'static,
    {
        type Ok = T;
        type Error = E;

        fn into_reply_result(self) -> Option<Result<T, E>> {
            Some(self)
        }
    }

    /// Marker reply returned when an actor delegates answering an `ask` to a background task or
    /// pending queue via [`Context::reply_sender`](super::Context::reply_sender).
    #[derive(Debug)]
    pub struct DelegatedReply<T> {
        _marker: PhantomData<fn() -> T>,
    }

    impl<T> DelegatedReply<T> {
        pub(super) fn new() -> Self {
            Self {
                _marker: PhantomData,
            }
        }
    }

    impl<T: Reply> Reply for DelegatedReply<T> {
        type Ok = T::Ok;
        type Error = T::Error;

        fn into_reply_result(self) -> Option<Result<Self::Ok, Self::Error>> {
            None
        }
    }

    /// One-shot sender handed out by [`Context::reply_sender`](super::Context::reply_sender) to
    /// complete a [`DelegatedReply`].
    pub struct ReplySender<T: Reply> {
        pub(super) tx: oneshot::Sender<Result<T::Ok, T::Error>>,
    }

    impl<T: Reply> ReplySender<T> {
        /// Complete the delegated reply. Silently ignores a caller that already dropped its waiter.
        pub fn send(self, value: T) {
            if let Some(result) = value.into_reply_result() {
                drop(self.tx.send(result));
            }
        }
    }

    macro_rules! impl_infallible_reply {
        ($($ty:ty),+ $(,)?) => {
            $(
                impl Reply for $ty {
                    type Ok = Self;
                    type Error = Infallible;

                    fn into_reply_result(self) -> Option<Result<Self::Ok, Self::Error>> {
                        Some(Ok(self))
                    }
                }
            )+
        };
    }

    impl_infallible_reply!(
        (),
        bool,
        u8,
        u16,
        u32,
        u64,
        usize,
        i32,
        i64,
        String,
        tokio::task::AbortHandle,
        crate::dataplane::PacketPumpAbort,
    );

    impl<T: Send + 'static> Reply for Option<T> {
        type Ok = Self;
        type Error = Infallible;

        fn into_reply_result(self) -> Option<Result<Self::Ok, Self::Error>> {
            Some(Ok(self))
        }
    }

    impl<T: Send + 'static> Reply for Vec<T> {
        type Ok = Self;
        type Error = Infallible;

        fn into_reply_result(self) -> Option<Result<Self::Ok, Self::Error>> {
            Some(Ok(self))
        }
    }

    impl<K: Send + 'static, V: Send + 'static, S: Send + 'static> Reply for HashMap<K, V, S> {
        type Ok = Self;
        type Error = Infallible;

        fn into_reply_result(self) -> Option<Result<Self::Ok, Self::Error>> {
            Some(Ok(self))
        }
    }

    impl<T: Send + 'static, S: Send + 'static> Reply for HashSet<T, S> {
        type Ok = Self;
        type Error = Infallible;

        fn into_reply_result(self) -> Option<Result<Self::Ok, Self::Error>> {
            Some(Ok(self))
        }
    }

    impl<T: ?Sized + Send + Sync + 'static> Reply for Arc<T> {
        type Ok = Self;
        type Error = Infallible;

        fn into_reply_result(self) -> Option<Result<Self::Ok, Self::Error>> {
            Some(Ok(self))
        }
    }

    impl<T: Send + Sync + 'static> Reply for tokio::sync::watch::Receiver<T> {
        type Ok = Self;
        type Error = Infallible;

        fn into_reply_result(self) -> Option<Result<Self::Ok, Self::Error>> {
            Some(Ok(self))
        }
    }

    impl<A: Send + 'static> Reply for (A,) {
        type Ok = Self;
        type Error = Infallible;

        fn into_reply_result(self) -> Option<Result<Self::Ok, Self::Error>> {
            Some(Ok(self))
        }
    }

    impl<A: Send + 'static, B: Send + 'static> Reply for (A, B) {
        type Ok = Self;
        type Error = Infallible;

        fn into_reply_result(self) -> Option<Result<Self::Ok, Self::Error>> {
            Some(Ok(self))
        }
    }

    impl<A: Send + 'static, B: Send + 'static, C: Send + 'static> Reply for (A, B, C) {
        type Ok = Self;
        type Error = Infallible;

        fn into_reply_result(self) -> Option<Result<Self::Ok, Self::Error>> {
            Some(Ok(self))
        }
    }

    impl<A: Send + 'static, B: Send + 'static, C: Send + 'static, D: Send + 'static> Reply
        for (A, B, C, D)
    {
        type Ok = Self;
        type Error = Infallible;

        fn into_reply_result(self) -> Option<Result<Self::Ok, Self::Error>> {
            Some(Ok(self))
        }
    }
}

/// Message handling traits and per-invocation [`Context`].
pub mod message {
    use core::future::Future;

    use tokio::sync::oneshot;

    use super::{Actor, ActorRef, DelegatedReply, Reply, ReplySender};

    /// Typed asynchronous message handler implemented by an [`Actor`].
    pub trait Message<T: Send + 'static>: Actor {
        /// Reply returned to callers invoking `ask`.
        type Reply: Reply;

        /// Handle a single message sequentially inside the actor's task.
        fn handle(
            &mut self,
            msg: T,
            ctx: &mut Context<Self, Self::Reply>,
        ) -> impl Future<Output = Self::Reply> + Send;
    }

    /// Execution context passed to [`Message::handle`].
    pub struct Context<A: Actor, R: Reply> {
        pub(super) actor_ref: ActorRef<A>,
        pub(super) reply_tx: Option<oneshot::Sender<Result<R::Ok, R::Error>>>,
    }

    impl<A: Actor, R: Reply> Context<A, R> {
        /// Handle to the executing actor itself (clonable without artificially pinning liveness).
        pub fn actor_ref(&self) -> &ActorRef<A> {
            &self.actor_ref
        }
    }

    impl<A: Actor, T: Reply> Context<A, DelegatedReply<T>> {
        /// Detach the reply channel so a spawned task or queue can reply asynchronously later.
        ///
        /// Returns `None` for the sender when the message arrived via `tell` rather than `ask`.
        pub fn reply_sender(&mut self) -> (DelegatedReply<T>, Option<ReplySender<T>>) {
            let sender = self.reply_tx.take().map(|tx| ReplySender { tx });
            (DelegatedReply::new(), sender)
        }
    }

    /// Lifecycle and item envelope emitted by [`ActorRef::attach_stream`].
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum StreamMessage<T, S = (), F = ()> {
        /// Delivered once before polling the stream begins.
        Started(S),
        /// Delivered for each item yielded by the stream.
        Next(T),
        /// Delivered once after the stream yields `None`.
        Finished(F),
    }
}

/// Bounded and unbounded actor mailboxes.
pub mod mailbox {
    use core::any::Any;
    use core::future::Future;
    use core::pin::Pin;

    use tokio::sync::mpsc;

    use super::{Actor, ActorRef, Context, Message, Reply};

    /// Default bounded mailbox capacity used by [`Spawn::spawn`](super::Spawn::spawn).
    pub const DEFAULT_CAPACITY: usize = 64;

    pub(super) trait DynMessage<A: Actor>: Send {
        fn handle<'a>(
            self: Box<Self>,
            actor: &'a mut A,
            actor_ref: ActorRef<A>,
        ) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>>;

        fn into_any(self: Box<Self>) -> Box<dyn Any + Send>;
    }

    pub(super) struct Envelope<M, R: Reply> {
        pub(super) msg: Option<M>,
        pub(super) reply_tx: Option<tokio::sync::oneshot::Sender<Result<R::Ok, R::Error>>>,
    }

    impl<A, M> DynMessage<A> for Envelope<M, A::Reply>
    where
        A: Message<M>,
        M: Send + 'static,
    {
        fn handle<'a>(
            mut self: Box<Self>,
            actor: &'a mut A,
            actor_ref: ActorRef<A>,
        ) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>> {
            Box::pin(async move {
                let Some(msg) = self.msg.take() else {
                    return;
                };
                let mut ctx = Context {
                    actor_ref,
                    reply_tx: self.reply_tx.take(),
                };
                let reply = <A as Message<M>>::handle(actor, msg, &mut ctx).await;
                let direct_tx = ctx.reply_tx.take();
                if let (Some(tx), Some(result)) = (direct_tx, reply.into_reply_result()) {
                    drop(tx.send(result));
                }
            })
        }

        fn into_any(self: Box<Self>) -> Box<dyn Any + Send> {
            self
        }
    }

    /// Opaque boxed message stored inside [`Signal::Message`].
    pub struct QueuedMessage<A: Actor>(pub(super) Box<dyn DynMessage<A>>);

    /// Control or user message enqueued onto an actor mailbox.
    pub enum Signal<A: Actor> {
        /// Request graceful termination after currently preceding messages finish.
        Stop,
        #[doc(hidden)]
        Message(QueuedMessage<A>),
    }

    pub(super) enum MailboxTx<A: Actor> {
        Bounded(mpsc::Sender<Signal<A>>),
        Unbounded(mpsc::UnboundedSender<Signal<A>>),
    }

    impl<A: Actor> Clone for MailboxTx<A> {
        fn clone(&self) -> Self {
            match self {
                Self::Bounded(tx) => Self::Bounded(tx.clone()),
                Self::Unbounded(tx) => Self::Unbounded(tx.clone()),
            }
        }
    }

    pub(super) enum WeakMailboxTx<A: Actor> {
        Bounded(mpsc::WeakSender<Signal<A>>),
        Unbounded(mpsc::WeakUnboundedSender<Signal<A>>),
    }

    impl<A: Actor> Clone for WeakMailboxTx<A> {
        fn clone(&self) -> Self {
            match self {
                Self::Bounded(tx) => Self::Bounded(tx.clone()),
                Self::Unbounded(tx) => Self::Unbounded(tx.clone()),
            }
        }
    }

    impl<A: Actor> WeakMailboxTx<A> {
        pub(super) fn upgrade(&self) -> Option<MailboxTx<A>> {
            match self {
                Self::Bounded(w) => w.upgrade().map(MailboxTx::Bounded),
                Self::Unbounded(w) => w.upgrade().map(MailboxTx::Unbounded),
            }
        }
    }

    impl<A: Actor> MailboxTx<A> {
        pub(super) fn downgrade(&self) -> WeakMailboxTx<A> {
            match self {
                Self::Bounded(tx) => WeakMailboxTx::Bounded(tx.downgrade()),
                Self::Unbounded(tx) => WeakMailboxTx::Unbounded(tx.downgrade()),
            }
        }

        pub(super) fn capacity(&self) -> Option<usize> {
            match self {
                Self::Bounded(tx) => Some(tx.capacity()),
                Self::Unbounded(_) => None,
            }
        }

        pub(super) fn try_send(&self, signal: Signal<A>) -> Result<(), TrySendError> {
            match self {
                Self::Bounded(tx) => tx.try_send(signal).map_err(|err| match err {
                    mpsc::error::TrySendError::Full(_) => TrySendError::Full,
                    mpsc::error::TrySendError::Closed(_) => TrySendError::Closed,
                }),
                Self::Unbounded(tx) => tx.send(signal).map_err(|_| TrySendError::Closed),
            }
        }
    }

    pub(super) enum MailboxRx<A: Actor> {
        Bounded(mpsc::Receiver<Signal<A>>),
        Unbounded(mpsc::UnboundedReceiver<Signal<A>>),
    }

    impl<A: Actor> MailboxRx<A> {
        pub(super) async fn recv(&mut self) -> Option<Signal<A>> {
            match self {
                Self::Bounded(rx) => rx.recv().await,
                Self::Unbounded(rx) => rx.recv().await,
            }
        }
    }

    /// Mailbox creation handle passed to [`Spawn::spawn_with_mailbox`](super::Spawn::spawn_with_mailbox).
    pub struct Mailbox<A: Actor> {
        pub(super) tx: MailboxTx<A>,
        pub(super) rx: MailboxRx<A>,
    }

    /// Create a bounded mailbox holding up to `capacity` queued signals (clamped to `>= 1`).
    pub fn bounded<A: Actor>(capacity: usize) -> Mailbox<A> {
        let (tx, rx) = mpsc::channel(capacity.max(1));
        Mailbox {
            tx: MailboxTx::Bounded(tx),
            rx: MailboxRx::Bounded(rx),
        }
    }

    /// Create an unbounded mailbox.
    pub fn unbounded<A: Actor>() -> Mailbox<A> {
        let (tx, rx) = mpsc::unbounded_channel();
        Mailbox {
            tx: MailboxTx::Unbounded(tx),
            rx: MailboxRx::Unbounded(rx),
        }
    }

    /// Error returned by [`MailboxSender::try_send`].
    #[derive(Debug, Copy, Clone, PartialEq, Eq)]
    pub enum TrySendError {
        /// Bounded mailbox currently has zero free slots.
        Full,
        /// Actor mailbox receiver has closed.
        Closed,
    }

    impl core::fmt::Display for TrySendError {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            match self {
                Self::Full => write!(f, "mailbox full"),
                Self::Closed => write!(f, "mailbox closed"),
            }
        }
    }

    impl core::error::Error for TrySendError {}

    /// Non-owning view over an actor's mailbox sender for backpressure inspection and `try_send`.
    pub struct MailboxSender<'a, A: Actor> {
        pub(super) tx: Option<MailboxTxRef<'a, A>>,
    }

    pub(super) enum MailboxTxRef<'a, A: Actor> {
        Borrowed(&'a MailboxTx<A>),
        Upgraded(MailboxTx<A>),
    }

    impl<A: Actor> MailboxSender<'_, A> {
        /// Free slots remaining in a bounded mailbox, or `None` for an unbounded mailbox.
        pub fn capacity(&self) -> Option<usize> {
            match self.tx.as_ref()? {
                MailboxTxRef::Borrowed(tx) => tx.capacity(),
                MailboxTxRef::Upgraded(tx) => tx.capacity(),
            }
        }

        /// Attempt to enqueue a [`Signal`] without awaiting mailbox capacity.
        pub fn try_send(&self, signal: Signal<A>) -> Result<(), TrySendError> {
            match self.tx.as_ref() {
                Some(MailboxTxRef::Borrowed(tx)) => tx.try_send(signal),
                Some(MailboxTxRef::Upgraded(tx)) => tx.try_send(signal),
                None => Err(TrySendError::Closed),
            }
        }
    }
}

mod actor_core {
    use super::*;
    use mailbox::{
        DEFAULT_CAPACITY, DynMessage, Envelope, Mailbox, MailboxSender, MailboxTx, MailboxTxRef,
        QueuedMessage, Signal, WeakMailboxTx, bounded,
    };

    static NEXT_ACTOR_ID: AtomicU64 = AtomicU64::new(1);

    /// Unique process-wide identifier assigned to each spawned actor.
    #[derive(Debug, Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
    pub struct ActorId(u64);

    impl ActorId {
        fn next() -> Self {
            Self(NEXT_ACTOR_ID.fetch_add(1, Ordering::Relaxed))
        }
    }

    impl core::fmt::Display for ActorId {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            write!(f, "ActorId({})", self.0)
        }
    }

    /// Startup outcome error surfaced by [`ActorRef::wait_for_startup_result`].
    #[derive(Debug)]
    pub enum StartupError<E> {
        /// [`Actor::on_start`] returned `Err(err)`.
        StartFailed(Arc<E>),
        /// The actor was aborted or panicked before [`Actor::on_start`] completed.
        Aborted,
    }

    impl<E> Clone for StartupError<E> {
        fn clone(&self) -> Self {
            match self {
                Self::StartFailed(err) => Self::StartFailed(err.clone()),
                Self::Aborted => Self::Aborted,
            }
        }
    }

    impl<E: core::fmt::Display> core::fmt::Display for StartupError<E> {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            match self {
                Self::StartFailed(err) => write!(f, "actor startup failed: {err}"),
                Self::Aborted => write!(f, "actor aborted during startup"),
            }
        }
    }

    impl<E: core::fmt::Debug + core::fmt::Display> core::error::Error for StartupError<E> {}

    /// Core actor lifecycle trait.
    pub trait Actor: Sized + Send + 'static {
        /// Initialization arguments passed to [`Spawn::spawn`].
        type Args: Send;
        /// Error type returned if [`Actor::on_start`] fails.
        type Error: core::fmt::Debug + core::fmt::Display + Send + Sync + 'static;

        /// Initialize actor state before its mailbox begins draining messages.
        fn on_start(
            args: Self::Args,
            actor_ref: ActorRef<Self>,
        ) -> impl Future<Output = Result<Self, Self::Error>> + Send;
    }

    /// Extension trait to spawn any [`Actor`] on the active Tokio runtime.
    pub trait Spawn: Actor {
        /// Spawn the actor with the default bounded mailbox (`capacity = 64`).
        fn spawn(args: Self::Args) -> ActorRef<Self>;

        /// Spawn the actor with an explicit mailbox from [`mailbox::bounded`] or
        /// [`mailbox::unbounded`].
        fn spawn_with_mailbox(args: Self::Args, mailbox: Mailbox<Self>) -> ActorRef<Self>;
    }

    impl<A: Actor> Spawn for A {
        fn spawn(args: Self::Args) -> ActorRef<Self> {
            Self::spawn_with_mailbox(args, bounded(DEFAULT_CAPACITY))
        }

        fn spawn_with_mailbox(args: Self::Args, mailbox: Mailbox<Self>) -> ActorRef<Self> {
            spawn_actor(args, mailbox)
        }
    }

    type StartupResult<E> = Option<Result<(), StartupError<E>>>;
    type StartupSender<E> = watch::Sender<StartupResult<E>>;

    struct ActorShared<A: Actor> {
        id: ActorId,
        abort_handle: AbortHandle,
        startup_rx: watch::Receiver<StartupResult<A::Error>>,
        shutdown_rx: watch::Receiver<bool>,
    }

    enum RefTx<A: Actor> {
        Strong(MailboxTx<A>),
        ContextWeak(WeakMailboxTx<A>),
    }

    /// Strong handle to a running actor, keeping its mailbox open until dropped (or stopped/killed).
    pub struct ActorRef<A: Actor> {
        tx: RefTx<A>,
        shared: Arc<ActorShared<A>>,
    }

    impl<A: Actor> Clone for ActorRef<A> {
        fn clone(&self) -> Self {
            let tx = match &self.tx {
                RefTx::Strong(tx) => RefTx::Strong(tx.clone()),
                RefTx::ContextWeak(weak) => match weak.upgrade() {
                    Some(strong) => RefTx::Strong(strong),
                    None => RefTx::ContextWeak(weak.clone()),
                },
            };
            Self {
                tx,
                shared: self.shared.clone(),
            }
        }
    }

    /// Weak handle to an actor that does not keep its mailbox alive past strong-ref drop.
    pub struct WeakActorRef<A: Actor> {
        tx: WeakMailboxTx<A>,
        shared: Arc<ActorShared<A>>,
    }

    impl<A: Actor> Clone for WeakActorRef<A> {
        fn clone(&self) -> Self {
            Self {
                tx: self.tx.clone(),
                shared: self.shared.clone(),
            }
        }
    }

    impl<A: Actor> WeakActorRef<A> {
        /// Unique identifier of the referenced actor.
        pub fn id(&self) -> ActorId {
            self.shared.id
        }

        /// Attempt to upgrade to a strong [`ActorRef`] if strong references still exist.
        pub fn upgrade(&self) -> Option<ActorRef<A>> {
            self.tx.upgrade().map(|tx| ActorRef {
                tx: RefTx::Strong(tx),
                shared: self.shared.clone(),
            })
        }
    }

    impl<A: Actor> ActorRef<A> {
        /// Unique identifier of this actor.
        pub fn id(&self) -> ActorId {
            self.shared.id
        }

        /// Downgrade to a non-owning [`WeakActorRef`].
        pub fn downgrade(&self) -> WeakActorRef<A> {
            let tx = match &self.tx {
                RefTx::Strong(tx) => tx.downgrade(),
                RefTx::ContextWeak(weak) => weak.clone(),
            };
            WeakActorRef {
                tx,
                shared: self.shared.clone(),
            }
        }

        /// Inspect or `try_send` directly against the actor's mailbox sender.
        pub fn mailbox_sender(&self) -> MailboxSender<'_, A> {
            let tx = match &self.tx {
                RefTx::Strong(tx) => Some(MailboxTxRef::Borrowed(tx)),
                RefTx::ContextWeak(weak) => weak.upgrade().map(MailboxTxRef::Upgraded),
            };
            MailboxSender { tx }
        }

        /// Immediately abort the actor task regardless of mailbox state.
        pub fn kill(&self) {
            self.shared.abort_handle.abort();
        }

        /// Enqueue a graceful [`Signal::Stop`] at the back of the actor mailbox.
        pub async fn stop_gracefully(&self) -> Result<(), SendError> {
            match &self.tx {
                RefTx::Strong(tx) => enqueue_stop(tx).await,
                RefTx::ContextWeak(weak) => match weak.upgrade() {
                    Some(tx) => enqueue_stop(&tx).await,
                    None => Err(SendError::ActorNotRunning(())),
                },
            }
        }

        /// Wait until [`Actor::on_start`] has completed (either `Ok(())` or `Err`).
        pub async fn wait_for_startup_result(&self) -> Result<(), StartupError<A::Error>> {
            let mut rx = self.shared.startup_rx.clone();
            match rx.wait_for(|state| state.is_some()).await {
                Ok(guard) => guard.as_ref().expect("wait_for guarantees Some").clone(),
                Err(_) => Err(StartupError::Aborted),
            }
        }

        /// Wait until startup completes and project the outcome while borrowing it.
        pub async fn wait_for_startup_with_result<F, R>(&self, f: F) -> R
        where
            F: FnOnce(&Result<(), StartupError<A::Error>>) -> R,
        {
            let res = self.wait_for_startup_result().await;
            f(&res)
        }

        /// Resolve once the actor task has exited (cleanly, via `on_start` failure, stop, or kill).
        pub async fn wait_for_shutdown(&self) {
            let mut rx = self.shared.shutdown_rx.clone();
            drop(rx.wait_for(|done| *done).await);
        }

        /// Fire-and-forget enqueue waiting for bounded mailbox capacity.
        pub async fn tell<M>(&self, msg: M) -> Result<(), SendError<M>>
        where
            A: Message<M>,
            M: Send + 'static,
        {
            let boxed: Box<dyn DynMessage<A>> = Box::new(Envelope::<M, A::Reply> {
                msg: Some(msg),
                reply_tx: None,
            });
            enqueue_dyn_message::<A, M>(&self.tx, boxed).await
        }

        /// Send a message and await its reply (direct or delegated).
        pub async fn ask<M>(
            &self,
            msg: M,
        ) -> Result<<A::Reply as Reply>::Ok, SendError<M, <A::Reply as Reply>::Error>>
        where
            A: Message<M>,
            M: Send + 'static,
        {
            let (reply_tx, reply_rx) = oneshot::channel();
            let boxed: Box<dyn DynMessage<A>> = Box::new(Envelope::<M, A::Reply> {
                msg: Some(msg),
                reply_tx: Some(reply_tx),
            });
            if let Err(err) = enqueue_dyn_message::<A, M>(&self.tx, boxed).await {
                return Err(match err {
                    SendError::ActorNotRunning(m) => SendError::ActorNotRunning(m),
                    SendError::ActorStopped => SendError::ActorStopped,
                    SendError::MailboxFull(m) => SendError::MailboxFull(m),
                    SendError::HandlerError(never) => match never {},
                    SendError::Timeout(m) => SendError::Timeout(m),
                });
            }
            match reply_rx.await {
                Ok(Ok(val)) => Ok(val),
                Ok(Err(err)) => Err(SendError::HandlerError(err)),
                Err(_) => Err(SendError::ActorStopped),
            }
        }

        /// Convert this handle into a message-type-erased [`Recipient<M>`].
        pub fn recipient<M>(self) -> Recipient<M>
        where
            A: Message<M>,
            M: Send + 'static,
        {
            Recipient::from_actor_ref(self)
        }

        /// Pump items from `stream` into this actor as [`StreamMessage`] notifications.
        ///
        /// Exits immediately and drops `stream` when the actor shuts down or stops accepting
        /// messages. Holds a weak handle while awaiting stream items so it never prevents strong-ref
        /// shutdown.
        pub fn attach_stream<S, Start, Finish>(
            &self,
            stream: S,
            start: Start,
            finish: Finish,
        ) -> JoinHandle<()>
        where
            S: Stream + Send + 'static,
            S::Item: Send + 'static,
            Start: Send + 'static,
            Finish: Send + 'static,
            A: Message<StreamMessage<S::Item, Start, Finish>>,
        {
            let mut stream = Box::pin(stream);
            let weak = self.downgrade();
            let mut shutdown_rx = self.shared.shutdown_rx.clone();
            tokio::spawn(async move {
                if *shutdown_rx.borrow() {
                    return;
                }
                let Some(aref) = weak.upgrade() else {
                    return;
                };
                if aref.tell(StreamMessage::Started(start)).await.is_err() {
                    return;
                }
                drop(aref);

                loop {
                    let next = tokio::select! {
                        biased;
                        _ = shutdown_rx.wait_for(|done| *done) => return,
                        item = stream.next() => item,
                    };
                    let Some(item) = next else {
                        break;
                    };
                    let Some(aref) = weak.upgrade() else {
                        return;
                    };
                    if aref.tell(StreamMessage::Next(item)).await.is_err() {
                        return;
                    }
                }

                if *shutdown_rx.borrow() {
                    return;
                }
                if let Some(aref) = weak.upgrade() {
                    drop(aref.tell(StreamMessage::Finished(finish)).await);
                }
            })
        }
    }

    async fn enqueue_stop<A: Actor>(tx: &MailboxTx<A>) -> Result<(), SendError> {
        match tx {
            MailboxTx::Bounded(sender) => {
                let permit = sender
                    .reserve()
                    .await
                    .map_err(|_| SendError::ActorNotRunning(()))?;
                permit.send(Signal::Stop);
                Ok(())
            }
            MailboxTx::Unbounded(sender) => sender
                .send(Signal::Stop)
                .map_err(|_| SendError::ActorNotRunning(())),
        }
    }

    fn recover_envelope_msg<A, M>(signal: Signal<A>) -> M
    where
        A: Message<M>,
        M: Send + 'static,
    {
        match signal {
            Signal::Message(queued) => {
                let mut env = queued
                    .0
                    .into_any()
                    .downcast::<Envelope<M, A::Reply>>()
                    .expect("enqueue_dyn_message only wraps Envelope<M, A::Reply>");
                env.msg
                    .take()
                    .expect("Envelope message still present before handling")
            }
            Signal::Stop => unreachable!("enqueue_dyn_message only sends Signal::Message"),
        }
    }

    async fn enqueue_dyn_message<A, M>(
        ref_tx: &RefTx<A>,
        boxed: Box<dyn DynMessage<A>>,
    ) -> Result<(), SendError<M>>
    where
        A: Message<M>,
        M: Send + 'static,
    {
        let owned_tx;
        let tx = match ref_tx {
            RefTx::Strong(tx) => tx,
            RefTx::ContextWeak(weak) => match weak.upgrade() {
                Some(upgraded) => {
                    owned_tx = upgraded;
                    &owned_tx
                }
                None => {
                    return Err(SendError::ActorNotRunning(recover_envelope_msg(
                        Signal::Message(QueuedMessage(boxed)),
                    )));
                }
            },
        };

        match tx {
            MailboxTx::Bounded(sender) => match sender.reserve().await {
                Ok(permit) => {
                    permit.send(Signal::Message(QueuedMessage(boxed)));
                    Ok(())
                }
                Err(_) => Err(SendError::ActorNotRunning(recover_envelope_msg(
                    Signal::Message(QueuedMessage(boxed)),
                ))),
            },
            MailboxTx::Unbounded(sender) => sender
                .send(Signal::Message(QueuedMessage(boxed)))
                .map_err(|err| SendError::ActorNotRunning(recover_envelope_msg::<A, M>(err.0))),
        }
    }

    struct ShutdownGuard(watch::Sender<bool>);

    impl Drop for ShutdownGuard {
        fn drop(&mut self) {
            let _ = self.0.send_replace(true);
        }
    }

    struct StartupGuard<E>(Option<StartupSender<E>>);

    impl<E> StartupGuard<E> {
        fn mark_ok(mut self) {
            if let Some(tx) = self.0.take() {
                drop(tx.send_replace(Some(Ok(()))));
            }
        }

        fn mark_err(mut self, err: E) {
            if let Some(tx) = self.0.take() {
                drop(tx.send_replace(Some(Err(StartupError::StartFailed(Arc::new(err))))));
            }
        }
    }

    impl<E> Drop for StartupGuard<E> {
        fn drop(&mut self) {
            if let Some(tx) = self.0.take() {
                drop(tx.send_replace(Some(Err(StartupError::Aborted))));
            }
        }
    }

    fn spawn_actor<A: Actor>(args: A::Args, mailbox: Mailbox<A>) -> ActorRef<A> {
        let id = ActorId::next();
        let (startup_tx, startup_rx) = watch::channel(None);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let tx = mailbox.tx;
        let weak_tx = tx.downgrade();
        let mailbox_rx = mailbox.rx;

        // Oneshot handoff ensures `ActorShared` already carries the real `AbortHandle` before any
        // `ActorRef::kill()` can run. Note `tokio::spawn` returns synchronously, and sending `shared`
        // into the task completes before the task even polls `rx`.
        let (shared_tx, shared_rx) = oneshot::channel::<Arc<ActorShared<A>>>();
        let start_ref_tx = tx.clone();

        let startup_guard = StartupGuard(Some(startup_tx));
        let shutdown_guard = ShutdownGuard(shutdown_tx);

        let join = tokio::spawn(async move {
            let _shutdown_guard = shutdown_guard;
            let mut rx = mailbox_rx;
            let Ok(shared) = shared_rx.await else {
                return;
            };

            let start_ref = ActorRef {
                tx: RefTx::Strong(start_ref_tx),
                shared: shared.clone(),
            };
            let loop_ref = ActorRef {
                tx: RefTx::ContextWeak(weak_tx),
                shared,
            };

            let mut actor = match A::on_start(args, start_ref).await {
                Ok(actor) => {
                    startup_guard.mark_ok();
                    actor
                }
                Err(err) => {
                    tracing::error!(
                        actor = core::any::type_name::<A>(),
                        error = %err,
                        "actor failed during on_start"
                    );
                    startup_guard.mark_err(err);
                    return;
                }
            };

            while let Some(signal) = rx.recv().await {
                match signal {
                    Signal::Stop => break,
                    Signal::Message(queued) => {
                        queued
                            .0
                            .handle(&mut actor, loop_ref.clone_weak_context())
                            .await;
                    }
                }
            }
            drop(rx);
        });

        let shared = Arc::new(ActorShared {
            id,
            abort_handle: join.abort_handle(),
            startup_rx,
            shutdown_rx,
        });
        drop(shared_tx.send(shared.clone()));

        ActorRef {
            tx: RefTx::Strong(tx),
            shared,
        }
    }

    impl<A: Actor> ActorRef<A> {
        /// Clone a context reference WITHOUT creating a new strong mailbox sender unless
        /// external code explicitly calls `ctx.actor_ref().clone()`.
        fn clone_weak_context(&self) -> Self {
            Self {
                tx: match &self.tx {
                    RefTx::Strong(tx) => RefTx::ContextWeak(tx.downgrade()),
                    RefTx::ContextWeak(weak) => RefTx::ContextWeak(weak.clone()),
                },
                shared: self.shared.clone(),
            }
        }
    }
}

mod recipient {
    use super::*;

    trait ErasedRecipient<M>: Send + Sync {
        fn id(&self) -> ActorId;
        fn tell_boxed<'a>(
            &'a self,
            msg: M,
        ) -> Pin<Box<dyn Future<Output = Result<(), SendError<M>>> + Send + 'a>>;
        fn clone_box(&self) -> Box<dyn ErasedRecipient<M>>;
    }

    impl<A, M> ErasedRecipient<M> for ActorRef<A>
    where
        A: Message<M>,
        M: Send + 'static,
    {
        fn id(&self) -> ActorId {
            ActorRef::id(self)
        }

        fn tell_boxed<'a>(
            &'a self,
            msg: M,
        ) -> Pin<Box<dyn Future<Output = Result<(), SendError<M>>> + Send + 'a>> {
            Box::pin(async move { self.tell(msg).await })
        }

        fn clone_box(&self) -> Box<dyn ErasedRecipient<M>> {
            Box::new(self.clone())
        }
    }

    /// Type-erased handle to any actor capable of receiving `M`.
    pub struct Recipient<M> {
        inner: Box<dyn ErasedRecipient<M>>,
    }

    impl<M> Clone for Recipient<M> {
        fn clone(&self) -> Self {
            Self {
                inner: self.inner.clone_box(),
            }
        }
    }

    impl<M> Recipient<M> {
        pub(super) fn from_actor_ref<A>(actor_ref: ActorRef<A>) -> Self
        where
            A: Message<M>,
            M: Send + 'static,
        {
            Self {
                inner: Box::new(actor_ref),
            }
        }

        /// Unique identifier of the underlying target actor.
        pub fn id(&self) -> ActorId {
            self.inner.id()
        }

        /// Deliver `msg` to the target actor asynchronously.
        pub async fn tell(&self, msg: M) -> Result<(), SendError<M>> {
            self.inner.tell_boxed(msg).await
        }
    }
}

/// Typed pub/sub message broker matching `DeliveryStrategy::Guaranteed` order.
pub mod message_bus {
    use core::convert::Infallible;

    use super::*;

    /// Delivery ordering guarantee for [`MessageBus`].
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum DeliveryStrategy {
        /// Deliver sequentially to each subscriber in registration order before handling the next
        /// publication.
        Guaranteed,
    }

    /// Central typed publish/subscribe broker actor.
    pub struct MessageBus {
        subscribers: HashMap<TypeId, Box<dyn Any + Send>>,
    }

    impl MessageBus {
        /// Construct a new [`MessageBus`].
        pub fn new(_strategy: DeliveryStrategy) -> Self {
            Self {
                subscribers: HashMap::new(),
            }
        }
    }

    impl Actor for MessageBus {
        type Args = Self;
        type Error = Infallible;

        async fn on_start(args: Self::Args, _slf: ActorRef<Self>) -> Result<Self, Self::Error> {
            Ok(args)
        }
    }

    /// Register a [`Recipient<M>`] to receive future [`Publish<M>`] broadcasts.
    pub struct Register<M>(pub Recipient<M>);

    impl<M: Send + 'static> Message<Register<M>> for MessageBus {
        type Reply = ();

        async fn handle(
            &mut self,
            msg: Register<M>,
            _ctx: &mut Context<Self, Self::Reply>,
        ) -> Self::Reply {
            let entry = self
                .subscribers
                .entry(TypeId::of::<M>())
                .or_insert_with(|| Box::new(Vec::<Recipient<M>>::new()));
            let list = entry
                .downcast_mut::<Vec<Recipient<M>>>()
                .expect("message bus subscriber entry type matches M");
            if !list.iter().any(|existing| existing.id() == msg.0.id()) {
                list.push(msg.0);
            }
        }
    }

    /// Remove the subscriber identified by [`ActorId`] from `M` publications.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Unregister<M> {
        id: ActorId,
        _marker: PhantomData<fn(M)>,
    }

    impl<M> Unregister<M> {
        /// Build an unregister request for `id`.
        pub fn new(id: ActorId) -> Self {
            Self {
                id,
                _marker: PhantomData,
            }
        }
    }

    impl<M: 'static> Message<Unregister<M>> for MessageBus {
        type Reply = ();

        async fn handle(
            &mut self,
            msg: Unregister<M>,
            _ctx: &mut Context<Self, Self::Reply>,
        ) -> Self::Reply {
            let Some(entry) = self.subscribers.get_mut(&TypeId::of::<M>()) else {
                return;
            };
            let list = entry
                .downcast_mut::<Vec<Recipient<M>>>()
                .expect("message bus subscriber entry type matches M");
            list.retain(|existing| existing.id() != msg.id);
        }
    }

    /// Broadcast a message `M` to all currently registered subscribers in registration order.
    #[derive(Debug, Clone)]
    pub struct Publish<M>(pub M);

    impl<M: Clone + Send + 'static> Message<Publish<M>> for MessageBus {
        type Reply = ();

        async fn handle(
            &mut self,
            msg: Publish<M>,
            _ctx: &mut Context<Self, Self::Reply>,
        ) -> Self::Reply {
            let Some(targets) = self
                .subscribers
                .get(&TypeId::of::<M>())
                .and_then(|entry| entry.downcast_ref::<Vec<Recipient<M>>>())
                .cloned()
            else {
                return;
            };
            if targets.is_empty() {
                return;
            }

            let mut dead_ids: Vec<ActorId> = Vec::new();
            for target in targets {
                match target.tell(msg.0.clone()).await {
                    Ok(()) => {}
                    Err(SendError::ActorNotRunning(_) | SendError::ActorStopped) => {
                        dead_ids.push(target.id());
                    }
                    Err(err) => {
                        tracing::warn!(
                            actor_id = %target.id(),
                            message = core::any::type_name::<M>(),
                            error = %err,
                            "message bus subscriber delivery failed"
                        );
                    }
                }
            }

            if !dead_ids.is_empty()
                && let Some(list) = self
                    .subscribers
                    .get_mut(&TypeId::of::<M>())
                    .and_then(|entry| entry.downcast_mut::<Vec<Recipient<M>>>())
            {
                list.retain(|existing| !dead_ids.contains(&existing.id()));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use core::{convert::Infallible, time::Duration};
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    use tokio::sync::{Notify, mpsc};

    use super::{
        Actor, ActorRef, Context, DelegatedReply, Message, SendError, Spawn as _, StartupError,
        mailbox,
        message_bus::{DeliveryStrategy, MessageBus, Publish, Register, Unregister},
    };

    struct BlockingActor {
        entered: Arc<Notify>,
        release: Arc<Notify>,
        seen: mpsc::UnboundedSender<u32>,
    }

    impl Actor for BlockingActor {
        type Args = (Arc<Notify>, Arc<Notify>, mpsc::UnboundedSender<u32>);
        type Error = Infallible;

        async fn on_start(
            (entered, release, seen): Self::Args,
            _slf: ActorRef<Self>,
        ) -> Result<Self, Self::Error> {
            Ok(Self {
                entered,
                release,
                seen,
            })
        }
    }

    impl Message<u32> for BlockingActor {
        type Reply = ();

        async fn handle(&mut self, msg: u32, _ctx: &mut Context<Self, ()>) {
            self.seen.send(msg).unwrap();
            if msg == 0 {
                self.entered.notify_one();
                self.release.notified().await;
            }
        }
    }

    #[tokio::test]
    async fn bounded_one_reports_zero_capacity_when_saturated_and_kill_unblocks_shutdown() {
        let entered = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let (tx, mut rx) = mpsc::unbounded_channel();

        let actor = BlockingActor::spawn_with_mailbox(
            (entered.clone(), release.clone(), tx),
            mailbox::bounded(1),
        );
        actor.wait_for_startup_result().await.unwrap();
        assert_eq!(actor.mailbox_sender().capacity(), Some(1));

        actor.tell(0).await.unwrap();
        entered.notified().await;
        actor.tell(1).await.unwrap();
        assert_eq!(actor.mailbox_sender().capacity(), Some(0));

        assert_eq!(rx.recv().await, Some(0));
        actor.kill();
        tokio::time::timeout(Duration::from_secs(2), actor.wait_for_shutdown())
            .await
            .expect("kill must resolve wait_for_shutdown even when handler is blocked");
    }

    struct FailStartActor;

    #[derive(Debug)]
    struct Boom;
    impl core::fmt::Display for Boom {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            write!(f, "boom")
        }
    }

    impl Actor for FailStartActor {
        type Args = ();
        type Error = Boom;

        async fn on_start(_: (), _: ActorRef<Self>) -> Result<Self, Boom> {
            Err(Boom)
        }
    }

    #[tokio::test]
    async fn startup_failure_resolves_waiters_and_shuts_down() {
        let actor = FailStartActor::spawn(());
        let res = actor.wait_for_startup_result().await;
        assert!(matches!(res, Err(StartupError::StartFailed(_))));
        assert!(!actor.wait_for_startup_with_result(|r| r.is_ok()).await);
        tokio::time::timeout(Duration::from_secs(2), actor.wait_for_shutdown())
            .await
            .expect("failed startup must transition actor to shutdown");
    }

    struct WeakDrainActor(mpsc::UnboundedSender<u32>);

    impl Actor for WeakDrainActor {
        type Args = mpsc::UnboundedSender<u32>;
        type Error = Infallible;

        async fn on_start(tx: Self::Args, _slf: ActorRef<Self>) -> Result<Self, Infallible> {
            Ok(Self(tx))
        }
    }

    impl Message<u32> for WeakDrainActor {
        type Reply = ();

        async fn handle(&mut self, msg: u32, ctx: &mut Context<Self, ()>) {
            let _id = ctx.actor_ref().id();
            self.0.send(msg).unwrap();
        }
    }

    #[tokio::test]
    async fn dropping_all_strong_refs_shuts_down_actor_after_drain() {
        let (tx, mut rx) = mpsc::unbounded_channel();
        let actor = WeakDrainActor::spawn(tx);
        actor.wait_for_startup_result().await.unwrap();
        let weak = actor.downgrade();
        actor.tell(42).await.unwrap();
        drop(actor);

        assert_eq!(rx.recv().await, Some(42));
        while weak.upgrade().is_some() {
            tokio::task::yield_now().await;
        }
        assert!(rx.recv().await.is_none());
    }

    struct DelegatedActor;

    impl Actor for DelegatedActor {
        type Args = ();
        type Error = Infallible;

        async fn on_start(_: (), _: ActorRef<Self>) -> Result<Self, Infallible> {
            Ok(Self)
        }
    }

    #[derive(Debug, PartialEq)]
    struct Fallible(bool);
    #[derive(Debug, PartialEq)]
    struct DropReply;

    impl Message<Fallible> for DelegatedActor {
        type Reply = DelegatedReply<Result<u32, &'static str>>;

        async fn handle(
            &mut self,
            msg: Fallible,
            ctx: &mut Context<Self, Self::Reply>,
        ) -> Self::Reply {
            let (deleg, sender) = ctx.reply_sender();
            if let Some(tx) = sender {
                tokio::spawn(async move {
                    tokio::task::yield_now().await;
                    if msg.0 {
                        tx.send(Ok(7));
                    } else {
                        tx.send(Err("bad"));
                    }
                });
            }
            deleg
        }
    }

    impl Message<DropReply> for DelegatedActor {
        type Reply = DelegatedReply<Option<u32>>;

        async fn handle(
            &mut self,
            _: DropReply,
            ctx: &mut Context<Self, Self::Reply>,
        ) -> Self::Reply {
            let (deleg, sender) = ctx.reply_sender();
            drop(sender);
            deleg
        }
    }

    #[tokio::test]
    async fn delegated_reply_distinguishes_handler_error_and_dropped_sender() {
        let actor = DelegatedActor::spawn(());
        assert_eq!(actor.ask(Fallible(true)).await, Ok(7));
        assert_eq!(
            actor.ask(Fallible(false)).await,
            Err(SendError::HandlerError("bad"))
        );
        assert_eq!(actor.ask(DropReply).await, Err(SendError::ActorStopped));
    }

    struct CountActor(Arc<AtomicUsize>);

    impl Actor for CountActor {
        type Args = Arc<AtomicUsize>;
        type Error = Infallible;

        async fn on_start(count: Self::Args, _slf: ActorRef<Self>) -> Result<Self, Infallible> {
            Ok(Self(count))
        }
    }

    impl Message<u32> for CountActor {
        type Reply = ();

        async fn handle(&mut self, _: u32, _ctx: &mut Context<Self, ()>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    #[tokio::test]
    async fn message_bus_delivers_unregisters_and_prunes_dead_subscribers() {
        let bus = MessageBus::spawn_with_mailbox(
            MessageBus::new(DeliveryStrategy::Guaranteed),
            mailbox::unbounded(),
        );
        let c1 = Arc::new(AtomicUsize::new(0));
        let c2 = Arc::new(AtomicUsize::new(0));
        let a1 = CountActor::spawn(c1.clone());
        let a2 = CountActor::spawn(c2.clone());

        bus.ask(Register(a1.clone().recipient::<u32>()))
            .await
            .unwrap();
        bus.ask(Register(a2.clone().recipient::<u32>()))
            .await
            .unwrap();
        bus.ask(Publish(1_u32)).await.unwrap();
        assert_eq!(c1.load(Ordering::SeqCst), 1);
        assert_eq!(c2.load(Ordering::SeqCst), 1);

        a1.stop_gracefully().await.unwrap();
        a1.wait_for_shutdown().await;
        bus.ask(Publish(2_u32)).await.unwrap();
        assert_eq!(c1.load(Ordering::SeqCst), 1);
        assert_eq!(c2.load(Ordering::SeqCst), 2);

        bus.ask(Unregister::<u32>::new(a2.id())).await.unwrap();
        bus.ask(Unregister::<u64>::new(a2.id())).await.unwrap();
        bus.ask(Publish(3_u32)).await.unwrap();
        assert_eq!(c2.load(Ordering::SeqCst), 2);
    }
}
