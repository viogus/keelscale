pub use std::time::{Duration, Instant};
use std::{
    cmp::min,
    sync::{
        Arc, Mutex, MutexGuard, PoisonError, Weak,
        atomic::{AtomicU64, Ordering},
    },
};

/// A range of time between two [`Instant`]s.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct TimeRange {
    start: Instant,
    end: Instant,
}

impl TimeRange {
    /// Return a time range spanning from `start` to `end` inclusive.
    ///
    /// # Panics
    ///
    /// If `start > end`.
    pub fn new(start: Instant, end: Instant) -> Self {
        assert!(start <= end);
        Self { start, end }
    }

    /// Return a time range centered on `t`, with `plus_minus` time on either side.
    ///
    /// If `t` can't add or subtract `plus_minus`, the respective end of the range is
    /// clamped to `t` instead.
    pub fn new_around(t: Instant, plus_minus: Duration) -> Self {
        Self::new(
            t.checked_sub(plus_minus).unwrap_or(t),
            t.checked_add(plus_minus).unwrap_or(t),
        )
    }

    /// The first [`Instant`] that the interval covers.
    pub fn start(&self) -> Instant {
        self.start
    }

    /// The last [`Instant`] that the interval covers.
    pub fn end(&self) -> Instant {
        self.end
    }

    /// Reports whether the time range contains `t`.
    ///
    /// A time range contains `t` if `self.start() <= t <= self.end()`.
    pub fn contains(&self, t: Instant) -> bool {
        t >= self.start && t <= self.end
    }
}

impl From<TimeRange> for Duration {
    fn from(t: TimeRange) -> Duration {
        t.end - t.start
    }
}

#[derive(Debug)]
struct FutureEvent<E> {
    when: TimeRange,
    what: E,
}

/// A scheduler for future events.
///
/// The scheduler does not dispatch events itself, rather it provides the facilities needed for the
/// caller to efficiently dispatch events in as few wakeups as possible.
static NEXT_SCHEDULER_ID: AtomicU64 = AtomicU64::new(1);

#[derive(Debug)]
pub struct Scheduler<E> {
    // Currently scheduled timers, sorted by descending start of their time range.
    //
    // The ordering is the reverse of the intuitive one so that dispatching of events can be
    // implemented by truncating the Vec's tail.
    //
    // Invariant: each FutureEvent is referenced only from this Vec, its Handle's Weak, and
    // temporary Arc upgrades taken strictly while holding `events` mutex. Acquiring `events`
    // before upgrading `Weak` ensures `dispatch` / `reschedule` never observe a concurrent
    // external strong reference.
    instance_id: u64,
    events: Arc<Mutex<Vec<Arc<FutureEvent<E>>>>>,
    generation: Arc<AtomicU64>,
}

fn lock_events<E>(m: &Mutex<Vec<Arc<FutureEvent<E>>>>) -> MutexGuard<'_, Vec<Arc<FutureEvent<E>>>> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl<E> Default for Scheduler<E> {
    fn default() -> Self {
        Self {
            instance_id: NEXT_SCHEDULER_ID.fetch_add(1, Ordering::Relaxed),
            events: Default::default(),
            generation: Arc::new(AtomicU64::new(1)),
        }
    }
}

impl<E> Scheduler<E> {
    /// Unique `(instance_id, generation)` pair identifying both this [`Scheduler`] instance and
    /// its current timer-mutation count so replacing an inner scheduler never collides.
    #[inline]
    pub fn tag(&self) -> (u64, u64) {
        (self.instance_id, self.generation())
    }

    /// Monotonic counter incremented whenever scheduled events are added, cancelled, rescheduled,
    /// cleared, or dispatched, enabling lock-free change checks by outer schedulers.
    #[inline]
    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }
    /// Returns the index of the first element of events whose start time is less than or
    /// equal to `t`, or events.len() if no such element exists.
    ///
    /// `events` must be sorted by descending event start time.
    fn partition_point(events: &[Arc<FutureEvent<E>>], t: Instant) -> usize {
        events.partition_point(|e| e.when.start > t)
    }

    fn find(events: &[Arc<FutureEvent<E>>], event: &Arc<FutureEvent<E>>) -> Option<usize> {
        let idx = Scheduler::partition_point(events, event.when.start);
        for (i, other) in events[idx..].iter().enumerate() {
            if other.when.start != event.when.start {
                return None;
            }
            if Arc::ptr_eq(event, other) {
                return Some(idx + i);
            }
        }
        None
    }

    /// Schedule an event to occur at a future point in time.
    ///
    /// Returns a [`Handle`] which may be used to cancel or reschedule the event. The caller need
    /// not retain the Handle if cancellation and rescheduling are not required.
    pub fn add(&mut self, when: TimeRange, what: E) -> Handle<E> {
        let event = Arc::new(FutureEvent { when, what });
        let weak_event = Arc::downgrade(&event);
        let mut events = lock_events(&self.events);
        let idx = Scheduler::partition_point(&events, when.start);
        events.insert(idx, event);
        self.generation.fetch_add(1, Ordering::Release);
        Handle {
            events: Arc::downgrade(&self.events),
            generation: Arc::downgrade(&self.generation),
            event: weak_event,
        }
    }

    /// Cancel all pending events, leaving the scheduler idle.
    pub fn clear(&mut self) {
        let mut events = lock_events(&self.events);
        if !events.is_empty() {
            events.clear();
            self.generation.fetch_add(1, Ordering::Release);
        }
    }

    /// Removes events that are due to happen at or before `now` from the scheduler's queue,
    /// returning an iterator over the removed events.
    ///
    /// If the iterator is dropped before being fully consumed, it drops the remaining removed
    /// events.
    pub fn dispatch(&mut self, now: Instant) -> impl Iterator<Item = E> + use<E> {
        let mut events = lock_events(&self.events);
        let idx = Scheduler::partition_point(&events, now);
        if idx == events.len() {
            return Vec::new().into_iter();
        }
        let to_dispatch = events.split_off(idx);
        self.generation.fetch_add(1, Ordering::Release);

        // Drain while still holding `events`: `Handle::cancel` and `Handle::reschedule` only
        // upgrade `Weak` inside the same mutex, so no other strong ref can exist here.
        let ready: Vec<E> = to_dispatch
            .into_iter()
            .rev()
            .filter_map(|e| Arc::into_inner(e).map(|fe| fe.what))
            .collect();
        drop(events);
        ready.into_iter()
    }

    /// Returns the next time range in which [`Scheduler::dispatch`] should next be called to
    /// dispatch events.
    ///
    /// [`Scheduler::dispatch`] should be called at some point in the returned [`TimeRange`] to
    /// dispatch events on time.
    ///
    /// Calling `dispatch` closer to the end of the range is more efficient and results in more
    /// events being available. Calling `dispatch` before the returned range is inefficient
    /// but otherwise harmless.
    ///
    /// The returned range may lie entirely in the past, if overdue events exists. The caller is
    /// expected to call [`Scheduler::dispatch`] as soon as possible in that case.
    ///
    /// This method is intended to be used to plumb this Scheduler's event dispatch into another
    /// Scheduler.
    pub fn next_dispatch_range(&self) -> Option<TimeRange> {
        let events = lock_events(&self.events);
        let start = events.last()?.when.start;
        let mut end = events.last()?.when.end;

        for e in events.iter().rev().skip(1) {
            if e.when.start > end {
                break;
            }
            end = min(end, e.when.end);
        }

        Some(TimeRange::new(start, end))
    }

    /// Returns the next time at which [`Scheduler::dispatch`] should next be called to dispatch
    /// events.
    ///
    /// This is the same as [`Scheduler::next_dispatch_range`], but only returns the [`Instant`]
    /// corresponding to the end of the feasible time range.
    ///
    /// Calling `dispatch` before the returned time is inefficient but otherwise harmless.
    ///
    /// The returned time may be in the past, if overdue events exists. The caller is
    /// expected to call [`Scheduler::dispatch`] as soon as possible in that case.
    ///
    /// This method is intended to be used to plumb this Scheduler into an external timer facility
    /// (e.g. `std::thread::sleep`, `tokio::time::sleep`), to trigger event dispatching at the
    /// appropriate time.
    pub fn next_dispatch(&self) -> Option<Instant> {
        Some(self.next_dispatch_range()?.end)
    }

    /// Assert that the scheduler's internal state is consistent.
    ///
    /// # Panics
    ///
    /// If the scheduler's internal invariants are violated.
    #[cfg(test)]
    fn assert_consistent(&self) {
        assert!(
            self.events
                .lock()
                .unwrap()
                .is_sorted_by(|a, b| a.when.start >= b.when.start)
        );
    }
}

/// A handle for a scheduled future event, allowing the holder to reschedule or cancel the event.
///
/// The handle may outlive the event it relates to. Calling methods on such a lapsed Handle is safe.
///
/// Handles that aren't needed for cancellation or rescheduling can be dropped without impacting
/// the related event.
pub struct Handle<E> {
    events: Weak<Mutex<Vec<Arc<FutureEvent<E>>>>>,
    generation: Weak<AtomicU64>,
    event: Weak<FutureEvent<E>>,
}

impl<E> Handle<E> {
    /// Returns `true` if the referenced event is still queued in its [`Scheduler`] (has neither
    /// been dispatched nor cancelled/cleared).
    #[inline]
    pub fn is_pending(&self) -> bool {
        self.event.strong_count() > 0
    }

    /// Attempts to cancel the event.
    ///
    /// If the event hasn't yet occurred when cancel is called, it is canceled and will not be
    /// returned by [`Scheduler::dispatch`]. Cancelling an event that has already been dispatched
    /// is a no-op.
    pub fn cancel(self) {
        let Some(events_arc) = self.events.upgrade() else {
            return;
        };
        let canceled = {
            let mut events = lock_events(&events_arc);
            let Some(event) = self.event.upgrade() else {
                return;
            };
            let Some(idx) = Scheduler::find(&events, &event) else {
                return;
            };
            let removed = events.remove(idx);
            if let Some(g) = self.generation.upgrade() {
                g.fetch_add(1, Ordering::Release);
            }
            (event, removed)
        };
        // Drop strong `Arc`s after releasing `events` so custom `E::Drop` cannot re-enter the lock.
        drop(canceled);
    }

    /// Attempts to reschedule the event to a new time range.
    ///
    /// Returns an updated Handle if rescheduling succeeds, or None if the event has already
    /// been dispatched.
    pub fn reschedule(self, when: TimeRange) -> Option<Handle<E>> {
        let events = self.events.upgrade()?;
        let mut events = lock_events(&events);
        let mut event = self.event.upgrade()?;
        drop(self.event);
        let idx = Scheduler::find(&events, &event)?;
        drop(events.remove(idx));
        let inner = Arc::get_mut(&mut event)?;
        inner.when = when;
        let weak = Arc::downgrade(&event);

        let idx = Scheduler::partition_point(&events, when.start);
        events.insert(idx, event);
        if let Some(g) = self.generation.upgrade() {
            g.fetch_add(1, Ordering::Release);
        }
        drop(events);

        Some(Handle {
            events: self.events,
            generation: self.generation,
            event: weak,
        })
    }
}

#[cfg(test)]
mod tests {
    use std::{collections::HashSet, fmt::Debug, hash::Hash};

    use super::*;

    #[derive(Copy, Clone, Eq, PartialEq, Debug, Hash)]
    enum Event {
        Foo,
        Bar(usize),
    }

    fn check_next<E: Debug + Eq + Hash>(
        sched: &mut Scheduler<E>,
        want_next: TimeRange,
        want_events: Vec<E>,
    ) {
        // Pending events are only sorted according to their range's start time, so when multiple
        // events have the same start time the exact order in which they're returned is dependent
        // on insertion order. We don't care about the relative ordering of such events, so just
        // toss everything into a set and check that the right set of events was dispatched.
        let want_events: HashSet<E> = HashSet::from_iter(want_events);

        let next = sched.next_dispatch_range();
        assert_eq!(next, Some(want_next));
        let next = sched.next_dispatch();
        assert_eq!(next, Some(want_next.end));
        let next = next.unwrap();

        let events = sched.dispatch(next).collect::<HashSet<E>>();
        assert_eq!(events, want_events);
    }

    fn check_empty<E>(sched: &mut Scheduler<E>) {
        assert_eq!(sched.next_dispatch(), None);
        assert_eq!(sched.next_dispatch_range(), None);
    }

    #[test]
    fn test_basic() {
        let datum = Instant::now();
        let mut sched = Scheduler::default();
        sched.add(TimeRange::new(datum, datum), Event::Foo);
        check_next(&mut sched, TimeRange::new(datum, datum), vec![Event::Foo]);
        check_empty(&mut sched);
    }

    #[test]
    fn test_many() {
        let datum = Instant::now();
        let mut sched = Scheduler::default();
        let ranges: Vec<(u64, u64)> = vec![(1, 9), (2, 8), (3, 7), (4, 6), (5, 5), (2, 4)];
        // Event ranges:
        //
        // <-------> (1,9)
        //  <----->  (2,8)
        //   <--->   (3,7)
        //    <->    (4,6)
        //     x     (5,5)
        //  <->      (2,4)
        //
        for (i, (start, end)) in ranges.iter().enumerate() {
            let start = datum + Duration::from_secs(*start);
            let end = datum + Duration::from_secs(*end);
            let range = TimeRange::new(start, end);
            sched.add(range, Event::Bar(i));
        }
        // First wakeup at 4, all events except (5,5).
        check_next(
            &mut sched,
            TimeRange::new(
                datum + Duration::from_secs(1),
                datum + Duration::from_secs(4),
            ),
            vec![
                Event::Bar(0),
                Event::Bar(1),
                Event::Bar(2),
                Event::Bar(3),
                Event::Bar(5),
            ],
        );
        // Final dispatch at 5, only (5,5).
        check_next(
            &mut sched,
            TimeRange::new(
                datum + Duration::from_secs(5),
                datum + Duration::from_secs(5),
            ),
            vec![Event::Bar(4)],
        );
        check_empty(&mut sched);
    }
}

#[cfg(test)]
mod proptests {
    use std::{cmp::max, fmt::Debug, sync::LazyLock};

    use proptest::{collection::vec, prelude::*};

    use super::*;

    static DATUM: LazyLock<Instant> = LazyLock::new(Instant::now);

    prop_compose! {
        fn arb_timerange()(start in 1..u16::MAX, duration in any::<u16>()) -> (Duration, Duration) {
            let start = Duration::from_millis(start as u64);
            let end = start+Duration::from_millis(duration as u64);
            (start, end)
        }
    }

    #[derive(Copy, Clone, Debug)]
    enum Action {
        /// Run a dispatch cycle, checking invariants on produced events
        Dispatch,
        /// Schedule a new event for the given time range.
        Add((Duration, Duration)),
        /// Cancel a previously added event. The f64 must be in 0..1, and is rescaled to the total
        /// number of scheduled events so far in the run, so will try to cancel a uniformly sampled
        /// prior event (which may have already been canceled).
        Cancel(f64),
        /// Reschedule a previously added event. The f64 is rescaled as with Cancel.
        Reschedule((f64, (Duration, Duration))),
    }

    /// Convert a random 0-1 float value into an index in the range 0..max.
    ///
    /// Used below to distribute cancellations and reschedules over previously created events.
    fn sample(v: f64, max: usize) -> usize {
        (max as f64 * v.clamp(0f64, 1f64)).floor() as usize
    }

    fn arb_scheduler_action() -> impl Strategy<Value = Action> {
        prop_oneof![
            Just(Action::Dispatch),
            arb_timerange().prop_map(Action::Add),
            (0f64..1f64).prop_map(Action::Cancel),
            ((0f64..1f64), arb_timerange()).prop_map(Action::Reschedule),
        ]
    }

    struct Event {
        id: usize,
        range: Mutex<TimeRange>,
    }

    impl Event {
        fn new(id: usize, start: Duration, end: Duration) -> Self {
            let range = Mutex::new(TimeRange::new(*DATUM + start, *DATUM + end));
            Self { id, range }
        }

        fn update(&mut self, start: Duration, end: Duration) {
            let mut range = self.range.lock().unwrap();
            *range = TimeRange::new(*DATUM + start, *DATUM + end);
        }
    }

    impl Debug for Event {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            let (start, end) = {
                let range = self.range.lock().unwrap();
                (range.start, range.end)
            };
            f.debug_struct("ReschedulableEvent")
                .field("id", &self.id)
                .field("start", &(start - *DATUM))
                .field("end", &(end - *DATUM))
                .finish()
        }
    }

    proptest! {
        #[test]
        fn test_events(times in vec(arb_timerange(), 1..100)) {
            let mut sched = Scheduler::default();
            for (start, end) in &times {
                let tr = TimeRange::new(*DATUM+*start, *DATUM+*end);
                sched.add(tr, (start, end, tr));
                sched.assert_consistent();
            }

            let mut total_seen = 0;
            let mut last_time = *DATUM;
            while let Some(next) = sched.next_dispatch() {
                // Invariant: dispatch time always moves forward.
                assert!(next > last_time, "next={:?}, last={:?}", next-*DATUM, last_time-*DATUM);
                last_time = next;

                for (start, end, tr) in sched.dispatch(next) {
                    total_seen += 1;
                    // Invariant: all events dispatch within their requested time range.
                    // Note this is only true in this test because we schedule all events upfront,
                    // all the events are scheduled for a future time.
                    assert!(tr.contains(next), "range=({:?}, {:?}), next={:?}", start, end, next-*DATUM);
                }
                sched.assert_consistent();
            }

            // Invariant: the scheduler doesn't forget events.
            assert_eq!(total_seen, times.len());
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(1000))]
        #[test]
        fn test_event_handles(actions in vec(arb_scheduler_action(), 1..100)) {
            let mut sched: Scheduler<usize> = Scheduler::default();
            let mut events: Vec<Option<Event >> = Vec::new();
            let mut handles: Vec<Option<Handle<usize>>> = Vec::new();
            let mut now = *DATUM;
            let mut total_scheduled = 0;
            let mut total_canceled = 0;
            let mut total_dispatched = 0;
            println!("\nSTART, now=0s");
            for action in actions {
                sched.assert_consistent();
                match action {
                    Action::Dispatch => {
                        let Some(next) = sched.next_dispatch() else {
                            println!("Dispatch (no scheduled events)");
                            continue;
                        };
                        // Due to reschedules, next may be in the past.
                        now = max(next, now);
                        println!("Dispatch, now={:?}", now-*DATUM);

                        for idx in sched.dispatch(now) {
                            if let Some(event) = events[idx].take() {
                                println!("  {:?}", event);
                                total_dispatched += 1;
                                let tr = event.range.lock().unwrap();
                                // Invariant: events dispatch within their requested time range, or
                                // are being dispatched late in the case of events (re)scheduled
                                // in the past.
                                assert!(tr.contains(now) || now > tr.end());
                            } else {
                                panic!("dispatched canceled event {}", idx);
                            }
                        }
                    }
                    Action::Add((start, end)) => {
                        let val = Event::new(events.len(), start, end);
                        println!("Add {:?}", val);
                        let tr = {
                            let range = val.range.lock().unwrap();
                            *range
                        };
                        let handle = sched.add(tr, val.id);
                        events.push(Some(val));
                        handles.push(Some(handle));
                        total_scheduled += 1;
                    }
                    Action::Cancel(idx) => {
                        if events.is_empty() {
                            println!("Cancel() (no events yet)");
                            continue;
                        }
                        let idx = sample(idx, events.len());
                        if let Some(handle) = handles[idx].take() {
                            println!("Cancel({})", idx);
                            handle.cancel();
                            events[idx] = None;
                            total_canceled += 1;
                        } else {
                            println!("Cancel({}) (already canceled)", idx);
                        };
                    }
                    Action::Reschedule((idx, (start, end))) => {
                        if events.is_empty() {
                            println!("Reschedule() (no events yet)");
                            continue;
                        }
                        let idx = sample(idx, events.len());
                        if let Some(event) = &mut events[idx] {
                            event.update(start, end);
                            let tr = {
                                *event.range.lock().unwrap()
                            };
                            println!("Reschedule({}) event={:?}", idx, event);
                            handles[idx] = handles[idx].take().and_then(|handle| handle.reschedule(tr));
                        } else {
                            println!("Reschedule({}) (no such event)", idx);
                        }
                    }
                }
            }
            let total_pending: usize = events.iter().map(|x| if x.is_some() { 1 } else {0}).sum();
            assert_eq!(total_scheduled, events.len());
            assert!(total_dispatched <= total_scheduled);
            assert!(total_canceled <= total_scheduled);
            assert!(total_pending <= total_scheduled);
            // Cancellations can cause double-counting, when cancelling an already dispatched event.
            // So, best we can do is bracket the values.
            let definitely_alive = total_pending+total_dispatched;
            assert!(definitely_alive <= total_scheduled);
            assert!(definitely_alive+total_canceled >= total_scheduled);
        }
    }

    #[test]
    fn concurrent_cancel_reschedule_vs_dispatch_never_panics() {
        let now = Instant::now();
        for round in 0..50usize {
            let mut sched = Scheduler::default();
            let mut handles = Vec::new();
            for i in 0..64u64 {
                let at = now + Duration::from_millis((i % 8) + 1);
                handles.push((i, sched.add(TimeRange::new(at, at), i)));
            }
            let dispatched = std::sync::Mutex::new(Vec::new());
            std::thread::scope(|s| {
                let h_dispatched = &dispatched;
                for (idx, h) in handles.drain(..) {
                    s.spawn(move || {
                        if (idx as usize + round).is_multiple_of(2) {
                            h.cancel();
                        } else if let Some(h2) = h.reschedule(TimeRange::new(
                            now + Duration::from_millis(2),
                            now + Duration::from_millis(2),
                        )) && idx.is_multiple_of(3)
                        {
                            h2.cancel();
                        }
                    });
                }
                let mut got = Vec::new();
                for step in 0..10u64 {
                    got.extend(sched.dispatch(now + Duration::from_millis(step)));
                    std::thread::yield_now();
                }
                *h_dispatched.lock().unwrap() = got;
            });
            let mut seen = dispatched.into_inner().unwrap();
            seen.sort_unstable();
            seen.windows(2).for_each(|w| assert_ne!(w[0], w[1]));
        }
    }
}
