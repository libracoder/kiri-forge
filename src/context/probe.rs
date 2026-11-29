//! The file-system calls a build makes on its context, counted, and for
//! tests made slow.
//!
//! On a context whose every call costs a round trip (a Windows drive in
//! WSL is 9p, a millisecond or more a call), what decides a first build's
//! time is how many calls each file costs and how many are in flight at
//! once, not the bytes. Every call the walk, the key and the layer writer
//! make on context files goes through [`call`]: when a test has turned the
//! probe on ([`start`]), it is counted by kind, the number in flight is
//! tracked, and each call can be made to take a fixed extra time, as a slow
//! file system's would. Off (always, outside tests), a call costs one
//! relaxed atomic load.

use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::time::{Duration, Instant};

/// A kind of call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Op {
    /// lstat, fstatat, fstat.
    Stat,
    /// An open of a file or folder (a lookup handle included).
    Open,
    /// One read of a file's bytes.
    Read,
    /// The close of a file opened for its bytes.
    Close,
    /// A folder's listing.
    List,
    /// An xattr list or get.
    Xattr,
    /// A readlink.
    Link,
}

const OPS: usize = 7;

static ON: AtomicBool = AtomicBool::new(false);
static COUNTS: [AtomicU64; OPS] = [const { AtomicU64::new(0) }; OPS];
static IN_FLIGHT: AtomicI64 = AtomicI64::new(0);
static MAX_IN_FLIGHT: AtomicI64 = AtomicI64::new(0);
static DELAY_NS: AtomicU64 = AtomicU64::new(0);
static SLEPT_NS: AtomicU64 = AtomicU64::new(0);

/// What the probe counted since [`start`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Counts {
    pub stat: u64,
    pub open: u64,
    pub read: u64,
    pub close: u64,
    pub list: u64,
    pub xattr: u64,
    pub link: u64,
    /// The most calls that were in flight at once.
    pub max_in_flight: u64,
    /// Sum of the time each thread spent in the probe's sleep.
    pub slept: Duration,
}

impl Counts {
    /// Every call counted.
    pub fn total(&self) -> u64 {
        self.stat + self.open + self.read + self.close + self.list + self.xattr + self.link
    }
}

/// Turns counting on from zero; each call takes `delay` more.
pub fn start(delay: Duration) {
    for c in &COUNTS {
        c.store(0, Ordering::Relaxed);
    }
    IN_FLIGHT.store(0, Ordering::Relaxed);
    MAX_IN_FLIGHT.store(0, Ordering::Relaxed);
    SLEPT_NS.store(0, Ordering::Relaxed);
    DELAY_NS.store(u64::try_from(delay.as_nanos()).unwrap_or(u64::MAX), Ordering::Relaxed);
    ON.store(true, Ordering::SeqCst);
}

/// What was counted; counting stops.
pub fn take() -> Counts {
    ON.store(false, Ordering::SeqCst);
    DELAY_NS.store(0, Ordering::Relaxed);
    let n = |op: Op| COUNTS[op as usize].load(Ordering::Relaxed);
    Counts {
        stat: n(Op::Stat),
        open: n(Op::Open),
        read: n(Op::Read),
        close: n(Op::Close),
        list: n(Op::List),
        xattr: n(Op::Xattr),
        link: n(Op::Link),
        max_in_flight: u64::try_from(MAX_IN_FLIGHT.load(Ordering::Relaxed)).unwrap_or(0),
        slept: Duration::from_nanos(SLEPT_NS.load(Ordering::Relaxed)),
    }
}

/// Whether the probe is on (a test is counting).
pub fn on() -> bool {
    ON.load(Ordering::Relaxed)
}

/// A call in flight; hold it across the system call it stands for.
#[must_use]
#[derive(Debug)]
pub struct InFlight(bool);

impl Drop for InFlight {
    fn drop(&mut self) {
        if self.0 {
            IN_FLIGHT.fetch_sub(1, Ordering::Relaxed);
        }
    }
}

/// One call of kind `op` is about to be made.
pub fn call(op: Op) -> InFlight {
    if !ON.load(Ordering::Relaxed) {
        return InFlight(false);
    }
    COUNTS[op as usize].fetch_add(1, Ordering::Relaxed);
    let now = IN_FLIGHT.fetch_add(1, Ordering::Relaxed) + 1;
    MAX_IN_FLIGHT.fetch_max(now, Ordering::Relaxed);
    let d = DELAY_NS.load(Ordering::Relaxed);
    if d > 0 {
        let t = Instant::now();
        std::thread::sleep(Duration::from_nanos(d));
        let dt = u64::try_from(t.elapsed().as_nanos()).unwrap_or(u64::MAX);
        SLEPT_NS.fetch_add(dt, Ordering::Relaxed);
    }
    InFlight(true)
}
