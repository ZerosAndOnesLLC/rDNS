//! Coarse process-wide seconds clock for cache TTL accounting.
//!
//! Cache hits only need whole seconds (DNS TTLs are seconds), so instead of
//! reading `Instant::now()` per hit (and per entry during expiry sweeps),
//! the cache reads one relaxed atomic that a background thread refreshes
//! every [`TICK`]. Readers can lag real time by up to about one tick, which
//! shifts a TTL boundary by a fraction of a second at most.
//!
//! Values are monotonic seconds since the clock started, offset by [`BASE`]
//! so that subtracting realistic durations (e.g. back-dating an entry in a
//! test) never underflows. A `u32` leaves ~100 years of uptime before
//! wrapping.

use std::sync::OnceLock;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

/// Clock value at start-up.
pub const BASE: u32 = 1 << 30;

/// Refresh period of the background ticker.
const TICK: Duration = Duration::from_millis(100);

struct Clock {
    epoch: Instant,
    secs: AtomicU32,
    /// False if the ticker thread could not be started: reads then fall
    /// back to the precise clock rather than freezing time.
    ticking: bool,
}

impl Clock {
    fn precise(&self) -> u32 {
        BASE.wrapping_add(self.epoch.elapsed().as_secs() as u32)
    }
}

static CLOCK: OnceLock<Clock> = OnceLock::new();

fn clock() -> &'static Clock {
    CLOCK.get_or_init(|| {
        let ticking = std::thread::Builder::new()
            .name("rdns-clock".into())
            .spawn(|| {
                loop {
                    std::thread::sleep(TICK);
                    if let Some(c) = CLOCK.get() {
                        c.secs.store(c.precise(), Ordering::Relaxed);
                    }
                }
            })
            .is_ok();
        Clock {
            epoch: Instant::now(),
            secs: AtomicU32::new(BASE),
            ticking,
        }
    })
}

/// Current coarse time in seconds (see the module docs). One atomic load.
#[inline]
pub fn now_secs() -> u32 {
    let c = clock();
    if c.ticking {
        c.secs.load(Ordering::Relaxed)
    } else {
        c.precise()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn advances_and_never_goes_back() {
        let start = now_secs();
        assert!(start >= BASE);
        let mut prev = start;
        let deadline = Instant::now() + Duration::from_millis(1300);
        while Instant::now() < deadline {
            let t = now_secs();
            assert!(t >= prev);
            prev = t;
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(prev > start, "clock must tick within ~1.3 s");
    }
}
