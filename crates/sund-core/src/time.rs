//! Virtual simulation time.

use std::fmt;
use std::time::Duration;

/// A point in virtual simulation time.
///
/// Represented as a non-negative [`Duration`] from the start of the
/// simulation, giving nanosecond resolution without floating point. The
/// engine never reads wall-clock time; all scheduling is expressed in
/// `SimTime`, which keeps runs reproducible and faster than real time.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct SimTime(Duration);

impl SimTime {
    /// The start of the simulation.
    pub const ZERO: SimTime = SimTime(Duration::ZERO);

    /// One microsecond of virtual time.
    pub const MICROSECOND: SimTime = SimTime(Duration::from_micros(1));

    /// Creates a `SimTime` from a [`Duration`].
    pub const fn from_duration(d: Duration) -> Self {
        SimTime(d)
    }

    /// Creates a `SimTime` from whole milliseconds.
    pub const fn from_millis(ms: u64) -> Self {
        SimTime(Duration::from_millis(ms))
    }

    /// Creates a `SimTime` from whole microseconds.
    pub const fn from_micros(us: u64) -> Self {
        SimTime(Duration::from_micros(us))
    }

    /// Creates a `SimTime` from whole nanoseconds.
    pub const fn from_nanos(ns: u64) -> Self {
        SimTime(Duration::from_nanos(ns))
    }

    /// Creates a `SimTime` from whole seconds.
    pub const fn from_secs(s: u64) -> Self {
        SimTime(Duration::from_secs(s))
    }

    /// Elapsed virtual time since the start of the simulation.
    pub const fn as_duration(self) -> Duration {
        self.0
    }

    /// Whole nanoseconds since the start of the simulation.
    pub const fn as_nanos(self) -> u128 {
        self.0.as_nanos()
    }

    /// Whole microseconds (truncated) since the start of the simulation.
    pub const fn as_micros(self) -> u64 {
        self.0.as_micros() as u64
    }

    /// Whole milliseconds (truncated) since the start of the simulation.
    pub const fn as_millis(self) -> u64 {
        self.0.as_millis() as u64
    }

    /// Whole seconds (truncated) since the start of the simulation.
    pub const fn as_secs(self) -> u64 {
        self.0.as_secs()
    }

    /// Returns `true` if this is the start of the simulation.
    pub const fn is_zero(self) -> bool {
        self.0.as_nanos() == 0
    }

    /// Saturating addition of a duration.
    pub fn checked_add(self, d: Duration) -> Option<SimTime> {
        self.0.checked_add(d).map(SimTime)
    }

    /// Saturating addition of a duration (clamped to the maximum).
    pub fn saturating_add(self, d: Duration) -> SimTime {
        SimTime(self.0.saturating_add(d))
    }

    /// Saturating subtraction; the result is never before [`SimTime::ZERO`].
    pub fn saturating_sub(self, d: Duration) -> SimTime {
        SimTime(self.0.saturating_sub(d))
    }

    /// Duration from `self` to `later`, or zero if `later` is not after `self`.
    pub fn duration_since(self, earlier: SimTime) -> Duration {
        self.0.saturating_sub(earlier.0)
    }

    /// Duration between two points in either direction.
    pub fn abs_diff(self, other: SimTime) -> Duration {
        self.0.abs_diff(other.0)
    }
}

impl fmt::Display for SimTime {
    /// Renders virtual time with adaptive precision, e.g. `12ms`,
    /// `12.5ms`, `3.125us`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let d = self.0;
        let nanos = d.as_nanos();
        if nanos == 0 {
            return write!(f, "0s");
        }
        if nanos % 1_000_000_000 == 0 {
            return write!(f, "{}s", d.as_secs());
        }
        if nanos % 1_000_000 == 0 && d.as_millis() < 100_000 {
            return write!(f, "{}ms", d.as_millis());
        }
        if nanos % 1_000 == 0 && d.as_micros() < 100_000 {
            return write!(f, "{}us", d.as_micros());
        }
        write!(f, "{}ns", nanos)
    }
}

impl fmt::Debug for SimTime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SimTime({self})")
    }
}

impl std::ops::Add<Duration> for SimTime {
    type Output = SimTime;
    fn add(self, rhs: Duration) -> SimTime {
        self.saturating_add(rhs)
    }
}

impl std::ops::Sub<SimTime> for SimTime {
    type Output = Duration;
    fn sub(self, rhs: SimTime) -> Duration {
        self.duration_since(rhs)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ordering_is_total() {
        let a = SimTime::from_micros(5);
        let b = SimTime::from_nanos(5_000);
        assert_eq!(a, b);
        assert!(SimTime::from_micros(6) > a);
    }

    #[test]
    fn display_uses_adaptive_units() {
        assert_eq!(SimTime::ZERO.to_string(), "0s");
        assert_eq!(SimTime::from_millis(12).to_string(), "12ms");
        assert_eq!(SimTime::from_micros(3125).to_string(), "3125us");
        assert_eq!(SimTime::from_nanos(500).to_string(), "500ns");
        assert_eq!(SimTime::from_secs(2).to_string(), "2s");
    }

    #[test]
    fn saturating_ops_never_underflow() {
        let zero = SimTime::ZERO;
        assert_eq!(
            zero.saturating_sub(std::time::Duration::from_micros(1)),
            SimTime::ZERO
        );
        assert_eq!(
            zero.saturating_add(Duration::from_micros(7)),
            SimTime::from_micros(7)
        );
    }
}
