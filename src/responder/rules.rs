//! Dynamic OID value simulation rules for the responder's object sources.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::error::Error;
use crate::time::{Clock, Rng};
use crate::types::value::SnmpValue;

/// Protocol for dynamic OID value simulation rules.
pub trait SimulationRule: Send + Sync {
    /// Return the current simulated value.
    fn get_value(&self) -> SnmpValue;
}

/// The value type (and wire modulus) of a [`CounterRule`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum CounterValueType {
    /// Counter32 — wraps at 2**32.
    #[default]
    Counter32,
    /// Counter64 — wraps at 2**64.
    Counter64,
}

/// Monotonically increasing counter, incremented on each read.
pub struct CounterRule {
    current: AtomicU64,
    increment: u64,
    value_type: CounterValueType,
    modulus: Option<u64>,
}

impl CounterRule {
    /// Creates a counter.
    pub fn new(start: u64, increment: u64, value_type: CounterValueType) -> Result<Self, Error> {
        let modulus = match value_type {
            CounterValueType::Counter64 => None,
            CounterValueType::Counter32 => Some(1 << 32),
        };
        if let Some(modulus) = modulus
            && start >= modulus
        {
            return Err(Error::InvalidInput(format!(
                "CounterRule start must be below the wire modulus {modulus} of {value_type:?}"
            )));
        }
        Ok(Self {
            current: AtomicU64::new(start),
            increment,
            value_type,
            modulus,
        })
    }

    /// The current counter value, then advance.
    #[must_use]
    pub fn get_value(&self) -> SnmpValue {
        let mut current = self.current.load(Ordering::Relaxed);
        loop {
            let value = current;
            let mut next = value.wrapping_add(self.increment);
            if let Some(modulus) = self.modulus
                && next >= modulus
            {
                next %= modulus;
            }
            match self.current.compare_exchange_weak(
                current,
                next,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => {
                    return match self.value_type {
                        CounterValueType::Counter32 => SnmpValue::Counter32(value as u32),
                        CounterValueType::Counter64 => SnmpValue::Counter64(value),
                    };
                }
                Err(observed) => current = observed,
            }
        }
    }
}

impl SimulationRule for CounterRule {
    fn get_value(&self) -> SnmpValue {
        CounterRule::get_value(self)
    }
}

/// The value type of a [`RandomNumericRule`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum RandomValueType {
    /// Gauge32.
    #[default]
    Gauge32,
    /// Integer32 (clamped to `i32::MAX` if drawn above `i32::MAX`).
    Integer,
}

/// Random integer in a range, re-sampled on each read.
pub struct RandomNumericRule {
    min: u64,
    span: u64,
    value_type: RandomValueType,
    rng: Arc<dyn Rng>,
}

impl RandomNumericRule {
    /// Creates a rule drawing from `min..=max` (inclusive).
    #[must_use]
    pub fn new(min: u64, max: u64, value_type: RandomValueType, rng: Arc<dyn Rng>) -> Self {
        Self {
            min,
            span: max.saturating_sub(min).saturating_add(1),
            value_type,
            rng,
        }
    }

    /// Draws one value.
    #[must_use]
    pub fn get_value(&self) -> SnmpValue {
        let mut buf = [0u8; 8];
        self.rng.fill_bytes(&mut buf);
        let draw = u64::from_be_bytes(buf) % self.span;
        let value = self.min.saturating_add(draw);
        match self.value_type {
            RandomValueType::Gauge32 => SnmpValue::Gauge32(value as u32),
            RandomValueType::Integer => {
                SnmpValue::Integer(i32::try_from(value).unwrap_or(i32::MAX))
            }
        }
    }
}

impl SimulationRule for RandomNumericRule {
    fn get_value(&self) -> SnmpValue {
        RandomNumericRule::get_value(self)
    }
}

/// Auto-incrementing timeticks (centiseconds) since construction.
pub struct UptimeRule {
    start: std::time::Duration,
    clock: Arc<dyn Clock>,
}

impl UptimeRule {
    /// Creates a rule anchored at the clock's current monotonic reading.
    #[must_use]
    pub fn new(clock: Arc<dyn Clock>) -> Self {
        Self {
            start: clock.monotonic(),
            clock,
        }
    }

    /// The elapsed centiseconds since construction, wrapped at 2**32.
    #[must_use]
    pub fn get_value(&self) -> SnmpValue {
        let elapsed_cs = self
            .clock
            .monotonic()
            .saturating_sub(self.start)
            .as_millis()
            / 10;
        SnmpValue::TimeTicks((elapsed_cs % (1 << 32)) as u32)
    }
}

impl SimulationRule for UptimeRule {
    fn get_value(&self) -> SnmpValue {
        UptimeRule::get_value(self)
    }
}

/// The value type of a [`TimestampRule`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum TimestampValueType {
    /// Integer32 (saturated at `i32::MAX` after Y2038).
    #[default]
    Integer,
    /// Counter32 (wrapping at 2**32).
    Counter32,
    /// Counter64 (full 64-bit Unix timestamp).
    Counter64,
}

/// Current Unix epoch time as a scalar value.
pub struct TimestampRule {
    clock: Arc<dyn Clock>,
    value_type: TimestampValueType,
}

impl TimestampRule {
    /// Creates a rule reading the injected clock's Unix time.
    #[must_use]
    pub fn new(clock: Arc<dyn Clock>, value_type: TimestampValueType) -> Self {
        Self { clock, value_type }
    }

    /// The current Unix epoch time.
    #[must_use]
    pub fn get_value(&self) -> SnmpValue {
        let unix = self.clock.unix();
        match self.value_type {
            TimestampValueType::Integer => {
                SnmpValue::Integer(i32::try_from(unix).unwrap_or(i32::MAX))
            }
            TimestampValueType::Counter32 => SnmpValue::Counter32(unix as u32),
            TimestampValueType::Counter64 => SnmpValue::Counter64(unix),
        }
    }
}

impl SimulationRule for TimestampRule {
    fn get_value(&self) -> SnmpValue {
        TimestampRule::get_value(self)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;
    use std::time::Duration;

    use super::*;

    struct FixedClock {
        monotonic: Mutex<Duration>,
        unix: Mutex<u64>,
    }

    impl Clock for FixedClock {
        fn monotonic(&self) -> Duration {
            *self.monotonic.lock().unwrap()
        }
        fn unix(&self) -> u64 {
            *self.unix.lock().unwrap()
        }
    }

    struct ZeroRng;
    impl Rng for ZeroRng {
        fn fill_bytes(&self, buf: &mut [u8]) {
            buf.fill(0);
        }
    }

    #[test]
    fn counter_rule_increments_and_wraps() {
        let rule =
            CounterRule::new(u64::from(u32::MAX) - 1, 2, CounterValueType::Counter32).unwrap();
        assert_eq!(rule.get_value(), SnmpValue::Counter32(u32::MAX - 1));
        assert_eq!(rule.get_value(), SnmpValue::Counter32(0));
        assert_eq!(rule.get_value(), SnmpValue::Counter32(2));

        let zero_inc = CounterRule::new(0, 0, CounterValueType::Counter32).unwrap();
        assert_eq!(zero_inc.get_value(), SnmpValue::Counter32(0));
        assert!(CounterRule::new(u64::from(u32::MAX) + 1, 1, CounterValueType::Counter32).is_err());
    }

    #[test]
    fn random_numeric_rule_respects_bounds_and_types() {
        let rng: Arc<dyn Rng> = Arc::new(ZeroRng);
        let r = RandomNumericRule::new(10, 20, RandomValueType::Gauge32, Arc::clone(&rng));
        assert_eq!(r.get_value(), SnmpValue::Gauge32(10));

        let inverted = RandomNumericRule::new(30, 10, RandomValueType::Integer, rng);
        assert_eq!(inverted.get_value(), SnmpValue::Integer(30));
    }

    #[test]
    fn uptime_and_timestamp_rules_read_clock() {
        let clock = Arc::new(FixedClock {
            monotonic: Mutex::new(Duration::from_secs(5)),
            unix: Mutex::new(3_000_000_000),
        });
        let uptime = UptimeRule::new(Arc::clone(&clock) as Arc<dyn Clock>);
        assert_eq!(uptime.get_value(), SnmpValue::TimeTicks(0));
        *clock.monotonic.lock().unwrap() = Duration::from_secs(7);
        assert_eq!(uptime.get_value(), SnmpValue::TimeTicks(200));

        let ts_i32 = TimestampRule::new(
            Arc::clone(&clock) as Arc<dyn Clock>,
            TimestampValueType::Integer,
        );
        assert_eq!(ts_i32.get_value(), SnmpValue::Integer(i32::MAX));

        let ts_c64 = TimestampRule::new(clock, TimestampValueType::Counter64);
        assert_eq!(ts_c64.get_value(), SnmpValue::Counter64(3_000_000_000));
    }
}
