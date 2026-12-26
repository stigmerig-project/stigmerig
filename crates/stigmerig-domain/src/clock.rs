//! Injected clock abstraction keeping `stigmerig-domain` free of wall-clock I/O.

use crate::errors::StigmerigError;

/// Clock trait implemented by `SystemClock` in `stigmerig-store` and fakes in tests.
pub trait Clock {
    /// Return the current UTC timestamp formatted as `%Y-%m-%dT%H:%M:%SZ`.
    fn now_utc_iso(&self) -> String;

    /// Return UTC timestamp offset by `ttl_secs` formatted as `%Y-%m-%dT%H:%M:%SZ`.
    ///
    /// # Errors
    /// Returns `StigmerigError::InvalidInput` if `ttl_secs` is zero or overflows.
    fn add_seconds_utc_iso(&self, ttl_secs: u64) -> Result<String, StigmerigError>;
}

/// Format Unix epoch seconds as UTC ISO-8601 `%Y-%m-%dT%H:%M:%SZ`.
#[must_use]
pub fn format_unix_utc_iso(epoch_secs: u64) -> String {
    let days = epoch_secs / 86_400;
    let secs_of_day = epoch_secs % 86_400;
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;
    let (year, month, day) = civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

/// Convert days since 1970-01-01 to `(year, month, day)` using Hinnant's algorithm.
#[allow(clippy::cast_possible_wrap)]
fn civil_from_days(days_since_epoch: u64) -> (i64, u64, u64) {
    let z = (days_since_epoch as i64).saturating_add(719_468);
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097).unsigned_abs();
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { y + 1 } else { y };
    (year, month, day)
}

#[cfg(test)]
pub struct FixedClock {
    epoch_secs: u64,
}

#[cfg(test)]
impl FixedClock {
    #[must_use]
    pub const fn new(epoch_secs: u64) -> Self {
        Self { epoch_secs }
    }
}

#[cfg(test)]
impl Clock for FixedClock {
    fn now_utc_iso(&self) -> String {
        format_unix_utc_iso(self.epoch_secs)
    }

    fn add_seconds_utc_iso(&self, ttl_secs: u64) -> Result<String, StigmerigError> {
        if ttl_secs == 0 {
            return Err(StigmerigError::InvalidInput("ttl_secs must be > 0".to_string()));
        }
        let target = self
            .epoch_secs
            .checked_add(ttl_secs)
            .ok_or_else(|| StigmerigError::InvalidInput("ttl_secs overflow".to_string()))?;
        Ok(format_unix_utc_iso(target))
    }
}
