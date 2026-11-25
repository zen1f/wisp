use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

use tracing_subscriber::fmt::format::Writer;
use tracing_subscriber::fmt::time::FormatTime;

/// Formats tracing timestamps in the host local timezone as ISO 8601 with millisecond precision and UTC offset, re-querying timezone rules on each call to track DST transitions
pub struct LocalTime;

impl FormatTime for LocalTime {
    fn format_time(&self, w: &mut Writer<'_>) -> fmt::Result {
        let since_epoch = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
        let secs = since_epoch.as_secs() as libc::time_t;
        let millis = since_epoch.subsec_millis();

        // SAFETY: `localtime_r` writes exclusively into the caller-supplied `tm`; a zeroed `tm` is a valid output buffer
        let mut tm: libc::tm = unsafe { std::mem::zeroed() };
        if unsafe { libc::localtime_r(&secs, &mut tm) }.is_null() {
            return write!(w, "{secs}");
        }

        let offset_minutes = tm.tm_gmtoff / 60;
        let sign = if offset_minutes < 0 { '-' } else { '+' };
        let abs = offset_minutes.abs();
        write!(
            w,
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{millis:03}{sign}{:02}:{:02}",
            tm.tm_year + 1900,
            tm.tm_mon + 1,
            tm.tm_mday,
            tm.tm_hour,
            tm.tm_min,
            tm.tm_sec,
            abs / 60,
            abs % 60,
        )
    }
}
