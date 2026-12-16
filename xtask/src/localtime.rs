//! UTC <-> local calendar time, as .NET's `DateTime.ToLocalTime` /
//! `File.GetLastWriteTime` see it. On Windows the conversion is done by
//! `SystemTimeToTzSpecificLocalTimeEx` / `TzSpecificLocalTimeToSystemTimeEx`
//! with the active time zone (dynamic DST rules), which is what .NET's
//! `TimeZoneInfo.Local` uses. Elsewhere local time is UTC.
//!
//! This is the only module in xtask with `unsafe`: two kernel32 calls.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Calendar fields: (year, month, day, hour, minute, second, nanosecond).
pub type Parts = (i32, u32, u32, u32, u32, u32, u32);

pub fn is_leap(year: i32) -> bool {
    (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
}

pub fn days_in_month(year: i32, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap(year) => 29,
        2 => 28,
        _ => 0,
    }
}

/// Days since 1970-01-01 for a proleptic Gregorian date (Howard Hinnant).
pub fn days_from_civil(y: i32, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y as i64 - 1 } else { y as i64 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let m = m as i64;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

pub fn civil_from_days(z: i64) -> (i32, u32, u32) {
    let z = z + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    ((if m <= 2 { y + 1 } else { y }) as i32, m, d)
}

/// UTC calendar fields of a system time.
pub fn utc_parts(t: SystemTime) -> Parts {
    let (secs, nanos) = match t.duration_since(UNIX_EPOCH) {
        Ok(d) => (d.as_secs() as i64, d.subsec_nanos()),
        Err(e) => {
            let d = e.duration();
            let mut s = -(d.as_secs() as i64);
            let mut n = d.subsec_nanos();
            if n > 0 {
                s -= 1;
                n = 1_000_000_000 - n;
            }
            (s, n)
        }
    };
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400) as u32;
    let (y, m, d) = civil_from_days(days);
    (y, m, d, rem / 3600, rem / 60 % 60, rem % 60, nanos)
}

/// System time for UTC calendar fields.
pub fn from_utc_parts(p: Parts) -> SystemTime {
    let days = days_from_civil(p.0, p.1, p.2);
    let secs = days * 86_400 + (p.3 * 3600 + p.4 * 60 + p.5) as i64;
    if secs >= 0 {
        UNIX_EPOCH + Duration::new(secs as u64, p.6)
    } else {
        UNIX_EPOCH - Duration::from_secs((-secs) as u64) + Duration::from_nanos(p.6 as u64)
    }
}

/// `DateTime.ToString("o")` of a UTC time: `yyyy-MM-ddTHH:mm:ss.fffffffZ`.
pub fn iso_utc(t: SystemTime) -> String {
    let (y, mo, d, h, mi, s, n) = utc_parts(t);
    format!("{y:04}-{mo:02}-{d:02}T{h:02}:{mi:02}:{s:02}.{:07}Z", n / 100)
}

#[cfg(windows)]
mod win {
    #[repr(C)]
    #[derive(Default, Clone, Copy)]
    pub struct SystemTime {
        pub year: u16,
        pub month: u16,
        pub day_of_week: u16,
        pub day: u16,
        pub hour: u16,
        pub minute: u16,
        pub second: u16,
        pub milliseconds: u16,
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn SystemTimeToTzSpecificLocalTimeEx(tz: *const u8, utc: *const SystemTime, local: *mut SystemTime) -> i32;
        fn TzSpecificLocalTimeToSystemTimeEx(tz: *const u8, local: *const SystemTime, utc: *mut SystemTime) -> i32;
    }

    pub fn to_local(utc: SystemTime) -> Option<SystemTime> {
        let mut out = SystemTime::default();
        // SAFETY: both pointers reference valid SYSTEMTIME structs; a null
        // time zone selects the active one.
        let ok = unsafe { SystemTimeToTzSpecificLocalTimeEx(std::ptr::null(), &utc, &mut out) };
        (ok != 0).then_some(out)
    }

    pub fn to_utc(local: SystemTime) -> Option<SystemTime> {
        let mut out = SystemTime::default();
        // SAFETY: as above.
        let ok = unsafe { TzSpecificLocalTimeToSystemTimeEx(std::ptr::null(), &local, &mut out) };
        (ok != 0).then_some(out)
    }
}

/// Local calendar fields of a system time.
pub fn local_parts(t: SystemTime) -> Parts {
    let utc = utc_parts(t);
    #[cfg(windows)]
    {
        if (1601..=30827).contains(&utc.0) {
            let st = win::SystemTime {
                year: utc.0 as u16,
                month: utc.1 as u16,
                day_of_week: 0,
                day: utc.2 as u16,
                hour: utc.3 as u16,
                minute: utc.4 as u16,
                second: utc.5 as u16,
                milliseconds: (utc.6 / 1_000_000) as u16,
            };
            if let Some(l) = win::to_local(st) {
                return (l.year as i32, l.month as u32, l.day as u32, l.hour as u32, l.minute as u32, l.second as u32, utc.6);
            }
        }
    }
    utc
}

/// System time for local calendar fields (how .NET's `File.SetLastWriteTime`
/// interprets an unspecified-kind `DateTime`).
pub fn from_local_parts(p: Parts) -> SystemTime {
    #[cfg(windows)]
    {
        let st = win::SystemTime {
            year: p.0 as u16,
            month: p.1 as u16,
            day_of_week: 0,
            day: p.2 as u16,
            hour: p.3 as u16,
            minute: p.4 as u16,
            second: p.5 as u16,
            milliseconds: 0,
        };
        if let Some(u) = win::to_utc(st) {
            return from_utc_parts((u.year as i32, u.month as u32, u.day as u32, u.hour as u32, u.minute as u32, u.second as u32, p.6));
        }
    }
    from_utc_parts(p)
}

/// ZIP DOS time of a file time, as `CreateEntryFromFile` stores it.
pub fn dos_time(t: SystemTime) -> crate::zip::DosTime {
    let (y, mo, d, h, mi, s, _) = local_parts(t);
    crate::zip::DosTime::from_parts(y, mo, d, h, mi, s)
}

/// ZIP DOS time of the current moment (`DateTimeOffset.Now`).
pub fn dos_now() -> crate::zip::DosTime {
    dos_time(SystemTime::now())
}

/// The file time `ExtractToFile` gives an extracted member.
pub fn system_time_of_dos(t: crate::zip::DosTime) -> SystemTime {
    let (y, mo, d, h, mi, s) = t.parts().unwrap_or((1980, 1, 1, 0, 0, 0));
    from_local_parts((y, mo, d, h, mi, s, 0))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn civil_round_trip() {
        for days in [-1_000_000i64, -1, 0, 1, 3_652, 20_000, 2_932_896] {
            let (y, m, d) = civil_from_days(days);
            assert_eq!(days_from_civil(y, m, d), days);
        }
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(days_from_civil(2000, 3, 1), 11_017);
    }

    #[test]
    fn iso_format_has_seven_fraction_digits() {
        let t = from_utc_parts((2026, 12, 16, 1, 2, 3, 123_456_700));
        assert_eq!(iso_utc(t), "2026-12-16T01:02:03.1234567Z");
    }

    #[test]
    fn local_round_trip_is_stable() {
        let t = from_utc_parts((2026, 7, 1, 12, 0, 0, 0));
        let l = local_parts(t);
        assert_eq!(from_local_parts(l), t);
    }
}
