//! Five-field UTC cron calendar shared by provisioning and occurrence queries.

use chrono::{DateTime, Datelike, NaiveDate, Timelike, Utc};

const MONTHS: &[&str] = &[
    "JAN", "FEB", "MAR", "APR", "MAY", "JUN", "JUL", "AUG", "SEP", "OCT", "NOV", "DEC",
];
const WEEKDAYS: &[&str] = &["SUN", "MON", "TUE", "WED", "THU", "FRI", "SAT"];

#[derive(Clone, Copy)]
struct Field(u64);

impl Field {
    fn parse(text: &str, min: u8, max: u8, names: &[&str]) -> Option<Self> {
        let value = |s: &str| {
            if s.bytes().all(|b| b.is_ascii_digit()) {
                s.parse::<u8>().ok().filter(|v| (min..=max).contains(v))
            } else {
                let index = names.iter().position(|name| name.eq_ignore_ascii_case(s))?;
                u8::try_from(index).ok()?.checked_add(min)
            }
        };
        let mut mask = 0;
        for part in text.split(',') {
            let (range, step) = match part.split_once('/') {
                Some((range, step)) => {
                    if !step.bytes().all(|b| b.is_ascii_digit())
                        || (range != "*" && !range.contains('-'))
                    {
                        return None;
                    }
                    (range, step.parse::<u32>().ok().filter(|s| *s > 0)?)
                }
                None => (part, 1),
            };
            let (first, last) = if range == "*" {
                (min, max)
            } else if let Some((start, end)) = range.split_once('-') {
                (value(start)?, value(end)?)
            } else {
                let single = value(range)?;
                (single, single)
            };
            if first > last {
                return None;
            }
            for v in first..=last {
                if u32::from(v - first).is_multiple_of(step) {
                    mask |= 1u64 << v;
                }
            }
        }
        Some(Self(mask))
    }

    fn contains(self, value: u32) -> bool {
        self.0 & (1u64 << value) != 0
    }

    fn starting_at(self, lower: u32) -> impl Iterator<Item = u32> {
        let mut remaining = self.0 & (u64::MAX << lower);
        std::iter::from_fn(move || {
            if remaining == 0 {
                return None;
            }
            let value = remaining.trailing_zeros();
            remaining &= remaining - 1;
            Some(value)
        })
    }
}

pub(crate) struct CronCalendar {
    minutes: Field,
    hours: Field,
    days: Field,
    months: Field,
    weekdays: Field,
    either_day: bool,
}

impl CronCalendar {
    pub(crate) fn parse(expression: &str) -> Option<Self> {
        let mut fields = expression.split_ascii_whitespace();
        let minutes = Field::parse(fields.next()?, 0, 59, &[])?;
        let hours = Field::parse(fields.next()?, 0, 23, &[])?;
        let day_text = fields.next()?;
        let days = Field::parse(day_text, 1, 31, &[])?;
        let months = Field::parse(fields.next()?, 1, 12, MONTHS)?;
        let weekday_text = fields.next()?;
        let weekdays = Field::parse(weekday_text, 0, 7, WEEKDAYS)?;
        if fields.next().is_some() {
            return None;
        }
        Some(Self {
            minutes, hours, days, months, weekdays,
            // Traditional cron uses OR when both day fields start with a restriction.
            // A leading wildcard (including */n) requires both fields to match.
            either_day: !day_text.starts_with('*') && !weekday_text.starts_with('*'),
        })
    }

    fn matches_day(&self, date: NaiveDate) -> bool {
        let weekday = date.weekday().num_days_from_sunday();
        let dow = self.weekdays.contains(weekday) || (weekday == 0 && self.weekdays.contains(7));
        let dom = self.days.contains(date.day());
        if self.either_day { dom || dow } else { dom && dow }
    }

    /// Enumerate UTC minute boundaries in (after, through], up to the caller's limit.
    pub(crate) fn occurrences(
        &self,
        after: DateTime<Utc>,
        through: Option<DateTime<Utc>>,
        limit: usize,
    ) -> Vec<DateTime<Utc>> {
        let mut times = Vec::new();
        let start = after.date_naive();
        let mut date = start;
        // The Gregorian calendar repeats every 400 years. An impossible expression
        // such as February 30 must terminate even without an upper time bound.
        let mut last_match_year = date.year();
        while times.len() < limit && date.year() <= (last_match_year + 400).min(9999) {
            if through.is_some_and(|end| date > end.date_naive()) {
                break;
            }
            if !self.months.contains(date.month()) {
                let (year, month) = match self.months.starting_at(date.month() + 1).next() {
                    Some(next) => (date.year(), next),
                    None => (date.year() + 1, self.months.0.trailing_zeros()),
                };
                let Some(next) = NaiveDate::from_ymd_opt(year, month, 1) else { break };
                date = next;
                continue;
            }
            if self.matches_day(date) {
                let first_hour = if date == start { after.hour() } else { 0 };
                for hour in self.hours.starting_at(first_hour) {
                    let first_minute = if date == start && hour == after.hour() {
                        after.minute() + 1
                    } else {
                        0
                    };
                    for minute in self.minutes.starting_at(first_minute) {
                        let time = date.and_hms_opt(hour, minute, 0)
                            .expect("validated cron hour and minute").and_utc();
                        if through.is_some_and(|end| time > end) {
                            return times;
                        }
                        times.push(time);
                        last_match_year = date.year();
                        if times.len() == limit {
                            return times;
                        }
                    }
                }
            }
            let Some(next) = date.succ_opt() else { break };
            date = next;
        }
        times
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn utc(s: &str) -> DateTime<Utc> {
        DateTime::parse_from_rfc3339(s).unwrap().with_timezone(&Utc)
    }

    #[test]
    fn utc_boundaries_named_fields_steps_and_paging() {
        let cron = CronCalendar::parse("0,30 9-11/2 * JAN MON-FRI").unwrap();
        let start = utc("2026-01-02T10:00:00.400+01:00");
        let end = utc("2026-01-05T09:00:00Z");
        let first = cron.occurrences(start, Some(end), 2);
        assert_eq!(first, vec![utc("2026-01-02T09:30:00Z"), utc("2026-01-02T11:00:00Z")]);
        let rest = cron.occurrences(first[1], Some(end), 10);
        assert_eq!(rest, vec![utc("2026-01-02T11:30:00Z"), end]);
    }

    #[test]
    fn leap_centuries_impossible_dates_and_numeric_sunday() {
        let leap = CronCalendar::parse("0 0 29 FEB *").unwrap();
        assert_eq!(leap.occurrences(utc("2096-02-29T00:00:00Z"), None, 1),
            vec![utc("2104-02-29T00:00:00Z")]);
        let impossible = CronCalendar::parse("0 0 30 FEB *").unwrap();
        assert!(impossible.occurrences(utc("2024-01-01T00:00:00Z"), None, 2).is_empty());
        let either = CronCalendar::parse("0 0 1 * 7").unwrap();
        assert_eq!(either.occurrences(utc("2026-02-28T00:00:00Z"), None, 3),
            vec![utc("2026-03-01T00:00:00Z"), utc("2026-03-08T00:00:00Z"), utc("2026-03-15T00:00:00Z")]);
        let odd_mondays = CronCalendar::parse("0 0 */2 * MON").unwrap();
        assert_eq!(odd_mondays.occurrences(utc("2026-03-01T00:00:00Z"), None, 1),
            vec![utc("2026-03-09T00:00:00Z")]);
    }
}
