//! Jackson-compatible ISO-8601 UTC timestamp serialization (`yyyy-MM-dd'T'HH:mm:ss.SSS+00:00`)
//! and flexible deserialization (`+00:00`, `Z`, `+0000`, arbitrary offsets, or epoch milliseconds),
//! plus nullable-field serde helpers.

use chrono::{DateTime, NaiveDateTime, TimeZone, Utc};
use serde::de::{self, Visitor};
use serde::{Deserialize, Deserializer, Serializer};
use std::fmt;

/// Formats a UTC timestamp identically to Jackson `StdDateFormat` in Spring Boot (`+00:00` with 3-digit millis).
pub fn format_jackson_utc(dt: &DateTime<Utc>) -> String {
    dt.format("%Y-%m-%dT%H:%M:%S%.3f+00:00").to_string()
}

/// Parses an ISO-8601 / RFC-3339 date-time string into `DateTime<Utc>`.
pub fn parse_jackson_utc(s: &str) -> Result<DateTime<Utc>, String> {
    if let Ok(dt) = DateTime::parse_from_rfc3339(s) {
        return Ok(dt.with_timezone(&Utc));
    }
    // Support Jackson compact timezone without colon, e.g. `2026-09-02T11:00:00.000+0000`
    for fmt_str in [
        "%Y-%m-%dT%H:%M:%S%.f%z",
        "%Y-%m-%dT%H:%M:%S%z",
        "%Y-%m-%d %H:%M:%S%.f%z",
    ] {
        if let Ok(dt) = DateTime::parse_from_str(s, fmt_str) {
            return Ok(dt.with_timezone(&Utc));
        }
    }
    // Plain UTC date-time without offset
    for fmt_str in ["%Y-%m-%dT%H:%M:%S%.f", "%Y-%m-%dT%H:%M:%S"] {
        if let Ok(naive) = NaiveDateTime::parse_from_str(s, fmt_str) {
            return Ok(Utc.from_utc_datetime(&naive));
        }
    }
    Err(format!("invalid ISO-8601 timestamp: '{s}'"))
}

pub fn serialize<S>(dt: &DateTime<Utc>, serializer: S) -> Result<S::Ok, S::Error>
where
    S: Serializer,
{
    serializer.serialize_str(&format_jackson_utc(dt))
}

pub fn deserialize<'de, D>(deserializer: D) -> Result<DateTime<Utc>, D::Error>
where
    D: Deserializer<'de>,
{
    struct DateVisitor;

    impl Visitor<'_> for DateVisitor {
        type Value = DateTime<Utc>;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("an ISO-8601 timestamp string or epoch milliseconds")
        }

        fn visit_str<E>(self, v: &str) -> Result<Self::Value, E>
        where
            E: de::Error,
        {
            parse_jackson_utc(v).map_err(E::custom)
        }

        fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E>
        where
            E: de::Error,
        {
            Utc.timestamp_millis_opt(v)
                .single()
                .ok_or_else(|| E::custom(format!("out-of-range epoch millis: {v}")))
        }

        fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E>
        where
            E: de::Error,
        {
            let millis =
                i64::try_from(v).map_err(|_| E::custom(format!("epoch millis overflow: {v}")))?;
            self.visit_i64(millis)
        }
    }

    deserializer.deserialize_any(DateVisitor)
}

pub mod option {
    use super::{DateTime, Deserializer, Serializer, Utc, format_jackson_utc, parse_jackson_utc};
    use chrono::TimeZone;
    use serde::de::{self, Visitor};
    use std::fmt;

    pub fn serialize<S>(opt: &Option<DateTime<Utc>>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match opt {
            Some(dt) => serializer.serialize_some(&format_jackson_utc(dt)),
            None => serializer.serialize_none(),
        }
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Option<DateTime<Utc>>, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct OptDateVisitor;

        impl<'de> Visitor<'de> for OptDateVisitor {
            type Value = Option<DateTime<Utc>>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("null, an ISO-8601 timestamp string, or epoch milliseconds")
            }

            fn visit_none<E>(self) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                Ok(None)
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                Ok(None)
            }

            fn visit_some<D2>(self, deserializer: D2) -> Result<Self::Value, D2::Error>
            where
                D2: Deserializer<'de>,
            {
                super::deserialize(deserializer).map(Some)
            }

            fn visit_str<E>(self, v: &str) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                parse_jackson_utc(v).map(Some).map_err(E::custom)
            }

            fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                Utc.timestamp_millis_opt(v)
                    .single()
                    .map(Some)
                    .ok_or_else(|| E::custom(format!("out-of-range epoch millis: {v}")))
            }

            fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                let millis = i64::try_from(v)
                    .map_err(|_| E::custom(format!("epoch millis overflow: {v}")))?;
                self.visit_i64(millis)
            }
        }

        deserializer.deserialize_option(OptDateVisitor)
    }
}

/// Deserializes `null` as `T::default()` (matching Jackson's handling of explicit `null` on primitive/defaulted fields).
pub fn null_to_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de> + Default,
{
    Option::<T>::deserialize(deserializer).map(Option::unwrap_or_default)
}
