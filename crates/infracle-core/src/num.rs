//! Exact numbers: source text to rationals, and rationals to fixed-point text.

use num_bigint::{BigInt, BigUint};
use num_integer::Integer;
use num_rational::BigRational;
use num_traits::{One, Pow, Zero};

pub type Ratio = BigRational;

pub fn ratio(n: u64, d: u64) -> Ratio {
    Ratio::new(BigInt::from(n), BigInt::from(d))
}

/// `"99.95"` to 9995/100, without a float.
pub fn parse_decimal(text: &str) -> Option<Ratio> {
    let (whole, frac) = text.split_once('.').unwrap_or((text, ""));
    if whole.is_empty()
        || !whole
            .bytes()
            .chain(frac.bytes())
            .all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let digits = BigInt::parse_bytes(format!("{whole}{frac}").as_bytes(), 10)?;
    Some(Ratio::new(digits, pow10(frac.len() as u32)))
}

/// A percentage in `[0, 100]` as a probability in `[0, 1]`.
pub fn parse_percent(text: &str) -> Option<Ratio> {
    let p = parse_decimal(text)? / BigInt::from(100);
    (p <= Ratio::one()).then_some(p)
}

/// `"45m"`, `"60s"`, `"8760h"`, `"30d"` to hours.
pub fn parse_hours(text: &str) -> Option<Ratio> {
    let unit = text.chars().last()?;
    let seconds: u32 = match unit {
        's' => 1,
        'm' => 60,
        'h' => 3600,
        'd' => 86400,
        _ => return None,
    };
    let n = parse_decimal(&text[..text.len() - 1])?;
    Some(n * ratio(seconds as u64, 3600))
}

fn pow10(n: u32) -> BigInt {
    Pow::pow(BigInt::from(10), BigUint::from(n))
}

/// `x` rounded half up to `decimals` places, as text.
pub fn fixed(x: &Ratio, decimals: u32) -> String {
    let neg = *x < Ratio::zero();
    let scale = pow10(decimals);
    let scaled = x.numer().magnitude().clone();
    let scaled = BigInt::from(scaled) * &scale;
    let two = BigInt::from(2);
    let (q, _) = (scaled * &two + x.denom()).div_rem(&(x.denom() * &two));
    let digits = q.to_string();
    let digits = format!("{digits:0>width$}", width = decimals as usize + 1);
    let (int, frac) = digits.split_at(digits.len() - decimals as usize);
    let sign = if neg && !q.is_zero() { "-" } else { "" };
    if decimals == 0 {
        format!("{sign}{int}")
    } else {
        format!("{sign}{int}.{frac}")
    }
}

/// `x` in the fewest decimals that write it exactly, up to 12. `99.9` stays `99.9`.
pub fn exact(x: &Ratio) -> String {
    let places = (0..=12)
        .find(|&d| (x * pow10(d)).is_integer())
        .unwrap_or(12);
    fixed(x, places)
}

/// Hours as the largest unit that divides them and counts at least 2, so 60s stays `60s` and
/// 15 minutes is `15m`. A time that is not a whole number of seconds is shown in seconds.
pub fn duration(hours: &Ratio) -> String {
    let seconds = hours * Ratio::from_integer(3600.into());
    if !seconds.is_integer() {
        return format!("{}s", exact(&seconds));
    }
    let seconds = seconds.to_integer();
    for (unit, size) in [("d", 86400), ("h", 3600), ("m", 60)] {
        let size = BigInt::from(size);
        if (&seconds % &size).is_zero() && seconds >= &size * 2 {
            return format!("{}{unit}", &seconds / &size);
        }
    }
    format!("{seconds}s")
}

/// A probability as a percentage with five decimals, e.g. `99.88363%`.
pub fn percent(p: &Ratio) -> String {
    format!("{}%", fixed(&(p * BigInt::from(100)), 5))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn durations_use_the_largest_unit_that_counts_twice() {
        let text = |h: &str| duration(&parse_hours(h).unwrap());
        assert_eq!(text("60s"), "60s");
        assert_eq!(text("15m"), "15m");
        assert_eq!(text("1h"), "60m");
        assert_eq!(text("4h"), "4h");
        assert_eq!(text("1d"), "24h");
        assert_eq!(text("90m"), "90m");
        assert_eq!(text("0s"), "0s");
        assert_eq!(text("1.5s"), "1.5s");
    }

    #[test]
    fn parses_without_a_float() {
        assert_eq!(parse_decimal("99.95"), Some(ratio(9995, 100)));
        assert_eq!(parse_percent("99.95"), Some(ratio(9995, 10000)));
        assert_eq!(parse_percent("100.01"), None);
        assert_eq!(parse_hours("45m"), Some(ratio(3, 4)));
        assert_eq!(parse_hours("30d"), Some(ratio(720, 1)));
        assert_eq!(parse_hours("1.5h"), Some(ratio(3, 2)));
        assert_eq!(parse_hours("5"), None);
        assert_eq!(parse_hours("xh"), None);
    }

    #[test]
    fn formats_fixed_point() {
        assert_eq!(fixed(&ratio(1, 3), 5), "0.33333");
        assert_eq!(fixed(&ratio(2, 3), 5), "0.66667");
        assert_eq!(fixed(&ratio(1, 2000), 3), "0.001");
        assert_eq!(fixed(&ratio(1, 1), 1), "1.0");
        assert_eq!(fixed(&Ratio::zero(), 5), "0.00000");
        assert_eq!(percent(&ratio(9995, 10000)), "99.95000%");
        assert_eq!(exact(&ratio(999, 10)), "99.9");
        assert_eq!(exact(&ratio(100, 1)), "100");
    }
}
