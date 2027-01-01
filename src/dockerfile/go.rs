//! Go's `strconv` number parsing, for the ports that need its answers.

/// What `strconv.ParseInt` says is wrong.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IntErr {
    /// `ErrSyntax`: not an optional sign followed by ASCII digits.
    Syntax,
    /// `ErrRange`: outside the type's range.
    Range,
}

/// `strconv.ParseInt(s, 10, bits)`: an optional sign, then ASCII digits,
/// within ±2^(bits-1) (`bits` 0 is Go's `int`, 64 here). The digits
/// accumulate in an i128 that saturates, so a long number only reaches
/// [`IntErr::Range`].
pub fn parse_int(s: &str, bits: u32) -> Result<i64, IntErr> {
    let (neg, digits) = match s.as_bytes().first() {
        Some(b'-') => (true, &s[1..]),
        Some(b'+') => (false, &s[1..]),
        _ => (false, s),
    };
    if digits.is_empty() || !digits.bytes().all(|c| c.is_ascii_digit()) {
        return Err(IntErr::Syntax);
    }
    let max = 1i128 << (if bits == 0 { 63 } else { bits - 1 });
    let mut v: i128 = 0;
    for c in digits.bytes() {
        v = (v * 10 + i128::from(c - b'0')).min(max + 1);
    }
    let v = if neg { -v } else { v };
    if v >= max || v < -max {
        return Err(IntErr::Range);
    }
    Ok(v as i64)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_int_like_go() {
        assert_eq!(parse_int("42", 0), Ok(42));
        assert_eq!(parse_int("+0", 0), Ok(0));
        assert_eq!(parse_int("-42", 32), Ok(-42));
        assert_eq!(parse_int("", 0), Err(IntErr::Syntax));
        assert_eq!(parse_int("-", 0), Err(IntErr::Syntax));
        assert_eq!(parse_int(" 1", 0), Err(IntErr::Syntax));
        assert_eq!(parse_int("1a", 0), Err(IntErr::Syntax));
        assert_eq!(parse_int("2147483647", 32), Ok(i64::from(i32::MAX)));
        assert_eq!(parse_int("2147483648", 32), Err(IntErr::Range));
        assert_eq!(parse_int("-2147483648", 32), Ok(i64::from(i32::MIN)));
        assert_eq!(parse_int("-2147483649", 32), Err(IntErr::Range));
        assert_eq!(parse_int("9223372036854775807", 0), Ok(i64::MAX));
        assert_eq!(parse_int("9223372036854775808", 0), Err(IntErr::Range));
        assert_eq!(parse_int("-9223372036854775808", 0), Ok(i64::MIN));
        assert_eq!(parse_int("-9223372036854775809", 0), Err(IntErr::Range));
    }
}
