// Copyright (C) 2026 Thijs Eilander
// SPDX-License-Identifier: BSD-2-Clause

//! The operators that compare a value with a text or a number.

use memchr::memmem::{self, Finder};

/// An operator that compares. Use it directly when the argument is only known during
/// the request; otherwise compile an [`Operator`](super::Operator).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Comparison {
    BeginsWith,
    Contains,
    EndsWith,
    StrEq,
    Within,
    Eq,
    Ge,
    Gt,
    Lt,
    Le,
}

impl Comparison {
    /// The operator with this name, without "@". The case does not matter.
    pub fn from_name(name: &str) -> Option<Self> {
        const NAMES: [(&str, Comparison); 10] = [
            ("beginsWith", Comparison::BeginsWith),
            ("contains", Comparison::Contains),
            ("endsWith", Comparison::EndsWith),
            ("streq", Comparison::StrEq),
            ("within", Comparison::Within),
            ("eq", Comparison::Eq),
            ("ge", Comparison::Ge),
            ("gt", Comparison::Gt),
            ("lt", Comparison::Lt),
            ("le", Comparison::Le),
        ];
        NAMES
            .iter()
            .find(|(known, _)| known.eq_ignore_ascii_case(name))
            .map(|&(_, comparison)| comparison)
    }

    /// Whether `value` matches `argument`.
    pub fn matches(self, argument: &[u8], value: &[u8]) -> bool {
        match self {
            Self::BeginsWith => value.starts_with(argument),
            Self::Contains => memmem::find(value, argument).is_some(),
            Self::EndsWith => value.ends_with(argument),
            Self::StrEq => value == argument,
            Self::Within => within(argument, value),
            Self::Eq => Numeric::Eq.matches(argument, value),
            Self::Ge => Numeric::Ge.matches(argument, value),
            Self::Gt => Numeric::Gt.matches(argument, value),
            Self::Lt => Numeric::Lt.matches(argument, value),
            Self::Le => Numeric::Le.matches(argument, value),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Numeric {
    Eq,
    Ge,
    Gt,
    Lt,
    Le,
}

impl Numeric {
    fn matches(self, argument: &[u8], value: &[u8]) -> bool {
        self.holds(self.number(value), self.number(argument))
    }

    fn fixed(self, argument: &[u8]) -> Fixed {
        Fixed::Number(self, self.number(argument))
    }

    /// 3.0.19 reads the numbers of `@eq` as "int", where one that does not fit is 0,
    /// and those of the others as "long long", where it is the nearest that does.
    fn number(self, text: &[u8]) -> i64 {
        if self == Self::Eq {
            return leading_int(text).into();
        }
        leading_number(text)
    }

    fn holds(self, value: i64, argument: i64) -> bool {
        match self {
            Self::Eq => value == argument,
            Self::Ge => value >= argument,
            Self::Gt => value > argument,
            Self::Lt => value < argument,
            Self::Le => value <= argument,
        }
    }
}

fn within(argument: &[u8], value: &[u8]) -> bool {
    value.len() <= argument.len() && memmem::find(argument, value).is_some()
}

/// The number a text starts with, read as `@eq` reads it: after white space and a
/// sign, and 0 when there is none or it does not fit in an "int".
pub fn leading_int(text: &[u8]) -> i32 {
    i32::try_from(leading_number(text)).unwrap_or(0)
}

/// The number a text starts with, after white space and a sign. No number is 0. It
/// stops at the first digit that makes the number too large.
fn leading_number(text: &[u8]) -> i64 {
    let start = text
        .iter()
        .position(|&b| !is_space(b))
        .unwrap_or(text.len());
    let (negative, digits) = match &text[start..] {
        [b'-', rest @ ..] => (true, rest),
        [b'+', rest @ ..] => (false, rest),
        rest => (false, rest),
    };
    let mut number: i64 = 0;
    for &digit in digits.iter().take_while(|b| b.is_ascii_digit()) {
        let digit = i64::from(digit - b'0');
        let next = number.checked_mul(10).and_then(|n| {
            if negative {
                n.checked_sub(digit)
            } else {
                n.checked_add(digit)
            }
        });
        match next {
            Some(next) => number = next,
            None if negative => return i64::MIN,
            None => return i64::MAX,
        }
    }
    number
}

/// isspace() of C, which includes the vertical tab.
pub fn is_space(byte: u8) -> bool {
    byte.is_ascii_whitespace() || byte == 0x0b
}

/// A comparison with an argument that never changes.
#[derive(Debug)]
pub(super) enum Fixed {
    Text(Comparison, Box<[u8]>),
    Contains(Box<Finder<'static>>),
    Number(Numeric, i64),
}

impl Fixed {
    pub fn new(comparison: Comparison, argument: &[u8]) -> Self {
        match comparison {
            Comparison::Contains => Self::Contains(Box::new(Finder::new(argument).into_owned())),
            Comparison::Eq => Numeric::Eq.fixed(argument),
            Comparison::Ge => Numeric::Ge.fixed(argument),
            Comparison::Gt => Numeric::Gt.fixed(argument),
            Comparison::Lt => Numeric::Lt.fixed(argument),
            Comparison::Le => Numeric::Le.fixed(argument),
            _ => Self::Text(comparison, argument.into()),
        }
    }

    /// The fewest bytes a value that matches has.
    pub fn shortest(&self) -> usize {
        match self {
            Self::Text(Comparison::Within, _) => 0,
            Self::Text(_, argument) => argument.len(),
            Self::Contains(finder) => finder.needle().len(),
            Self::Number(..) => usize::from(!self.matches(b"")),
        }
    }

    pub fn matches(&self, value: &[u8]) -> bool {
        match self {
            Self::Text(comparison, argument) => comparison.matches(argument, value),
            Self::Contains(finder) => finder.find(value).is_some(),
            Self::Number(number, argument) => number.holds(number.number(value), *argument),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbers_are_read_as_in_c() {
        for (text, number) in [
            (&b""[..], 0),
            (b"abc", 0),
            (b"-", 0),
            (b"+-1", 0),
            (b"12abc", 12),
            (b" \t\n\x0b\x0c\r-7", -7),
            (b"+5\0" as &[u8], 5),
            (b"007", 7),
            (b"9223372036854775807", i64::MAX),
            (b"9223372036854775808", i64::MAX),
            (b"-9223372036854775808", i64::MIN),
            (b"-99999999999999999999999", i64::MIN),
        ] {
            assert_eq!(leading_number(text), number, "{}", text.escape_ascii());
        }
    }

    #[test]
    fn eq_reads_a_number_that_does_not_fit_as_zero() {
        assert!(Comparison::Eq.matches(b"0", b"2147483648"));
        assert!(!Comparison::Eq.matches(b"0", b"2147483647"));
        assert!(Comparison::Ge.matches(b"0", b"2147483648"));
        assert!(!Comparison::Lt.matches(b"0", b"2147483648"));
    }

    /// The two ways to compare give the same result.
    #[test]
    fn a_fixed_argument_changes_nothing() {
        let texts: [&[u8]; 9] = [b"", b"a", b"ab", b"ba", b"aba", b"1", b"-1", b"10", b"\0a"];
        for name in [
            "beginsWith",
            "contains",
            "endsWith",
            "streq",
            "within",
            "eq",
            "ge",
            "gt",
            "lt",
            "le",
        ] {
            let comparison = Comparison::from_name(name).expect("known");
            let mut matches = 0;
            for argument in texts {
                let fixed = Fixed::new(comparison, argument);
                for value in texts {
                    let matched = comparison.matches(argument, value);
                    assert_eq!(fixed.matches(value), matched, "{name}");
                    matches += usize::from(matched);
                }
            }
            assert!(matches > 0 && matches < texts.len().pow(2), "{name}");
        }
        assert_eq!(Comparison::from_name("STREQ"), Some(Comparison::StrEq));
        assert_eq!(Comparison::from_name("strmatch"), None);
    }
}
