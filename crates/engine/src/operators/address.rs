// Copyright (C) 2026 Thijs Eilander
// SPDX-License-Identifier: BSD-2-Clause

//! `@ipMatch`: whether a value is an address in one of the listed networks.

use std::net::{Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use memchr::memchr;

use super::{CompileError, refuse};

/// Networks as sorted ranges that do not overlap.
#[derive(Debug)]
pub struct Addresses {
    v4: Vec<(u32, u32)>,
    v6: Vec<(u128, u128)>,
    negated: bool,
}

impl Addresses {
    /// Reads "10.0.0.0/8,::1". A "#" starts a comment. As in 3.0.19, a network of
    /// zero bits and white space around an address are refused.
    pub fn parse(argument: &[u8], negated: bool) -> Result<Self, CompileError> {
        let (mut v4, mut v6) = (Vec::new(), Vec::new());
        for line in argument.split(|&b| b == b'\n') {
            let line = memchr(b'#', line).map_or(line, |at| &line[..at]);
            for item in line.split(|&b| b == b',').filter(|item| !item.is_empty()) {
                let bad =
                    || CompileError::Refused(format!("\"{}\" is no network", item.escape_ascii()));
                let (address, bits) = match memchr(b'/', item) {
                    Some(at) => {
                        let bits = text(&item[at + 1..]).and_then(|b| b.parse::<u32>().ok());
                        (&item[..at], Some(bits.ok_or_else(bad)?))
                    }
                    None => (item, None),
                };
                if let Some(address) = address_of::<Ipv4Addr>(address) {
                    let bits = bits.unwrap_or(32);
                    if !(1..=32).contains(&bits) {
                        return Err(bad());
                    }
                    let rest = u32::MAX.checked_shr(bits).unwrap_or(0);
                    let address = u32::from(address);
                    v4.push((address & !rest, address | rest));
                } else if let Some(address) = address_of::<Ipv6Addr>(address) {
                    let bits = bits.unwrap_or(128);
                    if !(1..=128).contains(&bits) {
                        return Err(bad());
                    }
                    let rest = u128::MAX.checked_shr(bits).unwrap_or(0);
                    let address = u128::from(address);
                    v6.push((address & !rest, address | rest));
                } else {
                    return Err(bad());
                }
            }
        }
        if v4.is_empty() && v6.is_empty() {
            return refuse("no address");
        }
        Ok(Self {
            v4: joined(v4),
            v6: joined(v6),
            negated,
        })
    }

    /// The length of the shortest address that can be in the list: "::", or
    /// "0.0.0.0" without IPv6 networks.
    pub fn shortest(&self) -> usize {
        if self.v6.is_empty() { 7 } else { 2 }
    }

    /// A value with a NUL byte is not an address, but a server behind us can read the
    /// part before it as one. So this looks that part up, except for a negated rule:
    /// "!@ipMatch" on a list of trusted addresses has to fire.
    pub fn contain(&self, value: &[u8]) -> bool {
        let value = match memchr(0, value.get(..LONGEST).unwrap_or(value)) {
            Some(_) if self.negated => return false,
            Some(at) => &value[..at],
            None => value,
        };
        if let Some(address) = address_of::<Ipv4Addr>(value) {
            in_ranges(&self.v4, u32::from(address))
        } else if let Some(address) = address_of::<Ipv6Addr>(value) {
            in_ranges(&self.v6, u128::from(address))
        } else {
            false
        }
    }
}

/// No address is longer: "ffff:ffff:ffff:ffff:ffff:ffff:255.255.255.255" and its NUL.
const LONGEST: usize = 46;

fn text(bytes: &[u8]) -> Option<&str> {
    std::str::from_utf8(bytes).ok()
}

fn address_of<A: FromStr>(bytes: &[u8]) -> Option<A> {
    if bytes.len() >= LONGEST {
        return None;
    }
    text(bytes)?.parse().ok()
}

/// Sorts the ranges and joins those that overlap.
fn joined<N: Ord + Copy>(mut ranges: Vec<(N, N)>) -> Vec<(N, N)> {
    ranges.sort_unstable();
    let mut out: Vec<(N, N)> = Vec::with_capacity(ranges.len());
    for (first, last) in ranges {
        match out.last_mut() {
            Some(before) if first <= before.1 => before.1 = before.1.max(last),
            _ => out.push((first, last)),
        }
    }
    out
}

fn in_ranges<N: Ord + Copy>(ranges: &[(N, N)], address: N) -> bool {
    let after = ranges.partition_point(|&(first, _)| first <= address);
    after > 0 && address <= ranges[after - 1].1
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(argument: &str) -> Result<Addresses, CompileError> {
        Addresses::parse(argument.as_bytes(), false)
    }

    #[test]
    fn networks_are_checked() {
        for bad in [
            "",
            "#",
            "10.0.0.0/0",
            "10.0.0.0/33",
            "10.0.0.0/",
            "::/0",
            "::/129",
            "10.0.0.0/255.0.0.0",
            "10.0.0",
            "10.0.0.0/8, 10.0.0.1",
            "host",
            "010.0.0.1",
        ] {
            assert!(parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn borders_of_networks() {
        let networks =
            parse("10.0.0.7/8,,10.1.0.0/16,192.0.2.1#x\n2001:db8::/32,::1/128").expect("networks");
        assert_eq!((networks.v4.len(), networks.v6.len()), (2, 2));
        for (value, inside) in [
            ("10.0.0.0", true),
            ("10.255.255.255", true),
            ("9.255.255.255", false),
            ("11.0.0.0", false),
            ("192.0.2.1", true),
            ("192.0.2.2", false),
            ("2001:db8:ffff::", true),
            ("2001:db9::", false),
            ("::1", true),
            ("::2", false),
            ("::ffff:10.0.0.1", false),
            ("10.0.0.1 ", false),
            ("", false),
        ] {
            assert_eq!(networks.contain(value.as_bytes()), inside, "{value}");
        }
    }

    #[test]
    fn a_nul_byte_makes_the_rule_fire_either_way() {
        let value = b"10.0.0.1\0x";
        let argument = b"10.0.0.0/8";
        assert!(
            Addresses::parse(argument, false)
                .expect("network")
                .contain(value)
        );
        assert!(
            !Addresses::parse(argument, true)
                .expect("network")
                .contain(value)
        );
        assert!(
            Addresses::parse(argument, true)
                .expect("network")
                .contain(b"10.0.0.1")
        );
    }
}
