//! Minimal checks on CBOR data item heads for the fixed v1 profile.
//!
//! Full decoding uses the maintained `ciborium` decoder through `coset`. These
//! helpers only classify a leading head so callers can report an unsupported
//! version or tag before the remaining wrapper is decoded, and so a record's
//! secret contents can be borrowed in place instead of copied into a decoder
//! value that would not be wiped.

use crate::FormatError;

pub(crate) const MAJOR_UNSIGNED: u8 = 0;
pub(crate) const MAJOR_BYTES: u8 = 2;
pub(crate) const MAJOR_ARRAY: u8 = 4;
pub(crate) const MAJOR_TAG: u8 = 6;

/// A decoded data item head: major type, argument, and encoded length.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Head {
    pub major: u8,
    pub value: u64,
    pub len: usize,
}

/// Read one definite-length, minimally encoded head.
pub(crate) fn read_head(input: &[u8]) -> Result<Head, FormatError> {
    let (&initial, rest) = input.split_first().ok_or(FormatError::Truncated)?;
    let major = initial >> 5;
    let info = initial & 0x1f;
    let (value, extra) = match info {
        0..=23 => (u64::from(info), 0),
        24 => (u64::from(*rest.first().ok_or(FormatError::Truncated)?), 1),
        25 => (be_uint(rest, 2)?, 2),
        26 => (be_uint(rest, 4)?, 4),
        27 => (be_uint(rest, 8)?, 8),
        // 28-30 are reserved and 31 is an indefinite length or break.
        _ => return Err(FormatError::Malformed),
    };
    let minimum = match extra {
        0 => 0,
        1 => 24,
        2 => 0x100,
        4 => 0x1_0000,
        _ => 0x1_0000_0000,
    };
    if value < minimum {
        return Err(FormatError::Malformed);
    }
    Ok(Head {
        major,
        value,
        len: 1 + extra,
    })
}

fn be_uint(input: &[u8], width: usize) -> Result<u64, FormatError> {
    let bytes = input.get(..width).ok_or(FormatError::Truncated)?;
    Ok(bytes
        .iter()
        .fold(0_u64, |value, &byte| (value << 8) | u64::from(byte)))
}

/// Append a minimally encoded head.
pub(crate) fn write_head(output: &mut Vec<u8>, major: u8, value: u64) {
    let major = major << 5;
    match value {
        0..=23 => output.push(major | value as u8),
        24..=0xff => output.extend_from_slice(&[major | 24, value as u8]),
        0x100..=0xffff => {
            output.push(major | 25);
            output.extend_from_slice(&(value as u16).to_be_bytes());
        }
        0x1_0000..=0xffff_ffff => {
            output.push(major | 26);
            output.extend_from_slice(&(value as u32).to_be_bytes());
        }
        _ => {
            output.push(major | 27);
            output.extend_from_slice(&value.to_be_bytes());
        }
    }
}

/// Check a `[version, ...]` wrapper prefix and return the bytes after the
/// version. Unknown unsigned versions are reported before further decoding.
pub(crate) fn versioned_pair(input: &[u8], version: u64) -> Result<&[u8], FormatError> {
    let array = read_head(input)?;
    if array.major != MAJOR_ARRAY || array.value != 2 {
        return Err(FormatError::Malformed);
    }
    let rest = &input[array.len..];
    let found = read_head(rest)?;
    if found.major != MAJOR_UNSIGNED {
        return Err(FormatError::Malformed);
    }
    if found.value != version {
        return Err(FormatError::UnsupportedVersion);
    }
    Ok(&rest[found.len..])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn heads_round_trip_at_each_width_boundary() {
        for value in [0, 23, 24, 255, 256, 65535, 65536, u32::MAX.into(), u64::MAX] {
            let mut encoded = Vec::new();
            write_head(&mut encoded, MAJOR_BYTES, value);
            let head = read_head(&encoded).unwrap();
            assert_eq!(
                (head.major, head.value, head.len),
                (MAJOR_BYTES, value, encoded.len())
            );
        }
    }

    #[test]
    fn rejects_non_minimal_indefinite_reserved_and_truncated_heads() {
        for input in [
            &[0x18, 0x17][..],
            &[0x19, 0x00, 0xff],
            &[0x1a, 0x00, 0x00, 0xff, 0xff],
            &[0x1b, 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff],
            &[0x5f],
            &[0x9f],
            &[0x1c],
        ] {
            assert_eq!(
                read_head(input),
                Err(FormatError::Malformed),
                "{input:02x?}"
            );
        }
        for input in [&[][..], &[0x18], &[0x1a, 0, 0]] {
            assert_eq!(
                read_head(input),
                Err(FormatError::Truncated),
                "{input:02x?}"
            );
        }
    }

    #[test]
    fn versioned_pair_reports_unknown_version_before_contents() {
        assert_eq!(versioned_pair(&[0x82, 0x01, 0xff], 1), Ok(&[0xff][..]));
        assert_eq!(
            versioned_pair(&[0x82, 0x02], 1),
            Err(FormatError::UnsupportedVersion)
        );
        assert_eq!(
            versioned_pair(&[0x83, 0x01], 1),
            Err(FormatError::Malformed)
        );
        assert_eq!(
            versioned_pair(&[0x82, 0x41], 1),
            Err(FormatError::Malformed)
        );
    }
}
