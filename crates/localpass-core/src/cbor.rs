use std::collections::HashSet;

use ciborium_ll::{Decoder, Header};
use serde::{Deserialize, Serialize};

use crate::error::ProtocolError;
use crate::framing::MAX_FRAME_BYTES;

/// Resource limits for hardened CBOR decoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CborLimits {
    pub max_bytes: usize,
    pub max_depth: usize,
}

/// Limits for wire protocol CBOR messages (inside Noise frames).
pub const WIRE_CBOR_LIMITS: CborLimits = CborLimits {
    max_bytes: MAX_FRAME_BYTES,
    max_depth: 16,
};

/// Limits for `LPBK` backup header CBOR.
pub const BACKUP_HEADER_CBOR_LIMITS: CborLimits = CborLimits {
    max_bytes: 4096,
    max_depth: 8,
};

/// Limits for `PasswordHistory` CBOR payloads.
pub const PASSWORD_HISTORY_CBOR_LIMITS: CborLimits = CborLimits {
    max_bytes: 4096,
    max_depth: 8,
};

/// Limits for encrypted vault envelopes, indices, and `LPBK` snapshots.
pub const VAULT_CBOR_LIMITS: CborLimits = CborLimits {
    max_bytes: 16 * 1024 * 1024,
    max_depth: 32,
};

enum ContainerFrame {
    Array {
        remaining: usize,
    },
    Map {
        remaining_pairs: usize,
        expect_key: bool,
        keys: HashSet<String>,
    },
}

/// Encodes a value to CBOR.
pub fn encode_cbor<T: Serialize>(val: &T) -> Result<Vec<u8>, ProtocolError> {
    let mut buf = Vec::new();
    ciborium::into_writer(val, &mut buf).map_err(|e| ProtocolError::CborEncode(e.to_string()))?;
    Ok(buf)
}

/// Decodes a CBOR value using the default wire limits (`WIRE_CBOR_LIMITS`).
pub fn decode_cbor<T: for<'de> Deserialize<'de>>(bytes: &[u8]) -> Result<T, ProtocolError> {
    decode_cbor_with_limits(bytes, WIRE_CBOR_LIMITS)
}

/// Validates and decodes a CBOR value under explicit byte-size and nesting-depth limits.
pub fn decode_cbor_with_limits<T: for<'de> Deserialize<'de>>(
    bytes: &[u8],
    limits: CborLimits,
) -> Result<T, ProtocolError> {
    validate_cbor(bytes, limits)?;
    let mut cursor = std::io::Cursor::new(bytes);
    let value: T =
        ciborium::from_reader(&mut cursor).map_err(|e| ProtocolError::CborDecode(e.to_string()))?;
    if cursor.position() != bytes.len() as u64 {
        return Err(ProtocolError::CborDecode(
            "trailing bytes after CBOR value".to_string(),
        ));
    }
    Ok(value)
}

/// Validates CBOR structure with an explicit stack (no recursion):
/// - enforces `max_bytes` and `max_depth`
/// - rejects indefinite-length containers/strings and CBOR tags
/// - rejects non-text map keys and duplicate map keys
/// - guards against oversized length-prefix allocations
/// - rejects trailing bytes after the root value
pub fn validate_cbor(bytes: &[u8], limits: CborLimits) -> Result<(), ProtocolError> {
    if bytes.is_empty() {
        return Err(ProtocolError::CborDecode("empty CBOR input".to_string()));
    }
    if bytes.len() > limits.max_bytes {
        return Err(ProtocolError::CborDecode(format!(
            "CBOR payload length {} exceeds limit {}",
            bytes.len(),
            limits.max_bytes
        )));
    }

    let mut decoder = Decoder::from(bytes);
    let mut stack: Vec<ContainerFrame> = Vec::new();
    let mut root_complete = false;

    loop {
        if root_complete && stack.is_empty() {
            break;
        }

        let header = decoder
            .pull()
            .map_err(|e| ProtocolError::CborDecode(format!("invalid CBOR header: {e:?}")))?;

        let expecting_map_key = matches!(
            stack.last(),
            Some(ContainerFrame::Map {
                expect_key: true,
                ..
            })
        );

        let mut completed_leaf = false;
        match header {
            Header::Tag(_) => {
                return Err(ProtocolError::CborDecode(
                    "CBOR tags are not permitted".to_string(),
                ));
            }
            Header::Break => {
                return Err(ProtocolError::CborDecode(
                    "indefinite-length CBOR break is not permitted".to_string(),
                ));
            }
            Header::Map(None) | Header::Array(None) | Header::Text(None) | Header::Bytes(None) => {
                return Err(ProtocolError::CborDecode(
                    "indefinite-length CBOR items are not permitted".to_string(),
                ));
            }
            Header::Map(Some(len)) => {
                if expecting_map_key {
                    return Err(ProtocolError::CborDecode(
                        "CBOR map keys must be text strings".to_string(),
                    ));
                }
                let remaining_bytes = bytes.len().saturating_sub(decoder.offset());
                // Minimum 2 bytes per key-value pair.
                if len.saturating_mul(2) > remaining_bytes {
                    return Err(ProtocolError::CborDecode(
                        "CBOR map length exceeds remaining bytes".to_string(),
                    ));
                }
                if stack.len() + 1 > limits.max_depth {
                    return Err(ProtocolError::CborDecode(format!(
                        "CBOR nesting depth exceeds limit {}",
                        limits.max_depth
                    )));
                }
                if len == 0 {
                    completed_leaf = true;
                } else {
                    stack.push(ContainerFrame::Map {
                        remaining_pairs: len,
                        expect_key: true,
                        keys: HashSet::new(),
                    });
                }
            }
            Header::Array(Some(len)) => {
                if expecting_map_key {
                    return Err(ProtocolError::CborDecode(
                        "CBOR map keys must be text strings".to_string(),
                    ));
                }
                let remaining_bytes = bytes.len().saturating_sub(decoder.offset());
                if len > remaining_bytes {
                    return Err(ProtocolError::CborDecode(
                        "CBOR array length exceeds remaining bytes".to_string(),
                    ));
                }
                if stack.len() + 1 > limits.max_depth {
                    return Err(ProtocolError::CborDecode(format!(
                        "CBOR nesting depth exceeds limit {}",
                        limits.max_depth
                    )));
                }
                if len == 0 {
                    completed_leaf = true;
                } else {
                    stack.push(ContainerFrame::Array { remaining: len });
                }
            }
            Header::Text(Some(len)) => {
                let remaining_bytes = bytes.len().saturating_sub(decoder.offset());
                if len > remaining_bytes {
                    return Err(ProtocolError::CborDecode(
                        "CBOR text length exceeds remaining bytes".to_string(),
                    ));
                }
                let start = decoder.offset();
                let mut text_segs = decoder.text(Some(len));
                let mut key_buf = String::new();
                while let Some(mut seg) = text_segs
                    .pull()
                    .map_err(|e| ProtocolError::CborDecode(format!("invalid CBOR text: {e:?}")))?
                {
                    let mut scratch = [0u8; 256];
                    while let Some(chunk) = seg.pull(&mut scratch).map_err(|e| {
                        ProtocolError::CborDecode(format!("invalid CBOR text bytes: {e:?}"))
                    })? {
                        if expecting_map_key {
                            key_buf.push_str(chunk);
                        }
                    }
                }
                debug_assert!(decoder.offset() >= start);

                if expecting_map_key {
                    if let Some(ContainerFrame::Map {
                        expect_key, keys, ..
                    }) = stack.last_mut()
                    {
                        if !keys.insert(key_buf) {
                            return Err(ProtocolError::CborDecode(
                                "duplicate key in CBOR map".to_string(),
                            ));
                        }
                        *expect_key = false;
                    }
                    continue;
                }
                completed_leaf = true;
            }
            Header::Bytes(Some(len)) => {
                if expecting_map_key {
                    return Err(ProtocolError::CborDecode(
                        "CBOR map keys must be text strings".to_string(),
                    ));
                }
                let remaining_bytes = bytes.len().saturating_sub(decoder.offset());
                if len > remaining_bytes {
                    return Err(ProtocolError::CborDecode(
                        "CBOR byte string length exceeds remaining bytes".to_string(),
                    ));
                }
                let mut byte_segs = decoder.bytes(Some(len));
                while let Some(mut seg) = byte_segs
                    .pull()
                    .map_err(|e| ProtocolError::CborDecode(format!("invalid CBOR bytes: {e:?}")))?
                {
                    let mut scratch = [0u8; 256];
                    while seg
                        .pull(&mut scratch)
                        .map_err(|e| {
                            ProtocolError::CborDecode(format!("invalid CBOR byte chunk: {e:?}"))
                        })?
                        .is_some()
                    {}
                }
                completed_leaf = true;
            }
            Header::Positive(_) | Header::Negative(_) | Header::Float(_) | Header::Simple(_) => {
                if expecting_map_key {
                    return Err(ProtocolError::CborDecode(
                        "CBOR map keys must be text strings".to_string(),
                    ));
                }
                completed_leaf = true;
            }
        }

        if completed_leaf {
            if stack.is_empty() {
                root_complete = true;
            } else {
                while let Some(top) = stack.last_mut() {
                    match top {
                        ContainerFrame::Array { remaining } => {
                            *remaining -= 1;
                            if *remaining == 0 {
                                stack.pop();
                                if stack.is_empty() {
                                    root_complete = true;
                                    break;
                                }
                            } else {
                                break;
                            }
                        }
                        ContainerFrame::Map {
                            remaining_pairs,
                            expect_key,
                            ..
                        } => {
                            *remaining_pairs -= 1;
                            if *remaining_pairs == 0 {
                                stack.pop();
                                if stack.is_empty() {
                                    root_complete = true;
                                    break;
                                }
                            } else {
                                *expect_key = true;
                                break;
                            }
                        }
                    }
                }
            }
        }
    }

    if decoder.offset() != bytes.len() {
        return Err(ProtocolError::CborDecode(
            "trailing bytes after CBOR value".to_string(),
        ));
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::Deserialize;

    #[derive(Debug, Deserialize, PartialEq, Eq)]
    #[serde(deny_unknown_fields)]
    struct Dummy {
        a: u32,
    }

    #[test]
    fn rejects_duplicate_keys_trailing_bytes_tags_indefinite_and_oversized_alloc() {
        // Duplicate key: {"a": 1, "a": 2} -> 0xA2 0x61 'a' 0x01 0x61 'a' 0x02
        let dup = [0xA2, 0x61, b'a', 0x01, 0x61, b'a', 0x02];
        assert!(decode_cbor::<Dummy>(&dup).is_err());

        // Trailing bytes
        let trailing = [0xA1, 0x61, b'a', 0x01, 0x00];
        assert!(decode_cbor::<Dummy>(&trailing).is_err());

        // Indefinite map
        let indef = [0xBF, 0x61, b'a', 0x01, 0xFF];
        assert!(decode_cbor::<Dummy>(&indef).is_err());

        // Non-text map key {1: 2}
        let non_text = [0xA1, 0x01, 0x02];
        assert!(validate_cbor(&non_text, WIRE_CBOR_LIMITS).is_err());

        // CBOR tag 0("a")
        let tagged = [0xC0, 0x61, b'a'];
        assert!(validate_cbor(&tagged, WIRE_CBOR_LIMITS).is_err());

        // Malicious huge byte-string header (0x5B + u64::MAX)
        let huge_bytes = [0x5B, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF];
        assert!(validate_cbor(&huge_bytes, WIRE_CBOR_LIMITS).is_err());

        // Deep nesting beyond max_depth
        let deep = vec![0x81; 20];
        let mut full_deep = deep;
        full_deep.push(0x01);
        assert!(validate_cbor(&full_deep, WIRE_CBOR_LIMITS).is_err());

        // Valid
        let valid = [0xA1, 0x61, b'a', 0x01];
        assert_eq!(decode_cbor::<Dummy>(&valid).unwrap(), Dummy { a: 1 });

        // Sibling/nested maps reusing identical keys are valid
        let sibling_maps = [
            0xA2, 0x61, b'x', 0xA1, 0x61, b'a', 0x01, 0x61, b'y', 0xA1, 0x61, b'a', 0x02,
        ];
        assert!(validate_cbor(&sibling_maps, WIRE_CBOR_LIMITS).is_ok());

        // Nested map with duplicate keys is invalid
        let nested_dup = [0xA1, 0x61, b'x', 0xA2, 0x61, b'a', 0x01, 0x61, b'a', 0x02];
        assert!(validate_cbor(&nested_dup, WIRE_CBOR_LIMITS).is_err());

        // Empty containers at max_depth (2) ok, at max_depth + 1 (3) rejected
        let limits_2 = CborLimits {
            max_bytes: 64,
            max_depth: 2,
        };
        assert!(validate_cbor(&[0x81, 0x80], limits_2).is_ok());
        assert!(validate_cbor(&[0x81, 0x81, 0x80], limits_2).is_err());

        // Truncated map/text and invalid UTF-8 text rejected
        assert!(validate_cbor(&[0xA1, 0x61, b'a'], WIRE_CBOR_LIMITS).is_err());
        assert!(validate_cbor(&[0x62, b'a'], WIRE_CBOR_LIMITS).is_err());
        assert!(validate_cbor(&[0x61, 0xFF], WIRE_CBOR_LIMITS).is_err());
    }
}
