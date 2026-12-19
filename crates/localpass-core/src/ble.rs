use crate::error::ProtocolError;
use crate::framing::{decode_frame_header, encode_frame, MAX_FRAME_BYTES};

/// LocalPass BLE GATT Service UUID.
pub const BLE_SERVICE_UUID: &str = "7a6c0001-4b92-4c6e-9c0c-71d200000001";
/// LocalPass BLE GATT Write Characteristic UUID (PC -> Phone).
pub const BLE_WRITE_CHAR_UUID: &str = "7a6c0002-4b92-4c6e-9c0c-71d200000001";
/// LocalPass BLE GATT Notify Characteristic UUID (Phone -> PC).
pub const BLE_NOTIFY_CHAR_UUID: &str = "7a6c0003-4b92-4c6e-9c0c-71d200000001";

/// Minimum supported BLE ATT payload MTU.
pub const BLE_MIN_MTU: usize = 20;
/// Chunk header size in bytes (`[u8 flags][u16 BE seq]`).
pub const BLE_CHUNK_HEADER_LEN: usize = 3;
/// Flag bit 0: first chunk of a framed message.
pub const BLE_FLAG_START: u8 = 0x01;
/// Flag bit 1: final chunk of a framed message.
pub const BLE_FLAG_END: u8 = 0x02;

/// MTU-configurable BLE chunk encoder and stateful stream reassembler.
#[derive(Debug, Clone)]
pub struct BleChunkCodec {
    mtu: usize,
    buffer: Vec<u8>,
    expected_seq: u16,
    expected_frame_len: Option<usize>,
    in_progress: bool,
}

impl BleChunkCodec {
    /// Creates a new `BleChunkCodec` with the given MTU (`>= 20`).
    pub fn new(mtu: usize) -> Result<Self, ProtocolError> {
        if mtu < BLE_MIN_MTU {
            return Err(ProtocolError::InvalidBleMtu(mtu));
        }
        Ok(Self {
            mtu,
            buffer: Vec::new(),
            expected_seq: 0,
            expected_frame_len: None,
            in_progress: false,
        })
    }

    /// Returns the configured MTU.
    pub fn mtu(&self) -> usize {
        self.mtu
    }

    /// Updates the configured MTU (`>= 20`).
    pub fn set_mtu(&mut self, mtu: usize) -> Result<(), ProtocolError> {
        if mtu < BLE_MIN_MTU {
            return Err(ProtocolError::InvalidBleMtu(mtu));
        }
        self.mtu = mtu;
        Ok(())
    }

    /// Returns the maximum payload bytes per BLE packet (`mtu - 3`).
    pub fn max_chunk_payload(&self) -> usize {
        self.mtu - BLE_CHUNK_HEADER_LEN
    }

    fn clear_state(&mut self) {
        self.buffer.clear();
        self.expected_seq = 0;
        self.expected_frame_len = None;
        self.in_progress = false;
    }

    /// Resets any partially reassembled frame state.
    pub fn reset(&mut self) {
        self.clear_state();
        #[cfg(feature = "conformance-trace")]
        crate::conformance_trace::emit(crate::conformance_trace::RuntimeTransition::BleReset);
    }

    /// Encodes a frame payload into BLE chunks covering `[u32 BE frame_len][payload]`.
    pub fn encode_frame(&self, payload: &[u8]) -> Result<Vec<Vec<u8>>, ProtocolError> {
        let framed = encode_frame(payload)?;
        let chunk_cap = self.max_chunk_payload();
        let total = framed.len().div_ceil(chunk_cap);
        if total > (u16::MAX as usize) + 1 {
            return Err(ProtocolError::BleChunk(
                "frame requires more than 65536 BLE chunks".to_string(),
            ));
        }

        let mut chunks = Vec::with_capacity(total);
        for (idx, slice) in framed.chunks(chunk_cap).enumerate() {
            let mut flags = 0u8;
            if idx == 0 {
                flags |= BLE_FLAG_START;
            }
            if idx + 1 == total {
                flags |= BLE_FLAG_END;
            }
            let seq = idx as u16;
            let mut pkt = Vec::with_capacity(BLE_CHUNK_HEADER_LEN + slice.len());
            pkt.push(flags);
            pkt.extend_from_slice(&seq.to_be_bytes());
            pkt.extend_from_slice(slice);
            chunks.push(pkt);
        }
        Ok(chunks)
    }

    /// Feeds one BLE chunk into the reassembler.
    ///
    /// Returns `Ok(Some(payload))` when the final `END` chunk completes a valid frame,
    /// or `Ok(None)` when more chunks are awaited.
    pub fn push_chunk(&mut self, chunk: &[u8]) -> Result<Option<Vec<u8>>, ProtocolError> {
        if chunk.len() <= BLE_CHUNK_HEADER_LEN {
            #[cfg(feature = "conformance-trace")]
            crate::conformance_trace::emit(
                crate::conformance_trace::RuntimeTransition::BleChunkPushed {
                    is_start: false,
                    is_end: false,
                    seq: 0,
                    valid_header: false,
                    completed: false,
                },
            );
            self.clear_state();
            return Err(ProtocolError::BleChunk(
                "chunk shorter than or equal to 3-byte header".to_string(),
            ));
        }
        if chunk.len() > self.mtu {
            #[cfg(feature = "conformance-trace")]
            crate::conformance_trace::emit(
                crate::conformance_trace::RuntimeTransition::BleChunkPushed {
                    is_start: (chunk[0] & BLE_FLAG_START) != 0,
                    is_end: (chunk[0] & BLE_FLAG_END) != 0,
                    seq: u16::from_be_bytes([chunk[1], chunk[2]]),
                    valid_header: false,
                    completed: false,
                },
            );
            self.clear_state();
            return Err(ProtocolError::BleChunk(format!(
                "chunk length {} exceeds configured MTU {}",
                chunk.len(),
                self.mtu
            )));
        }

        let flags = chunk[0];
        let seq = u16::from_be_bytes([chunk[1], chunk[2]]);
        let is_start = (flags & BLE_FLAG_START) != 0;
        let is_end = (flags & BLE_FLAG_END) != 0;
        if (flags & !(BLE_FLAG_START | BLE_FLAG_END)) != 0 {
            #[cfg(feature = "conformance-trace")]
            crate::conformance_trace::emit(
                crate::conformance_trace::RuntimeTransition::BleChunkPushed {
                    is_start,
                    is_end,
                    seq,
                    valid_header: false,
                    completed: false,
                },
            );
            self.clear_state();
            return Err(ProtocolError::BleChunk(format!(
                "unknown BLE chunk flags 0x{flags:02x}"
            )));
        }
        let data = &chunk[BLE_CHUNK_HEADER_LEN..];

        if is_start {
            if seq != 0 {
                #[cfg(feature = "conformance-trace")]
                crate::conformance_trace::emit(
                    crate::conformance_trace::RuntimeTransition::BleChunkPushed {
                        is_start,
                        is_end,
                        seq,
                        valid_header: false,
                        completed: false,
                    },
                );
                self.clear_state();
                return Err(ProtocolError::BleChunk(format!(
                    "START chunk must have seq=0, got {seq}"
                )));
            }
            self.clear_state();
            self.in_progress = true;
            self.expected_seq = 0;
        } else {
            if !self.in_progress {
                #[cfg(feature = "conformance-trace")]
                crate::conformance_trace::emit(
                    crate::conformance_trace::RuntimeTransition::BleChunkPushed {
                        is_start,
                        is_end,
                        seq,
                        valid_header: false,
                        completed: false,
                    },
                );
                return Err(ProtocolError::BleChunk(
                    "received continuation chunk without START".to_string(),
                ));
            }
            if seq != self.expected_seq {
                #[cfg(feature = "conformance-trace")]
                crate::conformance_trace::emit(
                    crate::conformance_trace::RuntimeTransition::BleChunkPushed {
                        is_start,
                        is_end,
                        seq,
                        valid_header: false,
                        completed: false,
                    },
                );
                self.clear_state();
                return Err(ProtocolError::BleChunk(format!(
                    "out-of-order BLE chunk: expected seq {}, got {seq}",
                    self.expected_seq
                )));
            }
        }

        let new_len = self.buffer.len() + data.len();
        if new_len > 4 + MAX_FRAME_BYTES {
            #[cfg(feature = "conformance-trace")]
            crate::conformance_trace::emit(
                crate::conformance_trace::RuntimeTransition::BleChunkPushed {
                    is_start,
                    is_end,
                    seq,
                    valid_header: false,
                    completed: false,
                },
            );
            self.clear_state();
            return Err(ProtocolError::InvalidFrameLength(
                u32::try_from(new_len - 4).unwrap_or(u32::MAX),
            ));
        }
        self.buffer.extend_from_slice(data);

        if self.expected_frame_len.is_none() && self.buffer.len() >= 4 {
            let header = [
                self.buffer[0],
                self.buffer[1],
                self.buffer[2],
                self.buffer[3],
            ];
            match decode_frame_header(header) {
                Ok(len) => self.expected_frame_len = Some(len),
                Err(err) => {
                    #[cfg(feature = "conformance-trace")]
                    crate::conformance_trace::emit(
                        crate::conformance_trace::RuntimeTransition::BleChunkPushed {
                            is_start,
                            is_end,
                            seq,
                            valid_header: false,
                            completed: false,
                        },
                    );
                    self.clear_state();
                    return Err(err);
                }
            }
        }

        if let Some(expected_len) = self.expected_frame_len {
            if self.buffer.len() > 4 + expected_len {
                #[cfg(feature = "conformance-trace")]
                crate::conformance_trace::emit(
                    crate::conformance_trace::RuntimeTransition::BleChunkPushed {
                        is_start,
                        is_end,
                        seq,
                        valid_header: false,
                        completed: false,
                    },
                );
                self.clear_state();
                return Err(ProtocolError::BleChunk(
                    "reassembled bytes exceed declared frame length".to_string(),
                ));
            }
        }

        if is_end {
            let expected_len = match self.expected_frame_len {
                Some(len) => len,
                None => {
                    #[cfg(feature = "conformance-trace")]
                    crate::conformance_trace::emit(
                        crate::conformance_trace::RuntimeTransition::BleChunkPushed {
                            is_start,
                            is_end,
                            seq,
                            valid_header: false,
                            completed: false,
                        },
                    );
                    self.clear_state();
                    return Err(ProtocolError::BleChunk(
                        "END chunk received before 4-byte frame length header".to_string(),
                    ));
                }
            };
            if self.buffer.len() != 4 + expected_len {
                let actual = self.buffer.len();
                #[cfg(feature = "conformance-trace")]
                crate::conformance_trace::emit(
                    crate::conformance_trace::RuntimeTransition::BleChunkPushed {
                        is_start,
                        is_end,
                        seq,
                        valid_header: false,
                        completed: false,
                    },
                );
                self.clear_state();
                return Err(ProtocolError::BleChunk(format!(
                    "truncated frame on END: expected {} bytes, got {actual}",
                    4 + expected_len
                )));
            }
            let payload = self.buffer[4..].to_vec();
            self.clear_state();
            #[cfg(feature = "conformance-trace")]
            crate::conformance_trace::emit(
                crate::conformance_trace::RuntimeTransition::BleChunkPushed {
                    is_start,
                    is_end,
                    seq,
                    valid_header: true,
                    completed: true,
                },
            );
            return Ok(Some(payload));
        }

        self.expected_seq = match self.expected_seq.checked_add(1) {
            Some(next) => next,
            None => {
                #[cfg(feature = "conformance-trace")]
                crate::conformance_trace::emit(
                    crate::conformance_trace::RuntimeTransition::BleChunkPushed {
                        is_start,
                        is_end,
                        seq,
                        valid_header: false,
                        completed: false,
                    },
                );
                self.clear_state();
                return Err(ProtocolError::BleChunk(
                    "sequence number overflow".to_string(),
                ));
            }
        };
        #[cfg(feature = "conformance-trace")]
        crate::conformance_trace::emit(
            crate::conformance_trace::RuntimeTransition::BleChunkPushed {
                is_start,
                is_end,
                seq,
                valid_header: true,
                completed: false,
            },
        );
        Ok(None)
    }

    /// Convenience helper to reassemble a full slice of chunks into one frame payload.
    pub fn reassemble_all<C: AsRef<[u8]>>(
        &mut self,
        chunks: &[C],
    ) -> Result<Vec<u8>, ProtocolError> {
        self.clear_state();
        let mut completed: Option<Vec<u8>> = None;
        for chunk in chunks {
            if completed.is_some() {
                self.clear_state();
                return Err(ProtocolError::BleChunk(
                    "trailing chunks after END chunk".to_string(),
                ));
            }
            completed = self.push_chunk(chunk.as_ref())?;
        }
        completed.ok_or_else(|| {
            self.clear_state();
            ProtocolError::BleChunk("incomplete BLE frame (missing END chunk)".to_string())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn roundtrip_for_mtu(mtu: usize, payload_sizes: &[usize]) {
        let mut codec = BleChunkCodec::new(mtu).unwrap();
        for &size in payload_sizes {
            let payload: Vec<u8> = (0..size).map(|i| ((i * 31 + 7) % 256) as u8).collect();
            let chunks = codec.encode_frame(&payload).unwrap();
            assert!(!chunks.is_empty());
            for (i, c) in chunks.iter().enumerate() {
                assert!(c.len() <= mtu);
                assert!(c.len() > BLE_CHUNK_HEADER_LEN);
                let expected_flags = if chunks.len() == 1 {
                    BLE_FLAG_START | BLE_FLAG_END
                } else if i == 0 {
                    BLE_FLAG_START
                } else if i + 1 == chunks.len() {
                    BLE_FLAG_END
                } else {
                    0
                };
                assert_eq!(c[0], expected_flags);
                assert_eq!(u16::from_be_bytes([c[1], c[2]]), i as u16);
            }
            let reassembled = codec.reassemble_all(&chunks).unwrap();
            assert_eq!(reassembled, payload);
        }
    }

    #[test]
    fn mtu_20_185_512_roundtrips() {
        let sizes = [1, 13, 17, 18, 180, 182, 509, 1024, 16384, MAX_FRAME_BYTES];
        roundtrip_for_mtu(20, &sizes);
        roundtrip_for_mtu(185, &sizes);
        roundtrip_for_mtu(512, &sizes);
    }

    #[test]
    fn rejects_invalid_mtu_and_corrupted_chunks() {
        assert!(matches!(
            BleChunkCodec::new(19),
            Err(ProtocolError::InvalidBleMtu(19))
        ));

        let mut codec = BleChunkCodec::new(20).unwrap();
        let chunks = codec.encode_frame(&[42u8; 40]).unwrap();
        assert!(chunks.len() >= 3);

        // Out-of-order chunk
        let mut bad_order = chunks.clone();
        bad_order.swap(1, 2);
        assert!(codec.reassemble_all(&bad_order).is_err());

        // Oversized frame header (> 65536)
        let mut fake = Vec::new();
        fake.push(BLE_FLAG_START | BLE_FLAG_END);
        fake.extend_from_slice(&0u16.to_be_bytes());
        fake.extend_from_slice(&(65537u32).to_be_bytes());
        fake.extend_from_slice(b"abc");
        assert!(matches!(
            codec.push_chunk(&fake),
            Err(ProtocolError::InvalidFrameLength(65537))
        ));

        // Zero frame header
        let mut fake_zero = Vec::new();
        fake_zero.push(BLE_FLAG_START | BLE_FLAG_END);
        fake_zero.extend_from_slice(&0u16.to_be_bytes());
        fake_zero.extend_from_slice(&(0u32).to_be_bytes());
        assert!(matches!(
            codec.push_chunk(&fake_zero),
            Err(ProtocolError::InvalidFrameLength(0))
        ));
    }

    #[test]
    fn sequence_overflow_resets_codec_state() {
        let mut codec = BleChunkCodec::new(20).unwrap();
        // Send START chunk with 4-byte frame length = MAX_FRAME_BYTES (65536).
        let mut start = vec![BLE_FLAG_START, 0, 0];
        start.extend_from_slice(&(MAX_FRAME_BYTES as u32).to_be_bytes());
        assert_eq!(codec.push_chunk(&start).unwrap(), None);

        // Feed 1-byte continuation chunks up to seq=65534 (leaves total buffered = 4 + 65534).
        for seq in 1u16..=65534 {
            let mut pkt = Vec::with_capacity(4);
            pkt.push(0x00);
            pkt.extend_from_slice(&seq.to_be_bytes());
            pkt.push(0xAA);
            assert_eq!(codec.push_chunk(&pkt).unwrap(), None);
        }

        // seq=65535 without END triggers expected_seq.checked_add(1) overflow.
        let mut overflow_pkt = Vec::with_capacity(4);
        overflow_pkt.push(0x00);
        overflow_pkt.extend_from_slice(&65535u16.to_be_bytes());
        overflow_pkt.push(0xAA);
        let err = codec.push_chunk(&overflow_pkt).unwrap_err();
        assert!(matches!(err, ProtocolError::BleChunk(_)));

        // Codec must have reset cleanly so a subsequent valid frame succeeds.
        let valid_chunks = codec.encode_frame(b"after-reset").unwrap();
        let reassembled = codec.reassemble_all(&valid_chunks).unwrap();
        assert_eq!(reassembled, b"after-reset");
    }
}
