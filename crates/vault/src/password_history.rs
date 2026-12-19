use localpass_core::cbor::{decode_cbor_with_limits, PASSWORD_HISTORY_CBOR_LIMITS};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::error::VaultError;

/// Maximum CBOR-encoded size in bytes for per-entry `PasswordHistory`.
pub const MAX_HISTORY_BYTES: usize = 4096;

/// Maximum number of recent (non-pinned) historical passwords retained per entry.
pub const MAX_RECENT_HISTORY: usize = 2;

/// Single historical password entry. Runtime-only; never included in fill or `LPBK` exports.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct HistoryValue {
    pub password: String,
    pub replaced_at: u64,
}

impl std::fmt::Debug for HistoryValue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HistoryValue")
            .field("password", &"[REDACTED]")
            .field("replaced_at", &self.replaced_at)
            .finish()
    }
}

/// Runtime-only per-entry password history (`pinned` anchor + up to 2 `recent` values, `<= 4096` CBOR bytes).
///
/// Wire-compatible with Android `PasswordHistory.kt`.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(deny_unknown_fields)]
pub struct PasswordHistory {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pinned: Option<HistoryValue>,
    pub recent: Vec<HistoryValue>,
}

impl std::fmt::Debug for PasswordHistory {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PasswordHistory")
            .field("pinned", &self.pinned.is_some())
            .field("recent_count", &self.recent.len())
            .finish()
    }
}

impl PasswordHistory {
    /// Returns `true` if neither `pinned` nor `recent` contains any entries.
    pub fn is_empty(&self) -> bool {
        self.pinned.is_none() && self.recent.is_empty()
    }

    /// Displaces `active` into history when replaced by `replacement`, trimming `recent`
    /// if the encoded CBOR size would exceed `MAX_HISTORY_BYTES`.
    pub fn displace(&self, active: &str, replacement: &str, now: u64) -> Result<Self, VaultError> {
        if active == replacement {
            return Ok(self.clone());
        }
        let value = HistoryValue {
            password: active.to_string(),
            replaced_at: now,
        };
        let mut result = match &self.pinned {
            None => Self {
                pinned: Some(value),
                recent: self.recent.clone(),
            },
            Some(p) if p.password == active => self.clone(),
            Some(_) => {
                let mut next_recent: Vec<HistoryValue> = self
                    .recent
                    .iter()
                    .filter(|item| item.password != active)
                    .cloned()
                    .collect();
                next_recent.push(value);
                if next_recent.len() > MAX_RECENT_HISTORY {
                    let drop_count = next_recent.len() - MAX_RECENT_HISTORY;
                    next_recent.drain(0..drop_count);
                }
                Self {
                    pinned: self.pinned.clone(),
                    recent: next_recent,
                }
            }
        };

        while result.encoded_size()? > MAX_HISTORY_BYTES && !result.recent.is_empty() {
            result.recent.remove(0);
        }
        if result.encoded_size()? > MAX_HISTORY_BYTES {
            #[cfg(feature = "conformance-trace")]
            localpass_core::conformance_trace::emit(
                localpass_core::conformance_trace::RuntimeTransition::PasswordHistoryDisplaced {
                    strict: false,
                    ok: false,
                    has_pinned: self.pinned.is_some(),
                    recent_len: self.recent.len(),
                },
            );
            return Err(VaultError::InvalidVaultFormat(
                "Password history exceeds limit".to_string(),
            ));
        }
        #[cfg(feature = "conformance-trace")]
        localpass_core::conformance_trace::emit(
            localpass_core::conformance_trace::RuntimeTransition::PasswordHistoryDisplaced {
                strict: false,
                ok: true,
                has_pinned: result.pinned.is_some(),
                recent_len: result.recent.len(),
            },
        );
        Ok(result)
    }

    /// Strict displacement for FEAT-09 automatic replacement: returns `None` if `active`
    /// cannot be preserved within `MAX_HISTORY_BYTES` or if `pinned` anchor invariants fail.
    pub fn displace_strict(
        &self,
        active: &str,
        replacement: &str,
        now: u64,
    ) -> Result<Option<Self>, VaultError> {
        if active == replacement {
            #[cfg(feature = "conformance-trace")]
            localpass_core::conformance_trace::emit(
                localpass_core::conformance_trace::RuntimeTransition::PasswordHistoryDisplaced {
                    strict: true,
                    ok: true,
                    has_pinned: self.pinned.is_some(),
                    recent_len: self.recent.len(),
                },
            );
            return Ok(Some(self.clone()));
        }
        let value = HistoryValue {
            password: active.to_string(),
            replaced_at: now,
        };
        let mut proposed = match &self.pinned {
            None => Self {
                pinned: Some(value.clone()),
                recent: self.recent.clone(),
            },
            Some(p) if p.password == active => self.clone(),
            Some(_) => {
                let mut next_recent: Vec<HistoryValue> = self
                    .recent
                    .iter()
                    .filter(|item| item.password != active)
                    .cloned()
                    .collect();
                next_recent.push(value.clone());
                if next_recent.len() > MAX_RECENT_HISTORY {
                    let drop_count = next_recent.len() - MAX_RECENT_HISTORY;
                    next_recent.drain(0..drop_count);
                }
                Self {
                    pinned: self.pinned.clone(),
                    recent: next_recent,
                }
            }
        };

        while proposed.encoded_size()? > MAX_HISTORY_BYTES && !proposed.recent.is_empty() {
            proposed.recent.remove(0);
        }

        let encoded = proposed.encode_raw()?;
        if encoded.len() > MAX_HISTORY_BYTES || proposed.recent.len() > MAX_RECENT_HISTORY {
            #[cfg(feature = "conformance-trace")]
            localpass_core::conformance_trace::emit(
                localpass_core::conformance_trace::RuntimeTransition::PasswordHistoryDisplaced {
                    strict: true,
                    ok: false,
                    has_pinned: self.pinned.is_some(),
                    recent_len: self.recent.len(),
                },
            );
            return Ok(None);
        }
        let pinned_preserved = match &self.pinned {
            Some(prev) => proposed.pinned.as_ref() == Some(prev),
            None => proposed.pinned.as_ref() == Some(&value),
        };
        if !pinned_preserved {
            #[cfg(feature = "conformance-trace")]
            localpass_core::conformance_trace::emit(
                localpass_core::conformance_trace::RuntimeTransition::PasswordHistoryDisplaced {
                    strict: true,
                    ok: false,
                    has_pinned: self.pinned.is_some(),
                    recent_len: self.recent.len(),
                },
            );
            return Ok(None);
        }
        let active_preserved = proposed
            .pinned
            .as_ref()
            .is_some_and(|p| p.password == active)
            || proposed.recent.iter().any(|r| r.password == active);
        if !active_preserved {
            #[cfg(feature = "conformance-trace")]
            localpass_core::conformance_trace::emit(
                localpass_core::conformance_trace::RuntimeTransition::PasswordHistoryDisplaced {
                    strict: true,
                    ok: false,
                    has_pinned: self.pinned.is_some(),
                    recent_len: self.recent.len(),
                },
            );
            return Ok(None);
        }
        #[cfg(feature = "conformance-trace")]
        localpass_core::conformance_trace::emit(
            localpass_core::conformance_trace::RuntimeTransition::PasswordHistoryDisplaced {
                strict: true,
                ok: true,
                has_pinned: proposed.pinned.is_some(),
                recent_len: proposed.recent.len(),
            },
        );
        Ok(Some(proposed))
    }

    fn encode_raw(&self) -> Result<Zeroizing<Vec<u8>>, VaultError> {
        if self.recent.len() > MAX_RECENT_HISTORY {
            return Err(VaultError::InvalidVaultFormat(
                "Password history recent list exceeds 2 entries".to_string(),
            ));
        }
        let mut buf = Zeroizing::new(Vec::new());
        ciborium::into_writer(self, &mut *buf).map_err(|e| VaultError::Cbor(e.to_string()))?;
        Ok(buf)
    }

    fn encoded_size(&self) -> Result<usize, VaultError> {
        Ok(self.encode_raw()?.len())
    }

    /// Encodes `PasswordHistory` to CBOR matching Android `PasswordHistory.kt`,
    /// enforcing `MAX_HISTORY_BYTES`.
    pub fn encode(&self) -> Result<Zeroizing<Vec<u8>>, VaultError> {
        let buf = self.encode_raw()?;
        if buf.len() > MAX_HISTORY_BYTES {
            return Err(VaultError::InvalidVaultFormat(
                "Password history exceeds 4096 bytes".to_string(),
            ));
        }
        Ok(buf)
    }

    /// Decodes `PasswordHistory` from CBOR enforcing `MAX_HISTORY_BYTES` and `MAX_RECENT_HISTORY`.
    pub fn decode(bytes: &[u8]) -> Result<Self, VaultError> {
        if bytes.len() > MAX_HISTORY_BYTES {
            return Err(VaultError::InvalidVaultFormat(
                "Password history exceeds 4096 bytes".to_string(),
            ));
        }
        let history: Self = decode_cbor_with_limits(bytes, PASSWORD_HISTORY_CBOR_LIMITS)?;
        if history.recent.len() > MAX_RECENT_HISTORY {
            return Err(VaultError::InvalidVaultFormat(
                "Password history recent list exceeds 2 entries".to_string(),
            ));
        }
        Ok(history)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrips_and_enforces_pin_and_recent_bounds() {
        let h0 = PasswordHistory::default();
        let h1 = h0.displace_strict("first", "second", 100).unwrap().unwrap();
        assert_eq!(h1.pinned.as_ref().unwrap().password, "first");
        assert!(h1.recent.is_empty());

        // Displacing the pinned password again does not duplicate into recent
        let h1_dup = h1.displace_strict("first", "third", 150).unwrap().unwrap();
        assert_eq!(h1_dup, h1);

        let h2 = h1.displace_strict("second", "third", 200).unwrap().unwrap();
        let h3 = h2.displace_strict("third", "fourth", 300).unwrap().unwrap();
        let h4 = h3.displace_strict("fourth", "fifth", 400).unwrap().unwrap();
        assert_eq!(h4.pinned.as_ref().unwrap().password, "first");
        assert_eq!(h4.recent.len(), 2);
        assert_eq!(h4.recent[0].password, "third");
        assert_eq!(h4.recent[1].password, "fourth");

        let encoded = h4.encode().unwrap();
        let decoded = PasswordHistory::decode(&encoded).unwrap();
        assert_eq!(decoded, h4);

        let dbg = format!("{h4:?}");
        assert!(!dbg.contains("first"));
        assert!(!dbg.contains("third"));
        assert!(!dbg.contains("fourth"));
    }

    #[test]
    fn displace_strict_returns_none_when_active_would_exceed_4096_bytes() {
        let h = PasswordHistory {
            pinned: Some(HistoryValue {
                password: "a".repeat(3000),
                replaced_at: 1,
            }),
            recent: Vec::new(),
        };
        assert!(h
            .displace_strict(&"b".repeat(1500), "next", 2)
            .unwrap()
            .is_none());
        assert!(PasswordHistory::default()
            .displace_strict(&"x".repeat(4100), "next", 1)
            .unwrap()
            .is_none());
    }

    #[test]
    fn mutation_regression_displace_debug_is_empty_and_exact_4096_boundaries() {
        // is_empty & Debug redaction on both HistoryValue and PasswordHistory
        let empty = PasswordHistory::default();
        assert!(empty.is_empty());
        assert_eq!(
            format!("{empty:?}"),
            "PasswordHistory { pinned: false, recent_count: 0 }"
        );

        let hv = HistoryValue {
            password: "super-secret-value".to_string(),
            replaced_at: 42,
        };
        let hv_dbg = format!("{hv:?}");
        assert!(hv_dbg.contains("HistoryValue"));
        assert!(hv_dbg.contains("[REDACTED]"));
        assert!(hv_dbg.contains("42"));
        assert!(!hv_dbg.contains("super-secret-value"));

        // displace(): active == replacement is a no-op
        assert_eq!(empty.displace("same", "same", 1).unwrap(), empty);

        // displace(): first replacement pins active
        let h1 = empty.displace("p0", "p1", 10).unwrap();
        assert!(!h1.is_empty());
        assert_eq!(h1.pinned.as_ref().unwrap().password, "p0");
        assert!(h1.recent.is_empty());

        // displace(): replacing pinned password again does not duplicate into recent
        assert_eq!(h1.displace("p0", "p2", 20).unwrap(), h1);

        // displace(): pushes recent, deduplicates repeated active, and caps at MAX_RECENT_HISTORY (2)
        let h2 = h1.displace("p1", "p2", 30).unwrap();
        let h3 = h2.displace("p2", "p3", 40).unwrap();
        assert_eq!(h3.recent.len(), 2);
        // Re-displacing existing recent "p1" moves it to newest without duplicating
        let h3_dedup = h3.displace("p1", "p4", 45).unwrap();
        assert_eq!(h3_dedup.recent.len(), 2);
        assert_eq!(h3_dedup.recent[0].password, "p2");
        assert_eq!(h3_dedup.recent[1].password, "p1");
        assert_eq!(h3_dedup.recent[1].replaced_at, 45);
        // Pushing 3rd distinct recent evicts oldest
        let h4 = h3.displace("p3", "p4", 50).unwrap();
        assert_eq!(h4.recent.len(), 2);
        assert_eq!(h4.recent[0].password, "p2");
        assert_eq!(h4.recent[1].password, "p3");

        // Pre-populated oversized recent list (len 4 -> 5 after push) verifies exact drop_count = len - 2
        let oversized_recent = PasswordHistory {
            pinned: Some(HistoryValue {
                password: "pin".to_string(),
                replaced_at: 1,
            }),
            recent: vec![
                HistoryValue {
                    password: "r1".to_string(),
                    replaced_at: 2,
                },
                HistoryValue {
                    password: "r2".to_string(),
                    replaced_at: 3,
                },
                HistoryValue {
                    password: "r3".to_string(),
                    replaced_at: 4,
                },
                HistoryValue {
                    password: "r4".to_string(),
                    replaced_at: 5,
                },
            ],
        };
        let drained = oversized_recent.displace("r5", "r6", 6).unwrap();
        assert_eq!(drained.recent.len(), 2);
        assert_eq!(drained.recent[0].password, "r4");
        assert_eq!(drained.recent[1].password, "r5");
        let drained_strict = oversized_recent
            .displace_strict("r5", "r6", 6)
            .unwrap()
            .unwrap();
        assert_eq!(drained_strict.recent.len(), 2);
        assert_eq!(drained_strict.recent[0].password, "r4");
        assert_eq!(drained_strict.recent[1].password, "r5");

        // Size-trimming loop in both displace and displace_strict: pinned(1800) + r1(1800) + r2(1800) > 4096
        // must evict r1 and keep pinned + r2 within 4096 bytes.
        let near_cap = PasswordHistory {
            pinned: Some(HistoryValue {
                password: "a".repeat(1800),
                replaced_at: 1,
            }),
            recent: vec![HistoryValue {
                password: "b".repeat(1800),
                replaced_at: 2,
            }],
        };
        let trimmed = near_cap.displace(&"c".repeat(1800), "next", 3).unwrap();
        assert_eq!(trimmed.recent.len(), 1);
        assert_eq!(trimmed.recent[0].password, "c".repeat(1800));
        let trimmed_strict = near_cap
            .displace_strict(&"c".repeat(1800), "next", 3)
            .unwrap()
            .unwrap();
        assert_eq!(trimmed_strict.recent.len(), 1);
        assert_eq!(trimmed_strict.recent[0].password, "c".repeat(1800));

        // displace() errors when pinned alone exceeds MAX_HISTORY_BYTES
        assert!(matches!(
            PasswordHistory::default().displace(&"z".repeat(4100), "next", 1),
            Err(VaultError::InvalidVaultFormat(_))
        ));

        // Exact 4096-byte vs 4097-byte boundary for encode, decode, displace, and displace_strict
        let probe = PasswordHistory {
            pinned: Some(HistoryValue {
                password: "x".repeat(4000),
                replaced_at: 1,
            }),
            recent: Vec::new(),
        };
        let probe_len = probe.encode_raw().unwrap().len();
        let exact_pw_len = 4000 + (MAX_HISTORY_BYTES - probe_len);
        let exact_pw = "x".repeat(exact_pw_len);
        let exact_history = PasswordHistory {
            pinned: Some(HistoryValue {
                password: exact_pw.clone(),
                replaced_at: 1,
            }),
            recent: Vec::new(),
        };
        let exact_encoded = exact_history.encode().unwrap();
        assert_eq!(exact_encoded.len(), MAX_HISTORY_BYTES);
        assert_eq!(
            PasswordHistory::decode(&exact_encoded).unwrap(),
            exact_history
        );

        // Displacing into exact 4096-byte pinned history succeeds in both displace and displace_strict
        assert_eq!(
            PasswordHistory::default()
                .displace(&exact_pw, "next", 1)
                .unwrap(),
            exact_history
        );
        assert_eq!(
            PasswordHistory::default()
                .displace_strict(&exact_pw, "next", 1)
                .unwrap(),
            Some(exact_history)
        );

        // 4097 bytes (MAX_HISTORY_BYTES + 1) and 4098 bytes must be rejected by encode/decode/displace/displace_strict
        let over_by_one_pw = "x".repeat(exact_pw_len + 1);
        let over_by_one = PasswordHistory {
            pinned: Some(HistoryValue {
                password: over_by_one_pw.clone(),
                replaced_at: 1,
            }),
            recent: Vec::new(),
        };
        let over_raw = over_by_one.encode_raw().unwrap();
        assert_eq!(over_raw.len(), MAX_HISTORY_BYTES + 1);
        assert!(matches!(
            over_by_one.encode(),
            Err(VaultError::InvalidVaultFormat(_))
        ));
        assert!(matches!(
            PasswordHistory::decode(&over_raw),
            Err(VaultError::InvalidVaultFormat(_))
        ));
        assert!(matches!(
            PasswordHistory::decode(&vec![0u8; MAX_HISTORY_BYTES + 2]),
            Err(VaultError::InvalidVaultFormat(_))
        ));
        assert!(matches!(
            PasswordHistory::default().displace(&over_by_one_pw, "next", 1),
            Err(VaultError::InvalidVaultFormat(_))
        ));
        assert!(PasswordHistory::default()
            .displace_strict(&over_by_one_pw, "next", 1)
            .unwrap()
            .is_none());

        // Exact 4096-byte boundary with non-empty recent list must NOT evict recent
        let pinned_base = PasswordHistory {
            pinned: Some(HistoryValue {
                password: "a".repeat(2000),
                replaced_at: 1,
            }),
            recent: Vec::new(),
        };
        let recent_probe = pinned_base.displace(&"b".repeat(1900), "next", 2).unwrap();
        let recent_probe_len = recent_probe.encode_raw().unwrap().len();
        let exact_recent_pw = "b".repeat(1900 + (MAX_HISTORY_BYTES - recent_probe_len));
        let exact_with_recent = pinned_base.displace(&exact_recent_pw, "next", 2).unwrap();
        assert_eq!(exact_with_recent.encode().unwrap().len(), MAX_HISTORY_BYTES);
        assert_eq!(exact_with_recent.recent.len(), 1);
        assert_eq!(exact_with_recent.recent[0].password, exact_recent_pw);
        let exact_strict_recent = pinned_base
            .displace_strict(&exact_recent_pw, "next", 2)
            .unwrap()
            .unwrap();
        assert_eq!(exact_strict_recent, exact_with_recent);
    }
}
