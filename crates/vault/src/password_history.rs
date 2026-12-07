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
            return Err(VaultError::InvalidVaultFormat(
                "Password history exceeds limit".to_string(),
            ));
        }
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
            return Ok(None);
        }
        let pinned_preserved = match &self.pinned {
            Some(prev) => proposed.pinned.as_ref() == Some(prev),
            None => proposed.pinned.as_ref() == Some(&value),
        };
        if !pinned_preserved {
            return Ok(None);
        }
        let active_preserved = proposed
            .pinned
            .as_ref()
            .is_some_and(|p| p.password == active)
            || proposed.recent.iter().any(|r| r.password == active);
        if !active_preserved {
            return Ok(None);
        }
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
}
