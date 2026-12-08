use std::collections::HashSet;

use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::error::ProtocolError;

pub const MIN_PASSWORD_LENGTH: usize = 16;
pub const MAX_PASSWORD_LENGTH: usize = 128;
pub const DEFAULT_PASSWORD_LENGTH: usize = 24;
pub const MIN_PASSWORD_STRENGTH_BITS: u32 = 128;
pub const MAX_BYTE_DRAWS_PER_POSITION: usize = 128;
pub const MAX_WORD_ATTEMPTS: usize = 128;
pub const CANONICAL_ASCII_COUNT: usize = 94;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PasswordClassId {
    Uppercase,
    Lowercase,
    Digits,
    Punctuation,
}

pub const PASSWORD_CLASS_IDS: [PasswordClassId; 4] = [
    PasswordClassId::Uppercase,
    PasswordClassId::Lowercase,
    PasswordClassId::Digits,
    PasswordClassId::Punctuation,
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PasswordClassPolicy {
    pub enabled: bool,
    pub required: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PasswordPolicyClasses {
    pub uppercase: PasswordClassPolicy,
    pub lowercase: PasswordClassPolicy,
    pub digits: PasswordClassPolicy,
    pub punctuation: PasswordClassPolicy,
}

impl PasswordPolicyClasses {
    pub fn get(&self, id: PasswordClassId) -> PasswordClassPolicy {
        match id {
            PasswordClassId::Uppercase => self.uppercase,
            PasswordClassId::Lowercase => self.lowercase,
            PasswordClassId::Digits => self.digits,
            PasswordClassId::Punctuation => self.punctuation,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PasswordPolicy {
    pub length: usize,
    pub classes: PasswordPolicyClasses,
    pub excluded: Vec<char>,
}

impl Default for PasswordPolicy {
    fn default() -> Self {
        Self {
            length: DEFAULT_PASSWORD_LENGTH,
            classes: PasswordPolicyClasses {
                uppercase: PasswordClassPolicy {
                    enabled: true,
                    required: true,
                },
                lowercase: PasswordClassPolicy {
                    enabled: true,
                    required: true,
                },
                digits: PasswordClassPolicy {
                    enabled: true,
                    required: true,
                },
                punctuation: PasswordClassPolicy {
                    enabled: true,
                    required: true,
                },
            },
            excluded: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PolicyErrorCode {
    InvalidLength,
    InvalidExclusion,
    DuplicateExclusion,
    DisabledRequiredClass,
    EmptyClass,
    EmptyAlphabet,
    InsufficientStrength,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyValidationError {
    pub code: PolicyErrorCode,
    pub message: String,
    pub bit_strength: u32,
    pub min_length_for_128_bits: Option<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedPasswordPolicy {
    pub policy: PasswordPolicy,
    pub alphabet: Vec<u8>,
    pub required_classes: Vec<PasswordClassId>,
    pub class_sizes: [usize; 4],
    pub bit_strength: u32,
    pub min_length_for_128_bits: Option<usize>,
}

/// Returns `true` if `ch` is a visible non-space ASCII character (`0x21..=0x7E`).
pub fn is_visible_ascii(ch: char) -> bool {
    ch.is_ascii() && (0x21..=0x7E).contains(&(ch as u8))
}

/// Deduplicates and retains visible non-space ASCII (`0x21..=0x7E`) in insertion order.
pub fn sanitize_exclusions(raw: &str) -> String {
    let mut seen = [false; 128];
    let mut out = String::new();
    for ch in raw.chars() {
        if is_visible_ascii(ch) {
            let idx = ch as usize;
            if !seen[idx] {
                seen[idx] = true;
                out.push(ch);
            }
        }
    }
    out
}

/// Classifies a single byte into one of the four password character classes.
pub fn classify_ascii_byte(byte: u8) -> Option<PasswordClassId> {
    match byte {
        b'A'..=b'Z' => Some(PasswordClassId::Uppercase),
        b'a'..=b'z' => Some(PasswordClassId::Lowercase),
        b'0'..=b'9' => Some(PasswordClassId::Digits),
        0x21..=0x2F | 0x3A..=0x40 | 0x5B..=0x60 | 0x7B..=0x7E => Some(PasswordClassId::Punctuation),
        _ => None,
    }
}

fn class_index(id: PasswordClassId) -> usize {
    match id {
        PasswordClassId::Uppercase => 0,
        PasswordClassId::Lowercase => 1,
        PasswordClassId::Digits => 2,
        PasswordClassId::Punctuation => 3,
    }
}

/// Pure unbiased rejection-sampling byte-to-index mapper.
/// Returns `None` when `byte >= 256 - (256 % alphabet_size)`.
pub fn map_byte_to_alphabet_index(byte: u8, alphabet_size: usize) -> Option<usize> {
    if alphabet_size == 0 || alphabet_size > 256 {
        return None;
    }
    let limit = 256 - (256 % alphabet_size);
    if (byte as usize) < limit {
        Some((byte as usize) % alphabet_size)
    } else {
        None
    }
}

/// Minimal zero-dependency arbitrary-precision unsigned integer (little-endian base 2^64 limbs)
/// for exact inclusion-exclusion counting up to `94^128` (~839 bits).
#[derive(Debug, Clone, PartialEq, Eq)]
struct BigUint {
    limbs: Vec<u64>,
}

impl BigUint {
    fn zero() -> Self {
        Self { limbs: Vec::new() }
    }

    fn from_u64(v: u64) -> Self {
        if v == 0 {
            Self::zero()
        } else {
            Self { limbs: vec![v] }
        }
    }

    fn trim(&mut self) {
        while self.limbs.last() == Some(&0) {
            self.limbs.pop();
        }
    }

    fn is_zero(&self) -> bool {
        self.limbs.is_empty()
    }

    fn add_assign(&mut self, other: &Self) {
        let n = self.limbs.len().max(other.limbs.len());
        self.limbs.resize(n, 0);
        let mut carry: u128 = 0;
        for (i, limb) in self.limbs.iter_mut().enumerate() {
            let a = u128::from(*limb);
            let b = u128::from(other.limbs.get(i).copied().unwrap_or(0));
            let sum = a + b + carry;
            *limb = sum as u64;
            carry = sum >> 64;
        }
        if carry > 0 {
            self.limbs.push(carry as u64);
        }
        self.trim();
    }

    fn checked_sub(&self, other: &Self) -> Option<Self> {
        if self.limbs.len() < other.limbs.len() {
            return None;
        }
        let mut out = self.limbs.clone();
        let mut borrow: i128 = 0;
        for (i, limb) in out.iter_mut().enumerate() {
            let a = i128::from(*limb);
            let b = i128::from(other.limbs.get(i).copied().unwrap_or(0));
            let mut diff = a - b - borrow;
            if diff < 0 {
                diff += 1i128 << 64;
                borrow = 1;
            } else {
                borrow = 0;
            }
            *limb = diff as u64;
        }
        if borrow != 0 {
            return None;
        }
        let mut res = Self { limbs: out };
        res.trim();
        Some(res)
    }

    fn mul(&self, other: &Self) -> Self {
        if self.is_zero() || other.is_zero() {
            return Self::zero();
        }
        let mut out = vec![0u64; self.limbs.len() + other.limbs.len()];
        for (i, &a) in self.limbs.iter().enumerate() {
            let mut carry: u128 = 0;
            for (j, &b) in other.limbs.iter().enumerate() {
                let prod = u128::from(a) * u128::from(b) + u128::from(out[i + j]) + carry;
                out[i + j] = prod as u64;
                carry = prod >> 64;
            }
            out[i + other.limbs.len()] = carry as u64;
        }
        let mut res = Self { limbs: out };
        res.trim();
        res
    }

    fn pow(base: u64, exp: usize) -> Self {
        if exp == 0 {
            return Self::from_u64(1);
        }
        if base == 0 {
            return Self::zero();
        }
        let mut result = Self::from_u64(1);
        let mut b = Self::from_u64(base);
        let mut e = exp;
        while e > 0 {
            if e & 1 == 1 {
                result = result.mul(&b);
            }
            e >>= 1;
            if e > 0 {
                b = b.mul(&b);
            }
        }
        result
    }

    fn bit_len(&self) -> u32 {
        let Some(&top) = self.limbs.last() else {
            return 0;
        };
        let high_bits = 64 - top.leading_zeros();
        ((self.limbs.len() as u32 - 1) * 64) + high_bits
    }

    /// Returns `floor(log2(n))` for `n >= 1`, else `0`.
    fn floor_log2(&self) -> u32 {
        self.bit_len().saturating_sub(1)
    }

    fn ge_2_pow_128(&self) -> bool {
        self.bit_len() >= 129
    }
}

fn count_from_counts(length: usize, alphabet_size: usize, required_sizes: &[usize]) -> BigUint {
    if length == 0 || alphabet_size == 0 || length < required_sizes.len() {
        return BigUint::zero();
    }
    let k = required_sizes.len();
    let mut pos_sum = BigUint::zero();
    let mut neg_sum = BigUint::zero();
    let subsets = 1usize << k;
    for mask in 0..subsets {
        let mut omitted = 0usize;
        let mut popcount = 0u32;
        for (i, &sz) in required_sizes.iter().enumerate() {
            if (mask & (1 << i)) != 0 {
                omitted += sz;
                popcount += 1;
            }
        }
        let remaining = alphabet_size.saturating_sub(omitted);
        if remaining == 0 {
            continue;
        }
        let term = BigUint::pow(remaining as u64, length);
        if popcount.is_multiple_of(2) {
            pos_sum.add_assign(&term);
        } else {
            neg_sum.add_assign(&term);
        }
    }
    pos_sum.checked_sub(&neg_sum).unwrap_or_else(BigUint::zero)
}

fn compute_allowed_set(
    classes: &PasswordPolicyClasses,
    excluded: &HashSet<u8>,
) -> (Vec<u8>, Vec<PasswordClassId>, [usize; 4]) {
    let mut class_sizes = [0usize; 4];
    let mut required_classes = Vec::new();
    let mut enabled_flags = [false; 4];

    for id in PASSWORD_CLASS_IDS {
        let idx = class_index(id);
        let cfg = classes.get(id);
        enabled_flags[idx] = cfg.enabled;
        if cfg.required {
            required_classes.push(id);
        }
    }

    let mut alphabet = Vec::with_capacity(CANONICAL_ASCII_COUNT);
    for byte in 0x21u8..=0x7Eu8 {
        if excluded.contains(&byte) {
            continue;
        }
        if let Some(cls) = classify_ascii_byte(byte) {
            let idx = class_index(cls);
            if enabled_flags[idx] {
                alphabet.push(byte);
                class_sizes[idx] += 1;
            }
        }
    }
    (alphabet, required_classes, class_sizes)
}

fn min_satisfying_length_inner(
    classes: &PasswordPolicyClasses,
    alphabet_len: usize,
    required_classes: &[PasswordClassId],
    class_sizes: &[usize; 4],
) -> Option<usize> {
    for id in PASSWORD_CLASS_IDS {
        let cfg = classes.get(id);
        if !cfg.enabled && cfg.required {
            return None;
        }
        if cfg.enabled && class_sizes[class_index(id)] == 0 {
            return None;
        }
    }
    if alphabet_len == 0 {
        return None;
    }
    let required_sizes: Vec<usize> = required_classes
        .iter()
        .map(|id| class_sizes[class_index(*id)])
        .collect();
    (MIN_PASSWORD_LENGTH..=MAX_PASSWORD_LENGTH)
        .find(|&len| count_from_counts(len, alphabet_len, &required_sizes).ge_2_pow_128())
}

/// Validates a `PasswordPolicy`, enforcing length bounds, exclusions, class rules, and >= 128-bit space.
pub fn validate_password_policy(
    policy: &PasswordPolicy,
) -> Result<ValidatedPasswordPolicy, PolicyValidationError> {
    if policy.length < MIN_PASSWORD_LENGTH || policy.length > MAX_PASSWORD_LENGTH {
        return Err(PolicyValidationError {
            code: PolicyErrorCode::InvalidLength,
            message: format!(
                "Password length must be between {MIN_PASSWORD_LENGTH} and {MAX_PASSWORD_LENGTH}."
            ),
            bit_strength: 0,
            min_length_for_128_bits: None,
        });
    }

    for id in PASSWORD_CLASS_IDS {
        let cfg = policy.classes.get(id);
        if !cfg.enabled && cfg.required {
            return Err(PolicyValidationError {
                code: PolicyErrorCode::DisabledRequiredClass,
                message: format!("Required class '{id:?}' cannot be disabled."),
                bit_strength: 0,
                min_length_for_128_bits: None,
            });
        }
    }

    if policy.excluded.len() > CANONICAL_ASCII_COUNT {
        return Err(PolicyValidationError {
            code: PolicyErrorCode::InvalidExclusion,
            message: "Too many excluded characters.".to_string(),
            bit_strength: 0,
            min_length_for_128_bits: None,
        });
    }

    let mut excluded_set = HashSet::new();
    for &ch in &policy.excluded {
        if !is_visible_ascii(ch) {
            return Err(PolicyValidationError {
                code: PolicyErrorCode::InvalidExclusion,
                message: "Excluded characters must be visible non-space ASCII (0x21..=0x7E)."
                    .to_string(),
                bit_strength: 0,
                min_length_for_128_bits: None,
            });
        }
        if !excluded_set.insert(ch as u8) {
            return Err(PolicyValidationError {
                code: PolicyErrorCode::DuplicateExclusion,
                message: format!("Duplicate excluded character '{ch}'."),
                bit_strength: 0,
                min_length_for_128_bits: None,
            });
        }
    }

    let canonical_excluded: Vec<char> = (0x21u8..=0x7Eu8)
        .filter(|b| excluded_set.contains(b))
        .map(char::from)
        .collect();

    let (alphabet, required_classes, class_sizes) =
        compute_allowed_set(&policy.classes, &excluded_set);

    for id in PASSWORD_CLASS_IDS {
        if policy.classes.get(id).enabled && class_sizes[class_index(id)] == 0 {
            return Err(PolicyValidationError {
                code: PolicyErrorCode::EmptyClass,
                message: format!("Enabled class '{id:?}' has no characters left after exclusions."),
                bit_strength: 0,
                min_length_for_128_bits: None,
            });
        }
    }

    if alphabet.is_empty() {
        return Err(PolicyValidationError {
            code: PolicyErrorCode::EmptyAlphabet,
            message: "At least one character class must be enabled.".to_string(),
            bit_strength: 0,
            min_length_for_128_bits: None,
        });
    }

    let required_sizes: Vec<usize> = required_classes
        .iter()
        .map(|id| class_sizes[class_index(*id)])
        .collect();
    let space = count_from_counts(policy.length, alphabet.len(), &required_sizes);
    let bit_strength = space.floor_log2();
    let min_len = min_satisfying_length_inner(
        &policy.classes,
        alphabet.len(),
        &required_classes,
        &class_sizes,
    );

    if !space.ge_2_pow_128() {
        return Err(PolicyValidationError {
            code: PolicyErrorCode::InsufficientStrength,
            message: format!(
                "Policy strength is {bit_strength} bits (requires at least {MIN_PASSWORD_STRENGTH_BITS} bits)."
            ),
            bit_strength,
            min_length_for_128_bits: min_len,
        });
    }

    Ok(ValidatedPasswordPolicy {
        policy: PasswordPolicy {
            length: policy.length,
            classes: policy.classes,
            excluded: canonical_excluded,
        },
        alphabet,
        required_classes,
        class_sizes,
        bit_strength,
        min_length_for_128_bits: min_len,
    })
}

/// Generates a password using unbiased rejection sampling over `OsRng`.
/// Builds the full word before checking required classes; never patches characters.
pub fn generate_password(policy: &PasswordPolicy) -> Result<Zeroizing<String>, ProtocolError> {
    let bytes = generate_password_bytes(policy)?;
    let s = String::from_utf8(bytes.to_vec()).map_err(|_| {
        ProtocolError::PasswordGeneration("non-UTF-8 generated password".to_string())
    })?;
    Ok(Zeroizing::new(s))
}

/// Generates a password as raw ASCII bytes using unbiased rejection sampling over `OsRng`.
pub fn generate_password_bytes(
    policy: &PasswordPolicy,
) -> Result<Zeroizing<Vec<u8>>, ProtocolError> {
    let validated =
        validate_password_policy(policy).map_err(|e| ProtocolError::PasswordPolicy(e.message))?;
    generate_with_source(&validated, |buf| OsRng.fill_bytes(buf))
}

fn generate_with_source(
    validated: &ValidatedPasswordPolicy,
    mut fill_random: impl FnMut(&mut [u8]),
) -> Result<Zeroizing<Vec<u8>>, ProtocolError> {
    let alphabet = &validated.alphabet;
    let alphabet_size = alphabet.len();
    let length = validated.policy.length;
    let mut required_mask = 0u8;
    for &cls in &validated.required_classes {
        required_mask |= 1u8 << class_index(cls);
    }

    let mut random_pool = Zeroizing::new(vec![0u8; (length * 2).max(64)]);
    let mut word_bytes = Zeroizing::new(vec![0u8; length]);
    let mut pool_idx = random_pool.len();

    let mut next_random_byte = || -> u8 {
        if pool_idx >= random_pool.len() {
            fill_random(&mut random_pool);
            pool_idx = 0;
        }
        let b = random_pool[pool_idx];
        random_pool[pool_idx] = 0;
        pool_idx += 1;
        b
    };

    for _attempt in 0..MAX_WORD_ATTEMPTS {
        let mut seen_mask = 0u8;
        for slot in word_bytes.iter_mut() {
            let mut mapped = None;
            for _draw in 0..MAX_BYTE_DRAWS_PER_POSITION {
                let byte = next_random_byte();
                if let Some(idx) = map_byte_to_alphabet_index(byte, alphabet_size) {
                    mapped = Some(idx);
                    break;
                }
            }
            let Some(idx) = mapped else {
                return Err(ProtocolError::PasswordGeneration(
                    "Random rejection-sampling budget exceeded.".to_string(),
                ));
            };
            let ch_byte = alphabet[idx];
            *slot = ch_byte;
            if let Some(cls) = classify_ascii_byte(ch_byte) {
                seen_mask |= 1u8 << class_index(cls);
            }
        }

        if (seen_mask & required_mask) == required_mask {
            return Ok(word_bytes);
        }
        word_bytes.fill(0);
    }

    Err(ProtocolError::PasswordGeneration(
        "Password generation attempt budget exceeded.".to_string(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_formal_counting_oracle_vectors() {
        // 94 printable ASCII classes: [26, 26, 10, 32]
        let default_policy = PasswordPolicy::default();
        let validated = validate_password_policy(&default_policy).unwrap();
        assert_eq!(validated.alphabet.len(), 94);
        assert_eq!(validated.class_sizes, [26, 26, 10, 32]);
        assert!(validated.bit_strength >= 157);
        assert_eq!(validated.min_length_for_128_bits, Some(20));

        // [26, 0, 10, 0], len 32, required () => 36^32 >= 2^128
        let alnum = PasswordPolicy {
            length: 32,
            classes: PasswordPolicyClasses {
                uppercase: PasswordClassPolicy {
                    enabled: true,
                    required: false,
                },
                lowercase: PasswordClassPolicy {
                    enabled: false,
                    required: false,
                },
                digits: PasswordClassPolicy {
                    enabled: true,
                    required: false,
                },
                punctuation: PasswordClassPolicy {
                    enabled: false,
                    required: false,
                },
            },
            excluded: Vec::new(),
        };
        assert!(validate_password_policy(&alnum).is_ok());

        // [10], len 38 < 2^128 <= len 39
        let digits_38 = PasswordPolicy {
            length: 38,
            classes: PasswordPolicyClasses {
                uppercase: PasswordClassPolicy {
                    enabled: false,
                    required: false,
                },
                lowercase: PasswordClassPolicy {
                    enabled: false,
                    required: false,
                },
                digits: PasswordClassPolicy {
                    enabled: true,
                    required: false,
                },
                punctuation: PasswordClassPolicy {
                    enabled: false,
                    required: false,
                },
            },
            excluded: Vec::new(),
        };
        let err = validate_password_policy(&digits_38).unwrap_err();
        assert_eq!(err.code, PolicyErrorCode::InsufficientStrength);
        assert_eq!(err.min_length_for_128_bits, Some(39));

        let mut digits_39 = digits_38;
        digits_39.length = 39;
        assert!(validate_password_policy(&digits_39).is_ok());

        // Byte mapping vectors from formal/password_generation_policy_check.py
        assert_eq!(map_byte_to_alphabet_index(0, 94), Some(0));
        assert_eq!(map_byte_to_alphabet_index(127, 94), Some(33));
        assert_eq!(map_byte_to_alphabet_index(128, 94), Some(34));
        assert_eq!(map_byte_to_alphabet_index(187, 94), Some(93));
        assert_eq!(map_byte_to_alphabet_index(188, 94), None);
        assert_eq!(map_byte_to_alphabet_index(255, 94), None);

        // Inclusion-exclusion subtraction without underflow: [15, 1] required (1) at len 32 < 2^128
        let excl_all_but_six_upper: Vec<char> = ('G'..='Z').collect();
        let fifteen_plus_one = PasswordPolicy {
            length: 32,
            classes: PasswordPolicyClasses {
                uppercase: PasswordClassPolicy {
                    enabled: true,
                    required: false,
                },
                lowercase: PasswordClassPolicy {
                    enabled: false,
                    required: false,
                },
                digits: PasswordClassPolicy {
                    enabled: true,
                    required: true,
                },
                punctuation: PasswordClassPolicy {
                    enabled: false,
                    required: false,
                },
            },
            excluded: excl_all_but_six_upper
                .into_iter()
                .chain('1'..='9')
                .collect(),
        };
        assert_eq!(
            validate_password_policy(&fifteen_plus_one)
                .unwrap_err()
                .code,
            PolicyErrorCode::InsufficientStrength
        );
    }

    #[test]
    fn generates_valid_passwords_without_bias() {
        let policy = PasswordPolicy::default();
        let pw = generate_password(&policy).unwrap();
        assert_eq!(pw.len(), DEFAULT_PASSWORD_LENGTH);
        let mut seen = [false; 4];
        for b in pw.bytes() {
            let cls = classify_ascii_byte(b).unwrap();
            seen[class_index(cls)] = true;
        }
        assert!(seen.iter().all(|&s| s));

        // Deterministic rejection-sampling test: biased tail bytes >= 188 are skipped
        let validated = validate_password_policy(&policy).unwrap();
        let mut counter = 0u8;
        let det = generate_with_source(&validated, |buf| {
            for b in buf.iter_mut() {
                *b = counter;
                counter = counter.wrapping_add(17);
            }
        })
        .unwrap();
        assert_eq!(det.len(), DEFAULT_PASSWORD_LENGTH);
        assert_eq!(sanitize_exclusions("l 1\tO0l\n\u{007F}\u{0020}1"), "l1O0");
    }
}
