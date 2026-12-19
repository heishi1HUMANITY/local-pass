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
    pub alphabet: Vec<u8>,
    pub required_classes: Vec<PasswordClassId>,
    pub class_sizes: [usize; 4],
    pub space_size_decimal: String,
    pub bit_strength: u32,
    pub min_length_for_128_bits: Option<usize>,
}

impl PolicyValidationError {
    fn simple(code: PolicyErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            alphabet: Vec::new(),
            required_classes: Vec::new(),
            class_sizes: [0; 4],
            space_size_decimal: "0".to_string(),
            bit_strength: 0,
            min_length_for_128_bits: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedPasswordPolicy {
    pub policy: PasswordPolicy,
    pub alphabet: Vec<u8>,
    pub required_classes: Vec<PasswordClassId>,
    pub class_sizes: [usize; 4],
    pub space_size_decimal: String,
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

/// Deduplicates and retains visible non-space ASCII (`0x21..=0x7E`) in canonical ascending order (`0x21..=0x7E`).
pub fn canonicalize_exclusions(raw: &str) -> Vec<char> {
    let mut seen = [false; 128];
    for ch in raw.chars() {
        if is_visible_ascii(ch) {
            seen[ch as usize] = true;
        }
    }
    (0x21u8..=0x7Eu8)
        .filter(|&b| seen[b as usize])
        .map(char::from)
        .collect()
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

    fn div_rem_u32(&mut self, divisor: u32) -> u32 {
        let mut rem: u64 = 0;
        let d = u64::from(divisor);
        for limb in self.limbs.iter_mut().rev() {
            let cur = (rem << 32) | (*limb >> 32);
            let q_hi = cur / d;
            rem = cur % d;
            let cur2 = (rem << 32) | (*limb & 0xffff_ffff);
            let q_lo = cur2 / d;
            rem = cur2 % d;
            *limb = (q_hi << 32) | q_lo;
        }
        self.trim();
        rem as u32
    }

    fn to_decimal_string(&self) -> String {
        if self.is_zero() {
            return "0".to_string();
        }
        let mut tmp = self.clone();
        let mut chunks = Vec::new();
        while !tmp.is_zero() {
            chunks.push(tmp.div_rem_u32(1_000_000_000));
        }
        let mut out = String::new();
        if let Some(&top) = chunks.last() {
            out.push_str(&top.to_string());
        }
        for &chunk in chunks.iter().rev().skip(1) {
            out.push_str(&format!("{chunk:09}"));
        }
        out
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

/// Returns the exact decimal string count of valid passwords for `policy`.
pub fn count_valid_passwords_decimal(policy: &PasswordPolicy) -> String {
    if policy.length == 0 {
        return "0".to_string();
    }
    let mut excluded_set = HashSet::new();
    for &ch in &policy.excluded {
        if is_visible_ascii(ch) {
            excluded_set.insert(ch as u8);
        }
    }
    let (alphabet, required_classes, class_sizes) =
        compute_allowed_set(&policy.classes, &excluded_set);
    let required_sizes: Vec<usize> = required_classes
        .iter()
        .map(|id| class_sizes[class_index(*id)])
        .collect();
    count_from_counts(policy.length, alphabet.len(), &required_sizes).to_decimal_string()
}

/// Returns the smallest length in `[16, 128]` that reaches at least `2^128` valid passwords, or `None`.
pub fn min_satisfying_length(classes: &PasswordPolicyClasses, excluded: &[char]) -> Option<usize> {
    let mut excluded_set = HashSet::new();
    for &ch in excluded {
        if is_visible_ascii(ch) {
            excluded_set.insert(ch as u8);
        }
    }
    let (alphabet, required_classes, class_sizes) = compute_allowed_set(classes, &excluded_set);
    min_satisfying_length_inner(classes, alphabet.len(), &required_classes, &class_sizes)
}

/// Validates a `PasswordPolicy`, enforcing length bounds, exclusions, class rules, and >= 128-bit space.
#[allow(clippy::result_large_err)]
pub fn validate_password_policy(
    policy: &PasswordPolicy,
) -> Result<ValidatedPasswordPolicy, PolicyValidationError> {
    #[cfg(feature = "conformance-trace")]
    let emit_invalid = || {
        crate::conformance_trace::emit(
            crate::conformance_trace::RuntimeTransition::PasswordPolicyEvaluated {
                valid: false,
                bit_strength: 0,
            },
        );
    };

    if policy.length < MIN_PASSWORD_LENGTH || policy.length > MAX_PASSWORD_LENGTH {
        #[cfg(feature = "conformance-trace")]
        emit_invalid();
        return Err(PolicyValidationError::simple(
            PolicyErrorCode::InvalidLength,
            format!(
                "Password length must be between {MIN_PASSWORD_LENGTH} and {MAX_PASSWORD_LENGTH}."
            ),
        ));
    }

    for id in PASSWORD_CLASS_IDS {
        let cfg = policy.classes.get(id);
        if !cfg.enabled && cfg.required {
            #[cfg(feature = "conformance-trace")]
            emit_invalid();
            return Err(PolicyValidationError::simple(
                PolicyErrorCode::DisabledRequiredClass,
                format!("Required class '{id:?}' cannot be disabled."),
            ));
        }
    }

    if policy.excluded.len() > CANONICAL_ASCII_COUNT {
        #[cfg(feature = "conformance-trace")]
        emit_invalid();
        return Err(PolicyValidationError::simple(
            PolicyErrorCode::InvalidExclusion,
            "Too many excluded characters.",
        ));
    }

    let mut excluded_set = HashSet::new();
    for &ch in &policy.excluded {
        if !is_visible_ascii(ch) {
            #[cfg(feature = "conformance-trace")]
            emit_invalid();
            return Err(PolicyValidationError::simple(
                PolicyErrorCode::InvalidExclusion,
                "Excluded characters must be visible non-space ASCII (0x21..=0x7E).",
            ));
        }
        if !excluded_set.insert(ch as u8) {
            #[cfg(feature = "conformance-trace")]
            emit_invalid();
            return Err(PolicyValidationError::simple(
                PolicyErrorCode::DuplicateExclusion,
                format!("Duplicate excluded character '{ch}'."),
            ));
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
                alphabet,
                required_classes,
                class_sizes,
                space_size_decimal: "0".to_string(),
                bit_strength: 0,
                min_length_for_128_bits: None,
            });
        }
    }

    if alphabet.is_empty() {
        return Err(PolicyValidationError {
            code: PolicyErrorCode::EmptyAlphabet,
            message: "At least one character class must be enabled.".to_string(),
            alphabet,
            required_classes,
            class_sizes,
            space_size_decimal: "0".to_string(),
            bit_strength: 0,
            min_length_for_128_bits: None,
        });
    }

    let required_sizes: Vec<usize> = required_classes
        .iter()
        .map(|id| class_sizes[class_index(*id)])
        .collect();
    let space = count_from_counts(policy.length, alphabet.len(), &required_sizes);
    let space_size_decimal = space.to_decimal_string();
    let bit_strength = space.floor_log2();
    let min_len = min_satisfying_length_inner(
        &policy.classes,
        alphabet.len(),
        &required_classes,
        &class_sizes,
    );

    if !space.ge_2_pow_128() {
        #[cfg(feature = "conformance-trace")]
        crate::conformance_trace::emit(
            crate::conformance_trace::RuntimeTransition::PasswordPolicyEvaluated {
                valid: false,
                bit_strength,
            },
        );
        let hint = match min_len {
            Some(len) => format!(" Increase length to at least {len} (or enable more characters)."),
            None => " Enable more characters because 128-bit strength cannot be reached within 128 characters.".to_string(),
        };
        return Err(PolicyValidationError {
            code: PolicyErrorCode::InsufficientStrength,
            message: format!(
                "Policy strength is {bit_strength} bits (requires at least {MIN_PASSWORD_STRENGTH_BITS} bits).{hint}"
            ),
            alphabet,
            required_classes,
            class_sizes,
            space_size_decimal,
            bit_strength,
            min_length_for_128_bits: min_len,
        });
    }

    #[cfg(feature = "conformance-trace")]
    crate::conformance_trace::emit(
        crate::conformance_trace::RuntimeTransition::PasswordPolicyEvaluated {
            valid: true,
            bit_strength,
        },
    );
    Ok(ValidatedPasswordPolicy {
        policy: PasswordPolicy {
            length: policy.length,
            classes: policy.classes,
            excluded: canonical_excluded,
        },
        alphabet,
        required_classes,
        class_sizes,
        space_size_decimal,
        bit_strength,
        min_length_for_128_bits: min_len,
    })
}

/// Generates a password using unbiased rejection sampling over `OsRng`.
/// Builds the full word before checking required classes; never patches characters.
pub fn generate_password(policy: &PasswordPolicy) -> Result<Zeroizing<String>, ProtocolError> {
    use zeroize::Zeroize;
    let validated =
        validate_password_policy(policy).map_err(|e| ProtocolError::PasswordPolicy(e.message))?;
    #[cfg(feature = "conformance-trace")]
    let bit_strength = validated.bit_strength;
    let mut bytes = generate_with_os_rng(&validated)?;
    let raw = std::mem::take(&mut *bytes);
    let s = String::from_utf8(raw).map_err(|e| {
        let mut invalid = e.into_bytes();
        invalid.zeroize();
        ProtocolError::PasswordGeneration("non-UTF-8 generated password".to_string())
    })?;
    #[cfg(feature = "conformance-trace")]
    crate::conformance_trace::emit(
        crate::conformance_trace::RuntimeTransition::PasswordGenerated {
            length: s.len(),
            bit_strength,
        },
    );
    Ok(Zeroizing::new(s))
}

/// Generates a password as raw ASCII bytes using unbiased rejection sampling over `OsRng`.
pub fn generate_password_bytes(
    policy: &PasswordPolicy,
) -> Result<Zeroizing<Vec<u8>>, ProtocolError> {
    let validated =
        validate_password_policy(policy).map_err(|e| ProtocolError::PasswordPolicy(e.message))?;
    generate_with_os_rng(&validated)
}

fn generate_with_os_rng(
    validated: &ValidatedPasswordPolicy,
) -> Result<Zeroizing<Vec<u8>>, ProtocolError> {
    generate_with_source(validated, |buf| {
        OsRng
            .try_fill_bytes(buf)
            .map_err(|e| ProtocolError::PasswordGeneration(format!("CSPRNG failure: {e}")))
    })
}

fn generate_with_source(
    validated: &ValidatedPasswordPolicy,
    mut fill_random: impl FnMut(&mut [u8]) -> Result<(), ProtocolError>,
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

    for _attempt in 0..MAX_WORD_ATTEMPTS {
        let mut seen_mask = 0u8;
        for slot in word_bytes.iter_mut() {
            let mut mapped = None;
            for _draw in 0..MAX_BYTE_DRAWS_PER_POSITION {
                if pool_idx >= random_pool.len() {
                    fill_random(&mut random_pool)?;
                    pool_idx = 0;
                }
                let byte = random_pool[pool_idx];
                random_pool[pool_idx] = 0;
                pool_idx += 1;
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
            Ok(())
        })
        .unwrap();
        assert_eq!(det.len(), DEFAULT_PASSWORD_LENGTH);
        assert_eq!(sanitize_exclusions("l 1\tO0l\n\u{007F}\u{0020}1"), "l1O0");
        assert_eq!(
            canonicalize_exclusions("O0 O0 l1\t1"),
            vec!['0', '1', 'O', 'l']
        );
    }

    #[test]
    fn biguint_decimal_string_vectors() {
        assert_eq!(BigUint::zero().to_decimal_string(), "0");
        assert_eq!(BigUint::from_u64(1).to_decimal_string(), "1");
        assert_eq!(
            BigUint::from_u64(u64::MAX).to_decimal_string(),
            "18446744073709551615"
        );
        assert_eq!(
            BigUint::pow(2, 64).to_decimal_string(),
            "18446744073709551616"
        );
        assert_eq!(
            BigUint::pow(2, 128).to_decimal_string(),
            "340282366920938463463374607431768211456"
        );
        assert_eq!(
            BigUint::pow(36, 32).to_decimal_string(),
            "63340286662973277706162286946811886609896461828096"
        );
        assert_eq!(
            BigUint::pow(62, 20).to_decimal_string(),
            "704423425546998022968330264616370176"
        );
        let max_dec = BigUint::pow(94, 128).to_decimal_string();
        assert_eq!(max_dec.len(), 253);
        assert!(max_dec.starts_with("36338354783244812012"));
    }

    #[test]
    fn deterministic_retry_budgets_and_rng_fault() {
        let policy = PasswordPolicy {
            length: 39,
            classes: PasswordPolicyClasses {
                uppercase: PasswordClassPolicy {
                    enabled: true,
                    required: true,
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
            excluded: Vec::new(),
        };
        let validated = validate_password_policy(&policy).unwrap();

        // Attempt 1: all digits (missing required uppercase); Attempt 2: alternating digits & uppercase.
        let mut pos = 0usize;
        let retried = generate_with_source(&validated, |buf| {
            for b in buf.iter_mut() {
                *b = if pos < 39 || pos.is_multiple_of(2) {
                    0
                } else {
                    10
                };
                pos += 1;
            }
            Ok(())
        })
        .unwrap();
        let s = std::str::from_utf8(&retried).unwrap();
        assert_eq!(s.len(), 39);
        assert!(s.bytes().any(|b| b.is_ascii_digit()));
        assert!(s.bytes().any(|b| b.is_ascii_uppercase()));

        // Byte-draw rejection budget exhaustion (255 always rejected for n=36 since limit=252)
        let rej_err = generate_with_source(&validated, |buf| {
            buf.fill(255);
            Ok(())
        })
        .unwrap_err();
        assert!(matches!(rej_err, ProtocolError::PasswordGeneration(_)));

        // 128-word attempt exhaustion (all '0', missing uppercase)
        let att_err = generate_with_source(&validated, |buf| {
            buf.fill(0);
            Ok(())
        })
        .unwrap_err();
        assert!(matches!(att_err, ProtocolError::PasswordGeneration(_)));

        // RNG fault propagation without panic
        let fault_err = generate_with_source(&validated, |_| {
            Err(ProtocolError::PasswordGeneration(
                "CSPRNG fault".to_string(),
            ))
        })
        .unwrap_err();
        assert!(matches!(fault_err, ProtocolError::PasswordGeneration(_)));
    }

    #[test]
    fn mutation_regression_required_classes_counting_biguint_and_policy_bounds() {
        // 1. map_byte_to_alphabet_index boundary cases: 0, 256, 257
        assert_eq!(map_byte_to_alphabet_index(0, 0), None);
        assert_eq!(map_byte_to_alphabet_index(255, 256), Some(255));
        assert_eq!(map_byte_to_alphabet_index(0, 257), None);

        // 2. BigUint multi-limb add_assign carry and checked_sub borrow
        let mut a = BigUint::from_u64(u64::MAX);
        a.add_assign(&BigUint::from_u64(1));
        assert_eq!(a, BigUint::pow(2, 64));
        assert_eq!(a.to_decimal_string(), "18446744073709551616");

        // Multi-limb addition with carry propagating into a new top limb
        let mut two_limbs = BigUint {
            limbs: vec![u64::MAX, u64::MAX],
        };
        two_limbs.add_assign(&BigUint::from_u64(2));
        assert_eq!(two_limbs.limbs, vec![1, 0, 1]);

        // Multi-limb borrow propagation across zero limb: 2^128 - 1 = [u64::MAX, u64::MAX]
        let two_pow_128 = BigUint::pow(2, 128);
        let sub_one = two_pow_128.checked_sub(&BigUint::from_u64(1)).unwrap();
        assert_eq!(sub_one.limbs, vec![u64::MAX, u64::MAX]);
        assert_eq!(
            sub_one.to_decimal_string(),
            "340282366920938463463374607431768211455"
        );
        // Subtraction returning exact zero and underflow returning None
        assert_eq!(
            BigUint::from_u64(5).checked_sub(&BigUint::from_u64(5)),
            Some(BigUint::zero())
        );
        assert_eq!(
            BigUint::from_u64(4).checked_sub(&BigUint::from_u64(5)),
            None
        );

        // 3. Exact inclusion-exclusion count_from_counts & count_valid_passwords_decimal
        assert_eq!(count_from_counts(0, 10, &[]), BigUint::zero());
        assert_eq!(count_from_counts(4, 0, &[]), BigUint::zero());
        assert_eq!(count_from_counts(1, 5, &[2, 3]), BigUint::zero());
        // Exact boundary length == required_sizes.len(): 2 classes of sizes [2, 3] at len 2 => 5^2 - 3^2 - 2^2 = 12
        assert_eq!(count_from_counts(2, 5, &[2, 3]).to_decimal_string(), "12");
        // 3 required classes of sizes [2, 3, 4] at len 3 => 3! * 2 * 3 * 4 = 144
        assert_eq!(
            count_from_counts(3, 9, &[2, 3, 4]).to_decimal_string(),
            "144"
        );
        // 4 required classes of sizes [1, 1, 1, 1] at len 4 => 4! = 24
        assert_eq!(
            count_from_counts(4, 4, &[1, 1, 1, 1]).to_decimal_string(),
            "24"
        );

        // count_valid_passwords_decimal public API (length 0 and non-zero)
        let zero_len = PasswordPolicy {
            length: 0,
            ..Default::default()
        };
        assert_eq!(count_valid_passwords_decimal(&zero_len), "0");

        let mut exact_two_classes = PasswordPolicy {
            length: 2,
            classes: PasswordPolicyClasses {
                uppercase: PasswordClassPolicy {
                    enabled: true,
                    required: true,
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
            excluded: ('C'..='Z').chain('3'..='9').collect(),
        };
        // 2 uppercase ('A','B') + 3 digits ('0','1','2') at length 2 => 12
        assert_eq!(count_valid_passwords_decimal(&exact_two_classes), "12");
        exact_two_classes.length = 3;
        // 5^3 - 3^3 - 2^3 = 125 - 27 - 8 = 90
        assert_eq!(count_valid_passwords_decimal(&exact_two_classes), "90");

        // 4. min_satisfying_length public API
        assert_eq!(
            min_satisfying_length(&PasswordPolicy::default().classes, &[]),
            Some(20)
        );
        let all_disabled = PasswordPolicyClasses {
            uppercase: PasswordClassPolicy {
                enabled: false,
                required: false,
            },
            lowercase: PasswordClassPolicy {
                enabled: false,
                required: false,
            },
            digits: PasswordClassPolicy {
                enabled: false,
                required: false,
            },
            punctuation: PasswordClassPolicy {
                enabled: false,
                required: false,
            },
        };
        assert_eq!(min_satisfying_length(&all_disabled, &[]), None);

        // 5. validate_password_policy length bounds (15, 16, 128, 129) and exclusion count bounds (94 vs 95)
        let p15 = PasswordPolicy {
            length: MIN_PASSWORD_LENGTH - 1,
            ..Default::default()
        };
        assert_eq!(
            validate_password_policy(&p15).unwrap_err().code,
            PolicyErrorCode::InvalidLength
        );
        let p16 = PasswordPolicy {
            length: MIN_PASSWORD_LENGTH,
            ..Default::default()
        };
        assert_eq!(
            validate_password_policy(&p16).unwrap_err().code,
            PolicyErrorCode::InsufficientStrength
        );
        let p128 = PasswordPolicy {
            length: MAX_PASSWORD_LENGTH,
            ..Default::default()
        };
        assert!(validate_password_policy(&p128).is_ok());
        let p129 = PasswordPolicy {
            length: MAX_PASSWORD_LENGTH + 1,
            ..Default::default()
        };
        assert_eq!(
            validate_password_policy(&p129).unwrap_err().code,
            PolicyErrorCode::InvalidLength
        );

        // Exactly 94 unique exclusions passes length cap and hits EmptyClass; 95 hits InvalidExclusion first
        let all_94: Vec<char> = (0x21u8..=0x7Eu8).map(char::from).collect();
        let excl_94 = PasswordPolicy {
            excluded: all_94.clone(),
            ..Default::default()
        };
        assert_eq!(
            validate_password_policy(&excl_94).unwrap_err().code,
            PolicyErrorCode::EmptyClass
        );
        let mut all_95 = all_94;
        all_95.push('!');
        let excl_95 = PasswordPolicy {
            excluded: all_95,
            ..Default::default()
        };
        assert_eq!(
            validate_password_policy(&excl_95).unwrap_err().code,
            PolicyErrorCode::InvalidExclusion
        );

        // 6. Required class bitmask enforcement for non-zero class index (digits = index 2, lowercase = index 1)
        // Regression for survivor: `1u8 << class_index(cls)` mutated to `1u8 >> class_index(cls)` silently
        // dropped lowercase/digits/punctuation requirements when uppercase (index 0) was present.
        let upper_and_digits = PasswordPolicy {
            length: 39,
            classes: PasswordPolicyClasses {
                uppercase: PasswordClassPolicy {
                    enabled: true,
                    required: true,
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
            excluded: Vec::new(),
        };
        let validated = validate_password_policy(&upper_and_digits).unwrap();
        // Alphabet is ordered ASCII 0x21..=0x7E: digits '0'..'9' at 0..10, uppercase 'A'..'Z' at 10..36.
        // Byte 10 always maps to 'A' (uppercase present, digits MISSING) -> must exhaust 128 attempts!
        let missing_digits = generate_with_source(&validated, |buf| {
            buf.fill(10);
            Ok(())
        });
        assert!(matches!(
            missing_digits,
            Err(ProtocolError::PasswordGeneration(_))
        ));
    }
}
