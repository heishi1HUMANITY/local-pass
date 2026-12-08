use localpass_core::{
    canonicalize_exclusions, count_valid_passwords_decimal, generate_password,
    map_byte_to_alphabet_index, min_satisfying_length, validate_password_policy, PasswordClassId,
    PasswordClassPolicy, PasswordPolicy, PasswordPolicyClasses, PASSWORD_CLASS_IDS,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use zeroize::Zeroizing;

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SanitizePolicyInput {
    #[serde(default)]
    length: Option<f64>,
    classes: Value,
    excluded_input: Value,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct PolicyValidationDto {
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    policy: Option<PasswordPolicy>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
    alphabet: Vec<String>,
    required_classes: Vec<PasswordClassId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    class_sizes: Option<ClassSizesDto>,
    space_size_decimal: String,
    bit_strength: u32,
    min_length_for_128_bits: Option<usize>,
}

#[derive(Debug, Serialize)]
struct ClassSizesDto {
    uppercase: usize,
    lowercase: usize,
    digits: usize,
    punctuation: usize,
}

fn invalid_dto(
    code: &str,
    error: impl Into<String>,
    alphabet: Vec<u8>,
    required_classes: Vec<PasswordClassId>,
    space_size_decimal: String,
    bit_strength: u32,
    min_length_for_128_bits: Option<usize>,
) -> PolicyValidationDto {
    PolicyValidationDto {
        ok: false,
        policy: None,
        error_code: Some(code.to_string()),
        error: Some(error.into()),
        alphabet: alphabet
            .into_iter()
            .map(|b| char::from(b).to_string())
            .collect(),
        required_classes,
        class_sizes: None,
        space_size_decimal,
        bit_strength,
        min_length_for_128_bits,
    }
}

fn parse_classes(val: &Value, strict_keys: bool) -> Result<PasswordPolicyClasses, String> {
    let Some(obj) = val.as_object() else {
        return Err("Password classes must be an object.".to_string());
    };
    if strict_keys
        && (obj.len() != PASSWORD_CLASS_IDS.len()
            || obj.keys().any(|k| {
                !matches!(
                    k.as_str(),
                    "uppercase" | "lowercase" | "digits" | "punctuation"
                )
            }))
    {
        return Err(
            "Password classes must specify uppercase, lowercase, digits, and punctuation."
                .to_string(),
        );
    }
    let parse_one = |key: &str| -> Result<PasswordClassPolicy, String> {
        let Some(entry) = obj.get(key).and_then(Value::as_object) else {
            return Err(format!("Invalid policy configuration for {key}."));
        };
        if strict_keys
            && (entry.len() > 2 || entry.keys().any(|k| k != "enabled" && k != "required"))
        {
            return Err(format!(
                "Class {key} must have boolean enabled and required flags."
            ));
        }
        let (Some(enabled), Some(required)) = (
            entry.get("enabled").and_then(Value::as_bool),
            entry.get("required").and_then(Value::as_bool),
        ) else {
            if strict_keys {
                return Err(format!(
                    "Class {key} must have boolean enabled and required flags."
                ));
            }
            return Ok(PasswordClassPolicy {
                enabled: entry
                    .get("enabled")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
                required: entry
                    .get("required")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
            });
        };
        Ok(PasswordClassPolicy { enabled, required })
    };
    Ok(PasswordPolicyClasses {
        uppercase: parse_one("uppercase")?,
        lowercase: parse_one("lowercase")?,
        digits: parse_one("digits")?,
        punctuation: parse_one("punctuation")?,
    })
}

fn parse_strict_policy_value(val: &Value) -> Result<PasswordPolicy, (&'static str, String)> {
    let Some(obj) = val.as_object() else {
        return Err((
            "MALFORMED_POLICY",
            "Password policy must be an object.".to_string(),
        ));
    };
    if obj.len() > 3
        || obj
            .keys()
            .any(|k| k != "length" && k != "classes" && k != "excluded")
    {
        return Err((
            "MALFORMED_POLICY",
            "Password policy contains unexpected fields.".to_string(),
        ));
    }

    let length = match obj.get("length") {
        Some(Value::Number(n)) => {
            if let Some(u) = n.as_u64() {
                usize::try_from(u).unwrap_or(usize::MAX)
            } else {
                return Err((
                    "INVALID_LENGTH",
                    "Password length must be an integer between 16 and 128.".to_string(),
                ));
            }
        }
        _ => {
            return Err((
                "INVALID_LENGTH",
                "Password length must be an integer between 16 and 128.".to_string(),
            ));
        }
    };

    let Some(raw_classes) = obj.get("classes") else {
        return Err((
            "MALFORMED_POLICY",
            "Password classes must be an object.".to_string(),
        ));
    };
    let classes = parse_classes(raw_classes, true).map_err(|msg| ("MALFORMED_POLICY", msg))?;

    let Some(raw_excluded) = obj.get("excluded").and_then(Value::as_array) else {
        return Err((
            "INVALID_EXCLUSION",
            "Excluded characters must be an array of at most 94 visible ASCII characters."
                .to_string(),
        ));
    };
    if raw_excluded.len() > 94 {
        return Err((
            "INVALID_EXCLUSION",
            "Excluded characters must be an array of at most 94 visible ASCII characters."
                .to_string(),
        ));
    }
    let mut excluded = Vec::with_capacity(raw_excluded.len());
    for item in raw_excluded {
        let Some(s) = item.as_str() else {
            return Err((
                "INVALID_EXCLUSION",
                "Excluded characters must be single visible non-space ASCII characters (0x21-0x7E)."
                    .to_string(),
            ));
        };
        let mut chars = s.chars();
        let (Some(ch), None) = (chars.next(), chars.next()) else {
            return Err((
                "INVALID_EXCLUSION",
                "Excluded characters must be single visible non-space ASCII characters (0x21-0x7E)."
                    .to_string(),
            ));
        };
        excluded.push(ch);
    }

    Ok(PasswordPolicy {
        length,
        classes,
        excluded,
    })
}

pub(crate) fn default_password_policy_impl() -> String {
    serde_json::to_string(&PasswordPolicy::default()).unwrap_or_default()
}

pub(crate) fn build_sanitized_policy_impl(input_json: &str) -> String {
    let parsed: SanitizePolicyInput = match serde_json::from_str(input_json) {
        Ok(v) => v,
        Err(_) => return default_password_policy_impl(),
    };
    let length = match parsed.length {
        Some(len) if len.is_finite() && (0.0..=1024.0).contains(&len) => len.trunc() as usize,
        _ => 0,
    };
    let classes =
        parse_classes(&parsed.classes, false).unwrap_or_else(|_| PasswordPolicy::default().classes);
    let excluded = match &parsed.excluded_input {
        Value::String(s) => canonicalize_exclusions(s),
        Value::Array(items) => {
            let mut raw = String::new();
            for item in items {
                if let Some(s) = item.as_str() {
                    let mut chars = s.chars();
                    if let (Some(ch), None) = (chars.next(), chars.next()) {
                        raw.push(ch);
                    }
                }
            }
            canonicalize_exclusions(&raw)
        }
        _ => Vec::new(),
    };
    serde_json::to_string(&PasswordPolicy {
        length,
        classes,
        excluded,
    })
    .unwrap_or_default()
}

pub(crate) fn validate_password_policy_impl(policy_json: &str) -> String {
    let value: Value = match serde_json::from_str(policy_json) {
        Ok(v) => v,
        Err(_) => {
            return serde_json::to_string(&invalid_dto(
                "MALFORMED_POLICY",
                "Password policy must be an object.",
                Vec::new(),
                Vec::new(),
                "0".to_string(),
                0,
                None,
            ))
            .unwrap_or_default();
        }
    };

    let policy = match parse_strict_policy_value(&value) {
        Ok(p) => p,
        Err((code, msg)) => {
            return serde_json::to_string(&invalid_dto(
                code,
                msg,
                Vec::new(),
                Vec::new(),
                "0".to_string(),
                0,
                None,
            ))
            .unwrap_or_default();
        }
    };

    let dto = match validate_password_policy(&policy) {
        Ok(valid) => PolicyValidationDto {
            ok: true,
            policy: Some(valid.policy),
            error_code: None,
            error: None,
            alphabet: valid
                .alphabet
                .into_iter()
                .map(|b| char::from(b).to_string())
                .collect(),
            required_classes: valid.required_classes,
            class_sizes: Some(ClassSizesDto {
                uppercase: valid.class_sizes[0],
                lowercase: valid.class_sizes[1],
                digits: valid.class_sizes[2],
                punctuation: valid.class_sizes[3],
            }),
            space_size_decimal: valid.space_size_decimal,
            bit_strength: valid.bit_strength,
            min_length_for_128_bits: valid.min_length_for_128_bits,
        },
        Err(err) => {
            let code_str = serde_json::to_value(err.code)
                .ok()
                .and_then(|v| v.as_str().map(str::to_string))
                .unwrap_or_else(|| "MALFORMED_POLICY".to_string());
            invalid_dto(
                &code_str,
                err.message,
                err.alphabet,
                err.required_classes,
                err.space_size_decimal,
                err.bit_strength,
                err.min_length_for_128_bits,
            )
        }
    };
    serde_json::to_string(&dto).unwrap_or_default()
}

pub(crate) fn count_valid_passwords_decimal_impl(policy_json: &str) -> String {
    let Ok(val) = serde_json::from_str::<Value>(policy_json) else {
        return "0".to_string();
    };
    let Ok(policy) = parse_strict_policy_value(&val) else {
        return "0".to_string();
    };
    count_valid_passwords_decimal(&policy)
}

#[derive(Deserialize)]
struct MinLengthInput {
    classes: Value,
    excluded: Vec<String>,
}

pub(crate) fn min_satisfying_length_impl(input_json: &str) -> Option<usize> {
    let input: MinLengthInput = serde_json::from_str(input_json).ok()?;
    let classes = parse_classes(&input.classes, true).ok()?;
    let mut excluded = Vec::with_capacity(input.excluded.len());
    for s in input.excluded {
        let mut chars = s.chars();
        let (Some(ch), None) = (chars.next(), chars.next()) else {
            return None;
        };
        excluded.push(ch);
    }
    min_satisfying_length(&classes, &excluded)
}

pub(crate) fn map_byte_to_alphabet_index_impl(
    byte: i32,
    alphabet_size: i32,
) -> Result<Option<usize>, String> {
    let Ok(b) = u8::try_from(byte) else {
        return Err("Byte must be an integer in 0..255.".to_string());
    };
    if !(1..=256).contains(&alphabet_size) {
        return Err("Alphabet size must be an integer in 1..256.".to_string());
    }
    Ok(map_byte_to_alphabet_index(b, alphabet_size as usize))
}

pub(crate) fn generate_password_impl(policy_json: &str) -> Result<Zeroizing<String>, String> {
    let val: Value = serde_json::from_str(policy_json)
        .map_err(|_| "Password policy must be an object.".to_string())?;
    let policy = parse_strict_policy_value(&val).map_err(|(_, msg)| msg)?;
    generate_password(&policy).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn policy_validation_and_generation_work() {
        let def = default_password_policy_impl();
        let res: Value = serde_json::from_str(&validate_password_policy_impl(&def)).unwrap();
        assert_eq!(res["ok"], true);
        assert_eq!(res["bitStrength"], 157);
        assert_eq!(res["minLengthFor128Bits"], 20);

        let pw = generate_password_impl(&def).unwrap();
        assert_eq!(pw.len(), 24);

        let bad_len: Value = serde_json::from_str(&validate_password_policy_impl(
            r#"{"length":null,"classes":{"uppercase":{"enabled":true,"required":true},"lowercase":{"enabled":true,"required":true},"digits":{"enabled":true,"required":true},"punctuation":{"enabled":true,"required":true}},"excluded":[]}"#,
        ))
        .unwrap();
        assert_eq!(bad_len["errorCode"], "INVALID_LENGTH");
    }
}
