use localpass_core::{
    is_valid_save_account, is_valid_save_operation_id_b64, is_valid_save_password,
    is_valid_save_quote_ttl_ms, MAX_CREDENTIAL_TTL_MS, MAX_SAVE_QUOTE_TTL_MS,
};

pub(crate) fn max_credential_ttl_ms_impl() -> u32 {
    MAX_CREDENTIAL_TTL_MS
}

pub(crate) fn max_save_quote_ttl_ms_impl() -> u32 {
    MAX_SAVE_QUOTE_TTL_MS
}

pub(crate) fn validate_fill_ttl_ms_impl(ttl_ms: f64) -> bool {
    ttl_ms.is_finite()
        && ttl_ms.fract() == 0.0
        && ttl_ms >= 1.0
        && ttl_ms <= f64::from(MAX_CREDENTIAL_TTL_MS)
}

pub(crate) fn validate_save_account_impl(account: &str) -> bool {
    is_valid_save_account(account)
}

pub(crate) fn validate_save_password_impl(password: &str) -> bool {
    is_valid_save_password(password)
}

pub(crate) fn validate_save_operation_id_impl(operation_id: &str) -> bool {
    is_valid_save_operation_id_b64(operation_id)
}

pub(crate) fn validate_save_quote_ttl_ms_impl(ttl_ms: f64) -> bool {
    ttl_ms.is_finite()
        && ttl_ms.fract() == 0.0
        && ttl_ms >= 1.0
        && ttl_ms <= f64::from(MAX_SAVE_QUOTE_TTL_MS)
        && is_valid_save_quote_ttl_ms(ttl_ms as u32)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn policy_validators_enforce_spec_bounds() {
        assert_eq!(max_credential_ttl_ms_impl(), 5000);
        assert_eq!(max_save_quote_ttl_ms_impl(), 120_000);
        assert!(validate_fill_ttl_ms_impl(1.0));
        assert!(validate_fill_ttl_ms_impl(5000.0));
        assert!(!validate_fill_ttl_ms_impl(5001.0));
        assert!(!validate_fill_ttl_ms_impl(0.0));
        assert!(!validate_fill_ttl_ms_impl(-1.0));
        assert!(!validate_fill_ttl_ms_impl(0.5));
        assert!(!validate_fill_ttl_ms_impl(2500.5));
        assert!(!validate_fill_ttl_ms_impl(f64::NAN));
        assert!(!validate_fill_ttl_ms_impl(f64::INFINITY));
        assert!(validate_save_operation_id_impl("BBBBBBBBBBBBBBBBBBBBBA"));
        assert!(!validate_save_operation_id_impl("BBBBBBBBBBBBBBBBBBBBBB"));
        assert!(validate_save_account_impl("alice@example.com"));
        assert!(!validate_save_account_impl("alice\u{202e}"));
        assert!(validate_save_password_impl("correct-horse-battery"));
        assert!(!validate_save_password_impl(""));
        assert!(validate_save_quote_ttl_ms_impl(120_000.0));
        assert!(!validate_save_quote_ttl_ms_impl(120_001.0));
    }
}
