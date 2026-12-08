#![allow(unsafe_code)]

mod origin;
mod password_gen;
mod policy;

use wasm_bindgen::prelude::*;

#[wasm_bindgen]
pub fn extract_canonical_origin_json(raw_url: Option<String>, allow_dev_localhost: bool) -> String {
    origin::extract_canonical_origin_impl(raw_url.as_deref(), allow_dev_localhost)
}

#[wasm_bindgen]
pub fn validate_origin_string_json(
    raw_origin: Option<String>,
    allow_dev_localhost: bool,
) -> String {
    origin::validate_origin_string_impl(raw_origin.as_deref(), allow_dev_localhost)
}

#[wasm_bindgen]
pub fn validate_frame_origin_json(
    frame_url_or_origin: Option<String>,
    top_level_url_or_origin: Option<String>,
    allow_dev_localhost: bool,
) -> String {
    origin::validate_frame_origin_impl(
        frame_url_or_origin.as_deref(),
        top_level_url_or_origin.as_deref(),
        allow_dev_localhost,
    )
}

#[wasm_bindgen]
pub fn has_punycode_label(ascii_host: &str) -> bool {
    origin::has_punycode_label_impl(ascii_host)
}

#[wasm_bindgen]
pub fn is_registrable_domain(host: &str) -> bool {
    origin::is_registrable_domain_impl(host)
}

#[wasm_bindgen]
pub fn matches_entry_origin(
    request_origin: &str,
    entry_origin: &str,
    allow_subdomains: bool,
    allow_dev_localhost: bool,
) -> bool {
    origin::matches_entry_origin_impl(
        request_origin,
        entry_origin,
        allow_subdomains,
        allow_dev_localhost,
    )
}

#[wasm_bindgen]
pub fn default_password_policy_json() -> String {
    password_gen::default_password_policy_impl()
}

#[wasm_bindgen]
pub fn build_sanitized_policy_json(input_json: &str) -> String {
    password_gen::build_sanitized_policy_impl(input_json)
}

#[wasm_bindgen]
pub fn validate_password_policy_json(policy_json: &str) -> String {
    password_gen::validate_password_policy_impl(policy_json)
}

#[wasm_bindgen]
pub fn count_valid_passwords_decimal_json(policy_json: &str) -> String {
    password_gen::count_valid_passwords_decimal_impl(policy_json)
}

#[wasm_bindgen]
pub fn min_satisfying_length_json(input_json: &str) -> Option<usize> {
    password_gen::min_satisfying_length_impl(input_json)
}

#[wasm_bindgen]
pub fn map_byte_to_alphabet_index(byte: i32, alphabet_size: i32) -> Result<Option<usize>, JsValue> {
    password_gen::map_byte_to_alphabet_index_impl(byte, alphabet_size)
        .map_err(|msg| JsValue::from_str(&msg))
}

#[wasm_bindgen]
pub fn generate_password_wasm(policy_json: &str) -> Result<String, JsValue> {
    password_gen::generate_password_impl(policy_json)
        .map(|mut s| std::mem::take(&mut *s))
        .map_err(|msg| JsValue::from_str(&msg))
}

#[wasm_bindgen]
pub fn max_credential_ttl_ms() -> u32 {
    policy::max_credential_ttl_ms_impl()
}

#[wasm_bindgen]
pub fn max_save_quote_ttl_ms() -> u32 {
    policy::max_save_quote_ttl_ms_impl()
}

#[wasm_bindgen]
pub fn validate_fill_ttl_ms(ttl_ms: f64) -> bool {
    policy::validate_fill_ttl_ms_impl(ttl_ms)
}

#[wasm_bindgen]
pub fn validate_save_account(account: &str) -> bool {
    policy::validate_save_account_impl(account)
}

#[wasm_bindgen]
pub fn validate_save_password(password: &str) -> bool {
    policy::validate_save_password_impl(password)
}

#[wasm_bindgen]
pub fn validate_save_operation_id(operation_id: &str) -> bool {
    policy::validate_save_operation_id_impl(operation_id)
}

#[wasm_bindgen]
pub fn validate_save_quote_ttl_ms(ttl_ms: f64) -> bool {
    policy::validate_save_quote_ttl_ms_impl(ttl_ms)
}
