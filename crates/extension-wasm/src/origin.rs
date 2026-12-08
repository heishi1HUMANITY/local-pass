use localpass_core::{
    has_punycode_label, is_registrable_domain, CanonicalOrigin, OriginErrorCode,
    OriginValidationError, OriginValidator,
};
use serde::Serialize;

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct OriginResultDto {
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub origin: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scheme: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ascii_host: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub port: Option<Option<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub idn_warning: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub is_dev_localhost: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_code: Option<OriginErrorCode>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct FrameOriginResultDto {
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub origin: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub top_level_origin: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub idn_warning: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub is_dev_localhost: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_code: Option<OriginErrorCode>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

fn origin_ok(c: CanonicalOrigin) -> OriginResultDto {
    let is_dev = c.is_dev_localhost();
    OriginResultDto {
        ok: true,
        origin: Some(c.canonical),
        scheme: Some(c.scheme),
        ascii_host: Some(c.ascii_host),
        port: Some(c.port.map(|p| p.to_string())),
        idn_warning: Some(c.idn_warning),
        is_dev_localhost: Some(is_dev),
        error_code: None,
        error: None,
    }
}

fn origin_err(e: OriginValidationError) -> OriginResultDto {
    OriginResultDto {
        ok: false,
        origin: None,
        scheme: None,
        ascii_host: None,
        port: None,
        idn_warning: None,
        is_dev_localhost: None,
        error_code: Some(e.code),
        error: Some(e.message),
    }
}

pub(crate) fn extract_canonical_origin_impl(
    raw_url: Option<&str>,
    allow_dev_localhost: bool,
) -> String {
    let dto = match raw_url {
        None => origin_err(OriginValidationError {
            code: OriginErrorCode::EmptyOrOpaque,
            message: "Origin URL is missing.".to_string(),
        }),
        Some(s) => match OriginValidator::new(allow_dev_localhost).extract_from_url_detailed(s) {
            Ok(c) => origin_ok(c),
            Err(e) => origin_err(e),
        },
    };
    serde_json::to_string(&dto).unwrap_or_else(|_| {
        r#"{"ok":false,"errorCode":"INVALID_URL","error":"Serialization error."}"#.to_string()
    })
}

pub(crate) fn validate_origin_string_impl(
    raw_origin: Option<&str>,
    allow_dev_localhost: bool,
) -> String {
    let dto = match raw_origin {
        None => origin_err(OriginValidationError {
            code: OriginErrorCode::EmptyOrOpaque,
            message: "Origin URL is missing.".to_string(),
        }),
        Some(s) => match OriginValidator::new(allow_dev_localhost).canonicalize_detailed(s) {
            Ok(c) => origin_ok(c),
            Err(e) => origin_err(e),
        },
    };
    serde_json::to_string(&dto).unwrap_or_else(|_| {
        r#"{"ok":false,"errorCode":"INVALID_URL","error":"Serialization error."}"#.to_string()
    })
}

pub(crate) fn validate_frame_origin_impl(
    frame_url_or_origin: Option<&str>,
    top_level_url_or_origin: Option<&str>,
    allow_dev_localhost: bool,
) -> String {
    let validator = OriginValidator::new(allow_dev_localhost);
    let dto = match top_level_url_or_origin {
        None => FrameOriginResultDto {
            ok: false,
            origin: None,
            top_level_origin: None,
            idn_warning: None,
            is_dev_localhost: None,
            error_code: Some(OriginErrorCode::EmptyOrOpaque),
            error: Some("Origin URL is missing.".to_string()),
        },
        Some(top) => match frame_url_or_origin {
            None => match validator.extract_from_url_detailed(top) {
                Ok(_) => FrameOriginResultDto {
                    ok: false,
                    origin: None,
                    top_level_origin: None,
                    idn_warning: None,
                    is_dev_localhost: None,
                    error_code: Some(OriginErrorCode::EmptyOrOpaque),
                    error: Some("Origin URL is missing.".to_string()),
                },
                Err(e) => FrameOriginResultDto {
                    ok: false,
                    origin: None,
                    top_level_origin: None,
                    idn_warning: None,
                    is_dev_localhost: None,
                    error_code: Some(e.code),
                    error: Some(e.message),
                },
            },
            Some(frame) => match validator.validate_frame_urls_detailed(frame, top) {
                Ok(c) => {
                    let is_dev = c.is_dev_localhost();
                    FrameOriginResultDto {
                        ok: true,
                        origin: Some(c.canonical.clone()),
                        top_level_origin: Some(c.canonical),
                        idn_warning: Some(c.idn_warning),
                        is_dev_localhost: Some(is_dev),
                        error_code: None,
                        error: None,
                    }
                }
                Err(e) => FrameOriginResultDto {
                    ok: false,
                    origin: None,
                    top_level_origin: None,
                    idn_warning: None,
                    is_dev_localhost: None,
                    error_code: Some(e.code),
                    error: Some(e.message),
                },
            },
        },
    };
    serde_json::to_string(&dto).unwrap_or_else(|_| {
        r#"{"ok":false,"errorCode":"INVALID_URL","error":"Serialization error."}"#.to_string()
    })
}

pub(crate) fn has_punycode_label_impl(ascii_host: &str) -> bool {
    has_punycode_label(ascii_host)
}

pub(crate) fn is_registrable_domain_impl(host: &str) -> bool {
    is_registrable_domain(host)
}

pub(crate) fn matches_entry_origin_impl(
    request_origin: &str,
    entry_origin: &str,
    allow_subdomains: bool,
    allow_dev_localhost: bool,
) -> bool {
    let validator = OriginValidator::new(allow_dev_localhost);
    let Ok(req) = validator.canonicalize_detailed(request_origin) else {
        return false;
    };
    validator
        .matches_entry(&req, entry_origin, allow_subdomains)
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn origin_extraction_and_frame_checks_work() {
        let ok = extract_canonical_origin_impl(
            Some("https://Example.COM:443/login?email=a@b#top"),
            false,
        );
        let parsed: serde_json::Value = serde_json::from_str(&ok).unwrap();
        assert_eq!(parsed["ok"], true);
        assert_eq!(parsed["origin"], "https://example.com");
        assert_eq!(parsed["port"], serde_json::Value::Null);

        let traversal = validate_origin_string_impl(Some("https://example.com/a/.."), false);
        let t_parsed: serde_json::Value = serde_json::from_str(&traversal).unwrap();
        assert_eq!(t_parsed["ok"], false);
        assert_eq!(t_parsed["errorCode"], "PATH_OR_QUERY_FORBIDDEN");

        let opaque_frame =
            validate_frame_origin_impl(Some("null"), Some("https://example.com/app"), false);
        let f_parsed: serde_json::Value = serde_json::from_str(&opaque_frame).unwrap();
        assert_eq!(f_parsed["ok"], false);
        assert_eq!(f_parsed["errorCode"], "ORIGIN_MISMATCH");
    }
}
