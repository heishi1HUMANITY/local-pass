use serde::Serialize;
use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::LazyLock;
use url::{Host, Url};

use crate::error::ProtocolError;

/// Structured origin validation error codes shared with WASM / Browser Extension callers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum OriginErrorCode {
    EmptyOrOpaque,
    InvalidUrl,
    UserinfoForbidden,
    PathOrQueryForbidden,
    InsecureScheme,
    UnsupportedScheme,
    OriginMismatch,
}

/// Detailed origin validation error with both machine-readable code and message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OriginValidationError {
    pub code: OriginErrorCode,
    pub message: String,
}

impl From<OriginValidationError> for ProtocolError {
    fn from(err: OriginValidationError) -> Self {
        match err.code {
            OriginErrorCode::OriginMismatch => ProtocolError::CrossOriginIframe {
                origin: String::new(),
                top_level_origin: String::new(),
            },
            _ => ProtocolError::InvalidOrigin(err.message),
        }
    }
}

/// Canonicalized and policy-checked origin.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanonicalOrigin {
    pub canonical: String,
    pub scheme: String,
    pub ascii_host: String,
    pub port: Option<u16>,
    pub idn_warning: bool,
}

impl CanonicalOrigin {
    /// Returns `true` when this origin is an allowed `http://localhost` or `http://127.0.0.1` dev origin.
    pub fn is_dev_localhost(&self) -> bool {
        self.scheme == "http" && (self.ascii_host == "localhost" || self.ascii_host == "127.0.0.1")
    }
}

fn has_authority_userinfo(raw_input: &str) -> bool {
    if let Some((_, after_scheme)) = raw_input.split_once("://") {
        let authority = after_scheme
            .split(['/', '\\', '?', '#'])
            .next()
            .unwrap_or(after_scheme);
        return authority.contains('@');
    }
    false
}

fn has_origin_extra_components(raw_input: &str) -> bool {
    let Some((_, after_scheme)) = raw_input.split_once("://") else {
        return true;
    };
    if after_scheme.contains('?') || after_scheme.contains('#') {
        return true;
    }
    match after_scheme.find(['/', '\\']) {
        None => false,
        Some(idx) => &after_scheme[idx..] != "/",
    }
}

/// Policy-enforcing origin validator and domain matcher (`spec/protocol.md` §5).
#[derive(Debug, Clone, Copy, Default)]
pub struct OriginValidator {
    pub allow_dev_localhost: bool,
}

impl OriginValidator {
    /// Creates an `OriginValidator` with configurable `allow_dev_localhost`.
    pub fn new(allow_dev_localhost: bool) -> Self {
        Self {
            allow_dev_localhost,
        }
    }

    /// Canonicalizes an origin-only string and returns structured error codes.
    pub fn canonicalize_detailed(
        &self,
        raw: &str,
    ) -> Result<CanonicalOrigin, OriginValidationError> {
        self.parse_detailed(raw, true)
    }

    /// Extracts a canonical origin from a full tab or frame URL (allowing and stripping path/query/fragment).
    pub fn extract_from_url_detailed(
        &self,
        raw_url: &str,
    ) -> Result<CanonicalOrigin, OriginValidationError> {
        self.parse_detailed(raw_url, false)
    }

    /// Validates both frame and top-level URLs/origins, returning structured error codes.
    pub fn validate_frame_urls_detailed(
        &self,
        frame_url_or_origin: &str,
        top_level_url_or_origin: &str,
    ) -> Result<CanonicalOrigin, OriginValidationError> {
        let top = self.extract_from_url_detailed(top_level_url_or_origin)?;
        let frame_trimmed = frame_url_or_origin.trim();
        if frame_trimmed.eq_ignore_ascii_case("null") {
            return Err(OriginValidationError {
                code: OriginErrorCode::OriginMismatch,
                message: "Blocked opaque/sandboxed cross-origin iframe.".to_string(),
            });
        }
        let frame = self.extract_from_url_detailed(frame_url_or_origin)?;
        if frame.canonical != top.canonical {
            return Err(OriginValidationError {
                code: OriginErrorCode::OriginMismatch,
                message: format!(
                    "Cross-origin iframe rejected ({} !== {}).",
                    frame.canonical, top.canonical
                ),
            });
        }
        Ok(frame)
    }

    fn parse_detailed(
        &self,
        raw: &str,
        require_origin_only: bool,
    ) -> Result<CanonicalOrigin, OriginValidationError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("null") {
            return Err(OriginValidationError {
                code: OriginErrorCode::EmptyOrOpaque,
                message: "Opaque or empty origin is not allowed.".to_string(),
            });
        }

        if has_authority_userinfo(trimmed) {
            return Err(OriginValidationError {
                code: OriginErrorCode::UserinfoForbidden,
                message: "URL userinfo (user:pass@) is forbidden.".to_string(),
            });
        }

        if require_origin_only && trimmed.contains("://") && has_origin_extra_components(trimmed) {
            return Err(OriginValidationError {
                code: OriginErrorCode::PathOrQueryForbidden,
                message: "Origin string must not include a path, query, or fragment.".to_string(),
            });
        }

        let url = Url::parse(trimmed).map_err(|e| OriginValidationError {
            code: OriginErrorCode::InvalidUrl,
            message: format!("parse error for '{trimmed}': {e}"),
        })?;

        let scheme = url.scheme().to_ascii_lowercase();
        if scheme != "https" && scheme != "http" {
            return Err(OriginValidationError {
                code: OriginErrorCode::UnsupportedScheme,
                message: format!("Unsupported scheme '{scheme}:'; only HTTPS is allowed."),
            });
        }

        if url.cannot_be_a_base() {
            return Err(OriginValidationError {
                code: OriginErrorCode::EmptyOrOpaque,
                message: format!("opaque origin not allowed: {trimmed}"),
            });
        }

        if !url.username().is_empty() || url.password().is_some() {
            return Err(OriginValidationError {
                code: OriginErrorCode::UserinfoForbidden,
                message: "URL userinfo (user:pass@) is forbidden.".to_string(),
            });
        }

        if require_origin_only
            && (url.path() != "/" || url.query().is_some() || url.fragment().is_some())
        {
            return Err(OriginValidationError {
                code: OriginErrorCode::PathOrQueryForbidden,
                message: format!("origin must not contain path, query, or fragment: {trimmed}"),
            });
        }

        let port = url.port();
        if port == Some(0) {
            return Err(OriginValidationError {
                code: OriginErrorCode::InvalidUrl,
                message: format!("port 0 is forbidden in origin: {trimmed}"),
            });
        }

        let ascii_host = match url.host() {
            Some(Host::Domain(dom)) => dom.to_ascii_lowercase(),
            Some(Host::Ipv4(v4)) => v4.to_string(),
            Some(Host::Ipv6(v6)) => format!("[{v6}]"),
            None => {
                return Err(OriginValidationError {
                    code: OriginErrorCode::InvalidUrl,
                    message: "origin missing host".to_string(),
                });
            }
        };

        if ascii_host.is_empty() || ascii_host.ends_with('.') {
            return Err(OriginValidationError {
                code: OriginErrorCode::InvalidUrl,
                message: format!("invalid host in origin: {trimmed}"),
            });
        }

        if scheme == "http" {
            let is_allowed_dev_host = self.allow_dev_localhost
                && (ascii_host == "localhost" || ascii_host == "127.0.0.1");
            if !is_allowed_dev_host {
                return Err(OriginValidationError {
                    code: OriginErrorCode::InsecureScheme,
                    message: if self.allow_dev_localhost {
                        "HTTP is only allowed for localhost or 127.0.0.1 in Dev Localhost mode."
                            .to_string()
                    } else {
                        "HTTPS is required (enable Dev Localhost mode only for localhost/127.0.0.1)."
                            .to_string()
                    },
                });
            }
        }

        let canonical = match port {
            Some(p) => format!("{scheme}://{ascii_host}:{p}"),
            None => format!("{scheme}://{ascii_host}"),
        };

        let idn_warning = has_punycode_label(&ascii_host);

        Ok(CanonicalOrigin {
            canonical,
            scheme,
            ascii_host,
            port,
            idn_warning,
        })
    }

    /// Canonicalizes an origin string and enforces the scheme policy.
    pub fn canonicalize(&self, raw: &str) -> Result<CanonicalOrigin, ProtocolError> {
        self.canonicalize_detailed(raw).map_err(ProtocolError::from)
    }

    /// Validates both `origin` and `top_level_origin`, rejecting cross-origin iframes.
    pub fn validate_frame_origins(
        &self,
        origin: &str,
        top_level_origin: &str,
    ) -> Result<CanonicalOrigin, ProtocolError> {
        let target = match self.canonicalize(origin) {
            Ok(target) => target,
            Err(err) => {
                #[cfg(feature = "conformance-trace")]
                crate::conformance_trace::emit(
                    crate::conformance_trace::RuntimeTransition::OriginValidated {
                        allowed: false,
                        cross_origin: false,
                        idn_warning: false,
                        origin_tag: crate::conformance_trace::sanitize_origin_tag(origin),
                        top_origin_tag: crate::conformance_trace::sanitize_origin_tag(
                            top_level_origin,
                        ),
                    },
                );
                return Err(err);
            }
        };
        let top = match self.canonicalize(top_level_origin) {
            Ok(top) => top,
            Err(err) => {
                #[cfg(feature = "conformance-trace")]
                crate::conformance_trace::emit(
                    crate::conformance_trace::RuntimeTransition::OriginValidated {
                        allowed: false,
                        cross_origin: false,
                        idn_warning: target.idn_warning,
                        origin_tag: crate::conformance_trace::sanitize_origin_tag(
                            &target.canonical,
                        ),
                        top_origin_tag: crate::conformance_trace::sanitize_origin_tag(
                            top_level_origin,
                        ),
                    },
                );
                return Err(err);
            }
        };
        if target.canonical != top.canonical {
            #[cfg(feature = "conformance-trace")]
            crate::conformance_trace::emit(
                crate::conformance_trace::RuntimeTransition::OriginValidated {
                    allowed: false,
                    cross_origin: true,
                    idn_warning: target.idn_warning,
                    origin_tag: crate::conformance_trace::sanitize_origin_tag(&target.canonical),
                    top_origin_tag: crate::conformance_trace::sanitize_origin_tag(&top.canonical),
                },
            );
            return Err(ProtocolError::CrossOriginIframe {
                origin: target.canonical,
                top_level_origin: top.canonical,
            });
        }
        #[cfg(feature = "conformance-trace")]
        crate::conformance_trace::emit(
            crate::conformance_trace::RuntimeTransition::OriginValidated {
                allowed: true,
                cross_origin: false,
                idn_warning: target.idn_warning,
                origin_tag: crate::conformance_trace::sanitize_origin_tag(&target.canonical),
                top_origin_tag: crate::conformance_trace::sanitize_origin_tag(&top.canonical),
            },
        );
        Ok(target)
    }

    /// Checks whether a validated request origin matches a vault entry's `entry_origin`
    /// under exact matching or eTLD+1-safe `allow_subdomains`.
    pub fn matches_entry(
        &self,
        request_origin: &CanonicalOrigin,
        entry_origin: &str,
        allow_subdomains: bool,
    ) -> Result<bool, ProtocolError> {
        let entry = self.canonicalize(entry_origin)?;
        if request_origin.canonical == entry.canonical {
            return Ok(true);
        }
        if !allow_subdomains {
            return Ok(false);
        }
        if request_origin.scheme != entry.scheme || request_origin.port != entry.port {
            return Ok(false);
        }
        let Some(entry_domain) = registrable_domain(&entry.ascii_host) else {
            return Ok(false);
        };
        if registrable_domain(&request_origin.ascii_host) != Some(entry_domain) {
            return Ok(false);
        }
        let suffix = format!(".{}", entry.ascii_host);
        Ok(request_origin.ascii_host.ends_with(&suffix))
    }
}

/// Returns `true` if any DNS label starts with `xn--` (case-insensitive).
pub fn has_punycode_label(ascii_host: &str) -> bool {
    ascii_host
        .split('.')
        .any(|label| label.to_ascii_lowercase().starts_with("xn--"))
}

/// Checks that `host` is at least an eTLD+1 registrable domain (not an IP, `localhost`, or bare public suffix).
pub fn is_registrable_domain(host: &str) -> bool {
    registrable_domain(&host.to_ascii_lowercase()).is_some()
}

#[derive(Default)]
struct PublicSuffixRules {
    exact: HashSet<String>,
    wildcard: HashSet<String>,
    exception: HashSet<String>,
}

static PUBLIC_SUFFIX_RULES: LazyLock<PublicSuffixRules> = LazyLock::new(|| {
    let mut rules = PublicSuffixRules::default();
    for rule in include_str!("../../../spec/public_suffix_list.dat")
        .lines()
        .map(str::trim)
    {
        if rule.is_empty() || rule.starts_with("//") {
            continue;
        }
        let (target, name) =
            if let Some(name) = rule.strip_prefix("!.").or_else(|| rule.strip_prefix('!')) {
                (&mut rules.exception, name)
            } else if let Some(name) = rule.strip_prefix("*.") {
                (&mut rules.wildcard, name)
            } else {
                (&mut rules.exact, rule)
            };
        let url::Host::Domain(ascii) = url::Host::parse(name).expect("valid PSL rule") else {
            panic!("expected a PSL domain");
        };
        target.insert(ascii);
    }
    rules
});

fn registrable_domain(host: &str) -> Option<&str> {
    if host.trim_matches(['[', ']']).parse::<IpAddr>().is_ok()
        || host.ends_with(".localhost")
        || host.ends_with(".local")
        || host.split('.').any(str::is_empty)
    {
        return None;
    }
    let rules = &*PUBLIC_SUFFIX_RULES;
    let mut previous = None;
    let mut suffix = host;
    let mut best = None;
    loop {
        let next = suffix.split_once('.').map(|(_, rest)| rest);
        if rules.exception.contains(suffix) {
            return Some(suffix);
        }
        if best.is_none()
            && (rules.exact.contains(suffix)
                || next.is_some_and(|next| rules.wildcard.contains(next))
                || next.is_none())
        {
            best = Some(previous);
        }
        let Some(next) = next else { break };
        previous = Some(suffix);
        suffix = next;
    }
    best.flatten()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonicalizes_https_default_port_trailing_slash_and_idn() {
        let v = OriginValidator::new(false);

        let c1 = v.canonicalize("HTTPS://Example.COM:443/").unwrap();
        assert_eq!(c1.canonical, "https://example.com");
        assert!(!c1.idn_warning);

        let c2 = v.canonicalize("https://example.com:8443").unwrap();
        assert_eq!(c2.canonical, "https://example.com:8443");

        let idn = v.canonicalize("https://bücher.example").unwrap();
        assert_eq!(idn.canonical, "https://xn--bcher-kva.example");
        assert!(idn.idn_warning);

        let puny = v.canonicalize("https://XN--PPLE-43D.com").unwrap();
        assert_eq!(puny.canonical, "https://xn--pple-43d.com");
        assert!(puny.idn_warning);
    }

    #[test]
    fn rejects_userinfo_paths_queries_fragments_port_zero_and_insecure_http() {
        let strict = OriginValidator::new(false);
        assert!(strict
            .canonicalize("https://user:pass@example.com")
            .is_err());
        assert!(strict.canonicalize("https://@example.com").is_err());
        assert!(strict.canonicalize("https://example.com/login").is_err());
        assert!(strict.canonicalize("https://example.com/?x=1").is_err());
        assert!(strict.canonicalize("https://example.com/#top").is_err());
        assert!(strict.canonicalize("https://example.com:0").is_err());
        assert!(strict.canonicalize("http://localhost:3000").is_err());
        assert!(strict.canonicalize("http://example.com").is_err());

        let dev = OriginValidator::new(true);
        assert_eq!(
            dev.canonicalize("http://localhost:80/").unwrap().canonical,
            "http://localhost"
        );
        assert_eq!(
            dev.canonicalize("http://127.0.0.1:3000").unwrap().canonical,
            "http://127.0.0.1:3000"
        );
        assert!(dev.canonicalize("http://[::1]:3000").is_err());
        assert!(dev.canonicalize("http://0.0.0.0:3000").is_err());
        assert!(dev.canonicalize("http://192.168.1.50:3000").is_err());
        assert!(dev.canonicalize("http://example.com").is_err());
    }

    #[test]
    fn normalizes_ipv6_per_rfc5952() {
        let v = OriginValidator::new(false);
        assert_eq!(
            v.canonicalize("https://[2001:0DB8:0000:0000::1]:443")
                .unwrap()
                .canonical,
            "https://[2001:db8::1]"
        );
        assert_eq!(
            v.canonicalize("https://[0:0:0:0:0:0:0:1]")
                .unwrap()
                .canonical,
            "https://[::1]"
        );
        assert_eq!(
            v.canonicalize("https://[2001:db8:0:1:1:1:1:1]")
                .unwrap()
                .canonical,
            "https://[2001:db8:0:1:1:1:1:1]"
        );
        assert_eq!(
            v.canonicalize("https://[::ffff:192.0.2.1]")
                .unwrap()
                .canonical,
            "https://[::ffff:192.0.2.1]"
        );
    }

    #[test]
    fn rejects_cross_origin_iframe_and_checks_subdomains_safely() {
        let v = OriginValidator::new(false);
        assert!(matches!(
            v.validate_frame_origins("https://accounts.example.com", "https://evil.com"),
            Err(ProtocolError::CrossOriginIframe { .. })
        ));

        let req = v
            .validate_frame_origins("https://app.example.com", "https://app.example.com")
            .unwrap();
        assert!(!v.matches_entry(&req, "https://example.com", false).unwrap());
        assert!(v.matches_entry(&req, "https://example.com", true).unwrap());
        assert!(!v
            .matches_entry(&req, "https://example.com:8443", true)
            .unwrap());

        let lookalike = v.canonicalize("https://notexample.com").unwrap();
        assert!(!v
            .matches_entry(&lookalike, "https://example.com", true)
            .unwrap());

        let under_suffix = v.canonicalize("https://evil.co.uk").unwrap();
        assert!(!v
            .matches_entry(&under_suffix, "https://co.uk", true)
            .unwrap());

        let under_github = v.canonicalize("https://evil.github.io").unwrap();
        assert!(!v
            .matches_entry(&under_github, "https://github.io", true)
            .unwrap());
    }

    #[test]
    fn mutation_regression_origin_validation_and_psl_boundaries() {
        let strict = OriginValidator::new(false);
        let dev = OriginValidator::new(true);

        // CanonicalOrigin::is_dev_localhost covers scheme and both allowed dev hosts
        assert!(dev
            .canonicalize("http://localhost:3000")
            .unwrap()
            .is_dev_localhost());
        assert!(dev
            .canonicalize("http://127.0.0.1:8080")
            .unwrap()
            .is_dev_localhost());
        assert!(!dev
            .canonicalize("https://localhost:3000")
            .unwrap()
            .is_dev_localhost());
        assert!(!dev
            .canonicalize("https://127.0.0.1:8080")
            .unwrap()
            .is_dev_localhost());
        assert!(!strict
            .canonicalize("https://example.com")
            .unwrap()
            .is_dev_localhost());

        // OriginValidationError -> ProtocolError mapping for OriginMismatch vs other codes
        let mismatch_err = strict
            .validate_frame_urls_detailed(
                "https://sub.example.com/frame",
                "https://example.com/top",
            )
            .unwrap_err();
        assert_eq!(mismatch_err.code, OriginErrorCode::OriginMismatch);
        assert!(matches!(
            ProtocolError::from(mismatch_err),
            ProtocolError::CrossOriginIframe { .. }
        ));
        let same_frame = strict
            .validate_frame_urls_detailed(
                "https://example.com/frame?a=1",
                "https://example.com/top#frag",
            )
            .unwrap();
        assert_eq!(same_frame.canonical, "https://example.com");
        assert_eq!(
            strict
                .validate_frame_urls_detailed("null", "https://example.com")
                .unwrap_err()
                .code,
            OriginErrorCode::OriginMismatch
        );

        // Empty and opaque "null" inputs rejected independently
        assert_eq!(
            strict.canonicalize_detailed("").unwrap_err().code,
            OriginErrorCode::EmptyOrOpaque
        );
        assert_eq!(
            strict.canonicalize_detailed("  NULL  ").unwrap_err().code,
            OriginErrorCode::EmptyOrOpaque
        );

        // Backslash-only extra component caught by has_origin_extra_components before Url::parse normalizes it
        assert_eq!(
            strict
                .canonicalize_detailed("https://example.com\\")
                .unwrap_err()
                .code,
            OriginErrorCode::PathOrQueryForbidden
        );
        assert_eq!(
            strict
                .canonicalize_detailed("https://example.com?a=1")
                .unwrap_err()
                .code,
            OriginErrorCode::PathOrQueryForbidden
        );
        assert_eq!(
            strict
                .canonicalize_detailed("https://example.com#frag")
                .unwrap_err()
                .code,
            OriginErrorCode::PathOrQueryForbidden
        );
        assert_eq!(
            strict
                .canonicalize_detailed("https://example.com:bad?a=1")
                .unwrap_err()
                .code,
            OriginErrorCode::PathOrQueryForbidden
        );
        assert_eq!(
            strict
                .canonicalize_detailed("https://example.com:bad#frag")
                .unwrap_err()
                .code,
            OriginErrorCode::PathOrQueryForbidden
        );

        // Scheme without "://" exercises post-parse userinfo and extra-component defense-in-depth
        assert_eq!(
            strict
                .canonicalize_detailed("https:user@example.com")
                .unwrap_err()
                .code,
            OriginErrorCode::UserinfoForbidden
        );
        assert_eq!(
            strict
                .canonicalize_detailed("https::pass@example.com")
                .unwrap_err()
                .code,
            OriginErrorCode::UserinfoForbidden
        );
        assert_eq!(
            strict
                .canonicalize_detailed("https:example.com/login")
                .unwrap_err()
                .code,
            OriginErrorCode::PathOrQueryForbidden
        );
        assert_eq!(
            strict
                .canonicalize_detailed("https:example.com?q=1")
                .unwrap_err()
                .code,
            OriginErrorCode::PathOrQueryForbidden
        );
        assert_eq!(
            strict
                .canonicalize_detailed("https:example.com#sec")
                .unwrap_err()
                .code,
            OriginErrorCode::PathOrQueryForbidden
        );

        // Trailing dot host rejected
        assert_eq!(
            strict
                .canonicalize_detailed("https://example.com.")
                .unwrap_err()
                .code,
            OriginErrorCode::InvalidUrl
        );

        // Public registrable-domain helper & special non-registrable suffixes
        assert!(is_registrable_domain("example.com"));
        assert!(is_registrable_domain("APP.EXAMPLE.CO.UK"));
        assert!(!is_registrable_domain("co.uk"));
        assert!(!is_registrable_domain("127.0.0.1"));
        assert!(!is_registrable_domain("[::1]"));
        assert!(!is_registrable_domain("app.localhost"));
        assert!(!is_registrable_domain("printer.local"));
        assert!(!is_registrable_domain("a..example.com"));
        assert!(!is_registrable_domain("singlelabel"));
        // Unlisted single-label private/custom TLD still requires eTLD+1
        assert_eq!(
            registrable_domain("app.service.customtld"),
            Some("service.customtld")
        );
        assert_eq!(registrable_domain("customtld"), None);
    }
}
