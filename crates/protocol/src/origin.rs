use std::net::IpAddr;
use url::Url;

use crate::error::ProtocolError;

/// Canonicalized and policy-checked origin.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CanonicalOrigin {
    pub canonical: String,
    pub scheme: String,
    pub ascii_host: String,
    pub port: Option<u16>,
    pub idn_warning: bool,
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

    /// Canonicalizes an origin string and enforces the scheme policy.
    pub fn canonicalize(&self, raw: &str) -> Result<CanonicalOrigin, ProtocolError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(ProtocolError::InvalidOrigin("empty origin".to_string()));
        }

        let url = Url::parse(trimmed).map_err(|e| {
            ProtocolError::InvalidOrigin(format!("parse error for '{trimmed}': {e}"))
        })?;

        if url.cannot_be_a_base() {
            return Err(ProtocolError::InvalidOrigin(format!(
                "opaque origin not allowed: {trimmed}"
            )));
        }

        if !url.username().is_empty() || url.password().is_some() {
            return Err(ProtocolError::InvalidOrigin(
                "userinfo is forbidden in origin".to_string(),
            ));
        }

        // Also reject empty `@host` userinfo marker such as `https://@example.com`.
        if let Some((_, after_scheme)) = trimmed.split_once("://") {
            let authority = after_scheme.split('/').next().unwrap_or(after_scheme);
            if authority.contains('@') {
                return Err(ProtocolError::InvalidOrigin(
                    "userinfo marker '@' is forbidden in origin".to_string(),
                ));
            }
        }

        if url.path() != "/" || url.query().is_some() || url.fragment().is_some() {
            return Err(ProtocolError::InvalidOrigin(format!(
                "origin must not contain path, query, or fragment: {trimmed}"
            )));
        }

        let scheme = url.scheme().to_ascii_lowercase();
        let ascii_host = url
            .host_str()
            .ok_or_else(|| ProtocolError::InvalidOrigin("origin missing host".to_string()))?
            .to_ascii_lowercase();

        if ascii_host.is_empty() || ascii_host.ends_with('.') {
            return Err(ProtocolError::InvalidOrigin(format!(
                "invalid host in origin: {trimmed}"
            )));
        }

        match scheme.as_str() {
            "https" => {}
            "http" => {
                let is_allowed_dev_host = self.allow_dev_localhost
                    && (ascii_host == "localhost" || ascii_host == "127.0.0.1");
                if !is_allowed_dev_host {
                    return Err(ProtocolError::InvalidOrigin(format!(
                        "insecure http origin rejected: {trimmed}"
                    )));
                }
            }
            other => {
                return Err(ProtocolError::InvalidOrigin(format!(
                    "unsupported scheme '{other}' in origin: {trimmed}"
                )));
            }
        }

        let port = url.port();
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

    /// Validates both `origin` and `top_level_origin`, rejecting cross-origin iframes.
    pub fn validate_frame_origins(
        &self,
        origin: &str,
        top_level_origin: &str,
    ) -> Result<CanonicalOrigin, ProtocolError> {
        let target = self.canonicalize(origin)?;
        let top = self.canonicalize(top_level_origin)?;
        if target.canonical != top.canonical {
            return Err(ProtocolError::CrossOriginIframe {
                origin: target.canonical,
                top_level_origin: top.canonical,
            });
        }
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
        if !is_registrable_domain(&entry.ascii_host) {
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
    let trimmed = host.trim_matches(|c| c == '[' || c == ']');
    if trimmed.parse::<IpAddr>().is_ok() {
        return false;
    }
    let lower = host.to_ascii_lowercase();
    if lower == "localhost" || lower.ends_with(".localhost") || lower.ends_with(".local") {
        return false;
    }
    let labels: Vec<&str> = lower.split('.').collect();
    if labels.len() < 2 || labels.iter().any(|l| l.is_empty()) {
        return false;
    }
    if KNOWN_MULTI_LABEL_PUBLIC_SUFFIXES.contains(&lower.as_str()) {
        return false;
    }
    // Reject generic 2-label ccTLD public suffixes such as `co.uk`, `com.au`, `or.jp`, `co.kr`, etc.
    if labels.len() == 2 && labels[1].len() == 2 && CC_SLD_CATEGORIES.contains(&labels[0]) {
        return false;
    }
    // Reject 3-label public suffixes under known multi-label platforms like `s3.amazonaws.com`
    // already covered in KNOWN_MULTI_LABEL_PUBLIC_SUFFIXES.
    true
}

const CC_SLD_CATEGORIES: &[&str] = &[
    "ac", "co", "com", "ed", "edu", "go", "gov", "gr", "lg", "mil", "ne", "net", "or", "org",
];

const KNOWN_MULTI_LABEL_PUBLIC_SUFFIXES: &[&str] = &[
    "co.uk",
    "org.uk",
    "ac.uk",
    "gov.uk",
    "ltd.uk",
    "plc.uk",
    "me.uk",
    "com.au",
    "net.au",
    "org.au",
    "edu.au",
    "gov.au",
    "co.jp",
    "ne.jp",
    "or.jp",
    "ac.jp",
    "go.jp",
    "ed.jp",
    "gr.jp",
    "lg.jp",
    "co.kr",
    "ne.kr",
    "or.kr",
    "re.kr",
    "pe.kr",
    "go.kr",
    "com.cn",
    "net.cn",
    "org.cn",
    "gov.cn",
    "edu.cn",
    "com.tw",
    "org.tw",
    "net.tw",
    "com.hk",
    "org.hk",
    "com.sg",
    "com.br",
    "org.br",
    "net.br",
    "co.in",
    "net.in",
    "org.in",
    "co.nz",
    "org.nz",
    "co.za",
    "co.il",
    "org.il",
    "com.mx",
    "com.tr",
    "com.ar",
    "com.pl",
    "github.io",
    "gitlab.io",
    "pages.dev",
    "workers.dev",
    "herokuapp.com",
    "appspot.com",
    "cloudfront.net",
    "s3.amazonaws.com",
    "azurewebsites.net",
    "netlify.app",
    "vercel.app",
    "fly.dev",
    "firebaseapp.com",
    "web.app",
    "blogspot.com",
    "wordpress.com",
    "eu.org",
];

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
    fn rejects_userinfo_paths_queries_fragments_and_insecure_http() {
        let strict = OriginValidator::new(false);
        assert!(strict
            .canonicalize("https://user:pass@example.com")
            .is_err());
        assert!(strict.canonicalize("https://@example.com").is_err());
        assert!(strict.canonicalize("https://example.com/login").is_err());
        assert!(strict.canonicalize("https://example.com/?x=1").is_err());
        assert!(strict.canonicalize("https://example.com/#top").is_err());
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
        assert!(dev.canonicalize("http://0.0.0.0:3000").is_err());
        assert!(dev.canonicalize("http://192.168.1.50:3000").is_err());
        assert!(dev.canonicalize("http://example.com").is_err());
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
}
