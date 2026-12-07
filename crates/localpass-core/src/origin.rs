use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::LazyLock;
use url::{Host, Url};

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

        let port = url.port();
        if port == Some(0) {
            return Err(ProtocolError::InvalidOrigin(format!(
                "port 0 is forbidden in origin: {trimmed}"
            )));
        }

        let scheme = url.scheme().to_ascii_lowercase();
        let ascii_host = match url.host() {
            Some(Host::Domain(dom)) => dom.to_ascii_lowercase(),
            Some(Host::Ipv4(v4)) => v4.to_string(),
            Some(Host::Ipv6(v6)) => format!("[{v6}]"),
            None => {
                return Err(ProtocolError::InvalidOrigin(
                    "origin missing host".to_string(),
                ));
            }
        };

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
}
