//! What the page may ask for. Same rules as `capi-core/tools/capi-routes-viewer.py`: this is not a
//! general proxy, only a fixed set of admin-API calls is forwarded.

use percent_encoding::percent_decode_str;
use regex::Regex;
use std::sync::LazyLock;
use url::Url;

pub const ALLOWED_PATHS: &[&str] = &[
    "/info/routes",
    "/info/invalid-services",
    "/info/truststore",
    "/info/capi",
    "/info/health",
    "/info/wsroutes",
    "/info/webdavroutes",
    // Read-only Prometheus text; the "Blocked paths" view keeps only capi_blocked_requests_total.
    "/info/metrics",
];
pub const TRUSTSTORE: &str = "/info/truststore";
/// Fetch an endpoint's certificate chain from a CAPI node, and add one certificate by fingerprint.
pub const TRUSTSTORE_FETCH: &str = "/info/truststore/fetch";
pub const MAX_FETCH_BODY: usize = 2 * 1024;
pub const MAX_PEM: usize = 16 * 1024;

/// Per-service detail: the cached service (meta) and the spec CAPI loaded for it.
static SERVICE_PATH: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^/info/(routes|openapi)/[A-Za-z0-9._~-]+:[A-Za-z0-9._~-]+$").unwrap()
});
/// One percent-encoded alias (encodeURIComponent output); checked again after decoding.
static TRUSTSTORE_ALIAS: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^/info/truststore/[A-Za-z0-9._~%!'()*-]+$").unwrap());

/// The only calls the page may forward. Returns why a call is refused, or None when it is allowed.
pub fn refused(method: &str, path: &str, body: Option<&str>) -> Option<String> {
    match method {
        "GET" => {
            if ALLOWED_PATHS.contains(&path) || SERVICE_PATH.is_match(path) {
                None
            } else {
                Some("Path not allowed".into())
            }
        }
        "PUT" => {
            if path != TRUSTSTORE {
                return Some("PUT is only allowed on /info/truststore".into());
            }
            match body {
                Some(b) if !b.is_empty() && b.len() <= MAX_PEM && b.matches("BEGIN CERTIFICATE").count() == 1 => None,
                _ => Some("PUT body must be exactly one PEM certificate".into()),
            }
        }
        "DELETE" => {
            if !TRUSTSTORE_ALIAS.is_match(path) {
                return Some("DELETE is only allowed on /info/truststore/<alias>".into());
            }
            let encoded = &path[TRUSTSTORE.len() + 1..];
            let alias = match percent_decode_str(encoded).decode_utf8() {
                Ok(a) => a,
                Err(_) => return Some("Invalid alias".into()),
            };
            let bad = alias == "."
                || alias == ".."
                || alias.contains('/')
                || alias.contains('\\')
                || alias.chars().any(|c| (c as u32) < 32 || c as u32 == 127);
            if bad { Some("Invalid alias".into()) } else { None }
        }
        "POST" => {
            if path != TRUSTSTORE_FETCH {
                return Some("POST is only allowed on /info/truststore/fetch".into());
            }
            if fetch_body_ok(body) { None } else {
                Some("POST body must be {\"url\": \"https://...\"} with an optional \"sha256\" fingerprint".into())
            }
        }
        _ => Some("Method not allowed".into()),
    }
}

/// `{"url": "https://..."}` plus an optional `"sha256"` of hex and colons; nothing else.
fn fetch_body_ok(body: Option<&str>) -> bool {
    let Some(b) = body else { return false };
    if b.len() > MAX_FETCH_BODY {
        return false;
    }
    let Ok(serde_json::Value::Object(map)) = serde_json::from_str::<serde_json::Value>(b) else { return false };
    if map.keys().any(|k| k != "url" && k != "sha256") {
        return false;
    }
    let url_ok = matches!(map.get("url"), Some(serde_json::Value::String(u)) if u.starts_with("https://") && u.len() <= 1024);
    let sha_ok = match map.get("sha256") {
        None => true,
        Some(serde_json::Value::String(s)) => {
            let hex: String = s.chars().filter(|c| *c != ':').collect();
            hex.len() == 64 && hex.chars().all(|c| c.is_ascii_hexdigit())
        }
        _ => false,
    };
    url_ok && sha_ok
}

/// `scheme://host[:port]` from a base URL the user typed, or None if it is anything more than that:
/// a path, a query, a fragment or credentials are refused rather than silently dropped.
pub fn base_url(raw: &str) -> Option<String> {
    let url = Url::parse(raw.trim().trim_end_matches('/')).ok()?;
    let ok = matches!(url.scheme(), "http" | "https")
        && url.host().is_some()
        && url.path() == "/"
        && url.query().is_none()
        && url.fragment().is_none()
        && url.username().is_empty()
        && url.password().is_none();
    ok.then(|| url.origin().ascii_serialization())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fetch_post_is_limited_to_url_and_fingerprint() {
        let sha = "AB:".repeat(31) + "AB";
        assert!(refused("POST", "/info/truststore/fetch", Some(r#"{"url":"https://backend.example:8443"}"#)).is_none());
        assert!(refused("POST", "/info/truststore/fetch", Some(&format!(r#"{{"url":"https://b.example","sha256":"{sha}"}}"#))).is_none());
        assert!(refused("POST", "/info/truststore", Some(r#"{"url":"https://b.example"}"#)).is_some());
        assert!(refused("POST", "/info/truststore/fetch", None).is_some());
        assert!(refused("POST", "/info/truststore/fetch", Some(r#"{"url":"http://b.example"}"#)).is_some());
        assert!(refused("POST", "/info/truststore/fetch", Some(r#"{"url":"https://b.example","extra":1}"#)).is_some());
        assert!(refused("POST", "/info/truststore/fetch", Some(r#"{"url":"https://b.example","sha256":"zz"}"#)).is_some());
        assert!(refused("POST", "/info/truststore/fetch", Some("not json")).is_some());
    }

    #[test]
    fn reads_are_limited_to_the_admin_paths() {
        assert!(refused("GET", "/info/routes", None).is_none());
        assert!(refused("GET", "/info/routes/orders:shop", None).is_none());
        assert!(refused("GET", "/info/openapi/orders:shop", None).is_none());
        assert!(refused("GET", "/info/metrics", None).is_none());
        assert!(refused("GET", "/info/metrics/history", None).is_some());
        assert!(refused("GET", "/info/mcp/sessions", None).is_some());
        assert!(refused("GET", "/info/routes/../capi", None).is_some());
        assert!(refused("GET", "/info/routes/orders", None).is_some());
        assert!(refused("POST", "/info/routes", None).is_some());
    }

    #[test]
    fn writes_are_limited_to_the_trust_store() {
        let pem = "-----BEGIN CERTIFICATE-----\nMII\n-----END CERTIFICATE-----\n";
        assert!(refused("PUT", "/info/truststore", Some(pem)).is_none());
        assert!(refused("PUT", "/info/truststore", Some(&pem.repeat(2))).is_some());
        assert!(refused("PUT", "/info/truststore", None).is_some());
        assert!(refused("PUT", "/info/routes", Some(pem)).is_some());
        assert!(refused("DELETE", "/info/truststore/my%20ca", None).is_none());
        assert!(refused("DELETE", "/info/truststore/..", None).is_some());
        assert!(refused("DELETE", "/info/truststore/a%2Fb", None).is_some());
        assert!(refused("DELETE", "/info/truststore/a%0Ab", None).is_some());
        assert!(refused("DELETE", "/info/truststore/a%FF", None).is_some());
    }

    #[test]
    fn base_urls_carry_nothing_but_scheme_host_and_port() {
        assert_eq!(base_url("http://10.0.0.5:8381").as_deref(), Some("http://10.0.0.5:8381"));
        assert_eq!(base_url("https://node-1:8381/").as_deref(), Some("https://node-1:8381"));
        assert_eq!(base_url("https://[::1]:8381").as_deref(), Some("https://[::1]:8381"));
        assert!(base_url("http://node:8381/info").is_none());
        assert!(base_url("http://node:8381?x=1").is_none());
        assert!(base_url("http://user:pw@node:8381").is_none());
        assert!(base_url("file:///etc/passwd").is_none());
        assert!(base_url("node:8381").is_none());
    }
}
