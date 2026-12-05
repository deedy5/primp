//! Client configuration shared by the sync and async `Client` types.

use std::borrow::Cow;
use std::sync::{Arc, RwLock};

use foldhash::fast::RandomState;
use indexmap::IndexMap;
use primp::{
    Client as PrimpClient, ClientBuilder, Proxy, Url,
    dns::Resolve,
    header::{HeaderMap, HeaderValue},
    redirect::Policy,
};
use pyo3::prelude::*;
use pyo3::types::PyList;

use crate::error::{PrimpErrorEnum, PrimpResult};
use crate::impersonate::{parse_impersonate, parse_impersonate_os};
use crate::traits::{HeadersTraits, insert_single_header};
use crate::utils::load_ca_certs;

/// Type alias for IndexMap with String keys and values.
pub type IndexMapSSR = IndexMap<String, String, RandomState>;

/// Map core builder error, keeping `source()` chain.
pub(crate) fn builder_error_with_source(e: impl std::error::Error) -> PrimpErrorEnum {
    let mut msg = e.to_string();
    let mut src = e.source();
    // Capped at 64 like `format_with_source`.
    for _ in 0..64 {
        let Some(s) = src else { break };
        msg.push_str(": ");
        msg.push_str(&s.to_string());
        src = s.source();
    }
    PrimpErrorEnum::Builder(msg)
}

fn dns_builder_error(msg: impl Into<String>) -> PrimpErrorEnum {
    PrimpErrorEnum::Builder(format!("dns_resolver: {}", msg.into()))
}

fn normalize_dns_hostname(host: &str) -> PrimpResult<Cow<'_, str>> {
    if host.is_empty() {
        return Err(dns_builder_error("missing host"));
    }
    if host
        .chars()
        .any(|c| c.is_whitespace() || matches!(c, '/' | '\\' | '?' | '#' | '@' | '[' | ']'))
    {
        return Err(dns_builder_error("invalid host"));
    }
    let host = if host.is_ascii() {
        Cow::Borrowed(host)
    } else {
        Cow::Owned(idna::domain_to_ascii(host).map_err(|_| dns_builder_error("invalid host"))?)
    };
    let name = host.strip_suffix('.').unwrap_or(&host);
    if name.is_empty() || name.len() > 253 {
        return Err(dns_builder_error("invalid host"));
    }
    for label in name.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(dns_builder_error("invalid host"));
        }
    }
    Ok(host)
}

fn split_dns_host_port(input: &str) -> PrimpResult<(Cow<'_, str>, Option<u16>)> {
    let (host, port) = if let Some(input) = input.strip_prefix('[') {
        let (host, suffix) = input
            .split_once(']')
            .ok_or_else(|| dns_builder_error("invalid IPv6 host"))?;
        host.parse::<std::net::Ipv6Addr>()
            .map_err(|_| dns_builder_error("invalid IPv6 host"))?;
        let port = if suffix.is_empty() {
            None
        } else {
            Some(
                suffix
                    .strip_prefix(':')
                    .ok_or_else(|| dns_builder_error("invalid IPv6 host"))?,
            )
        };
        (Cow::Borrowed(host), port)
    } else if input.parse::<std::net::Ipv6Addr>().is_ok() {
        return Ok((Cow::Borrowed(input), None));
    } else {
        let (host, port) = input
            .split_once(':')
            .map_or((input, None), |(host, port)| (host, Some(port)));
        (normalize_dns_hostname(host)?, port)
    };
    let port = port
        .map(|port| {
            port.parse::<std::num::NonZeroU16>()
                .ok()
                .filter(|_| port.bytes().all(|b| b.is_ascii_digit()))
                .map(std::num::NonZeroU16::get)
                .ok_or_else(|| dns_builder_error("port must be in 1..=65535"))
        })
        .transpose()?;
    Ok((host, port))
}

/// Parse a resolver string into an `Arc<dyn Resolve>`.
///
/// `doh://host/path` → DoH, `dot://host` → DoT, `dns://host` or bare host
/// → plain DNS on port 53, `system` → system resolver.
fn parse_single_resolver(s: &str) -> PrimpResult<Arc<dyn Resolve>> {
    let (scheme, host) = s.split_once("://").unwrap_or(("dns", s));
    match scheme.to_ascii_lowercase().as_str() {
        "doh" => {
            let authority = host.split(['/', '?', '#']).next().unwrap_or_default();
            if authority.is_empty()
                || authority.ends_with(':')
                || authority.contains(['@', '\\'])
                || authority.chars().any(char::is_whitespace)
            {
                return Err(dns_builder_error("invalid DoH authority"));
            }
            let resolver = primp::dns::doh::DohResolver::new(&format!("https://{host}"))
                .map_err(|_| dns_builder_error("invalid DoH URL"))?;
            Ok(Arc::new(resolver))
        }
        "dot" => {
            let (host, port) = split_dns_host_port(host)?;
            Ok(Arc::new(primp::dns::dot::DotResolver::new_with_port(
                &host,
                port.unwrap_or(853),
            )))
        }
        "dns" if host.eq_ignore_ascii_case("system") => {
            Ok(Arc::new(primp::dns::gai::GaiResolver::new()))
        }
        "dns" => {
            let (host, port) = split_dns_host_port(host)?;
            Ok(Arc::new(
                primp::dns::plain::PlainDnsResolver::new_with_port(&host, port.unwrap_or(53)),
            ))
        }
        _ => Err(dns_builder_error(
            "unsupported scheme (expected dns, dot, or doh)",
        )),
    }
}

/// Parse `dns_resolver` item.
fn parse_resolver_seq<'a>(
    iter: impl Iterator<Item = Bound<'a, pyo3::types::PyAny>>,
    kind: &str,
) -> PrimpResult<Vec<Arc<dyn Resolve>>> {
    let mut resolvers = Vec::new();
    for item in iter {
        let s = item.cast::<pyo3::types::PyString>().map_err(|_| {
            PrimpErrorEnum::Builder(format!("each item in dns_resolver {kind} must be a string"))
        })?;
        resolvers.push(parse_single_resolver(
            &s.to_cow()
                .map_err(|e| PrimpErrorEnum::Builder(e.to_string()))?,
        )?);
    }
    Ok(resolvers)
}
/// Parse `dns_resolver`.
pub fn parse_dns_resolver(
    obj: Option<pyo3::Bound<'_, pyo3::types::PyAny>>,
) -> PrimpResult<Vec<Arc<dyn Resolve>>> {
    let Some(obj) = obj else {
        return Ok(Vec::new());
    };
    if let Ok(s) = obj.cast::<pyo3::types::PyString>() {
        return Ok(vec![parse_single_resolver(
            &s.to_cow()
                .map_err(|e| PrimpErrorEnum::Builder(e.to_string()))?,
        )?]);
    }
    if let Ok(list) = obj.cast::<PyList>() {
        return parse_resolver_seq(list.iter(), "list");
    }
    if let Ok(tuple) = obj.cast::<pyo3::types::PyTuple>() {
        return parse_resolver_seq(tuple.iter(), "tuple");
    }
    Err(PrimpErrorEnum::Builder(
        "dns_resolver must be a string, list of strings, tuple of strings, or None".into(),
    ))
}

/// Apply the shared client configuration: impersonation, default headers,
/// cookie store, referer, proxy (env `PRIMP_PROXY` fallback), timeouts,
/// redirects (default limit 20), TLS verification/`ca_cert_file`, `https_only`,
/// `http2_only`, and the DNS resolver chain. Returns the configured builder and
/// the resolved proxy URL.
pub fn configure_client_builder(
    mut builder: ClientBuilder,
    headers: Option<IndexMapSSR>,
    cookie_store: Option<bool>,
    referer: Option<bool>,
    proxy: Option<String>,
    timeout: Option<f64>,
    connect_timeout: Option<f64>,
    read_timeout: Option<f64>,
    dns_timeout: Option<f64>,
    impersonate: Option<&str>,
    impersonate_os: Option<&str>,
    follow_redirects: Option<bool>,
    max_redirects: Option<usize>,
    verify: Option<bool>,
    ca_cert_file: Option<String>,
    https_only: Option<bool>,
    http2_only: Option<bool>,
    dns_resolvers: Vec<Arc<dyn Resolve>>,
    client_cookies: Option<&IndexMapSSR>,
) -> PrimpResult<(ClientBuilder, Option<String>)> {
    if let Some(cookies) = client_cookies {
        for (k, v) in cookies {
            validate_cookie_pair(k, v)?;
        }
    }
    if let Some(imp) = impersonate {
        builder = builder.impersonate(
            parse_impersonate(imp).map_err(|e| PrimpErrorEnum::Builder(e.to_string()))?,
        );
    }
    if let Some(os) = impersonate_os {
        builder = builder.impersonate_os(
            parse_impersonate_os(os).map_err(|e| PrimpErrorEnum::Builder(e.to_string()))?,
        );
    }

    // Headers
    if let Some(headers) = headers {
        builder = builder.default_headers(headers.to_headermap()?);
    }

    // Cookie store
    if cookie_store.unwrap_or(true) {
        builder = builder.cookie_store(true);
    }

    // Referer
    builder = builder.referer(referer.unwrap_or(true));

    // Proxy - check environment variable as fallback; empty/whitespace env is unset
    let proxy = proxy.or_else(|| {
        std::env::var("PRIMP_PROXY")
            .ok()
            .filter(|v| !v.trim().is_empty())
    });
    if let Some(proxy_url) = proxy.as_deref() {
        builder = builder.proxy(Proxy::all(proxy_url.trim())?);
    }

    // Timeout
    if let Some(seconds) = timeout {
        builder = builder.timeout(crate::utils::timeout_duration(seconds)?);
    }

    // Connect timeout
    if let Some(seconds) = connect_timeout {
        builder = builder.connect_timeout(crate::utils::timeout_duration(seconds)?);
    }

    // Read timeout
    if let Some(seconds) = read_timeout {
        builder = builder
            .try_read_timeout(crate::utils::timeout_duration(seconds)?)
            .map_err(builder_error_with_source)?;
    }

    // DNS resolution timeout
    if let Some(seconds) = dns_timeout {
        builder = builder.dns_timeout(crate::utils::timeout_duration(seconds)?);
    }

    // Redirects
    if follow_redirects.unwrap_or(true) {
        builder = builder.redirect(Policy::limited(max_redirects.unwrap_or(20)));
    } else {
        builder = builder.redirect(Policy::none());
    }

    // Verify and ca_cert_file (fail loud on a bad path when verify=True;
    // a CA supplied with verify=False is rejected rather than ignored)
    if verify.unwrap_or(true) {
        if let Some(ca_certs) = load_ca_certs(&ca_cert_file)? {
            for cert in ca_certs {
                builder = builder.add_root_certificate(cert);
            }
        }
    } else {
        if ca_cert_file.is_some() {
            return Err(PrimpErrorEnum::Builder(
                "ca_cert_file cannot be used with verify=False".to_string(),
            ));
        }
        builder = builder.danger_accept_invalid_certs(true);
    }

    // HTTPS only
    if https_only == Some(true) {
        builder = builder.https_only(true);
    }

    // HTTP2 only
    if http2_only == Some(true) {
        builder = builder.http2_prior_knowledge();
    }

    // DNS resolver (fallback chain)
    if !dns_resolvers.is_empty() {
        builder = builder.dns_resolver(dns_resolvers);
    }

    Ok((builder, proxy))
}

/// Extracts cookies from a cookie header string into an IndexMap.
pub fn parse_cookies_from_header(cookie_str: &str) -> IndexMapSSR {
    // Estimate capacity by counting semicolons (usually n cookies = n-1 semicolons)
    // This avoids reallocations during cookie parsing
    let estimated_count = cookie_str.bytes().filter(|&b| b == b';').count() + 1;
    let mut cookie_map =
        IndexMap::with_capacity_and_hasher(estimated_count.max(2), RandomState::default());

    for cookie in cookie_str.split(';') {
        let mut parts = cookie.splitn(2, '=');
        if let (Some(key), Some(value)) = (parts.next(), parts.next()) {
            let key = key.trim();
            let value = value.trim();
            cookie_map.insert(key.to_string(), value.to_string());
        }
    }
    cookie_map
}

pub fn validate_cookie_pair(key: &str, value: &str) -> PrimpResult<()> {
    let invalid_name = key.is_empty()
        || !key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b));
    if invalid_name {
        return Err(PrimpErrorEnum::Builder(format!(
            "invalid cookie name: {:?}",
            key
        )));
    }
    let invalid_value = value != value.trim()
        || value
            .chars()
            .any(|c| (c as u32) < 0x20 || c as u32 == 0x7F || c == ';');
    if invalid_value {
        return Err(PrimpErrorEnum::Builder(format!(
            "invalid cookie value for {key:?}"
        )));
    }
    Ok(())
}

/// Converts an IndexMap of cookies to HeaderValue for setting cookies.
pub fn cookies_to_header_values(cookies: &IndexMapSSR) -> Vec<HeaderValue> {
    let mut result = Vec::with_capacity(cookies.len());
    for (key, value) in cookies {
        let mut s = String::with_capacity(key.len() + 1 + value.len());
        s.push_str(key);
        s.push('=');
        s.push_str(value);
        if let Ok(header) = HeaderValue::from_str(&s) {
            result.push(header);
        }
    }
    result
}

/// Build the one-shot `Cookie` header for a request (Python `cookies=`
/// semantics: `client < request`, one-shot, never stored).
///
/// Client-level cookies are first persisted to the store so they last across
/// requests; the JAR itself is merged by the core cookie service on every
/// request hop (fresh per redirect), with these one-shots taking precedence
/// over same-named jar cookies. An invalid `k=v` pair is skipped rather than
/// dropping the whole header.
pub fn build_request_cookie_header(
    client: &PrimpClient,
    url: &Url,
    client_cookies: Option<&IndexMapSSR>,
    request_cookies: Option<&IndexMapSSR>,
) -> PrimpResult<Option<String>> {
    if let Some(cookies) = request_cookies {
        for (key, value) in cookies {
            validate_cookie_pair(key, value)?;
        }
    }
    // 1. Push client-level cookies to the persistent store so they persist
    //    across requests (matching old behavior and `requests`/`httpx`).
    if let Some(cookies) = client_cookies {
        if !cookies.is_empty() {
            let header_values = cookies_to_header_values(cookies);
            client.set_cookies(url, header_values);
        }
    }

    // 2. Merge: client cookies are the base, request cookies override them
    //    (both one-shot — never stored into the jar).
    let mut merged = IndexMapSSR::default();
    if let Some(cookies) = client_cookies {
        for (k, v) in cookies {
            merged.insert(k.clone(), v.clone());
        }
    }
    if let Some(cookies) = request_cookies {
        for (k, v) in cookies {
            merged.insert(k.clone(), v.clone());
        }
    }

    if merged.is_empty() {
        return Ok(None);
    }

    let mut header = String::new();
    for (k, v) in &merged {
        let mut pair = String::with_capacity(k.len() + 1 + v.len());
        pair.push_str(k);
        pair.push('=');
        pair.push_str(v);
        // Skip only the invalid pair instead of dropping the whole header
        // (a control character in one cookie value must not kill the rest).
        if HeaderValue::from_str(&pair).is_err() {
            continue;
        }
        if !header.is_empty() {
            header.push_str("; ");
        }
        header.push_str(&pair);
    }

    Ok((!header.is_empty()).then_some(header))
}

/// Parse a string as a URL, or treat a bare domain as `https://{domain}/`.
pub fn parse_url_or_domain(input: &str) -> Result<Url, UrlOrDomainError> {
    let input = input.trim_matches(|c| c <= ' ');
    let (prefix, suffix) = input.split_once(':').unwrap_or(("", ""));
    let explicit_http = prefix.eq_ignore_ascii_case("http") || prefix.eq_ignore_ascii_case("https");
    let authority = input.split(['/', '\\', '?', '#']).next().unwrap_or(input);
    if authority.trim().is_empty() {
        return Err(UrlOrDomainError::Parse(url::ParseError::EmptyHost));
    }
    let bare_port = authority.rsplit_once(':').is_some_and(|(host, port)| {
        !host.is_empty() && !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit())
    });
    if bare_port && !explicit_http {
        return Url::parse(&format!("https://{input}")).map_err(UrlOrDomainError::Parse);
    }
    let url = match Url::parse(input) {
        Err(url::ParseError::RelativeUrlWithoutBase) if !explicit_http => {
            return Url::parse(&format!("https://{input}")).map_err(UrlOrDomainError::Parse);
        }
        result => result.map_err(UrlOrDomainError::Parse)?,
    };
    match url.scheme() {
        "http" | "https" => {
            // The URL parser repairs missing slashes or skips extra ones for HTTP(S).
            let authority = suffix
                .strip_prefix("//")
                .and_then(|rest| rest.split(['/', '\\', '?', '#']).next());
            if !explicit_http || authority.is_none_or(|host| host.trim().is_empty()) {
                return Err(UrlOrDomainError::Parse(url::ParseError::EmptyHost));
            }
            Ok(url)
        }
        scheme => Err(UrlOrDomainError::UnsupportedScheme(scheme.to_owned())),
    }
}

pub enum UrlOrDomainError {
    Parse(url::ParseError),
    UnsupportedScheme(String),
}

impl std::fmt::Display for UrlOrDomainError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Parse(e) => write!(f, "{e}"),
            Self::UnsupportedScheme(s) => {
                write!(f, "unsupported URL scheme: {s} (expected http or https)")
            }
        }
    }
}

/// Removes the COOKIE header from a HeaderMap and returns the remaining headers as IndexMap.
pub fn headers_without_cookie(headers: &HeaderMap) -> IndexMapSSR {
    let mut headers_map = crate::traits::request_headers_to_indexmap(headers);
    headers_map.shift_remove("cookie");
    headers_map
}

pub fn client_headers(client: &Arc<RwLock<PrimpClient>>) -> PrimpResult<IndexMapSSR> {
    let c = client.read().unwrap_or_else(|e| e.into_inner());
    Ok(headers_without_cookie(c.headers()))
}

pub fn client_set_headers(
    client: &Arc<RwLock<PrimpClient>>,
    new_headers: Option<IndexMapSSR>,
) -> PrimpResult<()> {
    let new_map = new_headers
        .map(|headers| headers.to_headermap())
        .transpose()?;
    let mut c = client.write().unwrap_or_else(|e| e.into_inner());
    *c.headers_mut() = new_map.unwrap_or_default();
    Ok(())
}

pub fn client_headers_update(
    client: &Arc<RwLock<PrimpClient>>,
    new_headers: Option<IndexMapSSR>,
) -> PrimpResult<()> {
    let Some(new_headers) = new_headers else {
        return Ok(());
    };
    let new_map = new_headers.to_headermap()?;
    if new_map.is_empty() {
        return Ok(());
    }
    let mut c = client.write().unwrap_or_else(|e| e.into_inner());
    let mut merged = c.headers().clone();
    for (name, value) in &new_map {
        insert_single_header(&mut merged, name.clone(), value.clone())?;
    }
    *c.headers_mut() = merged;
    Ok(())
}

pub fn client_set_proxy(
    client: &Arc<RwLock<PrimpClient>>,
    proxy: Option<String>,
) -> PrimpResult<Option<String>> {
    let mut c = client.write().unwrap_or_else(|e| e.into_inner());
    match proxy {
        Some(url) => {
            let rproxy = Proxy::all(url.trim())?;
            c.set_proxies(vec![rproxy]);
            Ok(Some(url))
        }
        None => {
            c.set_proxies(vec![]);
            Ok(None)
        }
    }
}

pub fn client_get_cookies(
    client: &Arc<RwLock<PrimpClient>>,
    url: &str,
) -> PrimpResult<IndexMapSSR> {
    let parsed = parse_url_or_domain(url).map_err(|e| PrimpErrorEnum::InvalidURL(e.to_string()))?;
    let c = client.read().unwrap_or_else(|e| e.into_inner());
    // An empty jar for the URL returns `None` from the core; surface an
    // empty dict (like `Response.cookies` and requests/httpx) rather than
    // raising.
    let Some(cookie) = c.get_cookies(&parsed) else {
        return Ok(IndexMapSSR::default());
    };
    let cookie_str = cookie.to_str()?;
    Ok(parse_cookies_from_header(cookie_str))
}

pub fn client_set_cookies(
    client: &Arc<RwLock<PrimpClient>>,
    url: &str,
    cookies: Option<IndexMapSSR>,
) -> PrimpResult<()> {
    let Some(cookies) = cookies else {
        return Ok(());
    };
    let parsed = parse_url_or_domain(url).map_err(|e| PrimpErrorEnum::InvalidURL(e.to_string()))?;
    for (key, value) in &cookies {
        validate_cookie_pair(key, value)?;
    }
    let header_values = cookies_to_header_values(&cookies);
    let c = client.read().unwrap_or_else(|e| e.into_inner());
    c.set_cookies(&parsed, header_values);
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::borrow::Cow;

    use super::{
        parse_impersonate, parse_impersonate_os, parse_single_resolver, split_dns_host_port,
    };
    use primp::imp::{Impersonate, ImpersonateOS};

    #[test]
    fn ipv6_dns_resolver_host_is_normalized() {
        assert_eq!(
            split_dns_host_port("[::1]").unwrap(),
            (Cow::Borrowed("::1"), None)
        );
        assert_eq!(
            split_dns_host_port("[::1]:5353").unwrap(),
            (Cow::Borrowed("::1"), Some(5353))
        );
        for input in ["::1", "dns://::1", "dot://::1"] {
            assert!(parse_single_resolver(input).is_ok(), "{input}");
        }
    }

    #[test]
    fn internationalized_dns_resolver_hosts_are_normalized() {
        let (host, port) = split_dns_host_port("例え.テスト.:5353").unwrap();
        assert_eq!(host, "xn--r8jz45g.xn--zckzah.");
        assert_eq!(port, Some(5353));
        for input in [
            "例え.テスト",
            "dns://例え.テスト:5353",
            "dot://例え.テスト:853",
        ] {
            assert!(parse_single_resolver(input).is_ok(), "{input}");
        }
        for input in ["例え..テスト", "例え／テスト", "例え.テスト:0"] {
            assert!(split_dns_host_port(input).is_err(), "{input}");
        }
        assert!(split_dns_host_port(&"é".repeat(57)).is_ok());
        assert!(split_dns_host_port(&"é".repeat(58)).is_err());
    }

    #[test]
    fn doh_accepts_urls_in_query_values() {
        assert!(
            parse_single_resolver("doh://dns.example/dns-query?source=https://example.test")
                .is_ok()
        );
    }

    #[test]
    fn doh_rejects_malformed_authorities_without_echoing_input() {
        for input in [
            "doh:///dns.example/query",
            "doh://dns.example:/query",
            "doh://@dns.example/query",
            "doh://user:private-value@dns.example/query",
            "doh://dns.example:/query?token=private-value",
            "doh://dns.\texample/query?token=private-value",
        ] {
            let Err(err) = parse_single_resolver(input) else {
                panic!("accepted malformed DoH endpoint");
            };
            assert!(!err.to_string().contains("private-value"));
        }
    }

    #[test]
    fn random_passes_through_to_core() {
        assert_eq!(parse_impersonate("random").unwrap(), Impersonate::Random);
        assert_eq!(
            parse_impersonate_os("random").unwrap(),
            ImpersonateOS::Random
        );
        assert_eq!(
            parse_impersonate_os(" RANDOM ").unwrap(),
            ImpersonateOS::Random
        );
    }

    #[test]
    fn empty_dot_host_is_rejected_like_dns() {
        // Empty host is a builder error.
        assert!(parse_single_resolver("dot://").is_err());
        assert!(parse_single_resolver("dns://").is_err());
    }

    #[test]
    fn valid_dot_host_ok() {
        assert!(parse_single_resolver("dot://1.1.1.1").is_ok());
    }
}
