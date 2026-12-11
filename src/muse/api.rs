// Ported from Meta's Muse Gadget SDK (facebookincubator/muse-gadget-sdk,
// commit 32258a9ad96e25523be1d6b36817df13ce5606a6): linux/src/musegadget/muse_api.py.
// Copyright (c) Meta Platforms, Inc. and affiliates.
// Licensed under the Apache License, Version 2.0. See NOTICE.

//! Client for the Muse account API: the leased-VM lookup and device-token
//! rotation, plus the rules that decide which servers may receive credentials.
//!
//! Ports `muse_api.py`, `server_hosts.py` and `service.select_vm`. `tls.py` is
//! not ported: it only builds a Python TLS context, and here rustls with the
//! built-in Mozilla roots does that job.
//!
//! # Security rules carried over from the SDK
//!
//! * Every request that carries a token follows a redirect only within its
//!   origin (same scheme, host and port), never from https to http, at most
//!   [`MAX_REDIRECTS`] times. See [`same_origin`] and [`ApiClient`].
//! * Token refresh presents only the refresh token, never the access token.
//! * Pairing may name only the servers in [`server_hosts`].
//! * No token appears in a log line, an error or a `Debug` print.
//!
//! # Proxies
//!
//! The shared client keeps reqwest's defaults: it honours `HTTPS_PROXY`,
//! `ALL_PROXY` and `NO_PROXY` (and lowercase variants) from the process
//! environment, as the SDK's `urllib` opener does. HTTPS goes through a
//! `CONNECT` tunnel, so a proxy never sees a bearer token. The Dot normally
//! has no proxy variables set.

use std::fmt;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use reqwest::header::{AUTHORIZATION, CONTENT_TYPE, HeaderMap, HeaderName, HeaderValue, LOCATION};
use reqwest::{Method, StatusCode};
use serde_json::Value;
use url::Url;

/// The default API root (also the SDK's `API_BASE`).
pub const API_BASE: &str = "https://api.muse.ai";
/// `GET` path for the VM lookup.
pub const FETCH_PATH: &str = "/fetch_vms";
/// `POST` path for device-token rotation.
pub const REFRESH_PATH: &str = "/device_token/refresh";
/// Socket/total timeout for each API request.
pub const FETCH_TIMEOUT: Duration = Duration::from_secs(15);
/// Redirects followed within an origin, as on the ESP32.
pub const MAX_REDIRECTS: usize = 5;
/// Value of the `X-API-Version` header on the VM lookup.
pub const API_VERSION: &str = "1.0.0";
/// Device access tokens live about 4 hours; rotate at 3 (`TOKEN_REFRESH_AGE_S`).
pub const TOKEN_REFRESH_AGE: Duration = Duration::from_secs(3 * 3600);
/// Minimum spacing of refresh attempts (`TOKEN_RETRY_S`).
pub const TOKEN_RETRY: Duration = Duration::from_secs(300);

/// Unix time of 2026-01-01T00:00:00Z: a clock before it has not been set.
const CLOCK_SANE_AFTER_UNIX_SECS: u64 = 1_767_225_600;

/// Whether the system clock looks set (the year is 2026 or later).
///
/// Nura resets the clock to 2010-01-01 after power loss and keeps it there
/// until chrony syncs; TLS certificate validity checks fail until then, which
/// shows up as confusing handshake errors. The connect loop waits on this
/// instead (museplan.md, the clock gate). A time before the Unix epoch is not
/// sane either.
pub fn clock_is_sane(now: SystemTime) -> bool {
    now.duration_since(UNIX_EPOCH)
        .is_ok_and(|d| d.as_secs() >= CLOCK_SANE_AFTER_UNIX_SECS)
}

/// [`clock_is_sane`] for the current system time.
pub fn clock_is_sane_now() -> bool {
    clock_is_sane(SystemTime::now())
}

/// The `User-Agent` the client sends: `dotdot/<version>`.
pub fn user_agent() -> String {
    format!("dotdot/{}", env!("CARGO_PKG_VERSION"))
}

// ---------------------------------------------------------------------------
// server_hosts.py
// ---------------------------------------------------------------------------

/// The servers the device sends its account and VM credentials to.
///
/// Pairing names them (`provision_v2`'s `api_url`, `api_url_v2` and
/// `noise_host`), so the client takes only the ones the Muse app sends,
/// exactly as it sends them: other names under the same domains aren't
/// Muse's API or its Noise ingress. A missing or empty value means the default
/// and always passes.
///
/// `custom` lifts the allowlist for development ([`custom_server_hosts`]);
/// it never lifts the https requirement of [`api_root`].
pub mod server_hosts {
    /// An API base: the origin alone, since API paths are appended to it.
    pub const API_URLS: [&str; 2] = [
        "https://api.muse.ai",       // api_url_v2, and the default
        "https://hatch-api.meta.ai", // api_url, which only older firmware reads
    ];
    /// The Noise host: a bare hostname, dialled on port 443.
    pub const NOISE_HOST: &str = "hatch.metaaivm.com";
    /// Hosts the Noise link may be dialled on.
    pub const NOISE_HOSTS: [&str; 1] = [NOISE_HOST];
    /// Environment variable that lifts the allowlist when set to `1`.
    pub const CUSTOM_SERVER_HOSTS_ENV: &str = "DOTDOT_MUSE_CUSTOM_SERVER_HOSTS";

    /// Whether any server host is accepted, for development only. Only the
    /// exact value `1` opts in.
    pub fn custom_server_hosts() -> bool {
        std::env::var(CUSTOM_SERVER_HOSTS_ENV).is_ok_and(|v| v == "1")
    }

    fn listed(value: &str, allowed: &[&str], custom: bool) -> bool {
        value.is_empty() || custom || allowed.contains(&value)
    }

    /// Whether `url` (empty: the default) may be used as an API base.
    pub fn api_allowed(url: &str, custom: bool) -> bool {
        listed(url, &API_URLS, custom)
    }

    /// Whether `host` (empty: the default) may be dialled as the Noise host.
    pub fn noise_allowed(host: &str, custom: bool) -> bool {
        listed(host, &NOISE_HOSTS, custom)
    }

    /// Whether setup may name these three servers. One that isn't allowed
    /// refuses the whole command before any of it is applied (the SDK answers
    /// `error_invalid_host`). Absent or non-text values are passed as `""`.
    pub fn provision_hosts_allowed(
        api_url: &str,
        api_url_v2: &str,
        noise_host: &str,
        custom: bool,
    ) -> bool {
        api_allowed(api_url, custom)
            && api_allowed(api_url_v2, custom)
            && noise_allowed(noise_host, custom)
    }

    /// The Noise host to dial: `saved`, or the default for none or one not
    /// allowed. The refused value is never logged.
    pub fn noise_host(saved: &str, custom: bool) -> String {
        if !noise_allowed(saved, custom) {
            tracing::warn!("saved Noise host not allowed; using the default");
            return NOISE_HOST.to_string();
        }
        if saved.is_empty() {
            NOISE_HOST.to_string()
        } else {
            saved.to_string()
        }
    }
}

/// The URL that API paths are appended to: `api_url_v2`, or the Muse API.
///
/// `api_url` is ignored (only older firmware reads it, adding `/hatch`). A base
/// the allowlist refuses gives the Muse API. Stricter than the SDK: a base that
/// isn't `https://` gives the default even when `custom` lifts the allowlist
/// (the SDK's own pairing already drops any non-https URL).
pub fn api_root(api_url_v2: &str, custom: bool) -> String {
    let mut chosen = api_url_v2;
    if !server_hosts::api_allowed(chosen, custom) {
        tracing::warn!("saved Muse API server not allowed; using the default");
        chosen = "";
    } else if !chosen.is_empty() && !chosen.starts_with("https://") {
        tracing::warn!("saved Muse API server is not https; using the default");
        chosen = "";
    }
    if chosen.is_empty() {
        chosen = API_BASE;
    }
    chosen.trim_end_matches('/').to_string()
}

// ---------------------------------------------------------------------------
// The origin rule
// ---------------------------------------------------------------------------

fn default_port(scheme: &str) -> Option<u16> {
    match scheme {
        "http" | "ws" => Some(80),
        "https" | "wss" => Some(443),
        _ => None,
    }
}

/// `url`'s scheme, host and port, normalized, or `None` if it has no origin.
///
/// Mirrors the SDK's `_origin`, which reads the host from the URL text itself
/// rather than from a URL parser: Pythons before the bracketed-host check took
/// `api.muse.ai` as the host of `https://[api.muse.ai].evil.example`, and a
/// backslash is not a delimiter (`https://evil\@api.muse.ai` has a user name,
/// so no origin). Brackets hold only an IPv6 address. A URL with a user name,
/// without a host, or with a port above 65535 has no origin.
///
/// Differences from Python, all in the stricter direction: an IPv6 literal with
/// a zone id (`%eth0`) has no origin, and a non-ASCII host is compared as
/// written (lowercased) rather than NFKC-checked.
pub fn origin(url: &str) -> Option<(String, String, u16)> {
    // urlsplit strips leading C0 control characters and spaces, and removes
    // tab, CR and LF anywhere.
    let cleaned: String = url
        .trim_start_matches(|c: char| c <= ' ')
        .chars()
        .filter(|c| !matches!(c, '\t' | '\r' | '\n'))
        .collect();
    let colon = cleaned.find(':')?;
    let scheme = cleaned[..colon].to_lowercase();
    let default = default_port(&scheme)?;
    let rest = cleaned[colon + 1..].strip_prefix("//")?;
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let netloc = &rest[..end];

    // _NETLOC = (?:\[([^\[\]@]*)\]|([^\[\]:@]+))(?::[0-9]*)?  (fullmatch)
    let (host_part, bracketed, tail) = if let Some(inner) = netloc.strip_prefix('[') {
        let close = inner.find(']')?;
        let host = &inner[..close];
        if host.contains(['[', '@']) {
            return None;
        }
        (host, true, &inner[close + 1..])
    } else {
        let stop = netloc.find([':', '[', ']', '@']).unwrap_or(netloc.len());
        if stop == 0 {
            return None;
        }
        (&netloc[..stop], false, &netloc[stop..])
    };
    let port = match tail.strip_prefix(':') {
        None if tail.is_empty() => default,
        None => return None,
        Some(digits) => {
            if !digits.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            if digits.is_empty() {
                default
            } else {
                // Longer than any port: out of range, as Python's int check.
                let value: u32 = digits.parse().ok()?;
                u16::try_from(value).ok()?
            }
        }
    };
    let host = if bracketed {
        host_part.parse::<std::net::Ipv6Addr>().ok()?.to_string()
    } else {
        host_part.to_lowercase()
    };
    Some((scheme, host, port))
}

/// True when `target` has `url`'s scheme, host and port.
///
/// Every request that carries a token follows a redirect only this far, as the
/// ESP32 does (`vm_api.c`): never to another host or port, nor from https to
/// http. Both URLs must have an origin; two URLs without one are not the same.
pub fn same_origin(url: &str, target: &str) -> bool {
    match origin(url) {
        Some(here) => Some(here) == origin(target),
        None => false,
    }
}

// ---------------------------------------------------------------------------
// Data types
// ---------------------------------------------------------------------------

/// A leased VM as `fetch_vms` lists it.
#[derive(Clone, PartialEq, Eq)]
pub struct Vm {
    /// WebSocket base of the VM (`vm_ws_url`, else `vm_url`).
    pub vm_url: String,
    /// Bearer for the Noise upgrade. Never logged.
    pub vm_auth_token: String,
    pub vm_name: String,
    pub vm_id: String,
    pub is_default: bool,
}

impl Vm {
    /// The id a session connects with: `vm_id`, else `vm_name`.
    pub fn connect_id(&self) -> &str {
        if self.vm_id.is_empty() {
            &self.vm_name
        } else {
            &self.vm_id
        }
    }
}

impl fmt::Debug for Vm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Vm")
            .field("vm_url", &self.vm_url)
            .field("vm_auth_token", &"<redacted>")
            .field("vm_name", &self.vm_name)
            .field("vm_id", &self.vm_id)
            .field("is_default", &self.is_default)
            .finish()
    }
}

/// A rotated device token pair.
#[derive(Clone, PartialEq, Eq)]
pub struct DeviceTokens {
    pub access_token: String,
    pub refresh_token: String,
}

impl fmt::Debug for DeviceTokens {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeviceTokens")
            .field("access_token", &"<redacted>")
            .field("refresh_token", &"<redacted>")
            .finish()
    }
}

/// The VM to connect to: the one setup named, else the default, else the first.
///
/// `preferred_vm_id` is the VM the Muse app was connected to during setup
/// (`pairing.json`), matched against the id a session would connect with
/// (`vm_id`, else `vm_name`). One that `fetch_vms` no longer lists (a reset
/// replaced it, say) is passed over for the account's default, as on the ESP32.
pub fn select_vm<'a>(vms: &'a [Vm], preferred_vm_id: Option<&str>) -> Option<&'a Vm> {
    if let Some(wanted) = preferred_vm_id.filter(|p| !p.is_empty())
        && let Some(vm) = vms.iter().find(|vm| vm.connect_id() == wanted)
    {
        return Some(vm);
    }
    vms.iter().find(|vm| vm.is_default).or_else(|| vms.first())
}

/// Failure to build the HTTP client.
#[derive(Debug, thiserror::Error)]
pub enum ApiError {
    #[error("could not build the HTTP client: {0}")]
    Client(String),
}

// ---------------------------------------------------------------------------
// The client
// ---------------------------------------------------------------------------

/// HTTP client for the account API. Cheap to clone.
///
/// Built on rustls with the Mozilla roots, a 15 s timeout, and reqwest's own
/// redirect handling switched off: [`same_origin`] and the SDK's method rules
/// are applied here instead, because a reqwest redirect policy can't see the
/// request method (a `POST` follows only a 307 or 308).
///
/// Production clients refuse any root that isn't `https://`.
#[derive(Clone)]
pub struct ApiClient {
    http: reqwest::Client,
    allow_insecure_http: bool,
}

impl fmt::Debug for ApiClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ApiClient")
            .field("allow_insecure_http", &self.allow_insecure_http)
            .finish_non_exhaustive()
    }
}

fn build_http(https_only: bool) -> Result<reqwest::Client, ApiError> {
    reqwest::Client::builder()
        .use_rustls_tls()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(FETCH_TIMEOUT)
        .user_agent(user_agent())
        .https_only(https_only)
        .build()
        .map_err(|e| ApiError::Client(e.without_url().to_string()))
}

impl ApiClient {
    /// The production client: `https://` roots only.
    pub fn new() -> Result<Self, ApiError> {
        Ok(Self {
            http: build_http(true)?,
            allow_insecure_http: false,
        })
    }

    /// A client that also accepts `http://` roots. For tests against local mock
    /// servers only; nothing in the daemon calls it.
    pub fn insecure_http_for_tests() -> Result<Self, ApiError> {
        Ok(Self {
            http: build_http(false)?,
            allow_insecure_http: true,
        })
    }

    /// Leased VMs for the device token, plus the HTTP status if one arrived.
    ///
    /// Returns `(vms, status)`; `status` is `None` when no usable HTTP
    /// response was obtained (transport failure, timeout, undecodable body).
    /// A 401 means the device token was rejected, which a retry won't fix; a
    /// `None` status is a failure worth retrying.
    pub async fn fetch_vms(&self, access_token: &str, root: &str) -> (Vec<Vm>, Option<u16>) {
        let mut headers = HeaderMap::new();
        if !set_bearer(&mut headers, access_token) {
            return (Vec::new(), None);
        }
        headers.insert(
            HeaderName::from_static("x-api-version"),
            HeaderValue::from_static(API_VERSION),
        );
        let Some((status, body)) = self
            .exchange(Method::GET, root, FETCH_PATH, headers, None)
            .await
        else {
            return (Vec::new(), None);
        };
        if !status.is_success() {
            tracing::error!(status = status.as_u16(), "VM fetch failed");
            return (Vec::new(), Some(status.as_u16()));
        }
        let code = Some(status.as_u16());
        let Ok(data) = serde_json::from_slice::<Value>(&body) else {
            tracing::error!("VM fetch failed: undecodable response");
            return (Vec::new(), None);
        };
        (parse_vm_list(&data), code)
    }

    /// Rotate the device token pair with the refresh token.
    ///
    /// Returns `(tokens, status)`: `tokens` is `None` on failure, and `status`
    /// is the HTTP status that ended the attempt, or `None` for a transport
    /// failure. A 401 means the pairing is gone and the device must be paired
    /// again.
    ///
    /// The access token is never presented, as on the ESP32: the server can
    /// accept it and answer 200 with replacement tokens that every endpoint
    /// then rejects, which would overwrite working credentials.
    ///
    /// `refresh_token` may already carry the `hatch_refresh:` prefix (apps now
    /// hand it over that way); everything up to the last colon is stripped so
    /// the prefix is never doubled. `sdk_token` is sent in the body when
    /// present and non-empty.
    pub async fn refresh_device_token(
        &self,
        refresh_token: &str,
        device_id: &str,
        root: &str,
        sdk_token: Option<&str>,
    ) -> (Option<DeviceTokens>, Option<u16>) {
        let raw_refresh = refresh_token.rsplit(':').next().unwrap_or("");
        let mut headers = HeaderMap::new();
        if !set_authorization(&mut headers, &format!("Bearer hatch_refresh:{raw_refresh}")) {
            return (None, None);
        }
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        let mut body = serde_json::Map::new();
        body.insert("device_id".into(), Value::String(device_id.to_string()));
        if let Some(token) = sdk_token.filter(|t| !t.is_empty()) {
            body.insert("sdk_token".into(), Value::String(token.to_string()));
        }
        let body = serde_json::to_vec(&Value::Object(body)).unwrap_or_default();
        let Some((status, bytes)) = self
            .exchange(Method::POST, root, REFRESH_PATH, headers, Some(body))
            .await
        else {
            return (None, None);
        };
        if !status.is_success() {
            if status == StatusCode::UNAUTHORIZED {
                tracing::warn!("token refresh rejected: device must be paired again");
            } else {
                tracing::warn!(status = status.as_u16(), "token refresh failed");
            }
            return (None, Some(status.as_u16()));
        }
        let Ok(mut data) = serde_json::from_slice::<Value>(&bytes) else {
            tracing::warn!("token refresh failed: undecodable response");
            return (None, None);
        };
        if let Some(payload) = data.get("payload").filter(|p| p.is_object()) {
            data = payload.clone();
        }
        let text = |key: &str| {
            data.get(key)
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
        };
        match (text("access_token"), text("refresh_token")) {
            (Some(access_token), Some(refresh_token)) => (
                Some(DeviceTokens {
                    access_token,
                    refresh_token,
                }),
                Some(status.as_u16()),
            ),
            _ => {
                tracing::warn!("token refresh response missing tokens");
                (None, Some(status.as_u16()))
            }
        }
    }

    /// Send one request, following redirects only within the origin, and read
    /// the final response's whole body. `None` is a transport failure.
    async fn exchange(
        &self,
        method: Method,
        root: &str,
        path: &str,
        headers: HeaderMap,
        body: Option<Vec<u8>>,
    ) -> Option<(StatusCode, Vec<u8>)> {
        let mut url = match Url::parse(&format!("{root}{path}")) {
            Ok(url) => url,
            Err(_) => {
                tracing::error!("API root is not a URL");
                return None;
            }
        };
        let scheme_ok =
            url.scheme() == "https" || (self.allow_insecure_http && url.scheme() == "http");
        if !scheme_ok || url.host_str().is_none() || !url.username().is_empty() {
            tracing::error!("API root refused: it must be a plain https:// origin");
            return None;
        }
        let mut followed = 0usize;
        loop {
            let mut request = self
                .http
                .request(method.clone(), url.clone())
                .headers(headers.clone());
            if let Some(body) = &body {
                request = request.body(body.clone());
            }
            let response = match request.send().await {
                Ok(response) => response,
                Err(error) => {
                    log_transport_error(&error);
                    return None;
                }
            };
            let status = response.status();
            if redirect_kind(&method, status) {
                if followed >= MAX_REDIRECTS {
                    tracing::warn!(
                        status = status.as_u16(),
                        "not following more than {MAX_REDIRECTS} redirects"
                    );
                } else if let Some(next) = redirect_target(&url, &response) {
                    url = next;
                    followed += 1;
                    continue;
                }
            }
            return match response.bytes().await {
                Ok(bytes) => Some((status, bytes.to_vec())),
                Err(error) => {
                    log_transport_error(&error);
                    None
                }
            };
        }
    }
}

fn log_transport_error(error: &reqwest::Error) {
    // Kind only: never the URL, headers or anything that could echo a token.
    let kind = if error.is_timeout() {
        "timeout"
    } else if error.is_connect() {
        "connect"
    } else if error.is_body() || error.is_decode() {
        "body"
    } else {
        "request"
    };
    tracing::warn!(kind, "API request failed");
}

/// A GET follows any of 301, 302, 303, 307, 308; a POST only a 307 or 308,
/// which repeat it with its body. Everything else is an answer, not a hop.
fn redirect_kind(method: &Method, status: StatusCode) -> bool {
    match status.as_u16() {
        307 | 308 => true,
        301..=303 => method == Method::GET,
        _ => false,
    }
}

/// The redirect's target if it stays in the origin, else `None` (the redirect
/// response is then returned to the caller as a failure to retry, never as a
/// rejected token). The target is not logged.
fn redirect_target(current: &Url, response: &reqwest::Response) -> Option<Url> {
    let location = response.headers().get(LOCATION)?.to_str().ok()?;
    let Ok(target) = current.join(location) else {
        tracing::warn!(
            status = response.status().as_u16(),
            "couldn't follow the redirect"
        );
        return None;
    };
    // Checked twice: by the SDK's text rule on the exact string that will be
    // requested, and by the URL parser's own view of it.
    if !same_origin(current.as_str(), target.as_str()) || current.origin() != target.origin() {
        tracing::warn!(
            status = response.status().as_u16(),
            "not following a redirect to another origin"
        );
        return None;
    }
    Some(target)
}

fn set_bearer(headers: &mut HeaderMap, token: &str) -> bool {
    set_authorization(headers, &format!("Bearer {token}"))
}

fn set_authorization(headers: &mut HeaderMap, value: &str) -> bool {
    match HeaderValue::from_str(value) {
        Ok(mut value) => {
            value.set_sensitive(true);
            headers.insert(AUTHORIZATION, value);
            true
        }
        Err(_) => {
            tracing::error!("token is not a valid header value");
            false
        }
    }
}

/// The SDK's reading of a `fetch_vms` body.
fn parse_vm_list(data: &Value) -> Vec<Vm> {
    let Some(object) = data.as_object() else {
        tracing::error!("VM fetch: unexpected response type");
        return Vec::new();
    };
    let truthy = |key: &str| {
        object.get(key).is_some_and(|v| match v {
            Value::Null | Value::Bool(false) => false,
            Value::String(s) => !s.is_empty(),
            Value::Number(n) => n.as_f64() != Some(0.0),
            Value::Array(a) => !a.is_empty(),
            Value::Object(o) => !o.is_empty(),
            Value::Bool(true) => true,
        })
    };
    if truthy("error_title") || truthy("backend_error_code") {
        tracing::error!("VM fetch error reported by the API");
        return Vec::new();
    }
    let Some(list) = object.get("vm_list").and_then(Value::as_array) else {
        tracing::error!("VM fetch: missing vm_list");
        return Vec::new();
    };
    let mut vms = Vec::new();
    for entry in list {
        let Some(entry) = entry.as_object() else {
            continue;
        };
        let text = |key: &str| entry.get(key).and_then(Value::as_str).unwrap_or("");
        let url = [text("vm_ws_url"), text("vm_url")]
            .into_iter()
            .find(|s| !s.is_empty());
        let token = text("vm_auth_token");
        if let Some(url) = url
            && !token.is_empty()
        {
            vms.push(Vm {
                vm_url: url.to_string(),
                vm_auth_token: token.to_string(),
                vm_name: text("vm_name").to_string(),
                vm_id: text("vm_id").to_string(),
                is_default: entry.get("default").is_some_and(|v| match v {
                    Value::Bool(b) => *b,
                    Value::Number(n) => n.as_f64() != Some(0.0),
                    Value::String(s) => !s.is_empty(),
                    Value::Null => false,
                    Value::Array(a) => !a.is_empty(),
                    Value::Object(o) => !o.is_empty(),
                }),
            });
        }
    }
    tracing::info!(count = vms.len(), "VM fetch");
    vms
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    // -- vectors generated from the SDK ----------------------------------

    fn vectors() -> Value {
        serde_json::from_str(include_str!("../../tests/vectors/muse/api_v1.json")).unwrap()
    }

    #[test]
    fn vectors_are_for_the_pinned_commit() {
        assert_eq!(vectors()["sdk_commit"], super::super::MUSE_SDK_COMMIT);
    }

    #[test]
    fn origin_matches_the_sdk() {
        for case in vectors()["origin"].as_array().unwrap() {
            let url = case["url"].as_str().unwrap();
            let expected = case["origin"].as_array().map(|o| {
                (
                    o[0].as_str().unwrap().to_string(),
                    o[1].as_str().unwrap().to_string(),
                    o[2].as_u64().unwrap() as u16,
                )
            });
            assert_eq!(origin(url), expected, "{url:?}");
        }
    }

    #[test]
    fn same_origin_matches_the_sdk() {
        for case in vectors()["same_origin"].as_array().unwrap() {
            let (a, b) = (
                case["url"].as_str().unwrap(),
                case["target"].as_str().unwrap(),
            );
            assert_eq!(
                same_origin(a, b),
                case["same"].as_bool().unwrap(),
                "{a:?} -> {b:?}"
            );
        }
    }

    #[test]
    fn a_zone_id_or_bad_ipv6_has_no_origin() {
        assert_eq!(origin("https://[fe80::1%eth0]/x"), None);
        assert_eq!(origin("https://[::1]x"), None);
        assert_eq!(origin("https://[api.muse.ai]"), None);
    }

    #[test]
    fn server_hosts_match_the_sdk() {
        let v = vectors();
        for case in v["api_allowed"].as_array().unwrap() {
            let value = case["value"].as_str().unwrap();
            assert_eq!(
                server_hosts::api_allowed(value, false),
                case["allowed"].as_bool().unwrap(),
                "{value:?}"
            );
            assert_eq!(
                server_hosts::api_allowed(value, true),
                case["allowed_custom"].as_bool().unwrap(),
                "{value:?}"
            );
        }
        for case in v["noise_allowed"].as_array().unwrap() {
            let value = case["value"].as_str().unwrap();
            assert_eq!(
                server_hosts::noise_allowed(value, false),
                case["allowed"].as_bool().unwrap(),
                "{value:?}"
            );
            assert_eq!(
                server_hosts::noise_allowed(value, true),
                case["allowed_custom"].as_bool().unwrap(),
                "{value:?}"
            );
        }
        for case in v["noise_host"].as_array().unwrap() {
            let value = case["value"].as_str().unwrap();
            assert_eq!(
                server_hosts::noise_host(value, false),
                case["host"].as_str().unwrap(),
                "{value:?}"
            );
        }
    }

    #[test]
    fn api_root_matches_the_sdk_for_the_strict_policy() {
        for case in vectors()["api_root"].as_array().unwrap() {
            let value = case["value"].as_str().unwrap();
            assert_eq!(
                api_root(value, false),
                case["root"].as_str().unwrap(),
                "{value:?}"
            );
        }
    }

    #[test]
    fn custom_hosts_still_require_https() {
        assert_eq!(api_root("https://api.example", true), "https://api.example");
        assert_eq!(api_root("http://127.0.0.1:1", true), API_BASE);
        assert_eq!(
            api_root("https://api.example/", true),
            "https://api.example"
        );
        assert_eq!(
            server_hosts::noise_host("noise.example", true),
            "noise.example"
        );
        assert_eq!(
            server_hosts::noise_host("noise.example", false),
            "hatch.metaaivm.com"
        );
    }

    #[test]
    fn setup_refuses_a_host_before_applying_any() {
        use server_hosts::provision_hosts_allowed as ok;
        assert!(ok("", "", "", false));
        assert!(ok(
            "https://hatch-api.meta.ai",
            "https://api.muse.ai",
            "hatch.metaaivm.com",
            false
        ));
        assert!(!ok("", "", "hatch.metaaivm.com.evil.com", false));
        assert!(!ok("https://evil.example", "", "", false));
        assert!(!ok("", "https://api.muse.ai.evil.example", "", false));
        assert!(ok(
            "https://evil.example",
            "https://evil.example",
            "evil.example",
            true
        ));
    }

    #[test]
    fn select_vm_matches_the_sdk() {
        let v = vectors();
        let vms: Vec<Vm> = v["select_vm"]["vms"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| Vm {
                vm_url: "wss://x".into(),
                vm_auth_token: "t".into(),
                vm_name: e["vm_name"].as_str().unwrap().into(),
                vm_id: e["vm_id"].as_str().unwrap().into(),
                is_default: e["is_default"].as_bool().unwrap_or(false),
            })
            .collect();
        for case in v["select_vm"]["cases"].as_array().unwrap() {
            let preferred = case["preferred"].as_str();
            let got =
                select_vm(&vms, preferred).map(|vm| vms.iter().position(|x| x == vm).unwrap());
            assert_eq!(
                got,
                case["selected"].as_u64().map(|n| n as usize),
                "{preferred:?}"
            );
        }
        assert!(select_vm(&[], None).is_none());
        assert_eq!(select_vm(&vms[..1], None).unwrap().vm_id, "a"); // first when none is default
    }

    // -- the clock gate ---------------------------------------------------

    #[test]
    fn the_clock_gate_rejects_nura_after_power_loss() {
        let at = |secs| UNIX_EPOCH + Duration::from_secs(secs);
        assert!(!clock_is_sane(UNIX_EPOCH));
        assert!(!clock_is_sane(at(1_262_304_000))); // 2010-01-01
        assert!(!clock_is_sane(at(1_767_225_599))); // 2025-12-31T23:59:59Z
        assert!(clock_is_sane(at(1_767_225_600))); // 2026-01-01T00:00:00Z
        assert!(clock_is_sane(at(4_000_000_000)));
        assert!(!clock_is_sane(UNIX_EPOCH - Duration::from_secs(1)));
    }

    // -- a hand-rolled HTTP/1.1 mock --------------------------------------

    #[derive(Clone, Debug)]
    struct Recorded {
        method: String,
        path: String,
        headers: HashMap<String, String>,
        body: Vec<u8>,
    }

    #[derive(Clone)]
    enum Reply {
        Full(u16, Vec<(String, String)>, Vec<u8>),
        /// Promise more body than is sent, then close.
        Truncated(Vec<u8>),
    }

    struct Mock {
        port: u16,
        requests: Arc<Mutex<Vec<Recorded>>>,
        routes: Arc<Mutex<HashMap<String, Reply>>>,
        task: tokio::task::JoinHandle<()>,
    }

    impl Drop for Mock {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    impl Mock {
        async fn start() -> Mock {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let requests = Arc::new(Mutex::new(Vec::new()));
            let routes: Arc<Mutex<HashMap<String, Reply>>> = Arc::new(Mutex::new(HashMap::new()));
            let (reqs, rts) = (requests.clone(), routes.clone());
            let task = tokio::spawn(async move {
                loop {
                    let Ok((mut sock, _)) = listener.accept().await else {
                        return;
                    };
                    let (reqs, rts) = (reqs.clone(), rts.clone());
                    tokio::spawn(async move {
                        let mut buf = Vec::new();
                        let mut chunk = [0u8; 4096];
                        let head_end = loop {
                            if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                                break i + 4;
                            }
                            match sock.read(&mut chunk).await {
                                Ok(0) | Err(_) => return,
                                Ok(n) => buf.extend_from_slice(&chunk[..n]),
                            }
                        };
                        let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
                        let mut lines = head.split("\r\n");
                        let mut first = lines.next().unwrap().split(' ');
                        let method = first.next().unwrap().to_string();
                        let path = first.next().unwrap().to_string();
                        let headers: HashMap<String, String> = lines
                            .filter_map(|l| l.split_once(':'))
                            .map(|(k, v)| (k.trim().to_lowercase(), v.trim().to_string()))
                            .collect();
                        let len: usize = headers
                            .get("content-length")
                            .and_then(|v| v.parse().ok())
                            .unwrap_or(0);
                        while buf.len() < head_end + len {
                            match sock.read(&mut chunk).await {
                                Ok(0) | Err(_) => return,
                                Ok(n) => buf.extend_from_slice(&chunk[..n]),
                            }
                        }
                        let body = buf[head_end..head_end + len].to_vec();
                        reqs.lock().unwrap().push(Recorded {
                            method,
                            path: path.clone(),
                            headers,
                            body,
                        });
                        let reply = rts
                            .lock()
                            .unwrap()
                            .get(&path)
                            .cloned()
                            .unwrap_or(Reply::Full(401, vec![], vec![]));
                        let wire = match reply {
                            Reply::Full(status, headers, body) => {
                                let mut out = format!("HTTP/1.1 {status} X\r\n");
                                for (k, v) in headers {
                                    out.push_str(&format!("{k}: {v}\r\n"));
                                }
                                out.push_str(&format!(
                                    "Content-Length: {}\r\nConnection: close\r\n\r\n",
                                    body.len()
                                ));
                                let mut wire = out.into_bytes();
                                wire.extend_from_slice(&body);
                                wire
                            }
                            Reply::Truncated(partial) => {
                                let mut wire =
                                    b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\nConnection: close\r\n\r\n"
                                        .to_vec();
                                wire.extend_from_slice(&partial);
                                wire
                            }
                        };
                        let _ = sock.write_all(&wire).await;
                        let _ = sock.shutdown().await;
                    });
                }
            });
            Mock {
                port,
                requests,
                routes,
                task,
            }
        }

        fn url(&self) -> String {
            format!("http://127.0.0.1:{}", self.port)
        }

        fn url_host(&self, host: &str) -> String {
            format!("http://{host}:{}", self.port)
        }

        fn answer(&self, path: &str, status: u16, body: &Value) {
            self.reply(path, status, &[], serde_json::to_vec(body).unwrap());
        }

        fn redirect(&self, path: &str, status: u16, location: &str) {
            self.reply(path, status, &[("Location", location)], b"{}".to_vec());
        }

        fn reply(&self, path: &str, status: u16, headers: &[(&str, &str)], body: Vec<u8>) {
            self.routes.lock().unwrap().insert(
                path.to_string(),
                Reply::Full(
                    status,
                    headers
                        .iter()
                        .map(|(k, v)| (k.to_string(), v.to_string()))
                        .collect(),
                    body,
                ),
            );
        }

        fn seen(&self) -> Vec<Recorded> {
            self.requests.lock().unwrap().clone()
        }

        fn paths(&self) -> Vec<String> {
            self.seen().into_iter().map(|r| r.path).collect()
        }
    }

    fn client() -> ApiClient {
        ApiClient::insecure_http_for_tests().unwrap()
    }

    const ACCESS: &str = "synthetic-access";
    const REFRESH: &str = "synthetic-refresh";
    const SDK_TOKEN: &str = "mgst_synthetic";

    fn vms_body() -> Value {
        json!({"vm_list": [{"vm_url": "wss://vm.example", "vm_auth_token": "vm-token",
                            "vm_id": "vm-1", "default": true}]})
    }

    fn tokens_body() -> Value {
        json!({"access_token": "new-a", "refresh_token": "new-r"})
    }

    fn new_tokens() -> DeviceTokens {
        DeviceTokens {
            access_token: "new-a".into(),
            refresh_token: "new-r".into(),
        }
    }

    // -- fetch_vms --------------------------------------------------------

    #[tokio::test]
    async fn fetch_vms_sends_the_documented_headers_and_parses_the_list() {
        let mock = Mock::start().await;
        mock.answer(
            FETCH_PATH,
            200,
            &json!({"vm_list": [
                {"vm_ws_url": "wss://ws.example", "vm_url": "wss://other", "vm_auth_token": "t1",
                 "vm_name": "n1", "vm_id": "id1", "default": true},
                {"vm_url": "wss://vm2.example", "vm_auth_token": "t2"},
                {"vm_ws_url": "", "vm_url": "wss://vm3.example", "vm_auth_token": "t3", "default": 0},
                {"vm_ws_url": "wss://nottoken", "vm_auth_token": ""},
                {"vm_auth_token": "no-url"},
                "not a dict",
                7
            ]}),
        );
        let (vms, status) = client().fetch_vms(ACCESS, &mock.url()).await;
        assert_eq!(status, Some(200));
        assert_eq!(vms.len(), 3);
        assert_eq!(vms[0].vm_url, "wss://ws.example");
        assert_eq!(vms[0].vm_auth_token, "t1");
        assert_eq!(
            (
                vms[0].vm_name.as_str(),
                vms[0].vm_id.as_str(),
                vms[0].is_default
            ),
            ("n1", "id1", true)
        );
        assert_eq!(vms[1].vm_url, "wss://vm2.example");
        assert_eq!(
            (
                vms[1].vm_name.as_str(),
                vms[1].vm_id.as_str(),
                vms[1].is_default
            ),
            ("", "", false)
        );
        assert_eq!(vms[2].vm_url, "wss://vm3.example");
        assert!(!vms[2].is_default);

        let seen = mock.seen();
        assert_eq!(seen.len(), 1);
        let r = &seen[0];
        assert_eq!((r.method.as_str(), r.path.as_str()), ("GET", "/fetch_vms"));
        assert_eq!(r.headers["authorization"], format!("Bearer {ACCESS}"));
        assert_eq!(r.headers["x-api-version"], "1.0.0");
        assert_eq!(
            r.headers["user-agent"],
            format!("dotdot/{}", env!("CARGO_PKG_VERSION"))
        );
    }

    #[tokio::test]
    async fn fetch_vms_reports_the_status_for_every_kind_of_failure() {
        let mock = Mock::start().await;
        let c = client();
        // Missing route: the mock answers 401, as a server that doesn't know the token.
        assert_eq!(c.fetch_vms(ACCESS, &mock.url()).await, (vec![], Some(401)));
        mock.reply(FETCH_PATH, 500, &[], b"boom".to_vec());
        assert_eq!(c.fetch_vms(ACCESS, &mock.url()).await, (vec![], Some(500)));
        // 200 with a body that isn't JSON: a failure worth retrying.
        mock.reply(FETCH_PATH, 200, &[], b"<html>garbage".to_vec());
        assert_eq!(c.fetch_vms(ACCESS, &mock.url()).await, (vec![], None));
        mock.reply(FETCH_PATH, 200, &[], vec![0xff]);
        assert_eq!(c.fetch_vms(ACCESS, &mock.url()).await, (vec![], None));
        mock.reply(FETCH_PATH, 200, &[], Vec::new());
        assert_eq!(c.fetch_vms(ACCESS, &mock.url()).await, (vec![], None));
        // Valid JSON of the wrong shape keeps the status.
        for body in [
            json!([1, 2]),
            json!("x"),
            json!(null),
            json!({}),
            json!({"vm_list": "nope"}),
            json!({"vm_list": []}),
            json!({"error_title": "Nope", "vm_list": vms_body()["vm_list"]}),
            json!({"backend_error_code": 7, "vm_list": vms_body()["vm_list"]}),
        ] {
            mock.answer(FETCH_PATH, 200, &body);
            assert_eq!(
                c.fetch_vms(ACCESS, &mock.url()).await,
                (vec![], Some(200)),
                "{body}"
            );
        }
        // Falsy error markers don't fail the lookup.
        mock.answer(
            FETCH_PATH,
            200,
            &json!({"error_title": "", "backend_error_code": 0,
                                              "vm_list": vms_body()["vm_list"]}),
        );
        assert_eq!(c.fetch_vms(ACCESS, &mock.url()).await.0.len(), 1);
    }

    #[tokio::test]
    async fn a_short_http_body_is_a_retryable_failure() {
        let mock = Mock::start().await;
        mock.routes.lock().unwrap().insert(
            FETCH_PATH.into(),
            Reply::Truncated(br#"{"partial":"#.to_vec()),
        );
        mock.routes.lock().unwrap().insert(
            REFRESH_PATH.into(),
            Reply::Truncated(br#"{"partial":"#.to_vec()),
        );
        assert_eq!(
            client().fetch_vms(ACCESS, &mock.url()).await,
            (vec![], None)
        );
        assert_eq!(
            client()
                .refresh_device_token(REFRESH, "gadget-abcdef", &mock.url(), None)
                .await,
            (None, None)
        );
    }

    #[tokio::test]
    async fn an_unreachable_server_is_a_retryable_failure() {
        let port = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().port()
        };
        let root = format!("http://127.0.0.1:{port}");
        assert_eq!(client().fetch_vms(ACCESS, &root).await, (vec![], None));
        assert_eq!(
            client()
                .refresh_device_token(REFRESH, "d", &root, None)
                .await,
            (None, None)
        );
    }

    #[tokio::test]
    async fn production_clients_refuse_a_plain_http_root() {
        let mock = Mock::start().await;
        mock.answer(FETCH_PATH, 200, &vms_body());
        mock.answer(REFRESH_PATH, 200, &tokens_body());
        let prod = ApiClient::new().unwrap();
        assert_eq!(prod.fetch_vms(ACCESS, &mock.url()).await, (vec![], None));
        assert_eq!(
            prod.refresh_device_token(REFRESH, "d", &mock.url(), None)
                .await,
            (None, None)
        );
        assert!(
            mock.seen().is_empty(),
            "nothing may reach an http:// server"
        );
        // And not a root with credentials in it or no host.
        assert_eq!(
            prod.fetch_vms(ACCESS, "https://user@api.muse.ai").await,
            (vec![], None)
        );
        assert_eq!(prod.fetch_vms(ACCESS, "not a url").await, (vec![], None));
    }

    #[tokio::test]
    async fn a_token_that_is_not_a_header_value_is_never_sent() {
        let mock = Mock::start().await;
        mock.answer(FETCH_PATH, 200, &vms_body());
        assert_eq!(
            client().fetch_vms("bad\r\ntoken", &mock.url()).await,
            (vec![], None)
        );
        assert!(mock.seen().is_empty());
    }

    // -- refresh_device_token ----------------------------------------------

    #[tokio::test]
    async fn refresh_sends_only_the_device_id_without_a_key() {
        let mock = Mock::start().await;
        mock.answer(REFRESH_PATH, 200, &tokens_body());
        let got = client()
            .refresh_device_token("r", "gadget-abcdef", &mock.url(), None)
            .await;
        assert_eq!(got, (Some(new_tokens()), Some(200)));
        let r = &mock.seen()[0];
        assert_eq!(
            (r.method.as_str(), r.path.as_str()),
            ("POST", "/device_token/refresh")
        );
        assert_eq!(r.headers["authorization"], "Bearer hatch_refresh:r");
        assert_eq!(r.headers["content-type"], "application/json");
        assert_eq!(
            r.headers["user-agent"],
            format!("dotdot/{}", env!("CARGO_PKG_VERSION"))
        );
        assert!(!r.headers.contains_key("x-api-version"));
        let body: Value = serde_json::from_slice(&r.body).unwrap();
        assert_eq!(body, json!({"device_id": "gadget-abcdef"}));
    }

    #[tokio::test]
    async fn refresh_sends_the_sdk_token() {
        let mock = Mock::start().await;
        mock.answer(REFRESH_PATH, 200, &tokens_body());
        client()
            .refresh_device_token("r", "gadget-abcdef", &mock.url(), Some("mgst_token"))
            .await;
        let body: Value = serde_json::from_slice(&mock.seen()[0].body).unwrap();
        assert_eq!(
            body,
            json!({"device_id": "gadget-abcdef", "sdk_token": "mgst_token"})
        );
        // An empty SDK token is the same as none.
        client()
            .refresh_device_token("r", "gadget-abcdef", &mock.url(), Some(""))
            .await;
        let body: Value = serde_json::from_slice(&mock.seen()[1].body).unwrap();
        assert_eq!(body, json!({"device_id": "gadget-abcdef"}));
    }

    #[tokio::test]
    async fn refresh_never_presents_the_access_token_or_doubles_the_prefix() {
        let mock = Mock::start().await;
        mock.answer(REFRESH_PATH, 200, &tokens_body());
        for stored in ["hatch_refresh:raw-r", "raw-r", "other:hatch_refresh:raw-r"] {
            let got = client()
                .refresh_device_token(stored, "gadget-abcdef", &mock.url(), None)
                .await;
            assert_eq!(got, (Some(new_tokens()), Some(200)));
        }
        let seen = mock.seen();
        assert_eq!(seen.len(), 3);
        for r in &seen {
            assert_eq!(r.headers["authorization"], "Bearer hatch_refresh:raw-r");
            // The access token appears nowhere in the request.
            let wire = format!("{:?}", r);
            assert!(!wire.contains(ACCESS));
        }
        // Even a stored access token never reaches the wire from this API:
        // there is no parameter for it.
    }

    #[tokio::test]
    async fn a_rejected_refresh_reports_401() {
        let mock = Mock::start().await;
        let got = client()
            .refresh_device_token(REFRESH, "gadget-abcdef", &mock.url(), None)
            .await;
        assert_eq!(got, (None, Some(401)));
        mock.reply(REFRESH_PATH, 503, &[], b"down".to_vec());
        let got = client()
            .refresh_device_token(REFRESH, "gadget-abcdef", &mock.url(), None)
            .await;
        assert_eq!(got, (None, Some(503)));
    }

    #[tokio::test]
    async fn refresh_unwraps_a_payload_object_and_requires_both_tokens() {
        let mock = Mock::start().await;
        let c = client();
        let root = mock.url();
        let refresh = || c.refresh_device_token(REFRESH, "gadget-abcdef", &root, None);

        mock.answer(
            REFRESH_PATH,
            200,
            &json!({"payload": tokens_body(), "status": "ok"}),
        );
        assert_eq!(refresh().await, (Some(new_tokens()), Some(200)));

        // The payload is used instead of the outer object, even if it lacks tokens.
        mock.answer(
            REFRESH_PATH,
            200,
            &json!({"access_token": "outer-a", "refresh_token": "outer-r", "payload": {"x": 1}}),
        );
        assert_eq!(refresh().await, (None, Some(200)));

        // A payload that isn't an object is ignored.
        mock.answer(
            REFRESH_PATH,
            200,
            &json!({"payload": "str", "access_token": "a", "refresh_token": "r"}),
        );
        assert_eq!(
            refresh().await,
            (
                Some(DeviceTokens {
                    access_token: "a".into(),
                    refresh_token: "r".into()
                }),
                Some(200)
            )
        );

        for body in [
            json!({"access_token": "a"}),
            json!({"refresh_token": "r"}),
            json!({"access_token": "", "refresh_token": "r"}),
            json!({"access_token": "a", "refresh_token": null}),
            json!({"access_token": 5, "refresh_token": "r"}),
            json!({}),
            json!([]),
            json!("tokens"),
        ] {
            mock.answer(REFRESH_PATH, 200, &body);
            assert_eq!(refresh().await, (None, Some(200)), "{body}");
        }

        // A body that isn't JSON is a transport-style failure.
        mock.reply(REFRESH_PATH, 200, &[], b"not json".to_vec());
        assert_eq!(refresh().await, (None, None));
        mock.reply(REFRESH_PATH, 200, &[], vec![0xff]);
        assert_eq!(refresh().await, (None, None));
    }

    // -- redirects ----------------------------------------------------------

    const REDIRECTS: [u16; 5] = [301, 302, 303, 307, 308];

    struct Origins {
        api: Mock,
        other: Mock,
    }

    impl Origins {
        async fn start() -> Self {
            Origins {
                api: Mock::start().await,
                other: Mock::start().await,
            }
        }

        /// A URL in another origin than `api.url()`.
        fn elsewhere(&self, kind: &str) -> String {
            match kind {
                // the same server under another name
                "host" => self.api.url_host("localhost"),
                "port" => self.other.url(),
                "host and port" => self.other.url_host("localhost"),
                // The https-to-http case needs a TLS origin; see the scheme test below.
                _ => unreachable!(),
            }
        }

        fn only_the_first_request_was_sent(&self, path: &str) {
            assert_eq!(self.api.paths(), vec![path.to_string()]);
            assert!(self.other.seen().is_empty());
        }
    }

    #[tokio::test]
    async fn fetch_vms_sends_nothing_to_another_origin() {
        for code in REDIRECTS {
            for kind in ["host", "port", "host and port"] {
                let o = Origins::start().await;
                let target = format!("{}{FETCH_PATH}", o.elsewhere(kind));
                o.api.redirect(FETCH_PATH, code, &target);
                let got = client().fetch_vms(ACCESS, &o.api.url()).await;
                // A failure worth retrying, not a rejected token.
                assert_eq!(got, (vec![], Some(code)), "{code} {kind}");
                o.only_the_first_request_was_sent(FETCH_PATH);
                assert_eq!(
                    o.api.seen()[0].headers["authorization"],
                    format!("Bearer {ACCESS}")
                );
            }
        }
    }

    #[tokio::test]
    async fn token_refresh_sends_nothing_to_another_origin() {
        for code in REDIRECTS {
            for kind in ["host", "port", "host and port"] {
                let o = Origins::start().await;
                let target = format!("{}{REFRESH_PATH}", o.elsewhere(kind));
                o.api.redirect(REFRESH_PATH, code, &target);
                let got = client()
                    .refresh_device_token(REFRESH, "gadget-abcdef", &o.api.url(), Some(SDK_TOKEN))
                    .await;
                assert_eq!(got, (None, Some(code)), "{code} {kind}");
                o.only_the_first_request_was_sent(REFRESH_PATH);
                assert_eq!(
                    o.api.seen()[0].headers["authorization"],
                    format!("Bearer hatch_refresh:{REFRESH}")
                );
            }
        }
    }

    #[tokio::test]
    async fn other_origin_forms_are_refused_too() {
        // Protocol-relative, a user name, an https target from an http origin.
        let o = Origins::start().await;
        let port = o.other.port;
        for location in [
            format!("//127.0.0.1:{port}/fetch_vms"),
            format!("http://user@127.0.0.1:{}/fetch_vms", o.api.port),
            format!("https://127.0.0.1:{}/fetch_vms", o.api.port),
            format!("http://localhost:{}/fetch_vms", o.api.port),
            "ftp://127.0.0.1/fetch_vms".to_string(),
        ] {
            o.api.redirect(FETCH_PATH, 302, &location);
            assert_eq!(
                client().fetch_vms(ACCESS, &o.api.url()).await,
                (vec![], Some(302)),
                "{location}"
            );
        }
        assert!(o.other.seen().is_empty());
        assert_eq!(o.api.paths().len(), 5);
    }

    #[tokio::test]
    async fn fetch_vms_follows_a_redirect_within_the_origin() {
        for code in REDIRECTS {
            for absolute in [false, true] {
                let o = Origins::start().await;
                let target = format!(
                    "{}/v2/fetch_vms",
                    if absolute { o.api.url() } else { String::new() }
                );
                o.api.redirect(FETCH_PATH, code, &target);
                o.api.answer("/v2/fetch_vms", 200, &vms_body());
                let (vms, status) = client().fetch_vms(ACCESS, &o.api.url()).await;
                assert_eq!(status, Some(200), "{code} {absolute}");
                assert_eq!(
                    vms.iter().map(|v| v.vm_id.as_str()).collect::<Vec<_>>(),
                    ["vm-1"]
                );
                let seen = o.api.seen();
                let got: Vec<_> = seen
                    .iter()
                    .map(|r| {
                        (
                            r.method.as_str(),
                            r.path.as_str(),
                            r.headers["authorization"].as_str(),
                        )
                    })
                    .collect();
                let bearer = format!("Bearer {ACCESS}");
                assert_eq!(
                    got,
                    vec![
                        ("GET", "/fetch_vms", bearer.as_str()),
                        ("GET", "/v2/fetch_vms", bearer.as_str())
                    ]
                );
            }
        }
    }

    #[tokio::test]
    async fn token_refresh_repeats_itself_on_a_307_or_308_within_the_origin() {
        for code in [307u16, 308] {
            let o = Origins::start().await;
            o.api
                .redirect(REFRESH_PATH, code, "/v2/device_token/refresh");
            o.api
                .answer("/v2/device_token/refresh", 200, &tokens_body());
            let got = client()
                .refresh_device_token(REFRESH, "gadget-abcdef", &o.api.url(), Some(SDK_TOKEN))
                .await;
            assert_eq!(got, (Some(new_tokens()), Some(200)));
            let seen = o.api.seen();
            assert_eq!(seen.len(), 2);
            assert_eq!(seen[1].path, "/v2/device_token/refresh");
            assert_eq!(seen[1].method, seen[0].method);
            assert_eq!(
                seen[1].headers["authorization"],
                seen[0].headers["authorization"]
            );
            assert_eq!(seen[1].body, seen[0].body);
            let body: Value = serde_json::from_slice(&seen[1].body).unwrap();
            assert_eq!(
                body,
                json!({"device_id": "gadget-abcdef", "sdk_token": SDK_TOKEN})
            );
        }
    }

    #[tokio::test]
    async fn token_refresh_never_turns_into_a_get() {
        for code in [301u16, 302, 303] {
            let o = Origins::start().await;
            o.api
                .redirect(REFRESH_PATH, code, "/v2/device_token/refresh");
            o.api
                .answer("/v2/device_token/refresh", 200, &tokens_body());
            let got = client()
                .refresh_device_token(REFRESH, "gadget-abcdef", &o.api.url(), None)
                .await;
            assert_eq!(got, (None, Some(code)));
            assert_eq!(o.api.paths(), [REFRESH_PATH]);
        }
    }

    #[tokio::test]
    async fn other_3xx_answers_are_not_followed() {
        for code in [300u16, 304, 305] {
            let o = Origins::start().await;
            o.api.redirect(FETCH_PATH, code, "/v2/fetch_vms");
            o.api.answer("/v2/fetch_vms", 200, &vms_body());
            assert_eq!(
                client().fetch_vms(ACCESS, &o.api.url()).await,
                (vec![], Some(code))
            );
            assert_eq!(o.api.paths(), [FETCH_PATH]);
        }
    }

    #[tokio::test]
    async fn a_redirect_without_a_location_is_a_failure_to_retry() {
        let o = Origins::start().await;
        o.api.reply(FETCH_PATH, 302, &[], Vec::new());
        assert_eq!(
            client().fetch_vms(ACCESS, &o.api.url()).await,
            (vec![], Some(302))
        );
        assert_eq!(o.api.paths(), [FETCH_PATH]);
    }

    #[tokio::test]
    async fn a_redirect_chain_stops_after_five_hops() {
        let o = Origins::start().await;
        for hop in 0..7 {
            o.api
                .redirect(&format!("/hop{hop}"), 302, &format!("/hop{}", hop + 1));
        }
        o.api.redirect(FETCH_PATH, 302, "/hop0");
        assert_eq!(
            client().fetch_vms(ACCESS, &o.api.url()).await,
            (vec![], Some(302))
        );
        let mut want = vec![FETCH_PATH.to_string()];
        want.extend((0..5).map(|i| format!("/hop{i}")));
        assert_eq!(o.api.paths(), want);
    }

    #[tokio::test]
    async fn a_redirect_loop_sends_at_most_five_more_requests() {
        for (path, refresh) in [(FETCH_PATH, false), (REFRESH_PATH, true)] {
            let o = Origins::start().await;
            o.api.redirect(path, 307, "/a");
            o.api.redirect("/a", 307, "/b");
            o.api.redirect("/b", 307, "/a");
            if refresh {
                let got = client()
                    .refresh_device_token(REFRESH, "gadget-abcdef", &o.api.url(), None)
                    .await;
                assert_eq!(got, (None, Some(307)));
            } else {
                assert_eq!(
                    client().fetch_vms(ACCESS, &o.api.url()).await,
                    (vec![], Some(307))
                );
            }
            assert_eq!(o.api.paths(), [path, "/a", "/b", "/a", "/b", "/a"]);
        }
    }

    #[tokio::test]
    async fn a_redirect_that_cannot_be_parsed_is_a_failure_to_retry() {
        for code in REDIRECTS {
            let o = Origins::start().await;
            o.api.redirect(FETCH_PATH, code, "https://[::1/fetch_vms");
            o.api
                .redirect(REFRESH_PATH, code, "https://[::1/device_token/refresh");
            assert_eq!(
                client().fetch_vms(ACCESS, &o.api.url()).await,
                (vec![], Some(code))
            );
            assert_eq!(
                client()
                    .refresh_device_token(REFRESH, "gadget-abcdef", &o.api.url(), None)
                    .await,
                (None, Some(code))
            );
            assert_eq!(o.api.paths().len(), 2);
        }
    }

    #[test]
    fn redirect_rules_by_method() {
        for code in REDIRECTS {
            assert!(redirect_kind(
                &Method::GET,
                StatusCode::from_u16(code).unwrap()
            ));
        }
        for code in [307u16, 308] {
            assert!(redirect_kind(
                &Method::POST,
                StatusCode::from_u16(code).unwrap()
            ));
        }
        for code in [301u16, 302, 303, 300, 304, 305, 200, 401] {
            assert!(!redirect_kind(
                &Method::POST,
                StatusCode::from_u16(code).unwrap()
            ));
        }
        for code in [300u16, 304, 305, 306, 200] {
            assert!(!redirect_kind(
                &Method::GET,
                StatusCode::from_u16(code).unwrap()
            ));
        }
    }

    // -- redaction -----------------------------------------------------------

    #[test]
    fn debug_output_never_shows_a_token() {
        let vm = Vm {
            vm_url: "wss://vm".into(),
            vm_auth_token: "SECRET-VM-TOKEN".into(),
            vm_name: "n".into(),
            vm_id: "i".into(),
            is_default: true,
        };
        let tokens = DeviceTokens {
            access_token: "SECRET-ACCESS".into(),
            refresh_token: "SECRET-REFRESH".into(),
        };
        let shown = format!("{vm:?} {tokens:?} {:?}", client());
        for secret in ["SECRET-VM-TOKEN", "SECRET-ACCESS", "SECRET-REFRESH"] {
            assert!(!shown.contains(secret), "{shown}");
        }
    }
}
