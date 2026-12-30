// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

use crate::error::{fail, Result};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::{ClientConfig, RootCertStore};
use std::io::Read;
use std::sync::Arc;
use std::time::Duration;

pub const MAX_BYTES: usize = 2 * 1024 * 1024;

pub struct TlsMaterial {
    pub ca: Option<String>,
    pub cert: Option<String>,
    pub key: Option<String>,
}

pub struct HttpResult {
    pub status: u16,
    pub content_type: String,
    pub body: String,
}

/// Every fetch this library makes comes through here: the identity
/// provider's federation metadata (its signing keys) and the Shared Signals
/// transmitter (configuration, JWKS, stream and poll: the SETs and the bearer
/// token). None of them may travel in the clear off this machine, so plain
/// http is refused before any DNS lookup or connection unless the host is
/// loopback. Redirects are not followed (`max_redirects(0)`), so the URL
/// checked here is the only one ever dialled. A 4xx or 5xx is the answer,
/// with its body, the same as ureq 2's `Error::Status`.
pub fn send(url: &str, method: &str, headers: &[(&str, &str)], body: Option<&str>, tls: Option<&TlsMaterial>, code: &str) -> Result<HttpResult> {
    refuse_unsafe_characters(url, code)?;
    if !url.starts_with("https://") && !url.starts_with("http://") {
        return Err(fail(code, format!("{url} is not an http(s) URL")));
    }
    refuse_plain_http_off_loopback(url, code)?;
    let mut config = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(15)))
        .max_redirects(0)
        .http_status_as_error(false);
    // Every https connection is on this library's provider
    // (tlsprovider.rs), whatever the process default is.
    if url.starts_with("https://") {
        let empty = TlsMaterial { ca: None, cert: None, key: None };
        let tls_config = tls_config(tls.unwrap_or(&empty)).map_err(|err| fail(code, format!("{url}: {err}")))?;
        config = config.tls_config(tls_config);
    }
    let agent: ureq::Agent = config.build().into();
    let mut builder = ureq::http::Request::builder().method(method).uri(url);
    for (name, value) in headers {
        builder = builder.header(*name, *value);
    }
    let response = if let Some(body) = body {
        match builder.body(body.to_string()) {
            Ok(request) => agent.run(request),
            Err(err) => return Err(fail(code, format!("{url}: {err}"))),
        }
    } else {
        match builder.body(()) {
            Ok(request) => agent.run(request),
            Err(err) => return Err(fail(code, format!("{url}: {err}"))),
        }
    };
    let response = match response {
        Ok(response) => response,
        Err(ureq::Error::Timeout(_)) => return Err(fail(code, format!("{url} did not answer within 15 s"))),
        Err(err) => {
            let text = err.to_string();
            if text.to_ascii_lowercase().contains("timed out") || text.to_ascii_lowercase().contains("timeout") {
                return Err(fail(code, format!("{url} did not answer within 15 s")));
            }
            return Err(fail(code, format!("{url}: {text}")));
        }
    };
    let status = response.status().as_u16();
    let content_type = response.headers().get("content-type").and_then(|value| value.to_str().ok()).unwrap_or("").to_string();
    let mut reader = response.into_body().into_reader().take(MAX_BYTES as u64 + 1);
    let mut raw = Vec::new();
    reader.read_to_end(&mut raw).map_err(|err| fail(code, format!("{url}: {err}")))?;
    if raw.len() > MAX_BYTES {
        return Err(fail(code, format!("{url} answered more than {MAX_BYTES} bytes")));
    }
    Ok(HttpResult { status, content_type, body: String::from_utf8_lossy(&raw).into_owned() })
}

/// Refuses a URL holding whitespace or a control character before it is
/// parsed, rather than risk two parsers disagreeing on its host (the WHATWG
/// parser ureq uses drops tabs and newlines silently). The URL itself is not
/// repeated: it may carry a secret.
pub(crate) fn refuse_unsafe_characters(url: &str, code: &str) -> Result<()> {
    if url.chars().any(|ch| ch.is_whitespace() || ch.is_control()) {
        return Err(fail(code, "the URL is refused: it contains whitespace or a control character"));
    }
    Ok(())
}

/// Refuses a plain http URL unless it names a loopback host: 127.0.0.0/8,
/// ::1 or the name localhost, where the bytes never leave the machine. A URL
/// with userinfo is never loopback, so "http://localhost:80@host/" cannot pass
/// as localhost. The URL is parsed with the parser ureq dials with, and no
/// name is resolved. The message names the scheme and host[:port] only: never
/// userinfo, path, query or a secret.
pub(crate) fn refuse_plain_http_off_loopback(url: &str, code: &str) -> Result<()> {
    if !url.get(..7).is_some_and(|scheme| scheme.eq_ignore_ascii_case("http://")) { return Ok(()); }
    let Ok(parsed) = url::Url::parse(url) else {
        return Err(fail(code, "a plain http URL that cannot be parsed is refused; use https"));
    };
    let userinfo = !parsed.username().is_empty() || parsed.password().is_some();
    if !userinfo && parsed.host().is_some_and(|host| is_loopback_host(&host)) { return Ok(()); }
    let shown = match (parsed.host_str(), parsed.port()) {
        (Some(host), Some(port)) => format!("{host}:{port}"),
        (Some(host), None) => host.to_string(),
        (None, _) => "(no host)".to_string(),
    };
    Err(fail(code, format!("http://{shown} is refused: plain http is allowed only to a loopback host (127.0.0.0/8, ::1, localhost); use https")))
}

pub(crate) fn is_loopback_host<S: AsRef<str>>(host: &url::Host<S>) -> bool {
    match host {
        url::Host::Domain(name) => name.as_ref().eq_ignore_ascii_case("localhost"),
        url::Host::Ipv4(address) => address.is_loopback(),
        url::Host::Ipv6(address) => address.is_loopback(),
    }
}

fn pem_ders(pem_text: &str) -> std::result::Result<Vec<CertificateDer<'static>>, String> {
    let mut out = Vec::new();
    for block in pem_text.split("-----END CERTIFICATE-----") {
        let Some(body) = block.split("-----BEGIN CERTIFICATE-----").nth(1) else { continue };
        let compact: String = body.chars().filter(|ch| !ch.is_whitespace()).collect();
        let der = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, compact).map_err(|err| err.to_string())?;
        out.push(CertificateDer::from(der));
    }
    if out.is_empty() { return Err("the CA certificate cannot be read".to_string()); }
    Ok(out)
}

/// Custom CA replaces the Mozilla roots. A client certificate is sent only
/// when both the chain and the key are present. Either one empty leaves the
/// default roots and no client identity, which is what an empty connector was.
fn tls_config(material: &TlsMaterial) -> std::result::Result<ureq::tls::TlsConfig, String> {
    let mut builder = ureq::tls::TlsConfig::builder()
        .provider(ureq::tls::TlsProvider::Rustls)
        .unversioned_rustls_crypto_provider(crate::tlsprovider::provider());
    if let Some(ca) = material.ca.as_deref() {
        if !ca.is_empty() {
            let certs = ureq_certs(&pem_ders(ca)?);
            builder = builder.root_certs(ureq::tls::RootCerts::Specific(Arc::new(certs)));
        }
    }
    if let (Some(cert), Some(key)) = (material.cert.as_deref(), material.key.as_deref()) {
        if !cert.is_empty() && !key.is_empty() {
            let certs = ureq_certs(&pem_ders(cert)?);
            let key = ureq_key(key)?;
            builder = builder.client_cert(Some(ureq::tls::ClientCert::new_with_certs(&certs, key)));
        }
    }
    Ok(builder.build())
}

fn ureq_certs(ders: &[CertificateDer<'static>]) -> Vec<ureq::tls::Certificate<'static>> {
    ders.iter().map(|der| ureq::tls::Certificate::from_der(der.as_ref()).to_owned()).collect()
}

fn ureq_key(pem_text: &str) -> std::result::Result<ureq::tls::PrivateKey<'static>, String> {
    // KeyKind is not exported, so the PEM parser is the public door. It
    // accepts PKCS#8, PKCS#1 and SEC1, the same three private_key() does.
    ureq::tls::PrivateKey::from_pem(pem_text.as_bytes()).map_err(|_| "the client key cannot be read".to_string())
}

fn private_key(pem_text: &str) -> std::result::Result<PrivateKeyDer<'static>, String> {
    let (tag, body) = if let Some(body) = pem_text.split("-----BEGIN PRIVATE KEY-----").nth(1) {
        ("pkcs8", body.split("-----END PRIVATE KEY-----").next().unwrap_or(""))
    } else if let Some(body) = pem_text.split("-----BEGIN RSA PRIVATE KEY-----").nth(1) {
        ("pkcs1", body.split("-----END RSA PRIVATE KEY-----").next().unwrap_or(""))
    } else if let Some(body) = pem_text.split("-----BEGIN EC PRIVATE KEY-----").nth(1) {
        ("sec1", body.split("-----END EC PRIVATE KEY-----").next().unwrap_or(""))
    } else {
        return Err("the client key cannot be read".to_string());
    };
    let compact: String = body.chars().filter(|ch| !ch.is_whitespace()).collect();
    let der = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, compact).map_err(|err| err.to_string())?;
    Ok(match tag {
        "pkcs8" => PrivateKeyDer::Pkcs8(der.into()),
        "sec1" => PrivateKeyDer::Sec1(der.into()),
        _ => PrivateKeyDer::Pkcs1(der.into()),
    })
}

/// Why `cert` (a PEM chain, leaf first) and `key` (PKCS#8, PKCS#1 or SEC1
/// PEM) cannot be a TLS client identity, or `None` when the TLS client
/// takes them: the same check the first connection would make, at
/// configuration time.
pub(crate) fn client_identity_problem(cert: &str, key: &str) -> Option<String> {
    let certs = match pem_ders(cert) {
        Ok(value) => value,
        Err(_) => return Some("the certificate holds no CERTIFICATE block".to_string()),
    };
    let key_der = match private_key(key) {
        Ok(value) => value,
        Err(err) => return Some(err),
    };
    let builder = match ClientConfig::builder_with_provider(crate::tlsprovider::provider()).with_safe_default_protocol_versions() {
        Ok(builder) => builder.with_root_certificates(RootCertStore::empty()),
        Err(err) => return Some(err.to_string()),
    };
    builder.with_client_auth_cert(certs, key_der).err().map(|err| err.to_string())
}

