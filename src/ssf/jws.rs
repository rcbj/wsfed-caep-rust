// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

use crate::error::{fail, Result};
use crate::sigalg;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde_json::{Map, Value};

/// Every JWS `alg` a Security Event Token may carry: RSA (PKCS#1 v1.5 and PSS),
/// ECDSA on P-256, P-384, P-521 and secp256k1, EdDSA on Ed25519 and Ed448 (the
/// key's `crv` decides), ML-DSA, SLH-DSA and the composite ML-DSA algorithms.
pub const JWS_ALGORITHMS: &[&str] = sigalg::JWS_ASYMMETRIC;

fn b64url(value: &str, what: &str) -> Result<Vec<u8>> {
    if !value.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_') {
        return Err(fail("signature", format!("the SET's {what} is not base64url")));
    }
    URL_SAFE_NO_PAD.decode(value).map_err(|_| fail("signature", format!("the SET's {what} is not base64url")))
}

fn object_of(raw: &[u8]) -> Result<Map<String, Value>> {
    match serde_json::from_slice(raw) {
        Ok(Value::Object(map)) => Ok(map),
        _ => Err(fail("signature", "the SET's header or payload is not JSON")),
    }
}

fn text_of(map: &Map<String, Value>, key: &str) -> String {
    map.get(key).and_then(|value| value.as_str()).unwrap_or("").to_string()
}

pub fn verify_compact_jws(token: &str, keys: &[Map<String, Value>]) -> Result<(Map<String, Value>, Map<String, Value>)> {
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 {
        return Err(fail("signature", "the SET is not a compact JWS"));
    }
    let header = object_of(&b64url(parts[0], "header")?)?;
    let payload = object_of(&b64url(parts[1], "payload")?)?;
    let alg = text_of(&header, "alg");
    let kty = if JWS_ALGORITHMS.contains(&alg.as_str()) { sigalg::key_type(&alg) } else { None };
    let Some(kty) = kty else {
        let shown = if alg.is_empty() { "(no alg)".to_string() } else { alg };
        return Err(fail("signature", format!("the SET is signed with {shown}, which this receiver does not verify ({})", sigalg::listed(JWS_ALGORITHMS))));
    };
    if header.contains_key("crit") {
        return Err(fail("signature", "the SET's header has a crit member this receiver does not understand"));
    }
    let kid = text_of(&header, "kid");
    let mut candidates = Vec::new();
    for key in keys {
        if !kid.is_empty() && text_of(key, "kid") != kid { continue; }
        if text_of(key, "kty") != kty { continue; }
        let use_name = text_of(key, "use");
        if !use_name.is_empty() && use_name != "sig" { continue; }
        let key_alg = text_of(key, "alg");
        if !key_alg.is_empty() && key_alg != alg { continue; }
        candidates.push(key);
    }
    if candidates.is_empty() {
        let suffix = if kid.is_empty() { String::new() } else { format!(" with kid {kid}") };
        return Err(fail("signature", format!("the transmitter publishes no {kty} signing key{suffix}")));
    }
    b64url(parts[2], "signature")?;
    // The provider (josekit, or this crate's own code for the algorithms
    // josekit lacks) is the algorithm table's choice: joseprovider.rs.
    for jwk in candidates {
        if kty == "RSA" && rsa_bits(jwk) < sigalg::RSA_MIN_BITS {
            continue;
        }
        if crate::joseprovider::verify_compact(token, jwk, &alg) {
            return Ok((header, payload));
        }
    }
    Err(fail("signature", "the SET's signature does not verify against the transmitter's keys"))
}

/// The size of an RSA JWK's modulus `n` in bits (whole octets), 0 without one.
fn rsa_bits(jwk: &Map<String, Value>) -> usize {
    let n = jwk.get("n").and_then(|v| v.as_str()).and_then(|v| URL_SAFE_NO_PAD.decode(v).ok()).unwrap_or_default();
    let n: &[u8] = &n[n.iter().take_while(|b| **b == 0).count()..];
    // As rsa::RsaPublicKey::size(): whole octets of the modulus.
    n.len() * 8
}
