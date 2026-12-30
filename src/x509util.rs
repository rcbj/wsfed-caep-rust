// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

use crate::error::{fail, Result};
use crate::signature::IdpCert;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use chrono::{Datelike, Timelike};
use rsa::pkcs1::DecodeRsaPrivateKey;
use rsa::pkcs8::{DecodePrivateKey, EncodePrivateKey, EncodePublicKey};
use rsa::signature::{SignatureEncoding, Signer};
use rsa::{pkcs1v15::SigningKey, RsaPrivateKey};
use sha1::{Digest, Sha1};
use sha2::Sha256;
use x509_cert::der::Decode;
use x509_cert::ext::pkix::name::GeneralName;
use x509_cert::ext::pkix::SubjectAltName;
use x509_cert::Certificate;

pub struct KeyPair {
    pub private_key_pem: String,
    pub certificate_pem: String,
    pub certificate_der: Vec<u8>,
    pub private_key: RsaPrivateKey,
}

fn der_len(n: usize) -> Vec<u8> {
    if n < 0x80 {
        return vec![n as u8];
    }
    let mut raw = Vec::new();
    let mut value = n;
    while value > 0 {
        raw.insert(0, (value & 0xff) as u8);
        value >>= 8;
    }
    let mut out = vec![0x80 | raw.len() as u8];
    out.extend(raw);
    out
}

fn tlv(tag: u8, parts: &[&[u8]]) -> Vec<u8> {
    let mut body = Vec::new();
    for part in parts {
        body.extend_from_slice(part);
    }
    let mut out = vec![tag];
    out.extend(der_len(body.len()));
    out.extend(body);
    out
}

fn seq(parts: &[&[u8]]) -> Vec<u8> { tlv(0x30, parts) }
fn set(parts: &[&[u8]]) -> Vec<u8> { tlv(0x31, parts) }

fn oid(dotted: &str) -> Vec<u8> {
    let nums: Vec<u64> = dotted.split('.').map(|part| part.parse().unwrap_or(0)).collect();
    let mut body = vec![(nums[0] * 40 + nums[1]) as u8];
    for number in nums.iter().skip(2) {
        let mut chunk = vec![(number & 0x7f) as u8];
        let mut value = number >> 7;
        while value > 0 {
            chunk.insert(0, ((value & 0x7f) | 0x80) as u8);
            value >>= 7;
        }
        body.extend(chunk);
    }
    tlv(0x06, &[&body])
}

fn der_time(moment: chrono::DateTime<chrono::Utc>) -> Vec<u8> {
    let iso = moment.format("%Y%m%d%H%M%S").to_string() + "Z";
    if moment.year() < 2050 {
        tlv(0x17, &[&iso.as_bytes()[2..]])
    } else {
        tlv(0x18, &[iso.as_bytes()])
    }
}

fn der_header(data: &[u8], at: usize) -> (usize, usize) {
    let first = data[at + 1];
    if first < 0x80 {
        let start = at + 2;
        return (start, start + first as usize);
    }
    let count = (first & 0x7f) as usize;
    let mut length = 0usize;
    for i in 0..count {
        length = length * 256 + data[at + 2 + i] as usize;
    }
    let start = at + 2 + count;
    (start, start + length)
}

fn subject_public_key_bits(spki: &[u8]) -> Vec<u8> {
    let (body, _) = der_header(spki, 0);
    let (_, alg_end) = der_header(spki, body);
    let (bits_body, bits_end) = der_header(spki, alg_end);
    spki[bits_body + 1..bits_end].to_vec()
}

/// A Name of one or two RDNs: `OU=<unit>` (when given) then `CN=<common_name>`.
fn der_name(common_name: &str, unit: &str) -> Vec<u8> {
    let rdn = |attribute: &str, value: &str| set(&[&seq(&[&oid(attribute), &tlv(0x0c, &[value.as_bytes()])])]);
    if unit.is_empty() {
        seq(&[&rdn("2.5.4.3", common_name)])
    } else {
        seq(&[&rdn("2.5.4.11", unit), &rdn("2.5.4.3", common_name)])
    }
}

/// What a self-signed certificate is named: its common name, an optional
/// organizational unit, and an optional subjectAltName URI.
#[derive(Clone, Debug, Default)]
pub struct CertificateName {
    pub common_name: String,
    pub unit: String,
    pub uri: String,
}

pub fn create_self_signed_key_pair(common_name: &str, days: i64, bits: usize) -> Result<KeyPair> {
    create_named_key_pair(&CertificateName { common_name: common_name.to_string(), ..CertificateName::default() }, days, bits)
}

/// A new RSA key and a self-signed certificate named by `name`: the subject
/// `OU=<unit>, CN=<common_name>` (each at most 64 characters, RFC 5280's
/// upper bounds) and, with a `uri`, a subjectAltName carrying it.
pub fn create_named_key_pair(name: &CertificateName, days: i64, bits: usize) -> Result<KeyPair> {
    let clip = |text: &str| text.chars().take(64).collect::<String>();
    let common_name = clip(&name.common_name);
    let unit = clip(&name.unit);
    let days = if days <= 0 { 1095 } else { days };
    let bits = if bits == 0 { 3072 } else { bits };
    let private_key = RsaPrivateKey::new(&mut rand::rng(), bits).map_err(|err| fail("config", err.to_string()))?;
    let mut serial = rand::random::<[u8; 16]>();
    serial[0] &= 0x7f;
    if serial[0] == 0 { serial[0] = 1; }
    let not_before = chrono::Utc::now() - chrono::Duration::seconds(60);
    let not_before = not_before.with_nanosecond(0).unwrap_or(not_before);
    let not_after = not_before + chrono::Duration::days(days);
    let spki = private_key.to_public_key().to_public_key_der().map_err(|err| fail("config", err.to_string()))?.as_bytes().to_vec();
    let key_id = Sha1::digest(subject_public_key_bits(&spki)).to_vec();
    let ski = seq(&[&oid("2.5.29.14"), &tlv(0x04, &[&tlv(0x04, &[&key_id])])]);
    let aki_inner = seq(&[&tlv(0x80, &[&key_id])]);
    let aki = seq(&[&oid("2.5.29.35"), &tlv(0x04, &[&aki_inner])]);
    let bc = seq(&[&oid("2.5.29.19"), &tlv(0x01, &[&[0xff]]), &tlv(0x04, &[&seq(&[])])]);
    let ku = seq(&[&oid("2.5.29.15"), &tlv(0x01, &[&[0xff]]), &tlv(0x04, &[&tlv(0x03, &[&[0x05, 0xa0]])])]);
    // subjectAltName: one uniformResourceIdentifier ([6] IA5String).
    let san = (!name.uri.is_empty()).then(|| seq(&[&oid("2.5.29.17"), &tlv(0x04, &[&seq(&[&tlv(0x86, &[name.uri.as_bytes()])])])]));
    let extensions = match &san {
        Some(san) => tlv(0xa3, &[&seq(&[&ski, &aki, &bc, &ku, san])]),
        None => tlv(0xa3, &[&seq(&[&ski, &aki, &bc, &ku])]),
    };
    let sha256_rsa = seq(&[&oid("1.2.840.113549.1.1.11"), &[0x05, 0x00]]);
    let name = der_name(&common_name, &unit);
    let times = seq(&[&der_time(not_before), &der_time(not_after)]);
    let version = tlv(0xa0, &[&tlv(0x02, &[&[0x02]])]);
    let serial_der = tlv(0x02, &[&serial]);
    let tbs = seq(&[&version, &serial_der, &sha256_rsa, &name, &times, &name, &spki, &extensions]);
    let signing = SigningKey::<Sha256>::new(private_key.clone());
    let signature = signing.sign(&tbs).to_bytes();
    let bit = {
        let mut body = vec![0u8];
        body.extend_from_slice(&signature);
        tlv(0x03, &[&body])
    };
    let der = seq(&[&tbs, &sha256_rsa, &bit]);
    let certificate_pem = pem_encode("CERTIFICATE", &der)?;
    let pkcs8 = private_key.to_pkcs8_der().map_err(|err| fail("config", err.to_string()))?;
    let private_key_pem = pem_encode("PRIVATE KEY", pkcs8.as_bytes())?;
    Ok(KeyPair { private_key_pem, certificate_pem, certificate_der: der, private_key })
}

pub fn load_private_key(pem_text: &str) -> Result<RsaPrivateKey> {
    if !pem_text.contains("-----BEGIN ") {
        return Err(fail("config", "the private key or certificate cannot be read: not a PEM"));
    }
    RsaPrivateKey::from_pkcs8_pem(pem_text).or_else(|_| RsaPrivateKey::from_pkcs1_pem(pem_text)).map_err(|err| fail("config", format!("the private key or certificate cannot be read: {err}")))
}

pub fn load_cert(pem_text: &str) -> Result<IdpCert> {
    if !pem_text.contains("-----BEGIN ") {
        return Err(fail("config", "the private key or certificate cannot be read: not a PEM"));
    }
    let der = first_pem_block(pem_text).ok_or_else(|| fail("config", "the private key or certificate cannot be read: not a PEM"))?;
    cert_from_der(&der)
}

/// One PEM block (RFC 7468): base64 in 64-column lines, CRLF line endings,
/// byte for byte what `pem::encode` wrote. It fails only for a label RFC 7468
/// does not allow, which no caller here passes; the error is returned, never
/// an empty string.
pub(crate) fn pem_encode(label: &str, der: &[u8]) -> Result<String> {
    pem_rfc7468::encode_string(label, pem_rfc7468::LineEnding::CRLF, der).map_err(|err| fail("config", format!("a PEM block cannot be written: {err}")))
}

/// The contents of the first PEM block in `text`, read as tolerantly as
/// `pem::parse` read it: whatever comes before or after the block (the rest
/// of a chain, an explanatory line), and the base64 wrapped at any width or
/// not at all, with any mix of CRLF and LF, blank lines, indentation,
/// trailing spaces and no final newline; RFC 1421 headers (`Proc-Type: ...`
/// and the blank line after them) are set aside. Every ASCII whitespace
/// character in the body is dropped, and what is left is decoded strictly
/// (standard alphabet, padding required). `None` when there is no whole
/// block, the END label is not the BEGIN label, or the body is not base64.
fn first_pem_block(text: &str) -> Option<Vec<u8>> {
    const BEGIN: &str = "-----BEGIN ";
    const DASHES: &str = "-----";
    let rest = &text[text.find(BEGIN)? + BEGIN.len()..];
    let close = rest.find(DASHES)?;
    let label = &rest[..close];
    if label.is_empty() || label.contains(['\r', '\n']) {
        return None;
    }
    let after_begin = &rest[close + DASHES.len()..];
    let end_marker = format!("-----END {label}-----");
    let body = without_pem_headers(&after_begin[..after_begin.find(&end_marker)?]);
    let base64: String = body.chars().filter(|ch| !ch.is_ascii_whitespace()).collect();
    STANDARD.decode(base64).ok()
}

/// A PEM body without its RFC 1421 headers: when the first line that is not
/// blank holds a `:` (base64 never does), the lines up to and including the
/// next blank line are headers.
fn without_pem_headers(body: &str) -> &str {
    let mut lines = body.split_inclusive('\n');
    let mut offset = 0;
    let mut in_headers = false;
    for line in lines.by_ref() {
        let blank = line.trim().is_empty();
        if !in_headers {
            if blank {
                offset += line.len();
                continue;
            }
            if !line.contains(':') {
                return body;
            }
            in_headers = true;
        } else if blank {
            return &body[offset + line.len()..];
        }
        offset += line.len();
    }
    body
}

pub fn cert_from_der(der: &[u8]) -> Result<IdpCert> {
    Certificate::from_der(der).map_err(|err| fail("config", format!("the private key or certificate cannot be read: {err}")))?;
    // RSA, EC (P-256, P-384, P-521), ML-DSA-44/65/87 or SLH-DSA (src/xmlsigalg.rs).
    let key = crate::xmlsigalg::XmlKey::from_certificate(der)
        .ok_or_else(|| fail("config", "the private key or certificate cannot be read: its public key is not RSA, EC P-256/P-384/P-521, ML-DSA or SLH-DSA"))?;
    Ok(IdpCert { der: der.to_vec(), key })
}

pub fn cert_pem_body(der: &[u8]) -> String {
    STANDARD.encode(der)
}

pub fn subject_cn(der: &[u8]) -> String {
    let Ok(cert) = Certificate::from_der(der) else { return String::new() };
    let cn_oid = x509_cert::spki::ObjectIdentifier::new_unwrap("2.5.4.3");
    let cn = cert.tbs_certificate().subject().iter().find(|attribute| attribute.oid == cn_oid).and_then(attribute_text).unwrap_or("").to_string();
    cn
}

/// An attribute's value as text when it is one of the string types read as
/// text (NumericString, PrintableString, UTF8String, IA5String).
fn attribute_text(attribute: &x509_cert::attr::AttributeTypeAndValue) -> Option<&str> {
    use x509_cert::der::{Tag, Tagged};
    match attribute.value.tag() {
        Tag::NumericString | Tag::PrintableString | Tag::Utf8String | Tag::Ia5String => std::str::from_utf8(attribute.value.value()).ok(),
        _ => None,
    }
}

/// The subject as RFC 4514 writes it, most specific first (`CN=…, OU=…`).
pub fn subject_string(der: &[u8]) -> String {
    let Ok(cert) = Certificate::from_der(der) else { return String::new() };
    let mut parts: Vec<String> = Vec::new();
    for rdn in cert.tbs_certificate().subject().iter_rdn() {
        for attribute in rdn.iter() {
            let value = attribute_text(attribute).unwrap_or("").to_string();
            let label = match attribute.oid.to_string().as_str() {
                "2.5.4.3" => "CN".to_string(),
                "2.5.4.11" => "OU".to_string(),
                "2.5.4.10" => "O".to_string(),
                other => other.to_string(),
            };
            parts.push(format!("{label}={value}"));
        }
    }
    parts.reverse();
    parts.join(", ")
}

/// The subjectAltName URIs of a certificate.
pub fn subject_alt_uris(der: &[u8]) -> Vec<String> {
    let Ok(cert) = Certificate::from_der(der) else { return Vec::new() };
    let Ok(Some((_, san))) = cert.tbs_certificate().get_extension::<SubjectAltName>() else { return Vec::new() };
    san.0.iter().filter_map(|name| match name {
        GeneralName::UniformResourceIdentifier(uri) => Some(uri.as_str().to_string()),
        _ => None,
    }).collect()
}
