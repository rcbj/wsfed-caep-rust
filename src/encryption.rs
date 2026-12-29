// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

use crate::error::{fail, Result};
use crate::names::{DS, XENC, XENC11};
use crate::xml;
use crate::cryptotable::{self, Kind, Provider};
use crate::xmlprovider;
use rsa::RsaPrivateKey;
use ua_cryptography_xml_c14n::roxmltree::Node;

/// The content ciphers accepted (each a row of cryptotable.rs).
fn cipher_of(alg: &str) -> Option<&'static str> {
    Some(match alg {
        "http://www.w3.org/2009/xmlenc11#aes128-gcm" => "aes-128-gcm",
        "http://www.w3.org/2009/xmlenc11#aes192-gcm" => "aes-192-gcm",
        "http://www.w3.org/2009/xmlenc11#aes256-gcm" => "aes-256-gcm",
        "http://www.w3.org/2001/04/xmlenc#aes128-cbc" => "aes-128-cbc",
        "http://www.w3.org/2001/04/xmlenc#aes192-cbc" => "aes-192-cbc",
        "http://www.w3.org/2001/04/xmlenc#aes256-cbc" => "aes-256-cbc",
        _ => return None,
    })
}

fn dec(message: impl Into<String>) -> crate::error::WsFedError {
    fail("decryption", message)
}

fn oaep_name(alg: &str) -> Option<&'static str> {
    Some(match alg {
        "http://www.w3.org/2000/09/xmldsig#sha1" => "sha1",
        "http://www.w3.org/2001/04/xmlenc#sha256" => "sha256",
        "http://www.w3.org/2001/04/xmldsig-more#sha384" => "sha384",
        "http://www.w3.org/2001/04/xmlenc#sha512" => "sha512",
        _ => return None,
    })
}

fn mgf_name(alg: &str) -> Option<&'static str> {
    Some(match alg {
        "http://www.w3.org/2009/xmlenc11#mgf1sha1" => "sha1",
        "http://www.w3.org/2009/xmlenc11#mgf1sha256" => "sha256",
        "http://www.w3.org/2009/xmlenc11#mgf1sha384" => "sha384",
        "http://www.w3.org/2009/xmlenc11#mgf1sha512" => "sha512",
        _ => return None,
    })
}

/// The key transport's policy, read before any key is used: RSA-OAEP only,
/// a digest this library knows, and one hash for the digest and MGF1. The
/// unwrap itself is bergshamra's (xmlprovider.rs).
fn check_transport(encrypted_key: Node) -> Result<()> {
    let method = xml::child(encrypted_key, XENC, "EncryptionMethod")?;
    let alg = method.and_then(|node| xml::attr(node, "Algorithm")).unwrap_or_default();
    if alg != "http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p" && alg != "http://www.w3.org/2009/xmlenc11#rsa-oaep" {
        let shown = if alg.is_empty() { "(none)".to_string() } else { alg.clone() };
        return Err(dec(format!("the content key is wrapped with {shown}; only RSA-OAEP is accepted")));
    }
    let mut digest_name = "sha1".to_string();
    if let Some(method) = method {
        if let Some(digest_method) = xml::child(method, DS, "DigestMethod")? {
            let digest_alg = xml::attr(digest_method, "Algorithm").unwrap_or_default();
            if !digest_alg.is_empty() {
                digest_name = oaep_name(&digest_alg).ok_or_else(|| dec(format!("the OAEP digest {digest_alg} is not supported")))?.to_string();
            }
        }
        let mut mgf = "sha1".to_string();
        if alg == "http://www.w3.org/2009/xmlenc11#rsa-oaep" {
            if let Some(mgf_el) = xml::child(method, XENC11, "MGF")? {
                let mgf_alg = xml::attr(mgf_el, "Algorithm").unwrap_or_default();
                if !mgf_alg.is_empty() {
                    mgf = mgf_name(&mgf_alg).ok_or_else(|| dec(format!("the OAEP mask generation function {mgf_alg} is not supported")))?.to_string();
                }
            }
        }
        if mgf != digest_name {
            return Err(dec(format!("OAEP with digest {digest_name} and MGF1 {mgf} is not supported; node:crypto uses one hash for both")));
        }
    }
    Ok(())
}

pub fn decrypt_element(encrypted: Node, key: &RsaPrivateKey) -> Result<String> {
    let data = if xml::is_el(encrypted, XENC, "EncryptedData") {
        encrypted
    } else {
        xml::child(encrypted, XENC, "EncryptedData")?.ok_or_else(|| dec(format!("<{}> has no EncryptedData", encrypted.tag_name().name())))?
    };
    let method = xml::child(data, XENC, "EncryptionMethod")?;
    let alg = method.and_then(|node| xml::attr(node, "Algorithm")).unwrap_or_default();
    if cipher_of(&alg).is_none() {
        let shown = if alg.is_empty() { "(none)".to_string() } else { alg };
        return Err(dec(format!("the content is encrypted with {shown}, which is not supported")));
    };
    let keys = xml::descendants(encrypted, XENC, "EncryptedKey");
    if keys.is_empty() {
        return Err(dec(format!("<{}> carries no EncryptedKey", encrypted.tag_name().name())));
    }
    check_transport(keys[0])?;
    let cipher_data = xml::child(data, XENC, "CipherData")?;
    let value = match cipher_data {
        Some(node) => xml::child(node, XENC, "CipherValue")?,
        None => None,
    };
    value.ok_or_else(|| dec("the content could not be decrypted"))?;
    // The provider is the algorithm table's (cryptotable.rs): every XML
    // Encryption row is bergshamra's.
    let standard = cryptotable::provider(Kind::XmlContent, &alg) == Some(Provider::Standard)
        && xml::child(keys[0], XENC, "EncryptionMethod")?.and_then(|node| xml::attr(node, "Algorithm")).is_some_and(|uri| cryptotable::provider(Kind::XmlKeyTransport, &uri) == Some(Provider::Standard));
    if !standard {
        return Err(dec("the content could not be decrypted"));
    }
    let shaped = encrypted_data_xml(data, keys[0]);
    let plain = xmlprovider::decrypt(&shaped, key).ok_or_else(|| dec("the content could not be decrypted"))?;
    String::from_utf8(plain).map_err(|err| dec(err.to_string()))
}

/// The element's XML text with every element declaring its own namespace,
/// and only the attributes without one. Only for the XML Encryption
/// structures handed to bergshamra, whose meaning does not depend on
/// prefixes or whitespace.
fn to_xml(node: Node, skip: Option<Node>, out: &mut String) {
    if skip.is_some_and(|s| s == node) {
        return;
    }
    let name = node.tag_name().name();
    out.push('<');
    out.push_str(name);
    out.push_str(" xmlns=\"");
    out.push_str(&xml::escape_xml(node.tag_name().namespace().unwrap_or("")));
    out.push('"');
    for attr in node.attributes() {
        if attr.namespace().is_some() {
            continue;
        }
        out.push(' ');
        out.push_str(attr.name());
        out.push_str("=\"");
        out.push_str(&xml::escape_xml(attr.value()));
        out.push('"');
    }
    out.push('>');
    let elements: Vec<Node> = node.children().filter(|c| c.is_element()).collect();
    if elements.is_empty() {
        out.push_str(&xml::escape_xml(&xml::text_of(node)));
    } else {
        for child in elements {
            to_xml(child, skip, out);
        }
    }
    out.push_str("</");
    out.push_str(name);
    out.push('>');
}

/// The EncryptedData as bergshamra reads it: its own children but any
/// KeyInfo, and a KeyInfo holding exactly the EncryptedKey the policy read.
fn encrypted_data_xml(data: Node, encrypted_key: Node) -> String {
    let mut out = String::new();
    out.push_str("<EncryptedData xmlns=\"");
    out.push_str(XENC);
    out.push('"');
    // The caller has already read Type and puts the plaintext back itself, so
    // bergshamra is handed opaque content: it then returns the decrypted
    // octets exactly, never a document it rewrote around them.
    for attr in data.attributes() {
        if attr.namespace().is_some() || matches!(attr.name(), "Type" | "MimeType") {
            continue;
        }
        out.push(' ');
        out.push_str(attr.name());
        out.push_str("=\"");
        out.push_str(&xml::escape_xml(attr.value()));
        out.push('"');
    }
    out.push_str(" MimeType=\"application/octet-stream\">");
    for child in data.children().filter(|c| c.is_element()) {
        if xml::is_el(child, DS, "KeyInfo") {
            continue;
        }
        if xml::is_el(child, XENC, "CipherData") {
            out.push_str("<KeyInfo xmlns=\"");
            out.push_str(DS);
            out.push_str("\">");
            to_xml(encrypted_key, None, &mut out);
            out.push_str("</KeyInfo>");
        }
        to_xml(child, None, &mut out);
    }
    out.push_str("</EncryptedData>");
    out
}
