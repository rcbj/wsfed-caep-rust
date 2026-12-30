// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

use crate::error::{fail, Result};
use crate::names::{DS, XENC, XENC11};
use crate::xml;
use crate::cryptotable::{self, Kind, Provider};
use crate::xmlprovider;
use rsa::RsaPrivateKey;
use ua_cryptography_xml_c14n::roxmltree::Node;

/// Every decryption failure after the policy has read the algorithms: a key
/// that does not unwrap, a content key of the wrong length, content that
/// does not decrypt or is not the UTF-8 XML element it should be.
pub const DECRYPT_FAILED: &str = "the content could not be decrypted";

/// The content ciphers accepted (each a row of cryptotable.rs): the key
/// length, and whether it is AES-GCM.
fn cipher_of(alg: &str) -> Option<(usize, bool)> {
    Some(match alg {
        "http://www.w3.org/2009/xmlenc11#aes128-gcm" => (16, true),
        "http://www.w3.org/2009/xmlenc11#aes192-gcm" => (24, true),
        "http://www.w3.org/2009/xmlenc11#aes256-gcm" => (32, true),
        "http://www.w3.org/2001/04/xmlenc#aes128-cbc" => (16, false),
        "http://www.w3.org/2001/04/xmlenc#aes192-cbc" => (24, false),
        "http://www.w3.org/2001/04/xmlenc#aes256-cbc" => (32, false),
        _ => return None,
    })
}

fn failed() -> crate::error::WsFedError {
    dec(DECRYPT_FAILED)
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
/// a digest this library knows, and one hash for the digest and MGF1. Only
/// one ds:DigestMethod and, for xmlenc11#rsa-oaep only, one xenc11:MGF may
/// be in the EncryptionMethod; any other child (an OAEPparams, an MGF under
/// rsa-oaep-mgf1p, a second DigestMethod) is refused, so the provider is
/// never handed a parameter this policy has not read. The unwrap itself is
/// bergshamra's (xmlprovider.rs). Returns the method, digest and MGF URIs.
fn check_transport(encrypted_key: Node) -> Result<(String, Option<String>, Option<String>)> {
    let method = xml::child(encrypted_key, XENC, "EncryptionMethod")?;
    let alg = method.and_then(|node| xml::attr(node, "Algorithm")).unwrap_or_default();
    if alg != "http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p" && alg != "http://www.w3.org/2009/xmlenc11#rsa-oaep" {
        let shown = if alg.is_empty() { "(none)".to_string() } else { alg.clone() };
        return Err(dec(format!("the content key is wrapped with {shown}; only RSA-OAEP is accepted")));
    }
    let (mut digest, mut mgf): (Option<String>, Option<String>) = (None, None);
    for c in method.map(|m| m.children().filter(|c| c.is_element()).collect::<Vec<_>>()).unwrap_or_default() {
        if xml::is_el(c, DS, "DigestMethod") && digest.is_none() {
            digest = Some(xml::attr(c, "Algorithm").unwrap_or_default());
        } else if alg == "http://www.w3.org/2009/xmlenc11#rsa-oaep" && xml::is_el(c, XENC11, "MGF") && mgf.is_none() {
            mgf = Some(xml::attr(c, "Algorithm").unwrap_or_default());
        } else {
            return Err(dec(format!("the key transport {alg} carries a <{}> that is not accepted; only one DigestMethod and, for xmlenc11#rsa-oaep, one MGF are", c.tag_name().name())));
        }
    }
    let digest = digest.filter(|uri| !uri.is_empty());
    let mgf = mgf.filter(|uri| !uri.is_empty());
    let digest_name = match &digest {
        Some(uri) => oaep_name(uri).ok_or_else(|| dec(format!("the OAEP digest {uri} is not supported")))?,
        None => "sha1",
    };
    let mgf_name = match &mgf {
        Some(uri) => mgf_name(uri).ok_or_else(|| dec(format!("the OAEP mask generation function {uri} is not supported")))?,
        None => "sha1",
    };
    if mgf_name != digest_name {
        return Err(dec(format!("OAEP with digest {digest_name} and MGF1 {mgf_name} is not supported; node:crypto uses one hash for both")));
    }
    Ok((alg, digest, mgf))
}

/// Decrypts an EncryptedAssertion, EncryptedAttribute, EncryptedID or bare
/// EncryptedData. AES-CBC is refused unless `allow_cbc` (the
/// `allowCbcEncryption` setting) is on.
pub fn decrypt_element(encrypted: Node, key: &RsaPrivateKey, allow_cbc: bool) -> Result<String> {
    let data = if xml::is_el(encrypted, XENC, "EncryptedData") {
        encrypted
    } else {
        xml::child(encrypted, XENC, "EncryptedData")?.ok_or_else(|| dec(format!("<{}> has no EncryptedData", encrypted.tag_name().name())))?
    };
    let method = xml::child(data, XENC, "EncryptionMethod")?;
    let alg = method.and_then(|node| xml::attr(node, "Algorithm")).unwrap_or_default();
    let Some((key_len, gcm)) = cipher_of(&alg) else {
        let shown = if alg.is_empty() { "(none)".to_string() } else { alg };
        return Err(dec(format!("the content is encrypted with {shown}, which is not supported")));
    };
    if !gcm && !allow_cbc {
        return Err(dec(format!("the content is encrypted with {alg} (AES-CBC), which is refused unless allowCbcEncryption is true; ask the identity provider for AES-GCM")));
    }
    let keys = xml::descendants(encrypted, XENC, "EncryptedKey");
    if keys.is_empty() {
        return Err(dec(format!("<{}> carries no EncryptedKey", encrypted.tag_name().name())));
    }
    let (transport, digest, mgf) = check_transport(keys[0])?;
    let cipher_value = |node: Node| -> Result<Option<String>> {
        Ok(match xml::child(node, XENC, "CipherData")? {
            Some(cipher_data) => xml::child(cipher_data, XENC, "CipherValue")?.map(xml::text_of),
            None => None,
        })
    };
    cipher_value(data)?.ok_or_else(failed)?;
    // The provider is the algorithm table's (cryptotable.rs): every XML
    // Encryption row is bergshamra's.
    let standard = cryptotable::provider(Kind::XmlContent, &alg) == Some(Provider::Standard)
        && cryptotable::provider(Kind::XmlKeyTransport, &transport) == Some(Provider::Standard);
    if !standard {
        return Err(failed());
    }
    let wrapped = cipher_value(keys[0])?.and_then(|text| xmlprovider::b64(&text)).ok_or_else(failed)?;
    // The content key must be exactly the content cipher's length; bergshamra
    // then decrypts the content with it alone.
    let content = xmlprovider::unwrap_oaep(key, &transport, digest.as_deref(), mgf.as_deref(), &wrapped).filter(|content| content.len() == key_len).ok_or_else(failed)?;
    let plain = xmlprovider::decrypt_with_content_key(&encrypted_data_xml(data), &content).ok_or_else(failed)?;
    let plain = String::from_utf8(plain).map_err(|_| failed())?;
    // The decrypted element is put back as it is; a document of its own (an
    // XML declaration, or a byte order mark) is not an element.
    let start = plain.trim_start();
    if start.starts_with('\u{FEFF}') || start.starts_with("<?xml") {
        return Err(failed());
    }
    Ok(plain)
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
/// KeyInfo, since the content key is handed over alone.
fn encrypted_data_xml(data: Node) -> String {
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
        to_xml(child, None, &mut out);
    }
    out.push_str("</EncryptedData>");
    out
}
