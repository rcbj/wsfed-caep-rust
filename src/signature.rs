// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

use crate::error::{fail, Result};
use crate::names::{C14N10, C14N10_COMMENTS, DS, ENVELOPED, EXC_C14N, EXC_C14N_COMMENTS, RSA_SHA256};
use crate::xml::{self, XmlDoc};
use crate::xmlsigalg::{self, XmlKey, XML_METHOD_NAMES};
use crate::cryptotable::Provider;
use crate::xmlprovider::{self, C14nMode};
use rsa::RsaPrivateKey;
use ua_cryptography_xml_c14n::roxmltree::Node;
use ua_cryptography_xml_c14n::Algorithm;

/// A signing certificate and its public key: RSA, EC (P-256, P-384, P-521),
/// ML-DSA or SLH-DSA (src/xmlsigalg.rs).
#[derive(Clone)]
pub struct IdpCert {
    pub der: Vec<u8>,
    pub key: XmlKey,
}

fn digest_alg(uri: &str) -> Option<&'static str> {
    match uri {
        "http://www.w3.org/2001/04/xmlenc#sha256" => Some("sha256"),
        "http://www.w3.org/2001/04/xmldsig-more#sha384" => Some("sha384"),
        "http://www.w3.org/2001/04/xmlenc#sha512" => Some("sha512"),
        _ => None,
    }
}

fn is_transform(alg: &str) -> bool {
    matches!(alg, ENVELOPED | EXC_C14N | EXC_C14N_COMMENTS | C14N10 | C14N10_COMMENTS)
}

fn algorithm_of(parent: Node, local: &str) -> String {
    xml::child(parent, DS, local).ok().flatten().and_then(|node| xml::attr(node, "Algorithm")).unwrap_or_default()
}

fn prefixes_of(method: Option<Node>) -> Vec<String> {
    let Some(method) = method else { return Vec::new() };
    for child in method.children() {
        if child.is_element() && child.tag_name().name() == "InclusiveNamespaces" {
            return xml::attr(child, "PrefixList").unwrap_or_default().split_whitespace().map(|item| item.to_string()).collect();
        }
    }
    Vec::new()
}

/// The most ds:Signature elements a token may carry.
const MAX_SIGNATURES: usize = 2;

pub fn verify_signed(element: Node, certs: &[IdpCert], what: &str) -> Result<Option<String>> {
    let Some(sig_el) = xml::child(element, DS, "Signature")? else { return Ok(None) };
    let element_id = xml::attr(element, "ID").unwrap_or_default();
    if element_id.is_empty() {
        return Err(fail("signature", format!("{what} is signed but has no ID for the signature to refer to")));
    }
    // bergshamra verifies every ds:Signature in the document; a WS-Federation
    // token carries at most MAX_SIGNATURES (the assertion's, and one beside it).
    let all = element.document().descendants().filter(|n| xml::is_el(*n, DS, "Signature")).count();
    if all > MAX_SIGNATURES {
        return Err(fail("signature", format!("{what} is in a token with {all} signatures; at most {MAX_SIGNATURES} are accepted")));
    }
    let Some(signed_info) = xml::child(sig_el, DS, "SignedInfo")? else {
        return Err(fail("signature", format!("{what}'s signature has no SignedInfo")));
    };
    let c14n_alg = algorithm_of(signed_info, "CanonicalizationMethod");
    if Algorithm::from_uri(&c14n_alg).is_none() {
        let shown = if c14n_alg.is_empty() { "(none)".to_string() } else { c14n_alg };
        return Err(fail("signature", format!("{what}'s signature uses the canonicalization {shown}, which is refused")));
    }
    let sig_method = algorithm_of(signed_info, "SignatureMethod");
    // A SignatureMethod carries no parameters here: no HMAC output length,
    // and post-quantum XML signatures require the empty context.
    let methods = xml::children(signed_info, DS, "SignatureMethod");
    if methods.len() != 1 || methods[0].children().any(|c| c.is_element()) {
        return Err(fail("signature", format!("{what}'s SignatureMethod carries parameters, which are refused: post-quantum XML signatures require the empty context")));
    }
    if !xmlsigalg::is_method(&sig_method) {
        let shown = if sig_method.is_empty() { "(none)".to_string() } else { sig_method };
        return Err(fail("signature", format!("{what}'s signature uses {shown}, which is refused (accepted: {XML_METHOD_NAMES}; SHA-1 is not)")));
    }
    let refs = xml::children(signed_info, DS, "Reference");
    if refs.len() != 1 {
        return Err(fail("signature", format!("{}'s signature has {} references; exactly one is accepted", what, refs.len())));
    }
    let reference = refs[0];
    let uri = xml::attr(reference, "URI").unwrap_or_default();
    if uri != format!("#{element_id}") {
        let shown = if uri.is_empty() { "(nothing)".to_string() } else { uri };
        return Err(fail("signature", format!("{what}'s signature refers to {shown}, not to {what} itself (#{element_id})")));
    }
    let digest_method = algorithm_of(reference, "DigestMethod");
    if digest_alg(&digest_method).is_none() {
        let shown = if digest_method.is_empty() { "(none)".to_string() } else { digest_method };
        return Err(fail("signature", format!("{what}'s signature digests with {shown}, which is refused")));
    }
    let transforms = xml::child(reference, DS, "Transforms")?.map(|node| xml::children(node, DS, "Transform")).unwrap_or_default();
    for transform in &transforms {
        let alg = xml::attr(*transform, "Algorithm").unwrap_or_default();
        if !is_transform(&alg) {
            let shown = if alg.is_empty() { "(none)".to_string() } else { alg };
            return Err(fail("signature", format!("{what}'s signature uses the transform {shown}, which is refused")));
        }
    }
    if certs.is_empty() {
        return Err(fail("signature", format!("no signing certificate is known for the identity provider, so {what} cannot be verified")));
    }
    // XMLDSig 4.4.3.2: with no canonicalization Transform, the node-set is
    // serialized with inclusive Canonical XML 1.0 (iya-sts's ECDSA signatures
    // list only enveloped-signature).
    let mut ref_alg = C14N10.to_string();
    let mut prefixes = Vec::new();
    for transform in &transforms {
        let alg = xml::attr(*transform, "Algorithm").unwrap_or_default();
        if alg == ENVELOPED {
            continue;
        }
        if Algorithm::from_uri(&alg).is_some() {
            prefixes = prefixes_of(Some(*transform));
            ref_alg = alg;
        }
    }
    // The canonicalization, the digest, the SignatureValue and the key are the
    // provider's (cryptotable.rs); every SignatureMethod accepted is a
    // `Standard` row, verified by bergshamra. What comes back is the subtree it
    // verified, canonicalized as the Reference was.
    let output = C14nMode::from_uri(&ref_alg).ok_or_else(|| fail("signature", format!("canonicalization {ref_alg} is refused")))?;
    let source = element.document().input_text();
    let verified = match xmlprovider::signature_provider(&sig_method) {
        Some(Provider::Standard) => xmlprovider::verify_enveloped(source, &element_id, certs, output, &prefixes),
        _ => None,
    };
    match verified {
        Some(text) => Ok(Some(text)),
        None => Err(fail("signature", format!("{what}'s signature does not verify against the identity provider's certificate: the signature does not verify"))),
    }
}

pub fn sign_enveloped(xml: &str, element_id: &str, key: &RsaPrivateKey, cert_pem: &str) -> Result<String> {
    let doc = XmlDoc::parse(xml, "the signed element")?;
    let source = doc.text.as_str().to_string();
    let insert_at = doc.with(|root| -> Result<usize> {
        let target = xml::find_id(root, element_id).ok_or_else(|| fail("signature", format!("no element ID {element_id}")))?;
        Ok(match xml::child(target, crate::names::SAML, "Issuer")? {
            Some(issuer) => issuer.range().end,
            None => target.range().start,
        })
    })??;
    // rsa-sha256 is a `Standard` row (cryptotable.rs): bergshamra fills the
    // template's DigestValue and SignatureValue.
    let sig = signature_xml(element_id, cert_pem, "");
    let mut template = String::new();
    template.push_str(&source[..insert_at]);
    template.push_str(&sig);
    template.push_str(&source[insert_at..]);
    xmlprovider::sign_template(&template, key).map_err(|err| fail("signature", format!("the element could not be signed: {err}")))
}

fn signature_xml(element_id: &str, cert_pem: &str, digest: &str) -> String {
    format!(
        "<ds:Signature xmlns:ds=\"{DS}\"><ds:SignedInfo><ds:CanonicalizationMethod Algorithm=\"{EXC_C14N}\"/><ds:SignatureMethod Algorithm=\"{RSA_SHA256}\"/><ds:Reference URI=\"#{element_id}\"><ds:Transforms><ds:Transform Algorithm=\"{ENVELOPED}\"/><ds:Transform Algorithm=\"{EXC_C14N}\"/></ds:Transforms><ds:DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"/><ds:DigestValue>{digest}</ds:DigestValue></ds:Reference></ds:SignedInfo><ds:SignatureValue></ds:SignatureValue><ds:KeyInfo><ds:X509Data><ds:X509Certificate>{}</ds:X509Certificate></ds:X509Data></ds:KeyInfo></ds:Signature>",
        xml::pem_body(cert_pem)
    )
}
