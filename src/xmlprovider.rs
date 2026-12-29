// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

//! The XML provider: XML Signature and XML Encryption by bergshamra (its
//! RustCrypto provider) for the rows of the algorithm table
//! (`cryptotable.rs`). Every XML row is a `Standard` row today.
//!
//! The policy above it is the callers': `signature.rs` (exactly one
//! Reference, to the element being consumed, the method, digest,
//! canonicalization and transform allow-lists, only the identity provider's
//! configured certificates) and `encryption.rs` (which algorithms, OAEP with
//! one hash, the content key's length). What this module adds is the
//! library's own checks, switched to their strictest: only the keys it is
//! given (`trusted_keys_only`, never a KeyInfo certificate), the
//! reference-position check against signature wrapping
//! (`strict_verification`), duplicate IDs refused, and the element handed
//! back is the subtree the library reports it verified.

pub(crate) use bergshamra::c14n::C14nMode;
use bergshamra::dsig::verify::verify_all_document_with_source;
use bergshamra::keys::loader;
use bergshamra::xml::{uppsala, NodeId, NodeSet};
use bergshamra::{DsigContext, EncContext, Key, KeysManager, VerifyResult};
use rsa::pkcs8::{EncodePrivateKey, LineEnding};
use rsa::RsaPrivateKey;

use crate::cryptotable::{self, Kind, Provider};
use crate::names::DS;
use crate::sigalg::RSA_MIN_BITS;
use crate::signature::IdpCert;
use crate::xmlsigalg::XmlKey;

/// The attributes that carry an ID. bergshamra refuses a document in which
/// one value is carried twice, across all of them.
const ID_ATTRIBUTES: &[&str] = &["ID", "Id", "id", "AssertionID"];

/// The provider of a SignatureMethod.
pub(crate) fn signature_provider(method: &str) -> Option<Provider> {
    cryptotable::provider(Kind::XmlSignature, method)
}

/// Whether a configured certificate may verify anything: RSA of
/// RSA_MIN_BITS or more, or any other key type the metadata reader accepted.
fn usable(cert: &IdpCert) -> bool {
    match &cert.key {
        XmlKey::Rsa(key) => {
            use rsa::traits::PublicKeyParts;
            key.size() * 8 >= RSA_MIN_BITS
        }
        _ => true,
    }
}

fn is(doc: &uppsala::Document<'_>, id: NodeId, ns: &str, name: &str) -> bool {
    doc.element_qname_parts(id).is_some_and(|(_, n, l)| n.unwrap_or("") == ns && l == name)
}

fn carries_id(doc: &uppsala::Document<'_>, id: NodeId, value: &str) -> bool {
    doc.element(id).is_some_and(|el| ID_ATTRIBUTES.iter().any(|name| el.get_attribute(name) == Some(value)))
}

/// Verifies the enveloped signature of the element with `element_id` in the
/// document `xml` against the configured certificates, with bergshamra.
/// `Some` is the element's canonical form in `output` (with `prefixes` for an
/// exclusive form), without that signature, taken from the node bergshamra
/// resolved and verified; `None` means it does not verify.
pub(crate) fn verify_enveloped(xml: &str, element_id: &str, certs: &[IdpCert], output: C14nMode, prefixes: &[String]) -> Option<String> {
    let keys: Vec<Key> = certs.iter().filter(|cert| usable(cert)).filter_map(|cert| match loader::load_x509_cert_der(&cert.der) { Ok(k) => Some(k), Err(e) => { eprintln!("DEBUG-BERGSHAMRA cert load: {e}"); None } }).collect();
    if keys.is_empty() {
        eprintln!("DEBUG-BERGSHAMRA no keys from {} certs", certs.len());
        return None;
    }
    let mut manager = KeysManager::new();
    manager.add_keys(keys);
    let mut ctx = DsigContext::new(manager).with_trusted_keys_only(true).with_strict_verification(true).with_require_reference_digests(true);
    for name in ID_ATTRIBUTES {
        ctx.add_id_attr(name);
    }
    let doc = match uppsala::parse(xml) { Ok(d) => d, Err(e) => { eprintln!("DEBUG-BERGSHAMRA parse: {e}"); return None; } };
    let mut elements = doc.descendants(doc.root()).into_iter().filter(|id| carries_id(&doc, *id, element_id));
    let Some(element) = elements.next() else {
        eprintln!("DEBUG-BERGSHAMRA no element {element_id}");
        return None;
    };
    if elements.next().is_some() {
        eprintln!("DEBUG-BERGSHAMRA two elements");
        return None;
    }
    let signatures: Vec<NodeId> = doc.children(element).into_iter().filter(|id| is(&doc, *id, DS, "Signature")).collect();
    let [signature] = signatures[..] else { eprintln!("DEBUG-BERGSHAMRA signatures {}", signatures.len()); return None };
    let results = match verify_all_document_with_source(&ctx, &doc, Some(xml)) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("DEBUG-BERGSHAMRA verify_all error: {e}");
            return None;
        }
    };
    eprintln!("DEBUG-BERGSHAMRA element={element:?} signature={signature:?} results={results:?}");
    let want_uri = format!("#{element_id}");
    let verified = results.iter().any(|result| match result {
        VerifyResult::Valid { signature_node, references, .. } => {
            *signature_node == signature
                && references.len() == 1
                && references[0].uri == want_uri
                && references[0].resolved_node == Some(element)
                && references[0].digest_verified
        }
        _ => false,
    });
    if !verified {
        eprintln!("DEBUG-BERGSHAMRA not matched");
        return None;
    }
    let tree = if output.with_comments() { NodeSet::tree_with_comments(element, &doc) } else { NodeSet::tree_without_comments(element, &doc) };
    let subtree = tree.subtract(&NodeSet::tree_with_comments(signature, &doc));
    let bytes = bergshamra::c14n::canonicalize_doc(&doc, output, Some(&subtree), prefixes).ok()?;
    String::from_utf8(bytes).ok()
}

fn rsa_key(key: &RsaPrivateKey) -> Option<Key> {
    let pem = key.to_pkcs8_pem(LineEnding::LF).ok()?;
    loader::load_pem_auto(pem.as_bytes(), None).ok()
}

/// Signs a template (a `ds:Signature` with an empty DigestValue and
/// SignatureValue, enveloped in the element it refers to) with bergshamra.
pub(crate) fn sign_template(template: &str, key: &RsaPrivateKey) -> Result<String, String> {
    let mut manager = KeysManager::new();
    manager.add_key(rsa_key(key).ok_or("the XML library cannot read the RSA key")?);
    let mut ctx = DsigContext::new(manager);
    for name in ID_ATTRIBUTES {
        ctx.add_id_attr(name);
    }
    bergshamra::sign(&ctx, template).map_err(|e| e.to_string())
}

/// Decrypts a document whose root is an `xenc:EncryptedData` (its
/// EncryptedKey in its KeyInfo) with the relying party's RSA key, by
/// bergshamra. `None` is every failure.
pub(crate) fn decrypt(xml: &str, key: &RsaPrivateKey) -> Option<Vec<u8>> {
    let mut manager = KeysManager::new();
    manager.add_key(rsa_key(key)?);
    let ctx = EncContext::new(manager).with_disable_cipher_reference(true);
    bergshamra::decrypt_to_bytes(&ctx, xml).ok()
}
