// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

//! Every signature iya-sts can put on what this relying party receives: XML
//! signatures on assertions (`signature::verify_signed`, and through
//! `token::validate_token`) and JWS on Security Event Tokens
//! (`ssf::verify_compact_jws`), from the vectors in `src/tests/sig_interop/`
//! (see its README). Each allow-list must have a vector that verifies.

use crate::replay::MemoryReplayCache;
use crate::signature::{verify_signed, IdpCert};
use crate::ssf::{verify_compact_jws, JWS_ALGORITHMS};
use crate::token::{validate_token, TokenContext};
use crate::x509util::load_cert;
use crate::xml::XmlDoc;
use crate::xmlsigalg::{XML_METHODS, XML_METHOD_NAMES};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde_json::{json, Map, Value};
use std::path::PathBuf;

fn load(file: &str) -> Value {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src/tests/sig_interop").join(file);
    let text = std::fs::read_to_string(&path).unwrap_or_else(|err| panic!("{file}: {err}"));
    serde_json::from_str(&text).unwrap()
}

/// The vectors of `index.json` of one kind: (file, alg or method, expected valid).
fn vectors(kind: &str) -> Vec<(String, String, bool)> {
    let index = load("index.json");
    let name = if kind == "jws" { "alg" } else { "method" };
    index["vectors"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|one| one["kind"] == kind)
        .map(|one| (one["file"].as_str().unwrap().to_string(), one[name].as_str().unwrap().to_string(), one["expect"] == "valid"))
        .collect()
}

fn keys_of(vector: &Value) -> Vec<Map<String, Value>> {
    vector["jwks"]["keys"].as_array().unwrap().iter().map(|key| key.as_object().unwrap().clone()).collect()
}

fn document_of(vector: &Value) -> String {
    vector.get("assertion_xml").or_else(|| vector.get("response_xml")).and_then(|v| v.as_str()).unwrap().to_string()
}

/// The XML signature check on the signed element (the document element),
/// against the configured certificate only.
fn check_xml(xml: &str, certs: &[IdpCert]) -> crate::error::Result<Option<String>> {
    XmlDoc::parse(xml, "the vector")?.with(|root| verify_signed(root, certs, "the assertion"))?
}

#[test]
fn every_xml_vector_gets_its_expected_verdict() {
    let list = vectors("xml");
    assert!(list.len() >= 33, "{}", list.len());
    for (file, method, valid) in list {
        let vector = load(&file);
        assert_eq!(vector["method_uri"].as_str().map(|uri| XML_METHODS.contains(&uri)), Some(true), "{file}");
        let cert = load_cert(vector["certificate_pem"].as_str().unwrap()).unwrap_or_else(|err| panic!("{file}: {err}"));
        let result = check_xml(&document_of(&vector), &[cert]);
        if valid {
            let signed = result.unwrap_or_else(|err| panic!("{file} ({method}) must verify: {err}"));
            assert!(signed.is_some_and(|text| text.contains("NameID")), "{file}");
        } else {
            let err = result.err().unwrap_or_else(|| panic!("{file} ({method}) must be refused"));
            assert_eq!(err.code, "signature", "{file}: {err}");
            assert!(err.message.contains("does not verify"), "{file}: {err}");
        }
    }
}

/// The vector's assertion inside a WS-Trust 1.3 response, as `validate_token`
/// receives it.
fn rstr(assertion: &str) -> String {
    format!("<t:RequestSecurityTokenResponse xmlns:t=\"http://docs.oasis-open.org/ws-sx/ws-trust/200512\"><t:RequestedSecurityToken>{assertion}</t:RequestedSecurityToken></t:RequestSecurityTokenResponse>")
}

fn through_validate_token(file: &str) -> crate::error::WsFedError {
    let vector = load(file);
    let cert = load_cert(vector["certificate_pem"].as_str().unwrap()).unwrap();
    let certs = [cert];
    let replay = MemoryReplayCache::new(10);
    let ctx = TokenContext {
        realm: "https://receiver.example.test/ssf",
        reply_url: "https://receiver.example.test/wsfed",
        idp_entity_id: "https://sts.example.test/realms/interop",
        idp_certificates: &certs,
        decryption_key: None,
        clock_skew_ms: 0,
        want_assertions_encrypted: false,
        allow_cbc_encryption: false,
        replay: &replay,
        now: None,
    };
    // The vectors sign only the signature's subject matter; the claims checks
    // that follow (audience, subject confirmation, times) refuse them.
    validate_token(&rstr(&document_of(&vector)), &ctx).err().expect("the vector is not a complete WS-Federation token")
}

#[test]
fn validate_token_passes_the_signature_of_every_exclusive_c14n_method() {
    for (file, method, valid) in vectors("xml") {
        let vector = load(&file);
        if vector["signed_element"] != "Assertion" || method.starts_with("ecdsa") {
            continue;
        }
        let err = through_validate_token(&file);
        if valid {
            assert_ne!(err.code, "signature", "{file} ({method}): {err}");
        } else {
            assert_eq!(err.code, "signature", "{file} ({method}): {err}");
        }
    }
}

#[test]
fn an_ecdsa_assertion_inside_a_response_is_canonicalized_inclusively() {
    // iya-sts's ECDSA signatures list no canonicalization Transform, so the
    // reference is inclusive C14N 1.0 (XMLDSig 4.4.3.2): inside the response the
    // assertion picks up `xmlns:t`, and the digest no longer matches. This is
    // sig-interop-vectors/SPEC.md section 4, finding 1; it is not "fixed" here
    // by assuming exclusive c14n.
    for file in ["xml/ecdsa-sha256.json", "xml/ecdsa-sha384.json"] {
        let err = through_validate_token(file);
        assert_eq!(err.code, "signature", "{file}: {err}");
    }
}

#[test]
fn every_listed_xml_method_has_a_vector_that_verifies() {
    let list = vectors("xml");
    for uri in XML_METHODS {
        let passing = list.iter().filter(|(_, _, valid)| *valid).filter(|(file, _, _)| {
            let vector = load(file);
            vector["method_uri"] == json!(uri) && check_xml(&document_of(&vector), &[load_cert(vector["certificate_pem"].as_str().unwrap()).unwrap()]).is_ok()
        });
        assert!(passing.count() > 0, "{uri} is listed but no vector verifies");
    }
    assert_eq!(XML_METHOD_NAMES.split(", ").count(), XML_METHODS.len());
}

#[test]
fn an_xml_method_must_match_the_certificate_key() {
    // The ML-DSA-44 signature under the ML-DSA-65 URI, and the ECDSA P-256
    // signature checked with an RSA certificate, are refused.
    let vector = load("xml/ml-dsa-44.json");
    let doc = document_of(&vector).replace("xmldsig-more#ml-dsa-44", "xmldsig-more#ml-dsa-65");
    let err = check_xml(&doc, &[load_cert(vector["certificate_pem"].as_str().unwrap()).unwrap()]).err().unwrap();
    assert_eq!(err.code, "signature", "{err}");
    let ecdsa = load("xml/ecdsa-sha256.json");
    let rsa = load("xml/rsa-sha256.json");
    let err = check_xml(&document_of(&ecdsa), &[load_cert(rsa["certificate_pem"].as_str().unwrap()).unwrap()]).err().unwrap();
    assert!(err.message.contains("does not verify"), "{err}");
    // SHA-1 is refused by name.
    let sha1 = document_of(&rsa).replace("xmldsig-more#rsa-sha256", "xmldsig#rsa-sha1").replace("2001/04/xmldsig-more#rsa-sha1", "2000/09/xmldsig#rsa-sha1");
    let err = check_xml(&sha1, &[load_cert(rsa["certificate_pem"].as_str().unwrap()).unwrap()]).err().unwrap();
    assert!(err.message.contains("is refused"), "{err}");
}

#[test]
fn every_set_vector_gets_its_expected_verdict() {
    let list = vectors("jws");
    assert!(list.len() >= 140, "{}", list.len());
    for (file, alg, valid) in list {
        let vector = load(&file);
        let result = verify_compact_jws(vector["token"].as_str().unwrap(), &keys_of(&vector));
        if alg.starts_with("HS") {
            let err = result.err().unwrap();
            assert!(err.message.contains(&format!("signed with {alg}, which this receiver does not verify")), "{file}: {err}");
        } else if valid {
            let (header, payload) = result.unwrap_or_else(|err| panic!("{file} must verify: {err}"));
            assert_eq!(Value::Object(payload), vector["payload"], "{file}");
            assert_eq!(header["alg"], json!(alg), "{file}");
        } else {
            let err = result.err().unwrap_or_else(|| panic!("{file} must be refused"));
            assert_eq!(err.code, "signature", "{file}: {err}");
            assert!(err.message.contains("does not verify"), "{file}: {err}");
        }
    }
}

/// `Ed25519` as a JWS `alg` has no iya-sts vector (iya-sts uses RFC 9864 names
/// only in COSE), so this signs one.
fn ed25519_named_token() -> (String, Vec<Map<String, Value>>) {
    use ed25519_dalek::Signer;
    let b64 = |data: &[u8]| URL_SAFE_NO_PAD.encode(data);
    let key = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]);
    let input = format!("{}.{}", b64(br#"{"alg":"Ed25519","kid":"ed","typ":"secevent+jwt"}"#), b64(br#"{"iss":"https://sts.example.test"}"#));
    let token = format!("{input}.{}", b64(&key.sign(input.as_bytes()).to_bytes()));
    let jwk = json!({"kty": "OKP", "crv": "Ed25519", "kid": "ed", "use": "sig", "x": b64(key.verifying_key().as_bytes())});
    (token, vec![jwk.as_object().unwrap().clone()])
}

#[test]
fn every_listed_jws_algorithm_has_a_vector_that_verifies() {
    let list = vectors("jws");
    for alg in JWS_ALGORITHMS {
        if *alg == "Ed25519" {
            let (token, keys) = ed25519_named_token();
            verify_compact_jws(&token, &keys).unwrap();
            continue;
        }
        let passing = list.iter().filter(|(_, one, valid)| one == alg && *valid).filter(|(file, _, _)| {
            let vector = load(file);
            verify_compact_jws(vector["token"].as_str().unwrap(), &keys_of(&vector)).is_ok()
        });
        assert!(passing.count() > 0, "{alg} is listed but no vector verifies");
    }
    for alg in ["HS256", "none", "Ed448", "ESP256"] {
        assert!(!JWS_ALGORITHMS.contains(&alg), "{alg}");
    }
}

#[test]
fn eddsa_runs_the_curve_the_key_names() {
    for curve in ["ed25519", "ed448"] {
        let vector = load(&format!("jws/EdDSA-{curve}.json"));
        let token = vector["token"].as_str().unwrap();
        let mut keys = keys_of(&vector);
        verify_compact_jws(token, &keys).unwrap();
        keys[0].insert("crv".into(), json!(if curve == "ed25519" { "Ed448" } else { "Ed25519" }));
        assert!(verify_compact_jws(token, &keys).err().unwrap().message.contains("does not verify"), "{curve}");
    }
}

#[test]
fn composite_message_representatives_match_the_signer() {
    for (file, alg, valid) in vectors("jws") {
        let Some(comp) = crate::sigalg::composite(&alg) else { continue };
        if !valid {
            continue;
        }
        let vector = load(&file);
        let token = vector["token"].as_str().unwrap();
        let input = &token[..token.rfind('.').unwrap()];
        let built: String = crate::sigalg::composite_message(&comp, input.as_bytes()).iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(built, vector["composite"]["message_representative_hex"].as_str().unwrap(), "{file}");
    }
}

/// The same token with the last character of one base64url segment replaced
/// by the character that differs only in the bits after the last whole octet.
fn non_canonical(token: &str, segment: usize) -> Option<String> {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut parts: Vec<String> = token.split('.').map(str::to_string).collect();
    let part = &mut parts[segment];
    if part.len() % 4 == 0 {
        return None;
    }
    let last = part.pop()?;
    let value = ALPHABET.iter().position(|c| *c as char == last)?;
    part.push(ALPHABET[value ^ 1] as char);
    Some(parts.join("."))
}

#[test]
fn base64url_segments_are_decoded_strictly() {
    for alg in ["ES256", "ML-DSA-44"] {
        let vector = load(&format!("jws/{alg}.json"));
        let token = vector["token"].as_str().unwrap();
        let keys = keys_of(&vector);
        assert!(verify_compact_jws(token, &keys).is_ok(), "{alg}");
        for segment in 0..3 {
            if let Some(altered) = non_canonical(token, segment) {
                assert!(verify_compact_jws(&altered, &keys).is_err(), "{alg}: segment {segment} with a non-canonical last character verified");
            }
        }
        // A JWK member with a non-canonical last character is not a key.
        let mut bad = keys.clone();
        for key in &mut bad {
            for name in ["x", "n", "pub"] {
                if let Some(text) = key.get(name).and_then(|v| v.as_str()).map(str::to_string) {
                    if let Some(altered) = non_canonical(&text, 0) {
                        key.insert(name.to_string(), Value::String(altered));
                    }
                }
            }
        }
        assert!(verify_compact_jws(token, &bad).is_err(), "{alg}: a JWK with a non-canonical member verified");
    }
}

#[test]
fn a_signature_method_with_parameters_is_refused() {
    let vector = load("xml/ml-dsa-44.json");
    let document = document_of(&vector);
    let uri = vector["method_uri"].as_str().unwrap();
    let with_context = document.replacen(&format!("Algorithm=\"{uri}\"/>"), &format!("Algorithm=\"{uri}\"><x:MLDSAContextString xmlns:x=\"http://www.aleksey.com/xmlsec/2025/12/xmldsig-more#\">AAAA</x:MLDSAContextString></ds:SignatureMethod>"), 1);
    assert_ne!(with_context, document, "the vector's SignatureMethod is not self-closing");
    let cert = load_cert(vector["certificate_pem"].as_str().unwrap()).unwrap();
    let err = check_xml(&with_context, &[cert]).err().unwrap();
    assert_eq!(err.code, "signature", "{err}");
    assert!(err.message.contains("empty context"), "{err}");
}

#[test]
fn a_token_with_too_many_signatures_is_refused() {
    let vector = load("xml/rsa-sha256.json");
    let document = document_of(&vector);
    let junk = "<ds:Signature xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\"><ds:SignedInfo/></ds:Signature>";
    let at = document.rfind("</").unwrap();
    let crowded = format!("{}<x:Junk xmlns:x=\"urn:example:junk\">{}</x:Junk>{}", &document[..at], junk.repeat(50), &document[at..]);
    let cert = load_cert(vector["certificate_pem"].as_str().unwrap()).unwrap();
    let err = check_xml(&crowded, &[cert]).err().unwrap();
    assert_eq!(err.code, "signature", "{err}");
    assert!(err.message.contains("at most"), "{err}");
}
