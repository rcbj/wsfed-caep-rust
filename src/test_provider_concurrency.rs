// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

//! Both providers at once: threads released together by a barrier verify JWS
//! (josekit, and this crate's own post-quantum verifier through josekit's
//! trait), XML signatures (bergshamra) and decrypt XML Encryption
//! (bergshamra), with the iya-sts vectors, and every one must get the answer
//! it gets alone. Neither library keeps a registry this crate writes to; each
//! call builds its own verifier, key manager and context.

use std::path::PathBuf;
use std::sync::{Arc, Barrier};

use serde_json::{Map, Value};

use crate::cryptotable::{self, Kind, Provider};
use crate::encryption::decrypt_element;
use crate::signature::verify_signed;
use crate::ssf::verify_compact_jws;
use crate::test_support::{encrypt, rp_key};
use crate::x509util::{load_cert, load_private_key};
use crate::xml::XmlDoc;

fn load(file: &str) -> Value {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src/tests/sig_interop").join(file);
    serde_json::from_str(&std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{file}: {e}"))).unwrap()
}

fn keys_of(vector: &Value) -> Vec<Map<String, Value>> {
    vector["jwks"]["keys"].as_array().unwrap().iter().map(|key| key.as_object().unwrap().clone()).collect()
}

#[test]
fn standard_and_iya_algorithms_verify_and_decrypt_in_parallel() {
    let jws: Vec<(String, Value)> = ["ES256", "RS256", "ML-DSA-44", "ML-DSA-65-ES256-draft07"].iter().map(|alg| (alg.to_string(), load(&format!("jws/{alg}.json")))).collect();
    let xml: Vec<Value> = ["rsa-sha256", "ecdsa-sha256", "ml-dsa-44"].iter().map(|m| load(&format!("xml/{m}.json"))).collect();
    let encrypted: Vec<String> = ["aes-256-gcm", "aes-128-cbc"].iter().map(|c| encrypt("<saml:Assertion xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" ID=\"_p\"/>", c, "oaep256", "none").unwrap()).collect();
    assert_eq!(cryptotable::provider(Kind::Jws, "ES256"), Some(Provider::Standard));
    assert_eq!(cryptotable::provider(Kind::Jws, "ML-DSA-44"), Some(Provider::Iya));
    let data = Arc::new((jws, xml, encrypted));
    let threads = 8;
    let barrier = Arc::new(Barrier::new(threads));
    let handles: Vec<_> = (0..threads)
        .map(|n| {
            let data = Arc::clone(&data);
            let barrier = Arc::clone(&barrier);
            std::thread::spawn(move || {
                let (jws, xml, encrypted) = &*data;
                let key = load_private_key(rp_key()).unwrap();
                barrier.wait();
                for round in 0..3 {
                    let (alg, vector) = &jws[(n + round) % jws.len()];
                    verify_compact_jws(vector["token"].as_str().unwrap(), &keys_of(vector)).unwrap_or_else(|e| panic!("{alg}: {e}"));
                    let vector = &xml[(n + round) % xml.len()];
                    let document = vector.get("assertion_xml").or_else(|| vector.get("response_xml")).and_then(|v| v.as_str()).unwrap();
                    let cert = load_cert(vector["certificate_pem"].as_str().unwrap()).unwrap();
                    let signed = XmlDoc::parse(document, "the vector").unwrap().with(|root| verify_signed(root, &[cert], "the assertion")).unwrap().unwrap();
                    assert!(signed.is_some_and(|text| text.contains("NameID")));
                    let text = &encrypted[(n + round) % encrypted.len()];
                    let plain = XmlDoc::parse(text, "the token").unwrap().with(|root| decrypt_element(root, &key)).unwrap().unwrap();
                    assert!(plain.contains("_p"), "{plain}");
                }
            })
        })
        .collect();
    for handle in handles {
        handle.join().expect("a thread failed");
    }
}

/// Every decryption failure gives the one error: the content key does not
/// unwrap (another key), the content key is the wrong length for the cipher,
/// the content does not decrypt.
#[test]
fn every_decryption_failure_is_the_same_error() {
    let plain = "<saml:Assertion xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" ID=\"_p\"/>";
    let key = load_private_key(rp_key()).unwrap();
    let other = load_private_key(crate::test_support::idp_key()).unwrap();
    let run = |text: &str, key: &rsa::RsaPrivateKey| XmlDoc::parse(text, "the token").unwrap().with(|root| decrypt_element(root, key)).unwrap();
    let gcm = encrypt(plain, "aes-256-gcm", "oaep256", "none").unwrap();
    assert!(run(&gcm, &key).is_ok());
    let wrong_key = run(&gcm, &other).unwrap_err();
    let cbc = encrypt(plain, "aes-128-cbc", "oaep256", "none").unwrap();
    assert!(run(&cbc, &key).is_ok());
    let wrong_length = run(&cbc.replacen("xmlenc#aes128-cbc", "xmlenc#aes256-cbc", 1), &key).unwrap_err();
    let at = gcm.rfind("</xenc:CipherValue>").unwrap() - 6;
    let flipped = if &gcm[at..at + 1] == "A" { "B" } else { "A" };
    let tampered = run(&format!("{}{}{}", &gcm[..at], flipped, &gcm[at + 1..]), &key).unwrap_err();
    for err in [&wrong_length, &tampered] {
        assert_eq!((err.code.as_str(), err.message.as_str()), (wrong_key.code.as_str(), wrong_key.message.as_str()));
    }
    assert_eq!(wrong_key.code, "decryption");
}
