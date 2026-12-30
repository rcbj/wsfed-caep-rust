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
                    let plain = XmlDoc::parse(text, "the token").unwrap().with(|root| decrypt_element(root, &key, true)).unwrap().unwrap();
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
    let run = |text: &str, key: &rsa::RsaPrivateKey| XmlDoc::parse(text, "the token").unwrap().with(|root| decrypt_element(root, key, true)).unwrap();
    let gcm = encrypt(plain, "aes-256-gcm", "oaep256", "none").unwrap();
    assert!(run(&gcm, &key).is_ok());
    let wrong_key = run(&gcm, &other).unwrap_err();
    let cbc = encrypt(plain, "aes-128-cbc", "oaep256", "none").unwrap();
    assert!(run(&cbc, &key).is_ok());
    let wrong_length = run(&cbc.replacen("xmlenc#aes128-cbc", "xmlenc#aes256-cbc", 1), &key).unwrap_err();
    let at = gcm.rfind("</xenc:CipherValue>").unwrap() - 6;
    let flipped = if &gcm[at..at + 1] == "A" { "B" } else { "A" };
    let tampered = run(&format!("{}{}{}", &gcm[..at], flipped, &gcm[at + 1..]), &key).unwrap_err();
    // Not UTF-8, and not the XML element it should be: the same error.
    let not_utf8 = run(&by_hand(&[0xC3, 0x28], "http://www.w3.org/2009/xmlenc11#aes256-gcm", "<xenc:EncryptionMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p\"/>", 32, 32), &key).unwrap_err();
    let marked = run(&by_hand(format!("\u{feff}{plain}").as_bytes(), "http://www.w3.org/2009/xmlenc11#aes256-gcm", "<xenc:EncryptionMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p\"/>", 32, 32), &key).unwrap_err();
    let declared = run(&by_hand(format!("<?xml version=\"1.0\"?>{plain}").as_bytes(), "http://www.w3.org/2009/xmlenc11#aes256-gcm", "<xenc:EncryptionMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p\"/>", 32, 32), &key).unwrap_err();
    for err in [&wrong_length, &tampered, &not_utf8, &declared, &marked] {
        assert_eq!((err.code.as_str(), err.message.as_str()), (wrong_key.code.as_str(), wrong_key.message.as_str()));
    }
    assert_eq!(wrong_key.code, "decryption");
}

/// An EncryptedData made here: `wrapped_len` octets of content key wrapped
/// with RSA-OAEP (SHA-1) under `key_method`, the content encrypted with AES-GCM
/// or AES-128-CBC under the first `used` of them.
fn by_hand(plain: &[u8], cipher: &str, key_method: &str, wrapped_len: usize, used: usize) -> String {
    use aes_gcm::aead::Aead;
    use aes_gcm::KeyInit;
    use base64::Engine as _;
    use cipher::{BlockModeEncrypt, KeyIvInit};
    let b64 = |d: &[u8]| base64::engine::general_purpose::STANDARD.encode(d);
    let content_key = vec![5u8; wrapped_len];
    let private = load_private_key(rp_key()).unwrap();
    let public = rsa::RsaPublicKey::from(&private);
    let wrapped = public.encrypt(&mut rand::rng(), rsa::Oaep::<sha1::Sha1>::new(), &content_key).unwrap();
    let value = if cipher.ends_with("gcm") {
        let nonce = [7u8; 12];
        let mut out = nonce.to_vec();
        out.extend(aes_gcm::Aes256Gcm::new_from_slice(&content_key[..used]).unwrap().encrypt(&aes_gcm::Nonce::from(nonce), plain).unwrap());
        out
    } else {
        let iv = [3u8; 16];
        let pad = 16 - plain.len() % 16;
        let mut data = plain.to_vec();
        data.extend(vec![pad as u8; pad]);
        let len = data.len();
        cbc::Encryptor::<aes::Aes128>::new_from_slices(&content_key[..used], &iv).unwrap().encrypt_padded::<cipher::block_padding::NoPadding>(&mut data, len).unwrap();
        let mut out = iv.to_vec();
        out.extend(data);
        out
    };
    format!("<xenc:EncryptedData xmlns:xenc=\"http://www.w3.org/2001/04/xmlenc#\" Type=\"http://www.w3.org/2001/04/xmlenc#Element\"><xenc:EncryptionMethod Algorithm=\"{cipher}\"/><ds:KeyInfo xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\"><xenc:EncryptedKey>{key_method}<xenc:CipherData><xenc:CipherValue>{}</xenc:CipherValue></xenc:CipherData></xenc:EncryptedKey></ds:KeyInfo><xenc:CipherData><xenc:CipherValue>{}</xenc:CipherValue></xenc:CipherData></xenc:EncryptedData>", b64(&wrapped), b64(&value))
}

fn decrypt_by_hand(text: &str, allow_cbc: bool) -> crate::error::Result<String> {
    let key = load_private_key(rp_key()).unwrap();
    XmlDoc::parse(text, "the token").unwrap().with(|root| decrypt_element(root, &key, allow_cbc)).unwrap()
}

const MGF1P: &str = "<xenc:EncryptionMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p\"/>";
const AES128_CBC: &str = "http://www.w3.org/2001/04/xmlenc#aes128-cbc";
const PLAIN: &str = "<saml:Assertion xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" ID=\"_p\"/>";

#[test]
fn a_content_key_longer_than_the_cipher_needs_is_refused() {
    assert_eq!(decrypt_by_hand(&by_hand(PLAIN.as_bytes(), AES128_CBC, MGF1P, 16, 16), true).unwrap(), PLAIN);
    // 32 octets wrapped, the content under the first 16: refused, not cut down.
    let err = decrypt_by_hand(&by_hand(PLAIN.as_bytes(), AES128_CBC, MGF1P, 32, 16), true).unwrap_err();
    assert_eq!((err.code.as_str(), err.message.as_str()), ("decryption", crate::encryption::DECRYPT_FAILED));
}

#[test]
fn aes_cbc_needs_the_switch() {
    let err = decrypt_by_hand(&by_hand(PLAIN.as_bytes(), AES128_CBC, MGF1P, 16, 16), false).unwrap_err();
    assert!(err.message.contains("allowCbcEncryption"), "{err}");
}

#[test]
fn oaep_parameters_outside_the_policy_are_refused() {
    let ds = "<ds:DigestMethod xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\" Algorithm=\"http://www.w3.org/2000/09/xmldsig#sha1\"/>";
    let methods = [
        // An MGF under rsa-oaep-mgf1p, which fixes MGF1 with SHA-1.
        "<xenc:EncryptionMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p\"><xenc11:MGF xmlns:xenc11=\"http://www.w3.org/2009/xmlenc11#\" Algorithm=\"http://www.w3.org/2009/xmlenc11#mgf1sha1\"/></xenc:EncryptionMethod>".to_string(),
        // Two DigestMethods.
        format!("<xenc:EncryptionMethod Algorithm=\"http://www.w3.org/2009/xmlenc11#rsa-oaep\">{ds}{ds}</xenc:EncryptionMethod>"),
        // An OAEPparams label.
        "<xenc:EncryptionMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p\"><xenc:OAEPparams>AAAA</xenc:OAEPparams></xenc:EncryptionMethod>".to_string(),
    ];
    for method in methods {
        let err = decrypt_by_hand(&by_hand(PLAIN.as_bytes(), "http://www.w3.org/2009/xmlenc11#aes256-gcm", &method, 32, 32), false).unwrap_err();
        assert_eq!(err.code, "decryption", "{method}: {err}");
        assert!(err.message.contains("is not accepted"), "{method}: {err}");
    }
}
