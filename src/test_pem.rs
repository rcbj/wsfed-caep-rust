// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

//! The PEM reading of `load_cert`, which must be as tolerant as `pem::parse`
//! was, and the refusal of certificates that are not strict DER.

use crate::x509util::{self, create_self_signed_key_pair};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use std::sync::OnceLock;
use x509_parser::certificate::X509Certificate;
use x509_parser::prelude::FromDer;

fn good() -> &'static x509util::KeyPair {
    static PAIR: OnceLock<x509util::KeyPair> = OnceLock::new();
    PAIR.get_or_init(|| create_self_signed_key_pair("pem reading", 30, 2048).unwrap())
}

fn lines(der: &[u8], width: usize) -> Vec<String> {
    let text = STANDARD.encode(der);
    text.as_bytes().chunks(width).map(|chunk| String::from_utf8(chunk.to_vec()).unwrap()).collect()
}

fn block(body: &[String], eol: &str) -> String {
    format!("-----BEGIN CERTIFICATE-----{eol}{}{eol}-----END CERTIFICATE-----{eol}", body.join(eol))
}

/// pem_encode writes what pem::encode wrote: 64 columns, CRLF, a final CRLF.
#[test]
fn pem_encode_writes_64_columns_and_crlf() {
    let der = &good().certificate_der;
    assert_eq!(x509util::pem_encode("CERTIFICATE", der).unwrap(), block(&lines(der, 64), "\r\n"));
    assert_eq!(good().certificate_pem, block(&lines(der, 64), "\r\n"));
}

#[test]
fn load_cert_reads_every_layout_pem_parse_read() {
    let der = &good().certificate_der;
    let l64 = lines(der, 64);
    let other = create_self_signed_key_pair("second in the chain", 30, 2048).unwrap();
    let mixed: String = {
        let mut out = String::from("-----BEGIN CERTIFICATE-----\r\n");
        for (index, line) in l64.iter().enumerate() {
            out.push_str(line);
            out.push_str(if index % 2 == 0 { "\n" } else { "\r\n" });
        }
        out + "-----END CERTIFICATE-----\n"
    };
    let uneven: Vec<String> = {
        let text = STANDARD.encode(der);
        let (a, b) = text.split_at(10);
        let (b, c) = b.split_at(100);
        [a, b, c].iter().map(|part| part.to_string()).collect()
    };
    let cases: Vec<(&str, String)> = vec![
        ("64 columns, CRLF", block(&l64, "\r\n")),
        ("64 columns, LF", block(&l64, "\n")),
        ("76 columns", block(&lines(der, 76), "\n")),
        ("a single line", block(&lines(der, usize::MAX), "\n")),
        ("CRLF and LF mixed", mixed),
        ("lines of uneven width", block(&uneven, "\n")),
        ("leading text", format!("subject=CN=pem reading\nissuer=CN=pem reading\n{}", block(&l64, "\n"))),
        ("a chain: the first block", format!("{}{}", block(&l64, "\n"), other.certificate_pem)),
        ("no final newline", block(&l64, "\n").trim_end().to_string()),
        ("trailing spaces", block(&l64.iter().map(|line| format!("{line}  \t")).collect::<Vec<_>>(), "\n")),
        ("indented lines", block(&l64.iter().map(|line| format!("    {line}")).collect::<Vec<_>>(), "\n")),
        ("a blank line after BEGIN", block(&l64, "\n").replacen("-----\n", "-----\n\n", 1)),
        ("blank lines inside", block(&l64, "\n\n")),
        ("RFC 1421 headers", block(&l64, "\n").replacen("-----\n", "-----\nProc-Type: 4,CRL\nComment: a header\n\n", 1)),
    ];
    for (what, text) in cases {
        let cert = x509util::load_cert(&text).unwrap_or_else(|err| panic!("{what}: {err:?}"));
        assert_eq!(&cert.der, der, "{what}");
    }
}

#[test]
fn load_cert_refuses_what_is_not_a_whole_pem_block() {
    let der = &good().certificate_der;
    let pem = block(&lines(der, 64), "\n");
    let unpadded = STANDARD.encode(&der[..der.len() - 1]).trim_end_matches('=').to_string();
    let cases = [
        ("no END", pem.replace("-----END CERTIFICATE-----", "")),
        ("an END of another label", pem.replace("-----END CERTIFICATE-----", "-----END PRIVATE KEY-----")),
        ("a character outside base64", pem.replacen("\n", "\n!", 1)),
        ("base64 without its padding", format!("-----BEGIN CERTIFICATE-----\n{unpadded}\n-----END CERTIFICATE-----\n")),
        ("an empty label", pem.replace("CERTIFICATE", "")),
    ];
    for (what, text) in cases {
        assert!(x509util::load_cert(&text).is_err(), "{what}");
    }
}

#[test]
fn certificates_that_are_not_strict_der_are_refused() {
    let good = &good().certificate_der;
    assert!(x509util::cert_from_der(good).is_ok());
    for (what, der) in not_strict_der(good) {
        assert!(x509util::cert_from_der(&der).is_err(), "a certificate that is not strict DER was read: {what}");
        assert!(X509Certificate::from_der(&der).is_ok(), "x509-parser also refuses {what}: this case is no change from before 0.3.0");
    }
    for (what, der) in still_read(good) {
        assert!(x509util::cert_from_der(&der).is_ok(), "{what}");
    }
}

// ---- taking a certificate apart and putting it back ---------------------------
//
// The certificates below are a good one with one field re-encoded. Nothing
// here signs again: the parse is what is pinned, not the signature.

/// One DER TLV of `der`: its tag, its contents, and what follows it.
fn read_tlv(der: &[u8]) -> (u8, &[u8], &[u8]) {
    let (length, header) = if der[1] < 0x80 {
        (der[1] as usize, 2)
    } else {
        let count = (der[1] & 0x7f) as usize;
        (der[2..2 + count].iter().fold(0usize, |length, byte| length << 8 | *byte as usize), 2 + count)
    };
    (der[0], &der[header..header + length], &der[header + length..])
}

/// The whole TLVs inside `contents`, in order.
fn children(mut contents: &[u8]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    while !contents.is_empty() {
        let (_, _, rest) = read_tlv(contents);
        out.push(contents[..contents.len() - rest.len()].to_vec());
        contents = rest;
    }
    out
}

fn tlv(tag: u8, contents: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    if contents.len() < 0x80 {
        out.push(contents.len() as u8);
    } else {
        let bytes: Vec<u8> = contents.len().to_be_bytes().into_iter().skip_while(|byte| *byte == 0).collect();
        out.push(0x80 | bytes.len() as u8);
        out.extend(bytes);
    }
    out.extend_from_slice(contents);
    out
}

/// The TBSCertificate's fields: version, serial, signature algorithm,
/// issuer, validity, subject, public key, extensions.
fn tbs_fields(cert: &[u8]) -> Vec<Vec<u8>> {
    let (_, body, _) = read_tlv(cert);
    let parts = children(body);
    let (_, tbs, _) = read_tlv(&parts[0]);
    children(tbs)
}

/// `cert` with TBSCertificate field `index` replaced.
fn with_tbs_field(cert: &[u8], index: usize, field: Vec<u8>) -> Vec<u8> {
    let (_, body, _) = read_tlv(cert);
    let mut parts = children(body);
    let mut fields = tbs_fields(cert);
    fields[index] = field;
    parts[0] = tlv(0x30, &fields.concat());
    tlv(0x30, &parts.concat())
}

/// `cert` with its validity's notBefore (0) or notAfter (1) replaced.
fn with_time(cert: &[u8], which: usize, time: Vec<u8>) -> Vec<u8> {
    let fields = tbs_fields(cert);
    let (_, validity, _) = read_tlv(&fields[4]);
    let mut times = children(validity);
    times[which] = time;
    with_tbs_field(cert, 4, tlv(0x30, &times.concat()))
}

/// `cert` with its keyUsage extension (added if it has none) marked
/// critical, the BOOLEAN encoded as the single octet `critical`. Every other
/// extension is kept as it was.
fn with_key_usage_critical(cert: &[u8], critical: u8) -> Vec<u8> {
    const KEY_USAGE: &[u8] = &[0x06, 0x03, 0x55, 0x1d, 0x0f];
    let fields = tbs_fields(cert);
    let index = fields.iter().position(|field| field[0] == 0xa3).expect("the certificate has extensions");
    let (_, wrapper, _) = read_tlv(&fields[index]);
    let (_, list, _) = read_tlv(wrapper);
    let mut extensions: Vec<Vec<u8>> = children(list).into_iter().filter(|extension| !read_tlv(extension).1.starts_with(KEY_USAGE)).collect();
    extensions.push(tlv(0x30, &[KEY_USAGE.to_vec(), tlv(0x01, &[critical]), tlv(0x04, &tlv(0x03, &[0x05, 0xa0]))].concat()));
    with_tbs_field(cert, index, tlv(0xa3, &tlv(0x30, &extensions.concat())))
}

/// Each certificate that is not strict DER, and why: every one is refused
/// (x509-parser, used before 0.3.0, read them). Strict DER is the intended
/// behaviour; there is no lenient fallback, and a change in either direction
/// shows here.
fn not_strict_der(good: &[u8]) -> Vec<(&'static str, Vec<u8>)> {
    let mut trailing = good.to_vec();
    trailing.extend_from_slice(&[0x00, 0x00]);
    vec![
        ("a serial number whose DER encoding is 22 octets (more than 21: RFC 5280's 20, plus one)", with_tbs_field(good, 1, tlv(0x02, &[0x01; 22]))),
        ("a serial number with a redundant leading 00", with_tbs_field(good, 1, tlv(0x02, &[0x00, 0x01]))),
        ("bytes after the certificate", trailing),
        ("a notBefore before 1970 (UTCTime 1950)", with_time(good, 0, tlv(0x17, b"500101000000Z"))),
        ("a UTCTime without seconds", with_time(good, 0, tlv(0x17, b"2501010000Z"))),
        ("a UTCTime with an offset", with_time(good, 0, tlv(0x17, b"250101000000+0100"))),
        ("a GeneralizedTime with a fraction", with_time(good, 1, tlv(0x18, b"20500101000000.5Z"))),
        ("a critical BOOLEAN encoded 01, not FF", with_key_usage_critical(good, 0x01)),
    ]
}

/// The same edits made in their DER form are read: the refusals above are
/// the field, not the splicing.
fn still_read(good: &[u8]) -> Vec<(&'static str, Vec<u8>)> {
    vec![
        ("the certificate put back as it was", with_tbs_field(good, 1, tbs_fields(good)[1].clone())),
        ("a serial number of 20 octets", with_tbs_field(good, 1, tlv(0x02, &[0x01; 20]))),
        ("a serial number whose DER encoding is 21 octets", with_tbs_field(good, 1, tlv(0x02, &[0x01; 21]))),
        ("a notBefore of 1970 (UTCTime 700101000000Z)", with_time(good, 0, tlv(0x17, b"700101000000Z"))),
        ("a GeneralizedTime notAfter in 2050", with_time(good, 1, tlv(0x18, b"20500101000000Z"))),
        ("a critical BOOLEAN encoded FF", with_key_usage_critical(good, 0xff)),
    ]
}
