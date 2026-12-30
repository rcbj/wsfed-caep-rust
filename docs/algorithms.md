---
title: Signature and encryption algorithms
---

# Signature and encryption algorithms

## Providers

Every algorithm on this page is done by one provider, chosen in one place, the algorithm table `src/cryptotable.rs`:

- **bergshamra** 0.12.3 (BSD-2-Clause), on its RustCrypto provider, does XML Signature (canonicalization, Reference digests, SignatureValue, and the signing in `sign_enveloped`) and XML Encryption (RSA-OAEP key transport and the content decryption). It is run in its strictest modes: only the identity provider's configured keys (`trusted_keys_only`; a KeyInfo certificate is never trusted), the reference-position check against signature wrapping (`strict_verification`), every Reference digest computed locally, and a document that carries one ID twice is refused. The assertion this library reads next is the subtree bergshamra reports it verified.
- **josekit** 0.11.1 (MIT OR Apache-2.0), with its RustCrypto backends and without OpenSSL, parses every compact JWS (the header, `alg`, the signing input) and verifies the classic algorithms.
- **This crate** (`iya` in the table) does what no released version of josekit supports yet, as a josekit `JwsVerifier`: `Ed25519` (josekit 0.11.1 accepts only the `EdDSA` name), `ML-DSA-44`/`-65`/`-87`, `SLH-DSA-SHA2-128s`, `SLH-DSA-SHAKE-128s` (no post-quantum JWS in josekit 0.11.1) and every composite `ML-DSA-*-*` (no composite JWS; the draft is not an RFC). Every XML algorithm is bergshamra's.

What an algorithm is allowed to do is decided above both providers and is the same for either: the allow-lists, RSA of 2048 bits or more, the key chosen from the configuration or the JWKS and never from the message, `crit` refused, one Reference to the assertion, RSA-OAEP with one hash for the digest and MGF1 and no other parameter, a content key of exactly the cipher's length, AES-CBC only with `allowCbcEncryption`, and one decryption error. Base64url segments are decoded strictly. Moving a row to the standard library is a change of that row, a run of the vectors below, and the deletion of the code it no longer reaches; `cryptotable::tests` lists every `iya` row with what is missing. `src/test_provider_concurrency.rs` verifies and decrypts with both providers at once from threads released together.

## Signature algorithms

What this relying party verifies, what it signs, and (in [Encryption algorithms](#encryption-algorithms)) what it decrypts.

### Verified

This library verifies every signature iya-sts can put on what this relying party receives. The algorithm comes from the library's own list and must fit the key; it is never taken on trust from the token. Security Event Tokens go through `ssf::verify_compact_jws`, which accepts `ssf::JWS_ALGORITHMS`. The SAML 2.0 assertion in a WS-Trust response (RSTR) goes through `signature::verify_signed`, which `token::validate_token` runs and which accepts `xmlsigalg::XML_METHODS` by exact URI against the identity provider's certificates from its metadata or the configuration. A KeyInfo certificate is never trusted on its own. In WS-Federation the assertion's signature is the only one, so an unsigned assertion is refused; a SAML 1.1 assertion is refused.

| Algorithm | Kind | Verified on | Notes |
|---|---|---|---|
| `RS256` | JWS, RSASSA-PKCS1-v1_5 SHA-256 | Security Event Tokens | `RSA` key, 2048 bits or more |
| `RS384` | JWS, RSASSA-PKCS1-v1_5 SHA-384 | Security Event Tokens | `RSA` key, 2048 bits or more |
| `RS512` | JWS, RSASSA-PKCS1-v1_5 SHA-512 | Security Event Tokens | `RSA` key, 2048 bits or more |
| `PS256` | JWS, RSASSA-PSS SHA-256 | Security Event Tokens | `RSA` key, 2048 bits or more |
| `PS384` | JWS, RSASSA-PSS SHA-384 | Security Event Tokens | `RSA` key, 2048 bits or more |
| `PS512` | JWS, RSASSA-PSS SHA-512 | Security Event Tokens | `RSA` key, 2048 bits or more |
| `ES256` | JWS, ECDSA | Security Event Tokens | `EC` key on `P-256`; signature fixed-width `r \|\| s` |
| `ES384` | JWS, ECDSA | Security Event Tokens | `EC` key on `P-384`; fixed-width `r \|\| s` |
| `ES512` | JWS, ECDSA | Security Event Tokens | `EC` key on `P-521`; fixed-width `r \|\| s` |
| `ES256K` | JWS, ECDSA (RFC 8812) | Security Event Tokens | `EC` key on `secp256k1`; a high `s` is accepted |
| `EdDSA` | JWS, EdDSA (RFC 8037) | Security Event Tokens | `OKP` key; Ed25519 or Ed448, the key's `crv` decides |
| `Ed25519` | JWS, EdDSA | Security Event Tokens | `OKP` key with `crv` `Ed25519` only |
| `ML-DSA-44` | JWS, ML-DSA (FIPS 204, RFC 9964) | Security Event Tokens | `AKP` key whose `alg` is `ML-DSA-44`; pure, empty context |
| `ML-DSA-65` | JWS, ML-DSA | Security Event Tokens | `AKP` key, `alg` `ML-DSA-65` |
| `ML-DSA-87` | JWS, ML-DSA | Security Event Tokens | `AKP` key, `alg` `ML-DSA-87` |
| `SLH-DSA-SHA2-128s` | JWS, SLH-DSA (FIPS 205) | Security Event Tokens | `AKP` key, `alg` `SLH-DSA-SHA2-128s`; pure, empty context |
| `SLH-DSA-SHAKE-128s` | JWS, SLH-DSA | Security Event Tokens | `AKP` key, `alg` `SLH-DSA-SHAKE-128s` |
| `ML-DSA-44-ES256` | JWS, composite ML-DSA | Security Event Tokens | ML-DSA-44 + ECDSA P-256 |
| `ML-DSA-65-ES256` | JWS, composite ML-DSA | Security Event Tokens | ML-DSA-65 + ECDSA P-256 |
| `ML-DSA-65-ES384` | JWS, composite ML-DSA | Security Event Tokens | ML-DSA-65 + ECDSA P-384 (-07 only) |
| `ML-DSA-87-ES384` | JWS, composite ML-DSA | Security Event Tokens | ML-DSA-87 + ECDSA P-384 |
| `ML-DSA-44-Ed25519` | JWS, composite ML-DSA | Security Event Tokens | ML-DSA-44 + Ed25519 |
| `ML-DSA-65-Ed25519` | JWS, composite ML-DSA | Security Event Tokens | ML-DSA-65 + Ed25519 (-03 name) |
| `ML-DSA-87-Ed448` | JWS, composite ML-DSA | Security Event Tokens | ML-DSA-87 + Ed448, SHAKE256 pre-hash of 64 octets (-03 name) |
| `http://www.w3.org/2001/04/xmldsig-more#rsa-sha256` | XML Signature, RSA (RFC 9231) | WS-Federation token (SAML 2.0 assertion) | RSA certificate, 2048 bits or more |
| `http://www.w3.org/2001/04/xmldsig-more#rsa-sha384` | XML Signature, RSA | WS-Federation token (SAML 2.0 assertion) | as rsa-sha256 |
| `http://www.w3.org/2001/04/xmldsig-more#rsa-sha512` | XML Signature, RSA | WS-Federation token (SAML 2.0 assertion) | as rsa-sha256 |
| `http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256` | XML Signature, ECDSA (RFC 9231) | WS-Federation token (SAML 2.0 assertion) | EC certificate on P-256, P-384 or P-521; SignatureValue raw `r \|\| s`, DER also accepted |
| `http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384` | XML Signature, ECDSA | WS-Federation token (SAML 2.0 assertion) | as ecdsa-sha256 |
| `http://www.w3.org/2026/08/xmldsig-more#ml-dsa-44` | XML Signature, ML-DSA | WS-Federation token (SAML 2.0 assertion) | ML-DSA-44 certificate (RFC 9881); pure, empty context |
| `http://www.w3.org/2026/08/xmldsig-more#ml-dsa-65` | XML Signature, ML-DSA | WS-Federation token (SAML 2.0 assertion) | ML-DSA-65 certificate |
| `http://www.w3.org/2026/08/xmldsig-more#ml-dsa-87` | XML Signature, ML-DSA | WS-Federation token (SAML 2.0 assertion) | ML-DSA-87 certificate |
| `http://www.w3.org/2026/08/xmldsig-more#slh-dsa-sha2-128s` | XML Signature, SLH-DSA | WS-Federation token (SAML 2.0 assertion) | SLH-DSA-SHA2-128s certificate (RFC 9909); pure, empty context |

- **Certificates.** The identity provider's metadata or configured certificate may carry RSA, EC P-256/P-384/P-521, ML-DSA-44/65/87 (`2.16.840.1.101.3.4.3.17`-`.19`) or SLH-DSA (`2.16.840.1.101.3.4.3.20`, and SHAKE-128s `.26`) keys; any other key is refused when the certificate is loaded. The method must match the key's type and, for ML-DSA and SLH-DSA, its parameter set. An RSA key under 2048 bits never verifies. An SLH-DSA-SHAKE-128s certificate is read, but no XML method uses it, so it verifies nothing.
- **Composites.** draft-ietf-jose-pq-composite-sigs-07 and -03 encodings are both accepted (the ECDSA half's key as `0x04 || x || y` or `x || y`, its signature DER or fixed-width), and both halves must verify. `ML-DSA-65-Ed25519` and `ML-DSA-87-Ed448` are -03 names that -07 dropped. `ML-DSA-44`/`-65`/`-87` are registered (RFC 9964), as are `ES256K` (RFC 8812) and `EdDSA` (RFC 8037); the `SLH-DSA-*` JWS names and every composite name are draft names. The post-quantum XML URIs come from an individual Internet-Draft (draft-eastlake-rfc9231bis-xmlsec-uris-11) and may change.
- **Keys.** A Security Event Token's key comes from the transmitter's JWKS, by `kid` when the header has one. Its `kty` must fit the algorithm, an `EC` key must be on the algorithm's curve, an `OKP` key's `crv` must be one the algorithm allows, and an `AKP` key's `alg` must equal the token's. A key whose own `alg` names another algorithm, or whose `use` is not `sig`, is skipped. RSA under 2048 bits is refused.
- **Refused.** A token with no `alg`, `none`, `HS256`/`HS384`/`HS512`, `Ed448`, `ESP256`/`ESP384`/`ESP512` and any other name not in the table; a `crit` header; any XML SignatureMethod not in the table, SHA-1 included. The XML digest must be SHA-256, SHA-384 or SHA-512.
- **Canonicalization.** A Reference that lists no canonicalization Transform (none at all, or only `enveloped-signature`) is serialized with inclusive Canonical XML 1.0, as XML Signature section 4.4.3.2 requires. Exclusive C14N and inclusive C14N 1.0, with or without comments, are accepted.
- **iya-sts ECDSA assertions (rcbj/iya-sts#2692).** Until that defect is fixed, an ECDSA-signed assertion from iya-sts fails its digest once it is nested, because iya-sts omits the exclusive-c14n Transform and the nested assertion picks up the RSTR's namespace declarations under inclusive C14N. In WS-Federation the assertion is always nested in the RSTR, so an iya-sts token signed with `#ecdsa-sha256` or `#ecdsa-sha384` does not verify here; use an RSA or post-quantum method for the realm until then. (An encrypted assertion is checked after decryption as a document of its own; no vector covers that case.) This library follows XML Signature and does not work around it.
- **Runtime.** bergshamra 0.12.3 (BSD-2-Clause) and josekit 0.11.1 (MIT OR Apache-2.0) are the standard libraries (see [Providers](#providers)); underneath them and in this crate's own code RustCrypto crates do the cryptography (all MIT OR Apache-2.0 unless noted): `rsa` 0.10, `p256`/`p384`/`p521`/`k256` 0.14, `ed25519-dalek` 3 (BSD-3-Clause), `ed448-goldilocks` pinned `=0.14.0-pre.15` (a pre-release, but the only Ed448 crate for `signature` 3), `ml-dsa` 0.1.3, `slh-dsa` 0.2.0, `sha2` 0.11, `shake` 0.1 and `signature` 3; `x509-parser` 0.18 reads certificates and `ua-cryptography-xml-c14n` (MIT) parses the token for the policy checks. The minimum supported Rust version is 1.89 (`rust-version` in `Cargo.toml`): `aes` 0.9 (token decryption) needs 1.89, and `sha2` 0.11 and the `icu_*` 2.4 crates under `url` need 1.88. CI builds with the current stable `rust:1-bookworm` image.
- **Interop.** `src/test_sig_interop.rs` runs the vectors made by iya-sts's own signer (`src/tests/sig_interop/`) through `ssf::verify_compact_jws`, `signature::verify_signed` and `token::validate_token`: every valid vector verifies and every altered one, or one with the wrong certificate, fails. `every_listed_jws_algorithm_has_a_vector_that_verifies` and `every_listed_xml_method_has_a_vector_that_verifies` fail if an allowed algorithm has no passing vector.

### Signed by the library

WS-Federation itself signs nothing here. The sign-in request (`wa=wsignin1.0`, `RelyingParty::login`) and the sign-out request (`wa=wsignout1.0`, `RelyingParty::logout`) are plain query strings, as passive WS-Federation defines them, and the relying-party metadata (`write_rp_metadata`) is written unsigned. The relying party's `privateKey` is used to decrypt (below), not to sign. What the library does sign:

| What is signed | Algorithms offered | Default | Key types / sizes | How it is chosen (config option) |
|---|---|---|---|---|
| An enveloped XML signature from the public helper `sign_enveloped` (`src/signature.rs`). No sign-in, sign-out or metadata path calls it; it exists for test identity providers. | SignatureMethod `http://www.w3.org/2001/04/xmldsig-more#rsa-sha256` (RSASSA-PKCS1-v1_5, SHA-256) only; DigestMethod `http://www.w3.org/2001/04/xmlenc#sha256`; CanonicalizationMethod and Reference Transforms `http://www.w3.org/2000/09/xmldsig#enveloped-signature` + `http://www.w3.org/2001/10/xml-exc-c14n#`; the certificate in `KeyInfo/X509Data` | the only one | An `rsa::RsaPrivateKey` the caller passes; no size check | Not configurable |
| The self-signed certificate from `wsfed-caep generate-keys` and the public `create_named_key_pair` / `create_self_signed_key_pair` (`src/x509util.rs`) | `sha256WithRSAEncryption` (`1.2.840.113549.1.1.11`) | the only one | A new RSA key: 3072 bits by default; the CLI takes `--bits` 2048, 3072 or 4096, while the library functions take any `bits` the `rsa` crate will generate | `--bits` (CLI) or the `bits` argument |
| The embedded PEP's RFC 7523 self-assertion and its DPoP proofs (features `pep` and `local` only), signed by the [`iya-pep`](https://github.com/rcbj/iya-pep-rust) dependency, not by this crate | `ES256` for an EC P-256 `pep.assertionKey`, `RS256` for an RSA one | follows the key | EC P-256, or RSA of 2048 bits or more | `pep.assertionKey` ([docs/remote-pep.md](docs/remote-pep.md)) |

The Shared Signals receiver's mutual-TLS client identity (`ssf.clientCertificate`/`ssf.clientKey`, else `certificate`/`privateKey`) signs only inside the TLS handshake, which `rustls` (with the `ring` provider) does.

## Encryption algorithms

The library performs no encryption. It decrypts what an identity provider encrypted to the relying party's `certificate`, with its `privateKey` (RSA only: `x509util::load_private_key` reads PKCS#8 or PKCS#1 RSA, and the configured certificate must be that RSA key's; an EC key is refused). `encryption::decrypt_element` does every decryption; `token::validate_token` calls it for each element below. TLS to the metadata URL and the Shared Signals transmitter is `rustls`', not this library's.

**Decryption (identity provider → relying party)**

| What | Key management (key transport) | Content encryption | Refused | Config |
|---|---|---|---|---|
| `saml:EncryptedAssertion` in the RSTR, or a bare `xenc:EncryptedData` in its place | `xenc:EncryptedKey` (the first one under the element) with `http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p` (MGF1 SHA-1; DigestMethod absent or `http://www.w3.org/2000/09/xmldsig#sha1`) or `http://www.w3.org/2009/xmlenc11#rsa-oaep` with DigestMethod `…xmldsig#sha1`, `http://www.w3.org/2001/04/xmlenc#sha256`, `http://www.w3.org/2001/04/xmldsig-more#sha384` or `http://www.w3.org/2001/04/xmlenc#sha512` and an `xenc11:MGF` (`http://www.w3.org/2009/xmlenc11#mgf1sha1`, `#mgf1sha256`, `#mgf1sha384`, `#mgf1sha512`) naming the same hash; the default for both is SHA-1. The EncryptionMethod may hold only one DigestMethod and, for `xmlenc11#rsa-oaep` only, one MGF; the OAEP label is always empty. bergshamra unwraps the key (RSA blinded) | `http://www.w3.org/2009/xmlenc11#aes128-gcm`, `#aes192-gcm`, `#aes256-gcm` (12-octet IV, 128-bit tag), and, only with `allowCbcEncryption: true`, `http://www.w3.org/2001/04/xmlenc#aes128-cbc`, `#aes192-cbc`, `#aes256-cbc` (16-octet IV; the padding read as XML Encryption 1.0 section 5.2 defines it, by its last octet); the unwrapped key must be exactly the cipher's length; the content is decrypted by bergshamra and must be UTF-8 XML without an XML declaration | RSA PKCS#1 v1.5 key transport (`http://www.w3.org/2001/04/xmlenc#rsa-1_5`) and any other key transport or key agreement (ECDH-ES, key wrap, `xenc:AgreementMethod`); a missing `EncryptedKey`; OAEP whose digest and MGF1 hash differ (so `rsa-oaep-mgf1p` with a SHA-256 digest is refused); an `xenc:OAEPparams`, an MGF under `rsa-oaep-mgf1p`, a second DigestMethod or any other child of the EncryptionMethod; AES-CBC unless `allowCbcEncryption` is on; TripleDES and every other content cipher | `privateKey` + `certificate` (both or neither); `wantAssertionsEncrypted: true` refuses an unencrypted assertion and needs them; `allowCbcEncryption` (default false) accepts AES-CBC content |
| `saml:EncryptedID` in the Subject | as above | as above | as above | as above |
| `saml:EncryptedAttribute` in an AttributeStatement | as above | as above | as above | as above |

Every decryption failure after these checks (a key that does not unwrap, a content key of another length, content that does not decrypt, is not UTF-8, starts with a byte order mark or an XML declaration, or is not XML) is the one error, `the content could not be decrypted`.

The decrypted assertion must still carry a valid signature from the identity provider (*Verified*); decryption never stands in for it.

**Encryption keys in metadata.** With a `certificate`, `write_rp_metadata` (`src/metadata.rs`) publishes it in `<md:KeyDescriptor use="encryption">` with these `md:EncryptionMethod`s, in order: `http://www.w3.org/2009/xmlenc11#aes256-gcm`, `http://www.w3.org/2009/xmlenc11#aes128-gcm`, `http://www.w3.org/2009/xmlenc11#rsa-oaep`, `http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p`. AES-192-GCM and the CBC ciphers are accepted but not advertised. The identity provider's own encryption keys are not read.

**Cargo features.** Every algorithm above is always compiled in; no feature gates XML decryption or verification, which are bergshamra 0.12.3's (with kryptering 0.8.3 underneath). The features `pep` and `local` only add the embedded PEP and its `ES256`/`RS256` signing.

**What the standard libraries bring.** bergshamra 0.12.3 and josekit 0.11.1 add these crates to `Cargo.lock`:

- **The libraries themselves:** bergshamra with bergshamra-c14n, -core, -crypto, -dsig, -enc, -keys, -pkcs12, -transforms and -xml; uppsala 0.12.4; kryptering 0.8.3; josekit.
- **The algorithms they carry, used or not here:**
  - curves and signatures: ed448-goldilocks-plus 0.18.2, x25519-dalek 3, x448 0.14.0-pre.12 (a pre-release, from kryptering, for X448 key agreement, which this crate does not use), bp256/bp384, dsa
  - key encapsulation: ml-kem 0.3, kem
  - hashes and ciphers: des, md-5, ripemd, salsa20, aes-kw
  - key derivation and PKCS: hkdf, scrypt, pbkdf2, pkcs5
- **Certificates and messages:** x509-cert 0.2.5, cms, tsp-ltv, der_derive, flagset, tls_codec, yasna.
- **Support crates:** anyhow, jiff, num-bigint-dig, num-iter, rand_chacha, bitvec, bit-vec and their helpers.

Beside the versions this crate already used, they also bring older ones:

- const-oid 0.9, der 0.7, spki 0.7, pem-rfc7468 0.7
- sha3 0.11 and 0.12
- rand 0.9 and rand_core 0.9
- getrandom 0.3, r-efi 5

They also raise crypto-bigint to 0.7.12, keccak to 0.2.4 and cpufeatures to 0.3.2. `aes`, `aes-gcm`, `cbc` and `cipher` are only dev-dependencies of this crate: the tests use them to encrypt by hand what the library decrypts.

**Other cryptography.** Sign-in request ids (the `id` in `wctx`): 20 octets from `rand::random` (the thread-local CSPRNG, seeded by the OS), hex. Replay cache (`replay::MemoryReplayCache`): assertion ids kept verbatim, not hashed. `generate-keys`: the subject and authority key identifiers are the SHA-1 of the PKCS#1 public key (an identifier, not a security function); certificate serials are 16 random octets. The PEP's keys are compared by JWK thumbprint (RFC 7638, SHA-256). No PKCE, no session cookie and no state MAC: the session is the application's.
