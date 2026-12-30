// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

use crate::error::{fail, Result};
use crate::names::DEFAULT_SUBJECT_ATTRIBUTE;
use crate::ssf::events::{self, subject_of};
use crate::ssf::{verify_compact_jws, MemorySessionIndex, ReceiverOptions, SignalEvent, SignalsLog, SignalsReceiver};
use crate::test_support::rejects;
use crate::token::Login;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use chrono::Utc;
use rsa::pkcs1v15::SigningKey;
use rsa::signature::{SignatureEncoding, Signer};
use rsa::traits::PublicKeyParts;
use rsa::{RsaPrivateKey, RsaPublicKey};
use serde_json::{json, Map, Value};
use sha2::Sha256;
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

fn b64(data: &[u8]) -> String { URL_SAFE_NO_PAD.encode(data) }

fn jwk_of(key: &RsaPrivateKey, kid: &str) -> Map<String, Value> {
    let public = RsaPublicKey::from(key);
    json!({
        "kty": "RSA",
        "kid": kid,
        "alg": "RS256",
        "use": "sig",
        "n": b64(&public.n().to_be_bytes_trimmed_vartime()),
        "e": b64(&public.e().to_be_bytes_trimmed_vartime()),
    }).as_object().unwrap().clone()
}

fn sign_jws(payload: &Value, key: &RsaPrivateKey, header: Option<Value>) -> String {
    let header = header.unwrap_or_else(|| json!({"alg": "RS256", "kid": "k1", "typ": "secevent+jwt"}));
    let h = b64(&serde_json::to_vec(&header).unwrap());
    let p = b64(&serde_json::to_vec(payload).unwrap());
    let signing = SigningKey::<Sha256>::new(key.clone());
    let raw = signing.sign(format!("{h}.{p}").as_bytes()).to_bytes();
    format!("{h}.{p}.{}", b64(&raw))
}

struct State {
    queue: HashMap<String, String>,
    acked: Vec<String>,
    errs: Map<String, Value>,
    created: i64,
    streams: Vec<Value>,
    jwk: Map<String, Value>,
    /// Every PATCH body, and whether PATCH is refused (405).
    patches: Vec<Value>,
    refuse_patch: bool,
    /// When not 0, every poll is answered with this status (a transmitter down).
    poll_status: u16,
    /// Every verification request body.
    verifications: Vec<Value>,
    /// Whether the configuration publishes add/remove subject endpoints.
    subject_endpoints: bool,
    /// When not 0, every Add/Remove Subject is answered with this status.
    subject_status: u16,
    /// Every Add/Remove Subject call: "add" or "remove", and its body.
    subject_calls: Vec<(String, Value)>,
    /// Milliseconds the configuration document waits before it answers.
    config_delay_ms: u64,
    /// Signs a verification SET when `POST /ssf/verify` names a known stream.
    key: RsaPrivateKey,
}

pub(crate) struct Stub {
    pub(crate) url: String,
    state: Arc<Mutex<State>>,
    key: RsaPrivateKey,
    pub(crate) other: RsaPrivateKey,
    stop: Arc<AtomicBool>,
    join: Option<thread::JoinHandle<()>>,
}

impl Stub {
    #[cfg(feature = "pep")]
    /// The ids the stub's poll was answered with an acknowledgement for.
    pub(crate) fn acked(&self) -> Vec<String> { self.state.lock().unwrap().acked.clone() }

    #[cfg(feature = "pep")]
    /// The ids the receiver refused (`setErrs`).
    pub(crate) fn refused(&self) -> Vec<String> { self.state.lock().unwrap().errs.keys().cloned().collect() }

    #[cfg(feature = "pep")]
    /// A poll stream that already exists: GET lists it, PATCH merges into it.
    pub(crate) fn add_stream(&self, stream: Value) { self.state.lock().unwrap().streams.push(stream); }

    /// How many streams POST created.
    pub(crate) fn created(&self) -> i64 { self.state.lock().unwrap().created }

    #[cfg(feature = "pep")]
    /// Every PATCH body received.
    pub(crate) fn patches(&self) -> Vec<Value> { self.state.lock().unwrap().patches.clone() }

    #[cfg(feature = "pep")]
    /// Answer every PATCH 405 from now on.
    pub(crate) fn refuse_patch(&self) { self.state.lock().unwrap().refuse_patch = true; }

    /// Publish add_subject_endpoint and remove_subject_endpoint.
    pub(crate) fn subject_endpoints(&self) { self.state.lock().unwrap().subject_endpoints = true; }

    /// Answer every Add/Remove Subject with `status` (0: 200 and 204 again).
    pub(crate) fn subject_status(&self, status: u16) { self.state.lock().unwrap().subject_status = status; }

    /// Every Add/Remove Subject call received, in order.
    pub(crate) fn subject_calls(&self) -> Vec<(String, Value)> { self.state.lock().unwrap().subject_calls.clone() }

    /// Answer the configuration document only after `ms` milliseconds.
    pub(crate) fn delay_config(&self, ms: u64) { self.state.lock().unwrap().config_delay_ms = ms; }

    /// Every verification request the stub was sent.
    pub(crate) fn verifications(&self) -> Vec<Value> { self.state.lock().unwrap().verifications.clone() }

    #[cfg(feature = "pep")]
    /// Answer every poll with `status` from now on (0: answer them again).
    pub(crate) fn fail_polls(&self, status: u16) { self.state.lock().unwrap().poll_status = status; }

    pub(crate) fn new() -> Self {
        let key = RsaPrivateKey::new(&mut rand::rng(), 2048).unwrap();
        let other = RsaPrivateKey::new(&mut rand::rng(), 2048).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let url = format!("http://127.0.0.1:{port}");
        let state = Arc::new(Mutex::new(State {
            queue: HashMap::new(),
            acked: Vec::new(),
            errs: Map::new(),
            created: 0,
            streams: Vec::new(),
            jwk: jwk_of(&key, "k1"),
            patches: Vec::new(),
            refuse_patch: false,
            poll_status: 0,
            verifications: Vec::new(),
            subject_endpoints: false,
            subject_status: 0,
            subject_calls: Vec::new(),
            config_delay_ms: 0,
            key: key.clone(),
        }));
        let stop = Arc::new(AtomicBool::new(false));
        let state_for = state.clone();
        let stop_for = stop.clone();
        let url_for = url.clone();
        let join = thread::spawn(move || serve(listener, state_for, stop_for, url_for));
        Self { url, state, key, other, stop, join: Some(join) }
    }

    pub(crate) fn put(&self, event_type: &str, sub: Value, extra: Option<Value>, key: Option<&RsaPrivateKey>, aud: &str, iss: &str) -> String {
        let mut bytes = [0u8; 16];
        for byte in &mut bytes { *byte = rand::random(); }
        let jti = b64(&bytes);
        let mut body = extra.unwrap_or_else(|| json!({}));
        body.as_object_mut().unwrap().insert("event_timestamp".into(), json!(1));
        // A test sets the SET's iat with `__iat` (seconds); it is now otherwise.
        let iat = body.as_object_mut().unwrap().remove("__iat").unwrap_or_else(|| json!(Utc::now().timestamp()));
        let aud = if aud.is_empty() { "my-app" } else { aud };
        let iss = if iss.is_empty() { self.url.as_str() } else { iss };
        let key = key.unwrap_or(&self.key);
        let payload = json!({
            "iss": iss,
            "aud": aud,
            "jti": jti,
            "iat": iat,
            "sub_id": sub,
            "events": { event_type: body },
        });
        let token = sign_jws(&payload, key, None);
        self.state.lock().unwrap().queue.insert(jti.clone(), token);
        jti
    }
}

impl Drop for Stub {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(self.url.trim_start_matches("http://"));
        if let Some(join) = self.join.take() { let _ = join.join(); }
    }
}

fn serve(listener: TcpListener, state: Arc<Mutex<State>>, stop: Arc<AtomicBool>, url: String) {
    let _ = listener.set_nonblocking(false);
    while !stop.load(Ordering::SeqCst) {
        let Ok((mut stream, _)) = listener.accept() else { break };
        if stop.load(Ordering::SeqCst) { break; }
        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
        let Some((method, path, body)) = read_http(&mut stream) else { continue };
        let path = path.split('?').next().unwrap_or("");
        if path == "/.well-known/ssf-configuration" {
            let delay = state.lock().unwrap().config_delay_ms;
            if delay > 0 { thread::sleep(Duration::from_millis(delay)); }
        }
        let (status, payload) = answer(&state, &url, &method, path, &body);
        let raw = if status == 204 { Vec::new() } else { serde_json::to_vec(&payload).unwrap_or_else(|_| b"{}".to_vec()) };
        let head = format!("HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n", raw.len());
        let _ = stream.write_all(head.as_bytes());
        let _ = stream.write_all(&raw);
    }
}

fn answer(state: &Mutex<State>, url: &str, method: &str, path: &str, body: &[u8]) -> (u16, Value) {
    let mut state = state.lock().unwrap();
    if path == "/.well-known/ssf-configuration" {
        let mut config = json!({
            "issuer": url,
            "jwks_uri": format!("{url}/jwks"),
            "configuration_endpoint": format!("{url}/ssf/stream"),
            "verification_endpoint": format!("{url}/ssf/verify"),
            "delivery_methods_supported": ["urn:ietf:rfc:8936"],
        });
        if state.subject_endpoints {
            config["add_subject_endpoint"] = json!(format!("{url}/ssf/subjects:add"));
            config["remove_subject_endpoint"] = json!(format!("{url}/ssf/subjects:remove"));
        }
        return (200, config);
    }
    if (path == "/ssf/subjects:add" || path == "/ssf/subjects:remove") && method == "POST" {
        let parsed: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
        let kind = if path.ends_with("add") { "add" } else { "remove" };
        state.subject_calls.push((kind.to_string(), parsed.clone()));
        if state.subject_status != 0 {
            return (state.subject_status, json!({"err": "access_denied", "description": "no active session for this subject"}));
        }
        let known = state.streams.iter().any(|item| item["stream_id"] == parsed["stream_id"]);
        // SSF 1.0: Add Subject answers 200, Remove Subject 204.
        return match (known, kind) { (false, _) => (404, json!({"err": "no such stream"})), (true, "add") => (200, json!({})), _ => (204, Value::Null) };
    }
    if path == "/jwks" {
        return (200, json!({"keys": [state.jwk]}));
    }
    if path == "/ssf/stream" && method == "GET" {
        return (200, Value::Array(state.streams.clone()));
    }
    if path == "/ssf/stream" && method == "PATCH" {
        let parsed: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
        state.patches.push(parsed.clone());
        if state.refuse_patch {
            return (405, json!({"err": "method_not_allowed"}));
        }
        let Some(stream) = state.streams.iter_mut().find(|item| item["stream_id"] == parsed["stream_id"]) else {
            return (404, json!({"err": "not found"}));
        };
        if let Some(events) = parsed.get("events_requested") {
            stream["events_requested"] = events.clone();
            stream["events_delivered"] = events.clone();
        }
        // An answer without delivery: the receiver keeps the one it listed.
        let mut answer = stream.clone();
        answer.as_object_mut().unwrap().remove("delivery");
        return (200, answer);
    }
    if path == "/ssf/stream" && method == "POST" {
        let parsed: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
        state.created += 1;
        let id = state.created;
        let delivery = parsed.get("delivery").cloned().unwrap_or(Value::Null);
        let method_name = delivery.get("method").and_then(|item| item.as_str()).unwrap_or("");
        let stream = json!({
            "stream_id": format!("s{id}"),
            "iss": url,
            "aud": "my-app",
            "delivery": {"method": method_name, "endpoint_url": format!("{url}/ssf/poll/s{id}")},
            "events_requested": parsed.get("events_requested").cloned().unwrap_or(Value::Null),
            "events_delivered": parsed.get("events_requested").cloned().unwrap_or(Value::Null),
        });
        state.streams.push(stream.clone());
        return (201, stream);
    }
    if path == "/ssf/verify" && method == "POST" {
        let parsed: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
        let known = state.streams.iter().any(|item| item["stream_id"] == parsed["stream_id"]);
        state.verifications.push(parsed.clone());
        if !known {
            return (404, json!({"err": "no such stream"}));
        }
        let mut bytes = [0u8; 16];
        for byte in &mut bytes { *byte = rand::random(); }
        let jti = b64(&bytes);
        let claim = parsed.get("state").cloned().unwrap_or(Value::Null);
        let payload = json!({
            "iss": url,
            "aud": "my-app",
            "jti": jti,
            "iat": Utc::now().timestamp(),
            "events": {events::event("verification"): {"state": claim}},
        });
        let token = sign_jws(&payload, &state.key, None);
        state.queue.insert(jti, token);
        return (200, json!({}));
    }
    if path.starts_with("/ssf/poll/") && state.poll_status != 0 {
        return (state.poll_status, json!({"err": "down"}));
    }
    if path.starts_with("/ssf/poll/") {
        let parsed: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
        if let Some(ack) = parsed.get("ack").and_then(|item| item.as_array()) {
            for item in ack {
                let jti = item.as_str().unwrap_or("").to_string();
                state.acked.push(jti.clone());
                state.queue.remove(&jti);
            }
        }
        if let Some(errs) = parsed.get("setErrs").and_then(|item| item.as_object()) {
            for (jti, err_body) in errs {
                state.errs.insert(jti.clone(), err_body.clone());
                state.queue.remove(jti);
            }
        }
        let sets = serde_json::to_value(&state.queue).unwrap_or(json!({}));
        return (200, json!({"sets": sets, "moreAvailable": false}));
    }
    (404, json!({"err": "not found"}))
}

fn read_http(stream: &mut TcpStream) -> Option<(String, String, Vec<u8>)> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let header_end;
    loop {
        let n = stream.read(&mut tmp).ok()?;
        if n == 0 { return None; }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|window| window == b"\r\n\r\n") {
            header_end = pos + 4;
            break;
        }
        if buf.len() > 1_048_576 { return None; }
    }
    let header = String::from_utf8_lossy(&buf[..header_end]).to_string();
    let mut method = String::new();
    let mut path = String::new();
    let mut content_length = 0usize;
    for (index, line) in header.split("\r\n").enumerate() {
        if index == 0 {
            let mut parts = line.split_whitespace();
            method = parts.next().unwrap_or("").to_string();
            path = parts.next().unwrap_or("").to_string();
        }
        if let Some(rest) = line.to_ascii_lowercase().strip_prefix("content-length:") {
            content_length = rest.trim().parse().unwrap_or(0);
        }
    }
    while buf.len() < header_end + content_length {
        let n = stream.read(&mut tmp).ok()?;
        if n == 0 { break; }
        buf.extend_from_slice(&tmp[..n]);
    }
    let end = (header_end + content_length).min(buf.len());
    Some((method, path, buf[header_end..end].to_vec()))
}

pub(crate) struct MemLog { pub(crate) errors: Mutex<Vec<String>> }
impl SignalsLog for MemLog {
    fn info(&self, _: &str) {}
    fn warn(&self, message: &str) { self.errors.lock().unwrap().push(format!("warn: {message}")); }
    fn error(&self, message: &str) { self.errors.lock().unwrap().push(message.to_string()); }
}

pub(crate) struct Stop(pub(crate) Arc<SignalsReceiver>);
impl Drop for Stop { fn drop(&mut self) { self.0.stop(); } }

pub(crate) fn login_of(person: &str, session: &str) -> Login {
    let mut attributes = HashMap::new();
    attributes.insert(DEFAULT_SUBJECT_ATTRIBUTE.to_string(), vec![format!("urn:uuid:{person}")]);
    attributes.insert("http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress".to_string(), vec![format!("{person}@example.com")]);
    Login {
        name_id: person.to_string(),
        name_id_format: Some("urn:oasis:names:tc:SAML:2.0:nameid-format:persistent".to_string()),
        name_qualifier: None,
        sp_name_qualifier: None,
        authn_instant: Utc::now(),
        attributes,
        attribute_friendly_names: HashMap::new(),
        issuer: "x".to_string(),
        realm: "https://rp.test/".to_string(),
        trust_version: "2005/02".to_string(),
        encrypted: false,
        assertion_id: "a".to_string(),
        not_on_or_after: Utc::now() + chrono::Duration::hours(1),
        session_index: Some(session.to_string()),
        session_not_on_or_after: None,
        authn_context_class_ref: None,
        request_id: None,
        relay_state: None,
    }
}

fn has(list: &[String], value: &str) -> bool { list.iter().any(|item| item == value) }

fn opts(log: Arc<MemLog>, index: Option<MemorySessionIndex>, interval: i64) -> ReceiverOptions {
    ReceiverOptions { poll_interval_ms: interval, log: Some(log), index, ..ReceiverOptions::default() }
}

#[test]
fn verifies_a_set_and_refuses_the_wrong_key() {
    let key = RsaPrivateKey::new(&mut rand::rng(), 2048).unwrap();
    let other = RsaPrivateKey::new(&mut rand::rng(), 2048).unwrap();
    let jwk = jwk_of(&key, "k1");
    let (_header, payload) = verify_compact_jws(&sign_jws(&json!({"a": 1}), &key, None), &[jwk.clone()]).unwrap();
    let value = payload.get("a").unwrap();
    assert!(value.as_i64() == Some(1) || value.as_u64() == Some(1) || value.as_f64() == Some(1.0));
    let err = verify_compact_jws(&sign_jws(&json!({"a": 1}), &other, None), &[jwk.clone()]);
    rejects(&err, "signature", "does not verify");
    let err = verify_compact_jws(&sign_jws(&json!({"a": 1}), &key, Some(json!({"alg": "RS256", "kid": "nope"}))), &[jwk.clone()]);
    rejects(&err, "signature", "no RSA signing key with kid nope");
    let err = verify_compact_jws(&sign_jws(&json!({"a": 1}), &key, Some(json!({"alg": "none"}))), &[jwk.clone()]);
    rejects(&err, "signature", "does not verify");
    let err = verify_compact_jws(&sign_jws(&json!({"a": 1}), &key, Some(json!({"alg": "HS256", "kid": "k1"}))), &[jwk]);
    rejects(&err, "signature", "does not verify");
}

#[test]
fn subjects() {
    let got = subject_of(&json!({"format": "complex", "user": {"format": "iss_sub", "iss": "https://i", "sub": "urn:uuid:a"}, "session": {"format": "opaque", "id": "S1"}}), "https://i");
    assert_eq!(got.get("person").map(String::as_str), Some("urn:uuid:a"));
    assert_eq!(got.get("idp_session").map(String::as_str), Some("S1"));
    assert!(subject_of(&json!({"format": "iss_sub", "iss": "https://other", "sub": "urn:uuid:a"}), "https://i").is_empty());
    let email = subject_of(&json!({"format": "email", "email": "A@x.com"}), "https://i");
    assert_eq!(email.get("email").map(String::as_str), Some("A@x.com"));
    let opaque = subject_of(&json!({"format": "opaque", "id": "urn:uuid:b"}), "https://i");
    assert_eq!(opaque.get("person").map(String::as_str), Some("urn:uuid:b"), "a bare opaque subject is the sub");
}

/// A verification request names the receiver's stream and carries the
/// state; before `start` there is no stream to name, and a refusal is an
/// error.
#[test]
fn verify_asks_for_a_verification_event_on_the_stream() {
    let stub = Stub::new();
    let log = Arc::new(MemLog { errors: Mutex::new(Vec::new()) });
    let receiver = SignalsReceiver::new(&stub.url, Arc::new(|_, _| Ok(())), opts(log, None, 60_000)).unwrap();
    let _stop = Stop(receiver.clone());
    let early = receiver.verify("s-0").unwrap_err();
    assert!(early.message.contains("no stream yet") || early.message.contains("verification_endpoint"), "{}", early.message);
    receiver.start().unwrap();
    receiver.verify("demo-1").unwrap();
    receiver.verify("").unwrap();
    let asked = stub.verifications();
    assert_eq!(asked.len(), 2, "{asked:?}");
    assert_eq!(asked[0], json!({"stream_id": "s1", "state": "demo-1"}));
    assert_eq!(asked[1], json!({"stream_id": "s1"}), "no state member when none is given");
    stub.state.lock().unwrap().streams.clear();
    let refused = receiver.verify("x").unwrap_err();
    assert!(refused.message.contains("answered 404"), "{}", refused.message);
}

#[test]
fn poll_stream_ends_the_named_sessions() {
    let stub = Stub::new();
    let ended: Arc<Mutex<Vec<Vec<String>>>> = Arc::new(Mutex::new(Vec::new()));
    let seen: Arc<Mutex<Vec<SignalEvent>>> = Arc::new(Mutex::new(Vec::new()));
    let ended_for = ended.clone();
    let log = Arc::new(MemLog { errors: Mutex::new(Vec::new()) });
    let receiver = SignalsReceiver::new(&stub.url, Arc::new(move |ids, _| {
        ended_for.lock().unwrap().push(ids.to_vec());
        Ok(())
    }), opts(log, None, 60_000)).unwrap();
    let _stop = Stop(receiver.clone());
    let seen_for = seen.clone();
    receiver.on("*", Arc::new(move |event| { seen_for.lock().unwrap().push(event.clone()); Ok(()) }));
    receiver.start().unwrap();
    receiver.stop();
    {
        let state = stub.state.lock().unwrap();
        assert_eq!(state.created, 1);
    }
    assert_eq!(receiver.stream().get("stream_id").and_then(|item| item.as_str()), Some("s1"));
    receiver.track("L-a1", &login_of("alice", "IDP-A1"), None);
    receiver.track("L-a2", &login_of("alice", "IDP-A2"), None);
    receiver.track("L-b1", &login_of("bob", "IDP-B1"), None);
    let j1 = stub.put(events::event("session_revoked"), json!({"format": "complex", "user": {"format": "iss_sub", "iss": stub.url, "sub": "urn:uuid:alice"}, "session": {"format": "opaque", "id": "IDP-A1"}}), None, None, "", "");
    let j2 = stub.put(events::event("credential_change"), json!({"format": "complex", "user": {"format": "iss_sub", "iss": stub.url, "sub": "urn:uuid:bob"}}), Some(json!({"credential_type": "password", "change_type": "update"})), None, "", "");
    receiver.poll_once().unwrap();
    {
        let ended = ended.lock().unwrap();
        assert_eq!(ended.len(), 1);
        assert_eq!(ended[0], vec!["L-a1".to_string()]);
    }
    let change = seen.lock().unwrap().iter().find(|event| event.jti == j2).cloned();
    let change = change.expect("credential change");
    assert!(!change.ended);
    assert_eq!(change.sessions, vec!["L-b1".to_string()]);
    let j3 = stub.put(events::event("account_disabled"), json!({"format": "iss_sub", "iss": stub.url, "sub": "urn:uuid:alice"}), None, None, "", "");
    receiver.poll_once().unwrap();
    {
        let ended = ended.lock().unwrap();
        assert_eq!(ended.len(), 2);
        assert_eq!(ended[1][0], "L-a2");
    }
    {
        let state = stub.state.lock().unwrap();
        assert!(has(&state.acked, &j1), "{:?}", state.acked);
        assert!(has(&state.acked, &j2), "{:?}", state.acked);
    }
    stub.put(events::event("credential_compromise"), json!({"format": "email", "email": "BOB@example.com"}), Some(json!({"credential_type": "password"})), None, "", "");
    receiver.poll_once().unwrap();
    assert_eq!(ended.lock().unwrap()[2][0], "L-b1");
    receiver.poll_once().unwrap();
    assert!(has(&stub.state.lock().unwrap().acked, &j3));
    let again = SignalsReceiver::new(&stub.url, Arc::new(|_, _| Ok(())), opts(Arc::new(MemLog { errors: Mutex::new(Vec::new()) }), None, 0)).unwrap();
    let _stop_again = Stop(again.clone());
    again.start().unwrap();
    again.stop();
    assert_eq!(stub.state.lock().unwrap().created, 1);
    assert_eq!(again.stream().get("stream_id").and_then(|item| item.as_str()), Some("s1"));
}

#[test]
fn forged_sets_are_reported() {
    let stub = Stub::new();
    let ended: Arc<Mutex<Vec<Vec<String>>>> = Arc::new(Mutex::new(Vec::new()));
    let ended_for = ended.clone();
    let index = MemorySessionIndex::new(0);
    let receiver = SignalsReceiver::new(&stub.url, Arc::new(move |ids, _| {
        ended_for.lock().unwrap().push(ids.to_vec());
        Ok(())
    }), opts(Arc::new(MemLog { errors: Mutex::new(Vec::new()) }), Some(index.clone()), 0)).unwrap();
    let _stop = Stop(receiver.clone());
    receiver.start().unwrap();
    receiver.stop();
    receiver.track("L-c1", &login_of("carol", "IDP-C1"), None);
    let subject = json!({"format": "complex", "user": {"format": "iss_sub", "iss": stub.url, "sub": "urn:uuid:carol"}, "session": {"format": "opaque", "id": "IDP-C1"}});
    let forged = stub.put(events::event("session_revoked"), subject.clone(), None, Some(&stub.other), "", "");
    let mis = stub.put(events::event("session_revoked"), subject.clone(), None, None, "someone-else", "");
    let foreign = stub.put(events::event("session_revoked"), subject, None, None, "", "https://evil.example");
    receiver.poll_once().unwrap();
    assert!(ended.lock().unwrap().is_empty());
    assert_eq!(index.by_person("urn:uuid:carol"), vec!["L-c1".to_string()]);
    receiver.poll_once().unwrap();
    let errs = stub.state.lock().unwrap().errs.clone();
    for jti in [forged, mis, foreign] {
        assert!(errs.contains_key(&jti), "{jti} {errs:?}");
    }
}

#[test]
fn event_catalog() {
    assert_eq!(events::caep_events().len(), 8);
    assert_eq!(events::risc_events().len(), 14);
    assert!(events::caep_events().contains(&events::event("risk_level_change")));
    assert!(events::risc_events().contains(&events::event("opt_out_effective")));
}

#[test]
fn handler_and_on_end_errors_are_still_acknowledged() {
    let stub = Stub::new();
    let log = Arc::new(MemLog { errors: Mutex::new(Vec::new()) });
    let seen: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let receiver = SignalsReceiver::new(&stub.url, Arc::new(|_, _| Err(fail("ssf", "store down"))), opts(log.clone(), None, 0)).unwrap();
    let _stop = Stop(receiver.clone());
    receiver.on(events::event("credential_change"), Arc::new(|_| Err(fail("ssf", "handler bug"))));
    let seen_for = seen.clone();
    receiver.on("*", Arc::new(move |event| { seen_for.lock().unwrap().push(event.jti.clone()); Ok(()) }));
    receiver.start().unwrap();
    receiver.stop();
    receiver.track("L-d1", &login_of("dave", "IDP-D1"), None);
    let j1 = stub.put(events::event("credential_change"), json!({"format": "complex", "user": {"format": "iss_sub", "iss": stub.url, "sub": "urn:uuid:dave"}}), Some(json!({"credential_type": "password", "change_type": "update"})), None, "", "");
    let j2 = stub.put(events::event("session_revoked"), json!({"format": "complex", "user": {"format": "iss_sub", "iss": stub.url, "sub": "urn:uuid:dave"}, "session": {"format": "opaque", "id": "IDP-D1"}}), None, None, "", "");
    for _ in 0..3 { receiver.poll_once().unwrap(); }
    let state = stub.state.lock().unwrap();
    assert!(has(&state.acked, &j1), "{:?}", state.acked);
    assert!(has(&state.acked, &j2), "{:?}", state.acked);
    assert!(!state.errs.contains_key(&j1));
    assert!(!state.errs.contains_key(&j2));
    drop(state);
    let seen = seen.lock().unwrap();
    assert!(has(&seen, &j1) && has(&seen, &j2), "{seen:?}");
    let errors = log.errors.lock().unwrap().clone();
    let handler = errors.iter().any(|message| message.contains("handler for") && message.contains("credential-change") && message.contains("threw"));
    let ended = errors.iter().any(|message| message.contains("onEndSessions threw"));
    assert!(handler && ended, "{errors:?}");
}

#[test]
fn overlapping_polls_handle_a_set_once() {
    let stub = Stub::new();
    let seen: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let receiver = SignalsReceiver::new(&stub.url, Arc::new(|_, _| Ok(())), opts(Arc::new(MemLog { errors: Mutex::new(Vec::new()) }), None, 0)).unwrap();
    let _stop = Stop(receiver.clone());
    let seen_for = seen.clone();
    receiver.on("*", Arc::new(move |event| { seen_for.lock().unwrap().push(event.jti.clone()); Ok(()) }));
    receiver.start().unwrap();
    receiver.stop();
    let jti = stub.put(events::event("account_enabled"), json!({"format": "iss_sub", "iss": stub.url, "sub": "urn:uuid:erin"}), None, None, "", "");
    let mut joins = Vec::new();
    for _ in 0..3 {
        let receiver = receiver.clone();
        joins.push(thread::spawn(move || { let _ = receiver.poll_once(); }));
    }
    for join in joins { join.join().unwrap(); }
    receiver.poll_once().unwrap();
    let count = seen.lock().unwrap().iter().filter(|item| item.as_str() == jti).count();
    assert_eq!(count, 1);
}

#[test]
fn refuses_a_transmitter_without_poll_delivery() {
    let receiver = SignalsReceiver::new("http://127.0.0.1:1", Arc::new(|_, _| Ok(())), opts(Arc::new(MemLog { errors: Mutex::new(Vec::new()) }), None, 0)).unwrap();
    let err: Result<()> = receiver.start();
    rejects(&err, "ssf", "");
}

// ---------------------------------------------------------------------------
// Add Subject and Remove Subject (SSF 1.0 sections 8.1.3.2 and 8.1.3.3).
// ---------------------------------------------------------------------------

pub(crate) fn quiet() -> Arc<MemLog> { Arc::new(MemLog { errors: Mutex::new(Vec::new()) }) }

/// A running receiver on `stub` (a long poll interval: the tests poll).
fn running(stub: &Stub, log: Arc<MemLog>, add_subjects: bool) -> Arc<SignalsReceiver> {
    let options = ReceiverOptions { add_subjects, ..opts(log, None, 60_000) };
    let receiver = SignalsReceiver::new(&stub.url, Arc::new(|_, _| Ok(())), options).unwrap();
    receiver.start().unwrap();
    receiver
}

pub(crate) fn iss_sub(stub: &Stub, person: &str) -> Value {
    json!({"format": "iss_sub", "iss": stub.url, "sub": format!("urn:uuid:{person}")})
}

#[test]
fn a_sign_in_adds_its_subject_and_the_last_sign_out_removes_it() {
    let stub = Stub::new();
    stub.subject_endpoints();
    let receiver = running(&stub, quiet(), true);
    let _stop = Stop(receiver.clone());
    receiver.track("L-a1", &login_of("alice", "IDP-A1"), None);
    assert_eq!(stub.subject_calls(), vec![("add".to_string(), json!({"stream_id": "s1", "subject": iss_sub(&stub, "alice"), "verified": true}))],
        "iss_sub, as the receiver matches events; verified: the person came from a verified token");
    receiver.track("L-a2", &login_of("alice", "IDP-A2"), None);
    assert_eq!(stub.subject_calls().len(), 2, "each new local session asks again (idempotent at the transmitter)");
    receiver.untrack("L-a1");
    assert_eq!(stub.subject_calls().len(), 2, "no remove while another session for alice lives");
    receiver.untrack("L-a2");
    let calls = stub.subject_calls();
    assert_eq!(calls.len(), 3);
    assert_eq!(calls[2], ("remove".to_string(), json!({"stream_id": "s1", "subject": iss_sub(&stub, "alice")})), "Remove Subject carries no verified member");
    receiver.untrack("L-a2");
    assert_eq!(stub.subject_calls().len(), 3, "untracking twice removes once");
    // No subject attribute: the email events about the person carry.
    let mut mailed = login_of("dana", "IDP-D1");
    mailed.attributes.remove(DEFAULT_SUBJECT_ATTRIBUTE);
    receiver.track("L-d1", &mailed, None);
    assert_eq!(stub.subject_calls()[3].1["subject"], json!({"format": "email", "email": "dana@example.com"}));
    receiver.untrack("L-d1");
    assert_eq!(stub.subject_calls()[4].1["subject"], json!({"format": "email", "email": "dana@example.com"}));
    assert_eq!(receiver.subjects_health(), crate::ssf::SubjectsHealth { added: 3, removed: 2, ..Default::default() });
}

#[test]
fn a_session_ended_by_an_event_removes_the_subject_when_it_was_the_last() {
    let stub = Stub::new();
    stub.subject_endpoints();
    let receiver = running(&stub, quiet(), true);
    let _stop = Stop(receiver.clone());
    receiver.track("L-a1", &login_of("alice", "IDP-A1"), None);
    receiver.track("L-a2", &login_of("alice", "IDP-A2"), None);
    receiver.track("L-b1", &login_of("bob", "IDP-B1"), None);
    let session = |person: &str, id: &str| json!({"format": "complex", "user": iss_sub(&stub, person), "session": {"format": "opaque", "id": id}});
    stub.put(events::event("session_revoked"), session("alice", "IDP-A1"), None, None, "", "");
    receiver.poll_once().unwrap();
    let removes = |calls: Vec<(String, Value)>| calls.into_iter().filter(|(kind, _)| kind == "remove").map(|(_, body)| body["subject"].clone()).collect::<Vec<_>>();
    assert!(removes(stub.subject_calls()).is_empty(), "alice still has L-a2");
    assert!(!receiver.is_tracked("L-a1") && receiver.is_tracked("L-a2"));
    stub.put(events::event("session_revoked"), session("bob", "IDP-B1"), None, None, "", "");
    receiver.poll_once().unwrap();
    assert_eq!(removes(stub.subject_calls()), vec![iss_sub(&stub, "bob")], "bob's only session ended");
    stub.put(events::event("account_disabled"), iss_sub(&stub, "alice"), None, None, "", "");
    receiver.poll_once().unwrap();
    assert_eq!(removes(stub.subject_calls()), vec![iss_sub(&stub, "bob"), iss_sub(&stub, "alice")]);
    receiver.untrack("L-a2");
    assert_eq!(removes(stub.subject_calls()).len(), 2, "already gone: nothing more to remove");
}

#[test]
fn a_refused_or_failed_subject_call_is_reported_and_never_fails_the_sign_in() {
    let stub = Stub::new();
    stub.subject_endpoints();
    let log = quiet();
    let receiver = running(&stub, log.clone(), true);
    let _stop = Stop(receiver.clone());
    // iya-sts#2234: 403 when the person has no active session there (a race).
    stub.subject_status(403);
    receiver.track("L-e1", &login_of("erin", "IDP-E1"), None);
    assert!(receiver.is_tracked("L-e1"), "the sign-in stands");
    assert_eq!(stub.subject_calls().len(), 1, "one call, no retry");
    let health = receiver.subjects_health();
    assert_eq!((health.added, health.refused, health.failed), (0, 1, 0));
    assert!(health.last_error.contains("adding a subject (iss_sub) on stream s1 answered 403"), "{}", health.last_error);
    assert!(log.errors.lock().unwrap().iter().any(|line| line.starts_with("warn: ") && line.contains("403")), "a 403 is a warning");
    stub.subject_status(500);
    receiver.untrack("L-e1");
    assert!(!receiver.is_tracked("L-e1"));
    let health = receiver.subjects_health();
    assert_eq!((health.removed, health.failed), (0, 1));
    assert!(log.errors.lock().unwrap().iter().any(|line| !line.starts_with("warn: ") && line.contains("removing a subject (iss_sub) on stream s1 answered 500")), "{:?}", log.errors.lock().unwrap());
    // A transmitter that does not answer at all: still non-fatal.
    drop(stub);
    receiver.track("L-e2", &login_of("erin", "IDP-E2"), None);
    assert!(receiver.is_tracked("L-e2"));
    assert_eq!(receiver.subjects_health().failed, 2);
}

#[test]
fn subject_calls_are_skipped_without_endpoints_when_not_running_or_switched_off() {
    // The transmitter publishes no add/remove subject endpoint.
    let bare = Stub::new();
    let receiver = running(&bare, quiet(), true);
    receiver.track("L-f1", &login_of("frank", "IDP-F1"), None);
    receiver.untrack("L-f1");
    receiver.stop();
    assert!(bare.subject_calls().is_empty());

    let stub = Stub::new();
    stub.subject_endpoints();
    // Switched off (the demo's ssf.addSubjects: false).
    let off = running(&stub, quiet(), false);
    off.track("L-f2", &login_of("frank", "IDP-F2"), None);
    off.untrack("L-f2");
    off.stop();
    // Never started (as with signals off: no stream), and stopped.
    let idle = SignalsReceiver::new(&stub.url, Arc::new(|_, _| Ok(())), opts(quiet(), None, 60_000)).unwrap();
    idle.track("L-f3", &login_of("frank", "IDP-F3"), None);
    idle.untrack("L-f3");
    let stopped = running(&stub, quiet(), true);
    stopped.stop();
    stopped.track("L-f4", &login_of("frank", "IDP-F4"), None);
    stopped.untrack("L-f4");
    assert!(stub.subject_calls().is_empty(), "{:?}", stub.subject_calls());
    assert!(ReceiverOptions::default().add_subjects, "on by default");
}

/// Every event of `default_ending_events` ends exactly the sessions of the
/// person it names (#90), the index holds nothing in the clear, and an event
/// an application adds to `end_on` ends that person's sessions too.
#[test]
fn each_ending_event_ends_exactly_the_persons_sessions() {
    let stub = Stub::new();
    let ended: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let ended_for = ended.clone();
    let index = MemorySessionIndex::new(0);
    let log = Arc::new(MemLog { errors: Mutex::new(Vec::new()) });
    let receiver = SignalsReceiver::new(&stub.url, Arc::new(move |ids, _| { ended_for.lock().unwrap().extend(ids.iter().cloned()); Ok(()) }), opts(log, Some(index.clone()), 0)).unwrap();
    let _stop = Stop(receiver.clone());
    receiver.start().unwrap();
    receiver.stop();
    for (n, kind) in events::default_ending_events().iter().enumerate() {
        let person = format!("personmarker{n}x");
        receiver.track(&format!("{person}-1"), &login_of(&person, &format!("IDP-{n}-1")), None);
        receiver.track(&format!("{person}-2"), &login_of(&person, &format!("IDP-{n}-2")), None);
        receiver.track(&format!("bystander-{n}"), &login_of(&format!("bystander-{n}"), &format!("IDP-B{n}")), None);
        for raw in index.sealed_entries() {
            assert!(!raw.contains(&person) && !raw.contains("bystander") && !raw.contains("IDP-"), "{raw}");
        }
        ended.lock().unwrap().clear();
        stub.put(kind, json!({"format": "iss_sub", "iss": stub.url, "sub": format!("urn:uuid:{person}")}), None, None, "", "");
        receiver.poll_once().unwrap();
        let mut gone = ended.lock().unwrap().clone();
        gone.sort();
        assert_eq!(gone, vec![format!("{person}-1"), format!("{person}-2")], "{kind}");
        assert!(index.contains(&format!("bystander-{n}")), "{kind}");
    }
    ended.lock().unwrap().clear();
    receiver.track("kept-1", &login_of("kept", "IDP-K"), None);
    stub.put(events::event("assurance_level_change"), json!({"format": "iss_sub", "iss": stub.url, "sub": "urn:uuid:kept"}), None, None, "", "");
    receiver.poll_once().unwrap();
    assert!(ended.lock().unwrap().is_empty());
    assert!(index.contains("kept-1"));
    assert!(!events::default_ending_events().contains(&events::event("credential_change").to_string()), "the default list is unchanged");
    let opted: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let opted_for = opted.clone();
    let mut end_on = events::default_ending_events();
    end_on.extend(["credential_change", "token_claims_change", "identifier_changed"].map(|name| events::event(name).to_string()));
    let options = ReceiverOptions { end_on: Some(end_on), ..opts(Arc::new(MemLog { errors: Mutex::new(Vec::new()) }), None, 0) };
    let opted_rx = SignalsReceiver::new(&stub.url, Arc::new(move |ids, _| { opted_for.lock().unwrap().extend(ids.iter().cloned()); Ok(()) }), options).unwrap();
    let _stop_opted = Stop(opted_rx.clone());
    opted_rx.start().unwrap();
    opted_rx.stop();
    opted_rx.track("opted-1", &login_of("opted", "IDP-O"), None);
    stub.put(events::event("credential_change"), json!({"format": "iss_sub", "iss": stub.url, "sub": "urn:uuid:opted"}), None, None, "", "");
    opted_rx.poll_once().unwrap();
    assert_eq!(opted.lock().unwrap().clone(), vec!["opted-1".to_string()]);
    let session = index.get("kept-1").unwrap();
    assert!(!format!("{session:?}").contains("kept-1"), "the local session id is redacted");
}

/// The replay cache answers as before while it keys by HMAC (#90), and two
/// threads racing on one assertion see it fresh exactly once.
#[test]
fn concurrency_the_replay_cache_admits_an_assertion_once() {
    let cache = crate::replay::MemoryReplayCache::new(0);
    let until = Utc::now().timestamp_millis() + 60_000;
    let fresh = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let mut joins = Vec::new();
    for _ in 0..8 {
        let cache = cache.clone();
        let fresh = fresh.clone();
        joins.push(thread::spawn(move || {
            if !cache.check_and_record("_assertion-1", until).unwrap() { fresh.fetch_add(1, Ordering::SeqCst); }
        }));
    }
    for join in joins { join.join().unwrap(); }
    assert_eq!(fresh.load(Ordering::SeqCst), 1);
    assert!(!cache.check_and_record("_assertion-2", until).unwrap());
}

/// An account-wide event that names `{user, session}` ends every session of
/// the person; only CAEP session-revoked is narrowed to the session.
#[test]
fn an_account_wide_event_naming_only_a_session_ends_every_session_of_its_owners() {
    let stub = Stub::new();
    let ended: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let ended_for = ended.clone();
    let receiver = SignalsReceiver::new(&stub.url, Arc::new(move |ids, _| { ended_for.lock().unwrap().extend(ids.iter().cloned()); Ok(()) }), opts(Arc::new(MemLog { errors: Mutex::new(Vec::new()) }), None, 0)).unwrap();
    let _stop = Stop(receiver.clone());
    receiver.start().unwrap();
    receiver.stop();
    receiver.track("W-1", &login_of("wendy", "IDP-W1"), None);
    receiver.track("W-2", &login_of("wendy", "IDP-W2"), None);
    receiver.track("X-1", &login_of("xavier", "IDP-X1"), None);
    stub.put(events::event("account_disabled"), json!({"format": "complex", "session": {"format": "opaque", "id": "IDP-W1"}}), None, None, "", "");
    receiver.poll_once().unwrap();
    let mut gone = ended.lock().unwrap().clone();
    gone.sort();
    assert_eq!(gone, vec!["W-1".to_string(), "W-2".to_string()], "every session of the person who owns it");
    ended.lock().unwrap().clear();
    receiver.track("X-2", &login_of("xavier", "IDP-X2"), None);
    stub.put(events::event("session_revoked"), json!({"format": "complex", "session": {"format": "opaque", "id": "IDP-X1"}}), None, None, "", "");
    receiver.poll_once().unwrap();
    assert_eq!(ended.lock().unwrap().clone(), vec!["X-1".to_string()], "session-revoked narrows to the session");
}

#[test]
fn a_late_set_ends_only_sessions_signed_in_by_its_iat_plus_a_minute() {
    let stub = Stub::new();
    let ended: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let ended_for = ended.clone();
    let receiver = SignalsReceiver::new(&stub.url, Arc::new(move |ids, _| { ended_for.lock().unwrap().extend(ids.iter().cloned()); Ok(()) }), opts(Arc::new(MemLog { errors: Mutex::new(Vec::new()) }), None, 0)).unwrap();
    let _stop = Stop(receiver.clone());
    receiver.start().unwrap();
    receiver.stop();
    receiver.track("Y-1", &login_of("yara", "IDP-Y1"), None);
    let subject = json!({"format": "iss_sub", "iss": stub.url, "sub": "urn:uuid:yara"});
    stub.put(events::event("account_disabled"), subject.clone(), Some(json!({"__iat": Utc::now().timestamp() - 120})), None, "", "");
    receiver.poll_once().unwrap();
    assert!(ended.lock().unwrap().is_empty(), "signed in 120 s after the iat: kept");
    receiver.track("Y-1", &login_of("yara", "IDP-Y1"), None);
    stub.put(events::event("account_disabled"), subject, Some(json!({"__iat": Utc::now().timestamp() - 30})), None, "", "");
    receiver.poll_once().unwrap();
    assert_eq!(ended.lock().unwrap().clone(), vec!["Y-1".to_string()], "30 s after the iat: ended, and a re-track keeps the sign-in time");
    ended.lock().unwrap().clear();
    receiver.track("Y-2", &login_of("yara", "IDP-Y2"), None);
    stub.put(events::event("account_disabled"), json!({"format": "iss_sub", "iss": stub.url, "sub": "urn:uuid:yara"}), Some(json!({"__iat": 1e300})), None, "", "");
    receiver.poll_once().unwrap();
    assert_eq!(ended.lock().unwrap().clone(), vec!["Y-2".to_string()], "an iat that is not a valid time is the arrival");
}

#[test]
fn a_sign_in_tracked_again_while_the_callback_runs_stays_followed() {
    let stub = Stub::new();
    let ended: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let slot: Arc<Mutex<Option<std::sync::Weak<SignalsReceiver>>>> = Arc::new(Mutex::new(None));
    let (ended_for, slot_for) = (ended.clone(), slot.clone());
    let receiver = SignalsReceiver::new(&stub.url, Arc::new(move |ids, _| {
        let first = ended_for.lock().unwrap().is_empty();
        ended_for.lock().unwrap().extend(ids.iter().cloned());
        if first {
            if let Some(receiver) = slot_for.lock().unwrap().as_ref().and_then(|weak| weak.upgrade()) {
                receiver.track("Z-1", &login_of("zed", "IDP-Z1"), None);
            }
        }
        Ok(())
    }), opts(Arc::new(MemLog { errors: Mutex::new(Vec::new()) }), None, 0)).unwrap();
    let _stop = Stop(receiver.clone());
    receiver.start().unwrap();
    receiver.stop();
    *slot.lock().unwrap() = Some(Arc::downgrade(&receiver));
    receiver.track("Z-1", &login_of("zed", "IDP-Z1"), None);
    receiver.track("Z-2", &login_of("zed", "IDP-Z2"), None);
    let subject = json!({"format": "iss_sub", "iss": stub.url, "sub": "urn:uuid:zed"});
    stub.put(events::event("account_disabled"), subject.clone(), None, None, "", "");
    receiver.poll_once().unwrap();
    ended.lock().unwrap().clear();
    stub.put(events::event("account_disabled"), subject, None, None, "", "");
    receiver.poll_once().unwrap();
    assert_eq!(ended.lock().unwrap().clone(), vec!["Z-1".to_string()], "the re-tracked sign-in is still followed; the other was forgotten");
}

#[test]
fn a_signal_event_never_prints_the_sessions_it_ended() {
    let event = SignalEvent { event_type: "e".into(), payload: json!({}), subject: HashMap::from([("person".to_string(), "secret-sub".to_string())]), jti: "j1".into(), sessions: vec!["local-session-1".into()], ended: true, iat: None, txn: None };
    let printed = format!("{event:?}");
    assert!(!printed.contains("local-session-1") && !printed.contains("secret-sub"), "{printed}");
    assert!(printed.contains("1 redacted") && printed.contains("person"), "{printed}");
}

#[test]
fn an_account_wide_event_naming_a_session_ends_every_session_of_the_person() {
    let stub = Stub::new();
    let ended: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let ended_for = ended.clone();
    let receiver = SignalsReceiver::new(&stub.url, Arc::new(move |ids, _| { ended_for.lock().unwrap().extend(ids.iter().cloned()); Ok(()) }), opts(Arc::new(MemLog { errors: Mutex::new(Vec::new()) }), None, 0)).unwrap();
    let _stop = Stop(receiver.clone());
    receiver.start().unwrap();
    receiver.stop();
    receiver.track("H-1", &login_of("hank", "IDP-H1"), None);
    receiver.track("H-2", &login_of("hank", "IDP-H2"), None);
    let subject = json!({"format": "complex", "user": {"format": "iss_sub", "iss": stub.url, "sub": "urn:uuid:hank"}, "session": {"format": "opaque", "id": "IDP-H1"}});
    stub.put(events::event("session_revoked"), subject.clone(), None, None, "", "");
    receiver.poll_once().unwrap();
    assert_eq!(ended.lock().unwrap().clone(), vec!["H-1".to_string()], "session-revoked: the one session");
    receiver.track("H-1", &login_of("hank", "IDP-H1"), None);
    ended.lock().unwrap().clear();
    stub.put(events::event("account_disabled"), subject, None, None, "", "");
    receiver.poll_once().unwrap();
    let mut gone = ended.lock().unwrap().clone();
    gone.sort();
    assert_eq!(gone, vec!["H-1".to_string(), "H-2".to_string()], "account-disabled: every session");
}
