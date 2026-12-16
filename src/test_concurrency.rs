// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

//! The concurrency suite: the library and the demo shared between request
//! threads, as a web application shares them. Threads are released together
//! by a barrier and each race is repeated over many rounds, so a test that
//! passes once by luck fails over the run. Every test here is named
//! `concurrency_*`.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::{Duration, Instant};

use chrono::Utc;
use serde_json::{json, Value};

use crate::demo::{serve_on, App};
use crate::relying_party::{first_map, LoginOptions, RelyingParty, ReplyBody, ReplyRequest};
use crate::replay::MemoryReplayCache;
use crate::ssf::{events, MemorySessionIndex, ReceiverOptions, Session, SignalsReceiver};
use crate::test_demo::party;
use crate::test_ssf::{iss_sub, login_of, quiet, Stop, Stub};
use crate::test_support::{self as stub, AssertionOptions, WResultOptions};

const USERS: usize = 8;

/// Runs `body(i)` on `n` threads released together, and answers their results
/// in thread order.
fn together<T: Send + 'static>(n: usize, body: impl Fn(usize) -> T + Send + Sync + 'static) -> Vec<T> {
    let barrier = Arc::new(Barrier::new(n));
    let body = Arc::new(body);
    let joins: Vec<_> = (0..n).map(|i| {
        let barrier = barrier.clone();
        let body = body.clone();
        thread::spawn(move || { barrier.wait(); body(i) })
    }).collect();
    joins.into_iter().map(|join| join.join().expect("a thread panicked")).collect()
}

fn started(stub: &Stub) -> Arc<SignalsReceiver> {
    let receiver = SignalsReceiver::new(&stub.url, Arc::new(|_, _| Ok(())), ReceiverOptions { poll_interval_ms: 60_000, log: Some(quiet()), ..ReceiverOptions::default() }).unwrap();
    receiver.start().unwrap();
    receiver
}

// ---------------------------------------------------------------------------
// The receiver: start, stop, poll, and the subject subscription.
// ---------------------------------------------------------------------------

/// Regression (#42): `start` checked the running flag without a
/// compare-and-swap, so concurrent starts each made a stream and a poll
/// thread.
#[test]
fn concurrency_concurrent_starts_make_one_stream_and_one_poller() {
    for round in 0..3 {
        let stub = Arc::new(Stub::new());
        let receiver = SignalsReceiver::new(&stub.url, Arc::new(|_, _| Ok(())), ReceiverOptions { poll_interval_ms: 60_000, log: Some(quiet()), ..ReceiverOptions::default() }).unwrap();
        let _stop = Stop(receiver.clone());
        let shared = receiver.clone();
        let results = together(USERS, move |_| shared.start().is_ok());
        assert!(results.iter().all(|ok| *ok), "round {round}: every start succeeds");
        assert!(receiver.is_running());
        assert_eq!(stub.created(), 1, "round {round}: {USERS} concurrent starts made one stream");
    }
}

/// Regression (#42): `stop` called while `start` was still talking to the
/// transmitter was undone by it: the start went on to mark the receiver
/// running and spawn its poll thread.
#[test]
fn concurrency_a_stop_during_start_leaves_the_receiver_stopped() {
    let stub = Stub::new();
    stub.delay_config(400);
    let receiver = SignalsReceiver::new(&stub.url, Arc::new(|_, _| Ok(())), ReceiverOptions { poll_interval_ms: 60_000, log: Some(quiet()), ..ReceiverOptions::default() }).unwrap();
    let _stop = Stop(receiver.clone());
    let starting = receiver.clone();
    let join = thread::spawn(move || starting.start());
    thread::sleep(Duration::from_millis(100));
    receiver.stop();
    join.join().unwrap().unwrap();
    assert!(!receiver.is_running(), "start, then stop: the receiver ends stopped");
}

#[test]
fn concurrency_polls_racing_stop_end_cleanly() {
    let stub = Stub::new();
    let receiver = SignalsReceiver::new(&stub.url, Arc::new(|_, _| Ok(())), ReceiverOptions { poll_interval_ms: 20, log: Some(quiet()), ..ReceiverOptions::default() }).unwrap();
    receiver.start().unwrap();
    let done = Arc::new(AtomicBool::new(false));
    let polls = Arc::new(AtomicUsize::new(0));
    let joins: Vec<_> = (0..4).map(|_| {
        let (receiver, done, polls) = (receiver.clone(), done.clone(), polls.clone());
        thread::spawn(move || {
            while !done.load(Ordering::SeqCst) {
                let _ = receiver.poll_once();
                polls.fetch_add(1, Ordering::SeqCst);
            }
        })
    }).collect();
    thread::sleep(Duration::from_millis(200));
    let began = Instant::now();
    receiver.stop();
    assert!(began.elapsed() < Duration::from_secs(5), "stop returns while polls are in flight");
    assert!(!receiver.is_running());
    done.store(true, Ordering::SeqCst);
    for join in joins { join.join().expect("a poll thread panicked"); }
    assert!(polls.load(Ordering::SeqCst) > 0);
    receiver.stop();
}

/// The last Add or Remove Subject the transmitter got for `person`.
fn last_call(stub: &Stub, person: &str) -> Option<String> {
    let sub = format!("urn:uuid:{person}");
    stub.subject_calls().into_iter().filter(|(_, body)| body["subject"]["sub"] == json!(sub)).map(|(kind, _)| kind).last()
}

/// Regression (#42): `track` and `forget` made their Add and Remove Subject
/// calls inline and unordered, so a sign-in racing the person's last
/// sign-out (or the same session tracked and forgotten at once) could leave
/// the transmitter's subscription the opposite of the index: removed while a
/// session is tracked, or added after the last one ended.
#[test]
fn concurrency_track_and_forget_of_one_person_keep_the_subscription_right() {
    let stub = Arc::new(Stub::new());
    stub.subject_endpoints();
    let receiver = started(&stub);
    let _stop = Stop(receiver.clone());
    let mut wrong = Vec::new();
    for round in 0..120 {
        // The person's last session signs out while a new one signs in.
        let person = format!("a{round}");
        receiver.track(&format!("{person}-1"), &login_of(&person, "I1"), None);
        let (shared, who) = (receiver.clone(), person.clone());
        together(2, move |i| if i == 0 { shared.untrack(&format!("{who}-1")) } else { shared.track(&format!("{who}-2"), &login_of(&who, "I2"), None) });
        let tracked = receiver.is_tracked(&format!("{person}-2"));
        if (last_call(&stub, &person).as_deref() == Some("add")) != tracked { wrong.push(format!("{person}: last {:?}, tracked {tracked}", last_call(&stub, &person))); }
        // One session tracked and forgotten at once.
        let person = format!("b{round}");
        let (shared, who) = (receiver.clone(), person.clone());
        together(2, move |i| if i == 0 { shared.track(&format!("{who}-1"), &login_of(&who, "I1"), None) } else { shared.untrack(&format!("{who}-1")) });
        let tracked = receiver.is_tracked(&format!("{person}-1"));
        if (last_call(&stub, &person).as_deref() == Some("add")) != tracked { wrong.push(format!("{person}: last {:?}, tracked {tracked}", last_call(&stub, &person))); }
    }
    assert!(wrong.is_empty(), "the subscription disagrees with the index in {} of 240 races: {wrong:?}", wrong.len());
}

#[test]
fn concurrency_many_people_tracked_and_untracked_at_once() {
    let stub = Arc::new(Stub::new());
    stub.subject_endpoints();
    let receiver = started(&stub);
    let _stop = Stop(receiver.clone());
    let shared = receiver.clone();
    together(USERS, move |i| {
        for n in 0..10 {
            let id = format!("u{i}-{n}");
            shared.track(&id, &login_of(&format!("u{i}"), &id), None);
            if n % 2 == 1 { shared.untrack(&id); }
        }
    });
    for i in 0..USERS {
        for n in 0..10 {
            assert_eq!(receiver.is_tracked(&format!("u{i}-{n}")), n % 2 == 0, "u{i}-{n}");
        }
        assert_eq!(last_call(&stub, &format!("u{i}")).as_deref(), Some("add"), "u{i} still has sessions");
    }
    let health = receiver.subjects_health();
    assert_eq!((health.added, health.removed, health.failed), ((USERS * 10) as u64, 0, 0));
}

// ---------------------------------------------------------------------------
// One-time values and shared stores.
// ---------------------------------------------------------------------------

fn reply_form(rp: &RelyingParty, person: &str) -> (String, String) {
    let request = rp.login(&LoginOptions::default()).unwrap();
    let token = stub::signed_assertion(&AssertionOptions { person: person.to_string(), name_id: person.to_string(), ..AssertionOptions::default() }).unwrap().xml;
    let wresult = stub::wresult(&WResultOptions { token: Some(token), ..WResultOptions::default() }).unwrap();
    let form = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("wa", "wsignin1.0")
        .append_pair("wresult", &wresult)
        .append_pair("wctx", &request.wctx)
        .finish();
    (form, request.id)
}

/// One assertion posted from many threads at once is accepted exactly once.
#[test]
fn concurrency_one_assertion_is_accepted_once() {
    let rp = Arc::new(party(json!({})));
    for round in 0..10 {
        let (form, id) = reply_form(&rp, "alice");
        let shared = rp.clone();
        let accepted = together(USERS, move |_| {
            shared.handle_reply(ReplyRequest { method: "POST".into(), url: "/wsfed".into(), body: ReplyBody::Text(form.clone()) }, &[id.clone()]).is_ok()
        });
        assert_eq!(accepted.iter().filter(|ok| **ok).count(), 1, "round {round}: exactly one of {USERS} accepted");
    }
}

/// Many people's responses, each its own, verified at once: each gets their
/// own login, and none is refused as a replay of another's.
#[test]
fn concurrency_many_users_replies_verify_at_once() {
    let rp = Arc::new(party(json!({})));
    let forms: Vec<_> = (0..USERS).map(|i| reply_form(&rp, &format!("user{i}"))).collect();
    let forms = Arc::new(forms);
    let shared = rp.clone();
    let logins = together(USERS, move |i| {
        let (form, id) = &forms[i];
        shared.handle_reply(ReplyRequest { method: "POST".into(), url: "/wsfed".into(), body: ReplyBody::Text(form.clone()) }, &[id.clone()]).unwrap()
    });
    for (i, login) in logins.iter().enumerate() {
        assert_eq!(login.name_id, format!("user{i}"), "each thread got its own person");
    }
}

#[test]
fn concurrency_replay_cache_loses_no_entry() {
    let cache = MemoryReplayCache::new(0);
    let until = Utc::now().timestamp_millis() + 60_000;
    let shared = cache.clone();
    let fresh = together(USERS, move |i| (0..500).filter(|n| shared.check_and_record(&format!("{i}-{n}"), until).unwrap() == false).count());
    assert_eq!(fresh, vec![500; USERS], "every distinct id is new");
    let shared = cache.clone();
    let seen = together(USERS, move |i| (0..500).filter(|n| shared.check_and_record(&format!("{i}-{n}"), until).unwrap()).count());
    assert_eq!(seen, vec![500; USERS], "and every one is recorded");
}

#[test]
fn concurrency_session_index_under_add_remove_and_find() {
    let index = MemorySessionIndex::new(0);
    let shared = index.clone();
    together(USERS, move |i| {
        for n in 0..200 {
            shared.add(Session { local_id: format!("{i}-{n}"), person: format!("p{i}"), email: format!("P{i}@x.test"), idp_session: format!("S{i}"), expires_at: None });
            let _ = shared.by_person(&format!("p{}", (i + 1) % USERS));
            let _ = shared.by_idp_session(&format!("S{}", (i + 3) % USERS));
            if n % 2 == 1 { shared.remove(&format!("{i}-{n}")); }
        }
    });
    for i in 0..USERS {
        assert_eq!(index.by_person(&format!("p{i}")).len(), 100, "p{i}: no session lost or crossed");
        assert_eq!(index.by_email(&format!("p{i}@X.TEST")).len(), 100);
    }
}

// ---------------------------------------------------------------------------
// The demo, several users at once.
// ---------------------------------------------------------------------------

/// The demo wired as `main_args` wires it: the receiver's end callback and
/// its `*` handler reach the application weakly.
fn demo_with_receiver(stub: &Stub) -> (Arc<App>, Arc<SignalsReceiver>) {
    let app = Arc::new(App::new(party(json!({})), None));
    let ending = Arc::downgrade(&app);
    let receiver = SignalsReceiver::new(&stub.url, Arc::new(move |ids, _| {
        if let Some(app) = ending.upgrade() { for id in ids { app.drop_session(id); } }
        Ok(())
    }), ReceiverOptions { poll_interval_ms: 60_000, log: Some(quiet()), ..ReceiverOptions::default() }).unwrap();
    let weak = Arc::downgrade(&app);
    receiver.on("*", Arc::new(move |event| {
        if let Some(app) = weak.upgrade() { app.remember(event); }
        Ok(())
    }));
    receiver.start().unwrap();
    *app.receiver.lock().unwrap() = Some(receiver.clone());
    (app, receiver)
}

fn set_cookie(fields: &[(String, String)], name: &str) -> String {
    fields.iter().filter(|(k, _)| k.eq_ignore_ascii_case("set-cookie")).filter_map(|(_, v)| v.split(';').next()?.split_once('=')).find(|(k, _)| *k == name).map(|(_, v)| v.to_string()).unwrap_or_default()
}

fn cookie(value: String) -> HashMap<String, String> {
    HashMap::from([("cookie".to_string(), value)])
}

/// Signs `person` in through the demo's own routes; answers their cookie.
fn sign_in_as(app: &App, person: &str, session_index: &str) -> HashMap<String, String> {
    let (_, fields, _) = app.handle("GET", "/login", &HashMap::new(), b"");
    let location = fields.iter().find(|(k, _)| k == "location").map(|(_, v)| v.clone()).unwrap();
    let params = first_map(url::Url::parse(&location).unwrap().query().unwrap_or(""));
    let pending = set_cookie(&fields, "wsfed_caep_rust_pending");
    let token = stub::signed_assertion(&AssertionOptions { person: person.to_string(), name_id: person.to_string(), session_index: session_index.to_string(), ..AssertionOptions::default() }).unwrap().xml;
    let wresult = stub::wresult(&WResultOptions { token: Some(token), ..WResultOptions::default() }).unwrap();
    let form = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("wa", "wsignin1.0")
        .append_pair("wresult", &wresult)
        .append_pair("wctx", params.get("wctx").map(String::as_str).unwrap_or(""))
        .finish();
    let (status, fields, body) = app.handle("POST", "/wsfed", &cookie(format!("wsfed_caep_rust_pending={pending}")), form.as_bytes());
    assert_eq!(status, 303, "{}", String::from_utf8_lossy(&body));
    cookie(format!("wsfed_caep_rust_sid={}", set_cookie(&fields, "wsfed_caep_rust_sid")))
}

fn status_of(app: &App, jar: &HashMap<String, String>) -> Value {
    let (_, _, body) = app.handle("GET", "/live-status", jar, b"");
    serde_json::from_slice(&body).unwrap()
}

/// Several people sign in at once: each ends with their own session, and one
/// signing out leaves the others signed in.
#[test]
fn concurrency_demo_users_sign_in_at_once_and_keep_their_own_sessions() {
    let stub = Stub::new();
    stub.subject_endpoints();
    let (app, receiver) = demo_with_receiver(&stub);
    let _stop = Stop(receiver.clone());
    let shared = app.clone();
    let jars = together(USERS, move |i| {
        let person = format!("user{i}");
        let jar = sign_in_as(&shared, &person, &format!("IDP-{i}"));
        let seen = status_of(&shared, &jar);
        assert_eq!(seen["signedIn"], json!(true));
        assert!(seen["subject"].as_str().unwrap_or("").contains(&person), "{person} sees their own session: {seen}");
        jar
    });
    let (status, _, _) = app.handle("POST", "/logout", &jars[0], b"");
    assert_eq!(status, 303);
    assert_eq!(status_of(&app, &jars[0])["signedIn"], json!(false), "user0 signed out");
    for (i, jar) in jars.iter().enumerate().skip(1) {
        let seen = status_of(&app, jar);
        assert_eq!(seen["signedIn"], json!(true), "user{i} is still signed in");
        assert!(seen["subject"].as_str().unwrap_or("").contains(&format!("user{i}")));
    }
    assert_eq!(receiver.subjects_health().added, USERS as u64, "each sign-in tracked its person");
}

/// Regression (#42): a CAEP session-revoked whose session the index does not
/// know (iya-sts names the sign-on session, the assertion's SessionIndex is
/// the assertion id) ended EVERY signed-in session. It ends only the
/// sessions of the person it names. And an event that names one person's
/// identity provider session never ends another person's that shares it.
#[test]
fn concurrency_demo_session_revoked_for_one_user_ends_only_theirs() {
    let stub = Stub::new();
    let (app, receiver) = demo_with_receiver(&stub);
    let _stop = Stop(receiver.clone());
    let alice = sign_in_as(&app, "alice", "IDP-A");
    let bob = sign_in_as(&app, "bob", "IDP-B");
    let carol = sign_in_as(&app, "carol", "IDP-SHARED");
    let dave = sign_in_as(&app, "dave", "IDP-SHARED");
    let revoked = |person: &str, session: &str| json!({"format": "complex", "user": iss_sub(&stub, person), "session": {"format": "opaque", "id": session}});

    stub.put(events::event("session_revoked"), revoked("alice", "an-unknown-sign-on-session"), None, None, "", "");
    receiver.poll_once().unwrap();
    assert_eq!(status_of(&app, &alice)["signedIn"], json!(false), "alice's session ended");
    for (who, jar) in [("bob", &bob), ("carol", &carol), ("dave", &dave)] {
        assert_eq!(status_of(&app, jar)["signedIn"], json!(true), "{who} is untouched by alice's revocation");
    }

    stub.put(events::event("session_revoked"), revoked("carol", "IDP-SHARED"), None, None, "", "");
    receiver.poll_once().unwrap();
    assert_eq!(status_of(&app, &carol)["signedIn"], json!(false), "carol's session ended");
    assert_eq!(status_of(&app, &dave)["signedIn"], json!(true), "dave shares the session id but is not the subject");
    assert_eq!(status_of(&app, &bob)["signedIn"], json!(true));
}

fn http(port: u16, method: &str, path: &str, jar: &str, body: &str) -> (u16, Vec<(String, String)>, String) {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut request = format!("{method} {path} HTTP/1.1\r\nhost: 127.0.0.1\r\ncontent-length: {}\r\n", body.len());
    if !jar.is_empty() { request.push_str(&format!("cookie: {jar}\r\n")); }
    if method == "POST" { request.push_str("content-type: application/x-www-form-urlencoded\r\n"); }
    request.push_str("\r\n");
    request.push_str(body);
    stream.write_all(request.as_bytes()).unwrap();
    let mut raw = String::new();
    stream.read_to_string(&mut raw).expect("an answer within 5 s");
    let (head, rest) = raw.split_once("\r\n\r\n").unwrap();
    let mut lines = head.split("\r\n");
    let status = lines.next().unwrap().split_whitespace().nth(1).unwrap().parse().unwrap();
    let fields = lines.filter_map(|line| line.split_once(':')).map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_string())).collect();
    (status, fields, rest.to_string())
}

/// Regression (#42): the demo answered one request at a time, so one client
/// that stalled mid-request held every other user. Over real sockets, with
/// two connections stalled, several users sign in at once and each sees
/// only their own session; the pool is bounded.
#[test]
fn concurrency_demo_serves_users_in_parallel_over_http() {
    let app = Arc::new(App::new(party(json!({})), None));
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let served = app.clone();
    thread::spawn(move || serve_on(listener, 4, move || Ok(served.clone())));
    // Two clients that send a head promising a body and then nothing.
    let stalled: Vec<TcpStream> = (0..2).map(|_| {
        let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
        stream.write_all(b"POST /wsfed HTTP/1.1\r\nhost: x\r\ncontent-length: 100\r\n\r\n").unwrap();
        stream
    }).collect();
    thread::sleep(Duration::from_millis(100));
    let began = Instant::now();
    let (status, _, body) = http(port, "GET", "/healthz", "", "");
    assert_eq!((status, body.as_str()), (200, "ok"));
    assert!(began.elapsed() < Duration::from_secs(2), "a stalled client holds one worker, not the server");
    let seen = together(USERS, move |i| {
        let person = format!("user{i}");
        let (_, fields, _) = http(port, "GET", "/login", "", "");
        let location = fields.iter().find(|(k, _)| k == "location").map(|(_, v)| v.clone()).unwrap();
        let params = first_map(url::Url::parse(&location).unwrap().query().unwrap_or(""));
        let pending = set_cookie(&fields, "wsfed_caep_rust_pending");
        let token = stub::signed_assertion(&AssertionOptions { person: person.clone(), name_id: person.clone(), ..AssertionOptions::default() }).unwrap().xml;
        let wresult = stub::wresult(&WResultOptions { token: Some(token), ..WResultOptions::default() }).unwrap();
        let form = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("wa", "wsignin1.0")
            .append_pair("wresult", &wresult)
            .append_pair("wctx", params.get("wctx").map(String::as_str).unwrap_or(""))
            .finish();
        let (status, fields, body) = http(port, "POST", "/wsfed", &format!("wsfed_caep_rust_pending={pending}"), &form);
        assert_eq!(status, 303, "{body}");
        let sid = format!("wsfed_caep_rust_sid={}", set_cookie(&fields, "wsfed_caep_rust_sid"));
        let (_, _, body) = http(port, "GET", "/live-status", &sid, "");
        (person, serde_json::from_str::<Value>(&body).unwrap())
    });
    for (person, status) in seen {
        assert_eq!(status["signedIn"], json!(true), "{person}");
        assert!(status["subject"].as_str().unwrap_or("").contains(&person), "{person} sees only their own session: {status}");
    }
    drop(stalled);
}

/// The types a web application shares between request threads are `Send`
/// and `Sync` (the README's thread-safety contract).
#[test]
fn concurrency_shared_types_are_send_and_sync() {
    fn shared<T: Send + Sync>() {}
    shared::<RelyingParty>();
    shared::<SignalsReceiver>();
    shared::<MemorySessionIndex>();
    shared::<MemoryReplayCache>();
    shared::<App>();
}
