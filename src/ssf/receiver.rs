// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

use super::events::{self, subject_of};
use super::jws::verify_compact_jws;
use super::session::{tracked_from, MemorySessionIndex, Session};
use crate::error::{fail, Result, WsFedError};
use crate::httpclient::{self, TlsMaterial};
use crate::token::Login;
use chrono::{DateTime, Utc};
use serde_json::{json, Map, Value};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

const POLL_METHOD: &str = "urn:ietf:rfc:8936";

pub trait SignalsLog: Send + Sync {
    fn info(&self, message: &str);
    fn warn(&self, message: &str);
    fn error(&self, message: &str);
}

struct StdLog;
impl SignalsLog for StdLog {
    fn info(&self, message: &str) { println!("{message}"); }
    fn warn(&self, message: &str) { eprintln!("{message}"); }
    fn error(&self, message: &str) { eprintln!("{message}"); }
}

#[derive(Clone)]
pub struct SignalEvent {
    pub event_type: String,
    pub payload: Value,
    pub subject: HashMap<String, String>,
    pub jti: String,
    pub sessions: Vec<String>,
    pub ended: bool,
    pub iat: Option<f64>,
    pub txn: Option<String>,
}

/// Prints the event without the local session ids it ended, or the
/// subject's values: only their count and kinds.
impl std::fmt::Debug for SignalEvent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut kinds: Vec<&str> = self.subject.keys().map(String::as_str).collect();
        kinds.sort_unstable();
        f.debug_struct("SignalEvent")
            .field("event_type", &self.event_type)
            .field("jti", &self.jti)
            .field("subject", &format_args!("[redacted: {}]", kinds.join(", ")))
            .field("sessions", &format_args!("[{} redacted]", self.sessions.len()))
            .field("ended", &self.ended)
            .field("iat", &self.iat)
            .field("txn", &self.txn)
            .finish_non_exhaustive()
    }
}

pub struct TlsConfig {
    pub ca: String,
    pub cert: String,
    pub key: String,
}

type EndFn = Arc<dyn Fn(&[String], &SignalEvent) -> Result<()> + Send + Sync>;
type HandlerFn = Arc<dyn Fn(&SignalEvent) -> Result<()> + Send + Sync>;

pub struct ReceiverOptions {
    pub tls: Option<TlsConfig>,
    pub events_requested: Option<Vec<String>>,
    pub end_on: Option<Vec<String>>,
    pub index: Option<MemorySessionIndex>,
    pub subject_attribute: String,
    pub description: String,
    pub poll_interval_ms: i64,
    pub max_events: i64,
    pub log: Option<Arc<dyn SignalsLog>>,
    /// Tell the transmitter which subjects this receiver cares about (SSF 1.0
    /// sections 8.1.3.2 and 8.1.3.3): Add Subject when `track` starts a local
    /// session, Remove Subject when the last local session for that person
    /// ends; with `pep` (when it wants events), the application
    /// (`{format: opaque, id}`) at `start`, so `pep-policies-changed` still
    /// reaches a stream that names people. Default true; skipped when the transmitter publishes no
    /// `add_subject_endpoint` / `remove_subject_endpoint` or the receiver is
    /// not running. The demo reads it from `ssf.addSubjects`.
    pub add_subjects: bool,
    /// The relying party's embedded PEP (`RelyingParty::pep`). In `local`
    /// mode, or `central` with a Permit cache, the receiver asks its stream
    /// for `pep-policies-changed` and hands each verified one to it.
    #[cfg(feature = "pep")]
    pub pep: Option<Arc<crate::pep::Pep>>,
}

impl Default for ReceiverOptions {
    fn default() -> Self {
        Self {
            tls: None,
            events_requested: None,
            end_on: None,
            index: None,
            subject_attribute: String::new(),
            description: String::new(),
            poll_interval_ms: 0,
            max_events: 0,
            log: None,
            add_subjects: true,
            #[cfg(feature = "pep")]
            pep: None,
        }
    }
}

/// What the Add Subject and Remove Subject calls have done since the
/// receiver was made (`SignalsReceiver::subjects_health`). A call is never
/// retried: `refused` counts 4xx answers (a 403 is expected when the person's
/// session at the transmitter is already gone), `failed` transport errors and
/// 5xx. SSF 1.0 section 9.1: a 200 or 204 does not promise events.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SubjectsHealth {
    pub added: u64,
    pub removed: u64,
    pub refused: u64,
    pub failed: u64,
    pub last_error: String,
}

struct Flight {
    done: Mutex<bool>,
    cv: Condvar,
    result: Mutex<Option<std::result::Result<bool, WsFedError>>>,
}

/// For a test: a poll held until `stop` (see `SignalsReceiver::hold_next_poll`).
#[cfg(test)]
pub(crate) struct PollHold {
    held: Mutex<bool>,
    wake: Condvar,
}

#[cfg(test)]
impl PollHold {
    /// Waits until the held poll has reached the hold.
    pub(crate) fn wait_until_held(&self) {
        let mut held = self.held.lock().unwrap_or_else(|e| e.into_inner());
        while !*held {
            held = self.wake.wait(held).unwrap_or_else(|e| e.into_inner());
        }
    }
}

struct State {
    config: Map<String, Value>,
    stream: Map<String, Value>,
    keys: Vec<Map<String, Value>>,
    keys_at: Option<Instant>,
    ack: Vec<String>,
    errs: Map<String, Value>,
    handlers: HashMap<String, Vec<HandlerFn>>,
}

pub struct SignalsReceiver {
    transmitter: String,
    on_end: EndFn,
    tls: Option<TlsMaterial>,
    events_requested: Vec<String>,
    end_on: Vec<String>,
    index: MemorySessionIndex,
    subject_attribute: String,
    description: String,
    poll_interval_ms: i64,
    max_events: i64,
    log: Arc<dyn SignalsLog>,
    add_subjects: bool,
    subjects: Mutex<SubjectsHealth>,
    /// The PEP whose policy events this stream carries, told by `start`
    /// whether the stream does.
    #[cfg(feature = "pep")]
    pep: Option<Arc<crate::pep::Pep>>,
    /// What the stream carries for the PEP (`requested` or `excluded`), once
    /// `start` knows: a failed poll reports `down`, and the next good one
    /// this again.
    #[cfg(feature = "pep")]
    pep_stream: Mutex<Option<crate::pep::EventStream>>,
    state: Mutex<State>,
    running: AtomicBool,
    /// Counts the starts and stops, and is the lock the PEP's stream state
    /// is reported under. A poll remembers the generation it began in and
    /// reports a stream state only if the receiver is still running in it,
    /// so a poll that finishes after `stop` (or after a stop and a new
    /// start) never overwrites the `down` that `stop` reported. `running`
    /// changes only while this is held.
    generation: Mutex<u64>,
    /// Woken when `generation` changes.
    generation_changed: Condvar,
    /// For a test: holds the next poll, after the transmitter answered and
    /// before it is reported, until `stop` has been called.
    #[cfg(test)]
    poll_hold: Mutex<Option<Arc<PollHold>>>,
    /// Held for the whole of `start` and `stop`, so two starts make one
    /// stream and one poll thread, and a `stop` called while a `start` is
    /// still talking to the transmitter waits for it and then stops it
    /// rather than being undone by it.
    lifecycle: Mutex<()>,
    /// One lock per subject (person, else email) while a `track` or a
    /// `forget` decides and makes its Add or Remove Subject call, so the
    /// calls for one person reach the transmitter in the order the index
    /// changed. Entries go when nobody holds them.
    subject_locks: Mutex<HashMap<String, Arc<Mutex<()>>>>,
    inflight: Mutex<Option<Arc<Flight>>>,
    stop_tx: Mutex<Option<Sender<()>>>,
    thread: Mutex<Option<JoinHandle<()>>>,
    done_rx: Mutex<Option<Receiver<()>>>,
}

impl SignalsReceiver {
    pub fn new(transmitter: &str, on_end: EndFn, opts: ReceiverOptions) -> Result<Arc<Self>> {
        if !(transmitter.starts_with("http://") || transmitter.starts_with("https://")) {
            return Err(fail("config", "transmitter must be an http(s) URL"));
        }
        let tls = opts.tls.map(|item| TlsMaterial {
            ca: if item.ca.is_empty() { None } else { Some(item.ca) },
            cert: if item.cert.is_empty() { None } else { Some(item.cert) },
            key: if item.key.is_empty() { None } else { Some(item.key) },
        });
        #[allow(unused_mut)]
        let mut events_requested = opts.events_requested.unwrap_or_else(events::default_events_requested);
        #[allow(unused_mut)]
        let mut handlers: HashMap<String, Vec<HandlerFn>> = HashMap::new();
        #[cfg(feature = "pep")]
        let mut event_pep = None;
        #[cfg(feature = "pep")]
        if let Some(pep) = opts.pep {
            // D1: the PEP's key is its own, and the TLS client key is the
            // receiver's.
            let client_key = tls.as_ref().and_then(|item| item.key.as_deref()).and_then(crate::pep::pem_thumbprint);
            if client_key.is_some_and(|thumbprint| thumbprint == pep.key_thumbprint()) {
                return Err(fail("config", "the receiver's TLS client key is pep.assertionKey; the PEP needs a key of its own"));
            }
            // The PEP's policy events ride this stream (iya-sts#1206 D4).
            if crate::pep::wants_events(&pep) {
                if !events_requested.iter().any(|item| item == crate::pep::POLICIES_CHANGED_EVENT) {
                    events_requested.push(crate::pep::POLICIES_CHANGED_EVENT.to_string());
                }
                event_pep = Some(Arc::clone(&pep));
                // A handler sees an event only after its SET was verified;
                // the PEP treats it as a hint and pulls with its own token.
                let handler: HandlerFn = Arc::new(move |event: &SignalEvent| {
                    pep.on_policy_event(&event.payload);
                    Ok(())
                });
                handlers.insert(crate::pep::POLICIES_CHANGED_EVENT.to_string(), vec![handler]);
            }
        }
        Ok(Arc::new(Self {
            transmitter: transmitter.trim_end_matches('/').to_string(),
            on_end,
            tls,
            events_requested,
            end_on: opts.end_on.unwrap_or_else(events::default_ending_events),
            index: opts.index.unwrap_or_else(|| MemorySessionIndex::new(0)),
            subject_attribute: opts.subject_attribute,
            description: opts.description,
            poll_interval_ms: if opts.poll_interval_ms == 0 { 5000 } else { opts.poll_interval_ms },
            max_events: if opts.max_events == 0 { 50 } else { opts.max_events },
            log: opts.log.unwrap_or_else(|| Arc::new(StdLog)),
            add_subjects: opts.add_subjects,
            subjects: Mutex::new(SubjectsHealth::default()),
            #[cfg(feature = "pep")]
            pep: event_pep,
            #[cfg(feature = "pep")]
            pep_stream: Mutex::new(None),
            state: Mutex::new(State { config: Map::new(), stream: Map::new(), keys: Vec::new(), keys_at: None, ack: Vec::new(), errs: Map::new(), handlers }),
            running: AtomicBool::new(false),
            generation: Mutex::new(0),
            generation_changed: Condvar::new(),
            #[cfg(test)]
            poll_hold: Mutex::new(None),
            lifecycle: Mutex::new(()),
            subject_locks: Mutex::new(HashMap::new()),
            inflight: Mutex::new(None),
            stop_tx: Mutex::new(None),
            thread: Mutex::new(None),
            done_rx: Mutex::new(None),
        }))
    }

    /// The event types this receiver asks its stream for.
    pub fn events_requested(&self) -> &[String] {
        &self.events_requested
    }

    /// Whether the session `local_id` is tracked: tracked, not untracked,
    /// not past its expiry, and not ended by an event.
    pub fn is_tracked(&self, local_id: &str) -> bool {
        self.index.contains(local_id)
    }

    /// Whether `local_id` is tracked (as `is_tracked`) AND was tracked for
    /// the person `login` names: the same subject attribute value, else the
    /// same mail address. A session id presented with somebody else's login
    /// is not that person's session.
    pub fn is_tracked_for(&self, local_id: &str, login: &Login) -> bool {
        let Some(tracked) = self.index.get(local_id) else { return false };
        let presented = tracked_from(local_id, Some(login), &self.subject_attribute, None);
        if !tracked.person.is_empty() || !presented.person.is_empty() {
            return tracked.person == presented.person;
        }
        !tracked.email.is_empty() && tracked.email.eq_ignore_ascii_case(&presented.email)
    }

    /// Whether the receiver is polling: `start` succeeded and `stop` has
    /// not been called since.
    pub fn is_running(&self) -> bool {
        self.running.load(Ordering::SeqCst)
    }

    pub fn stream(&self) -> Map<String, Value> {
        self.state.lock().unwrap().stream.clone()
    }

    /// Tracks a local session, and (with `add_subjects`, a running receiver
    /// and a transmitter that publishes `add_subject_endpoint`) asks the
    /// transmitter to send this stream events about its person. The call is
    /// made inline, on the sign-in's own thread, bounded by the HTTP client's
    /// timeout; its outcome is logged and counted, never returned: a
    /// sign-in does not fail because the transmitter refused a subject.
    pub fn track(&self, local_id: &str, login: &Login, expires_at: Option<DateTime<Utc>>) {
        let session = tracked_from(local_id, Some(login), &self.subject_attribute, expires_at);
        let lock = self.subject_lock(&session);
        let _held = lock.as_ref().map(|item| item.lock().unwrap_or_else(|e| e.into_inner()));
        self.index.add(session.clone());
        self.subject_call(true, &session);
        drop(_held);
        self.release_subject_lock(&session, lock);
    }

    fn subject_key(session: &Session) -> Option<String> {
        if !session.person.is_empty() { return Some(format!("p:{}", session.person)); }
        if !session.email.is_empty() { return Some(format!("e:{}", session.email.to_ascii_lowercase())); }
        None
    }

    /// The lock for this session's subject (none for a session that names
    /// nobody, which never causes a subject call).
    fn subject_lock(&self, session: &Session) -> Option<Arc<Mutex<()>>> {
        let key = Self::subject_key(session)?;
        let mut locks = self.subject_locks.lock().unwrap_or_else(|e| e.into_inner());
        Some(locks.entry(key).or_insert_with(|| Arc::new(Mutex::new(()))).clone())
    }

    /// Drops the map's entry once no other caller holds or waits for it.
    fn release_subject_lock(&self, session: &Session, lock: Option<Arc<Mutex<()>>>) {
        let (Some(key), Some(lock)) = (Self::subject_key(session), lock) else { return };
        let mut locks = self.subject_locks.lock().unwrap_or_else(|e| e.into_inner());
        // Two references: the map's and ours. Clones are made only under
        // this map lock, so the count cannot grow while it is held.
        if Arc::strong_count(&lock) == 2 { locks.remove(&key); }
    }

    /// Stops tracking a local session; when it was the person's last one,
    /// asks the transmitter to stop sending events about them (Remove
    /// Subject, as `track` adds them).
    pub fn untrack(&self, local_id: &str) { self.forget(local_id); }

    /// What Add Subject and Remove Subject have done.
    pub fn subjects_health(&self) -> SubjectsHealth { self.subjects.lock().unwrap().clone() }

    fn forget(&self, local_id: &str) { self.forget_with(local_id, None); }

    // `marker`: take the session only while it still carries it.
    fn forget_with(&self, local_id: &str, marker: Option<&str>) {
        // The subject is known only from the tracked entry; look it up, lock
        // the subject, then take the entry under that lock.
        let Some(peek) = self.index.get(local_id) else { return };
        let lock = self.subject_lock(&peek);
        let held = lock.as_ref().map(|item| item.lock().unwrap_or_else(|e| e.into_inner()));
        self.forget_locked(local_id, marker);
        drop(held);
        self.release_subject_lock(&peek, lock);
    }

    fn forget_locked(&self, local_id: &str, marker: Option<&str>) {
        let taken = match marker {
            Some(marker) => self.index.take_if_marker(local_id, marker),
            None => self.index.take(local_id),
        };
        let Some(session) = taken else { return };
        let others = if !session.person.is_empty() {
            self.index.by_person(&session.person)
        } else if !session.email.is_empty() {
            self.index.by_email(&session.email)
        } else {
            Vec::new()
        };
        if others.is_empty() {
            self.subject_call(false, &session);
        }
    }

    /// The subject identifier events about this session's person carry, as
    /// `sessions_for` matches them: `iss_sub` (the transmitter as issuer and
    /// the subject attribute) when the person is known, else `email`.
    fn subject_of_session(&self, session: &Session, issuer: &str) -> Option<Value> {
        if !session.person.is_empty() && !issuer.is_empty() {
            return Some(json!({"format": "iss_sub", "iss": issuer, "sub": session.person}));
        }
        if !session.email.is_empty() {
            return Some(json!({"format": "email", "email": session.email}));
        }
        None
    }

    /// Add Subject (`add`) or Remove Subject. Skipped when switched off, not
    /// running, without a stream, without the endpoint, or without an
    /// identifier for the person. Never retried, never an error to the caller.
    fn subject_call(&self, add: bool, session: &Session) {
        if !self.add_subjects || !self.running.load(Ordering::SeqCst) { return; }
        let issuer = text_of(&self.state.lock().unwrap().config, "issuer");
        let Some(subject) = self.subject_of_session(session, &issuer) else { return };
        self.send_subject(add, subject);
    }

    /// Add Subject or Remove Subject for `subject` on this stream, once;
    /// the outcome is logged and counted (`subjects_health`).
    fn send_subject(&self, add: bool, subject: Value) {
        let (endpoint, stream_id) = {
            let state = self.state.lock().unwrap();
            let name = if add { "add_subject_endpoint" } else { "remove_subject_endpoint" };
            (text_of(&state.config, name), text_of(&state.stream, "stream_id"))
        };
        if endpoint.is_empty() || stream_id.is_empty() { return; }
        let mut body = json!({"stream_id": stream_id, "subject": subject});
        // verified (section 8.1.3.2): a person comes from a token this library
        // verified, issued by the identity provider that is this transmitter;
        // the application is this receiver's own.
        if add { body["verified"] = Value::Bool(true); }
        let what = if add { "adding" } else { "removing" };
        let format = body["subject"]["format"].as_str().unwrap_or("").to_string();
        let outcome = self.call("POST", &endpoint, Some(&body));
        let mut health = self.subjects.lock().unwrap();
        match outcome {
            Ok((200..=299, _)) => {
                if add { health.added += 1 } else { health.removed += 1 }
            }
            Ok((status, parsed)) => {
                let mut text = parsed.to_string();
                if text.len() > 300 { text.truncate(300); }
                let line = format!("ssf: {what} a subject ({format}) on stream {stream_id} answered {status}: {text}");
                if (400..500).contains(&status) { health.refused += 1 } else { health.failed += 1 }
                health.last_error = line.clone();
                drop(health);
                // A 403 is expected in a race: the person's session at the
                // transmitter ended before this call (iya-sts#2234).
                if status == 403 { self.log.warn(&line) } else { self.log.error(&line) }
            }
            Err(err) => {
                let line = format!("ssf: {what} a subject ({format}) on stream {stream_id} failed: {err}");
                health.failed += 1;
                health.last_error = line.clone();
                drop(health);
                self.log.error(&line);
            }
        }
    }

    pub fn on(self: &Arc<Self>, event_type: &str, handler: HandlerFn) {
        self.state.lock().unwrap().handlers.entry(event_type.to_string()).or_default().push(handler);
    }

    pub fn start(self: &Arc<Self>) -> Result<()> {
        // One start (or stop) at a time: a second concurrent start waits and
        // then finds the receiver running.
        let _lifecycle = self.lifecycle.lock().unwrap_or_else(|e| e.into_inner());
        if self.running.load(Ordering::SeqCst) { return Ok(()); }
        let config = self.discover()?;
        self.state.lock().unwrap().config = config;
        self.jwks(true)?;
        let stream = self.ensure_stream()?;
        // The PEP's heartbeat says whether this stream carries its event.
        #[cfg(feature = "pep")]
        if let Some(pep) = &self.pep {
            let carries = |name: &str| stream.get(name).and_then(Value::as_array).map(|list| list.iter().any(|v| v.as_str() == Some(crate::pep::POLICIES_CHANGED_EVENT)));
            let carried = carries("events_delivered").or_else(|| carries("events_requested")).unwrap_or(true);
            let state = if carried { crate::pep::EventStream::Requested } else { crate::pep::EventStream::Excluded };
            pep.set_event_stream(state);
            *self.pep_stream.lock().unwrap() = Some(state);
        }
        let endpoint = delivery_url(&stream);
        if endpoint.is_empty() { return Err(fail("ssf", "the stream has no poll endpoint_url")); }
        if self.running.load(Ordering::SeqCst) {
            self.state.lock().unwrap().stream = stream;
            return Ok(());
        }
        let delivered = stream.get("events_delivered").and_then(|value| value.as_array()).map(|list| list.len()).unwrap_or(0);
        let stream_id = text_of(&stream, "stream_id");
        self.log.info(&format!("ssf: polling stream {stream_id} at {endpoint}, delivering {delivered} event type(s)"));
        self.state.lock().unwrap().stream = stream;
        let (stop_tx, stop_rx) = mpsc::channel();
        let (done_tx, done_rx) = mpsc::channel();
        *self.stop_tx.lock().unwrap() = Some(stop_tx);
        *self.done_rx.lock().unwrap() = Some(done_rx);
        let generation = {
            let mut generation = self.generation.lock().unwrap_or_else(|e| e.into_inner());
            if self.running.compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst).is_err() {
                // Unreachable under the lifecycle lock; never two poll threads.
                return Ok(());
            }
            *generation += 1;
            self.generation_changed.notify_all();
            *generation
        };
        // A transmitter narrows a stream that names subjects to those
        // subjects (iya-sts under default_subjects ALL; SSF 1.0 8.1.3).
        // `pep-policies-changed` is about the application the PEP is embedded
        // in, a complex subject whose `application` member is
        // {format: opaque, id: <application>}; once people are added, the
        // stream would stop carrying it unless the application is named too.
        #[cfg(feature = "pep")]
        if self.add_subjects {
            if let Some(pep) = &self.pep {
                self.send_subject(true, json!({"format": "opaque", "id": pep.config().application}));
            }
        }
        let this = Arc::clone(self);
        let handle = thread::spawn(move || {
            this.loop_poll(stop_rx, generation);
            let _ = done_tx.send(());
        });
        *self.thread.lock().unwrap() = Some(handle);
        Ok(())
    }

    /// Stops polling and waits for the poll thread to finish.
    ///
    /// The PEP is told `down` here, and nothing after this reports anything
    /// else: a poll still in flight (on the poll thread, or one an
    /// application started with `poll_once`) reports a stream state only
    /// under the same lock, only while running and only in the generation
    /// it began in.
    pub fn stop(&self) {
        // Waits for a start in progress, so start-then-stop ends stopped.
        let _lifecycle = self.lifecycle.lock().unwrap_or_else(|e| e.into_inner());
        {
            let mut generation = self.generation.lock().unwrap_or_else(|e| e.into_inner());
            if self.running.swap(false, Ordering::SeqCst) {
                *generation += 1;
            }
            // A stopped receiver hears nothing: the PEP polls from now on.
            // Reported under the lock a poll reports under, so no poll can
            // report between the two lines above and this one.
            #[cfg(feature = "pep")]
            self.report_pep_stream(Some(crate::pep::EventStream::Down));
            self.generation_changed.notify_all();
        }
        if let Some(tx) = self.stop_tx.lock().unwrap().take() { let _ = tx.send(()); }
        let done = self.done_rx.lock().unwrap().take();
        if let Some(done) = done {
            let _ = done.recv_timeout(Duration::from_secs(20));
        }
        if let Some(handle) = self.thread.lock().unwrap().take() {
            let _ = handle.join();
        }
    }

    /// Polls until `stop`. `generation` is the start this thread belongs to:
    /// a thread a stop gave up waiting for leaves when it sees a later one,
    /// rather than polling beside the thread of a new start.
    fn loop_poll(&self, stop_rx: Receiver<()>, generation: u64) {
        while self.is_current(generation) {
            let mut delay = self.poll_interval_ms;
            match self.poll_once() {
                Ok(true) => delay = 0,
                Ok(false) => {}
                Err(err) => {
                    self.log.warn(&format!("ssf: poll failed: {err}"));
                    delay = (self.poll_interval_ms * 4).min(60_000);
                }
            }
            if !self.is_current(generation) { return; }
            match stop_rx.recv_timeout(Duration::from_millis(delay.max(0) as u64)) {
                Ok(()) | Err(mpsc::RecvTimeoutError::Disconnected) => return,
                Err(mpsc::RecvTimeoutError::Timeout) => {}
            }
        }
    }

    pub fn poll_once(&self) -> Result<bool> {
        let flight = {
            let mut slot = self.inflight.lock().unwrap();
            if let Some(existing) = slot.clone() {
                drop(slot);
                let mut done = existing.done.lock().unwrap();
                while !*done { done = existing.cv.wait(done).unwrap(); }
                drop(done);
                return existing.result.lock().unwrap().clone().unwrap_or(Ok(false));
            }
            let flight = Arc::new(Flight { done: Mutex::new(false), cv: Condvar::new(), result: Mutex::new(None) });
            *slot = Some(flight.clone());
            flight
        };
        let generation = *self.generation.lock().unwrap_or_else(|e| e.into_inner());
        let result = self.poll_now();
        #[cfg(test)]
        self.hold_until_stop(generation);
        // The PEP's view of the stream follows the polls: down while they
        // fail (it polls its own policies instead), and what the stream
        // carries again once one succeeds. Reported under the lock `stop`
        // reports `down` under, and only while the receiver is running in
        // the generation this poll began in, so a poll that finishes after
        // `stop` reports nothing.
        #[cfg(feature = "pep")]
        {
            let current = self.generation.lock().unwrap_or_else(|e| e.into_inner());
            if self.running.load(Ordering::SeqCst) && *current == generation {
                self.report_pep_stream(if result.is_ok() { *self.pep_stream.lock().unwrap() } else { Some(crate::pep::EventStream::Down) });
            }
        }
        #[cfg(not(feature = "pep"))]
        let _ = generation;
        *flight.result.lock().unwrap() = Some(result.clone());
        {
            let mut slot = self.inflight.lock().unwrap();
            if slot.as_ref().is_some_and(|item| Arc::ptr_eq(item, &flight)) { *slot = None; }
        }
        *flight.done.lock().unwrap() = true;
        flight.cv.notify_all();
        result
    }

    /// Whether the receiver is running in the generation `generation`.
    fn is_current(&self, generation: u64) -> bool {
        let current = self.generation.lock().unwrap_or_else(|e| e.into_inner());
        self.running.load(Ordering::SeqCst) && *current == generation
    }

    /// For a test: the next poll is held, once the transmitter has answered
    /// and before it is reported, until `stop` has been called.
    #[cfg(test)]
    pub(crate) fn hold_next_poll(&self) -> Arc<PollHold> {
        let hold = Arc::new(PollHold { held: Mutex::new(false), wake: Condvar::new() });
        *self.poll_hold.lock().unwrap_or_else(|e| e.into_inner()) = Some(Arc::clone(&hold));
        hold
    }

    /// For a test: waits, if `hold_next_poll` asked for it, until the
    /// generation the poll began in (`generation`) has ended.
    #[cfg(test)]
    fn hold_until_stop(&self, generation: u64) {
        let Some(hold) = self.poll_hold.lock().unwrap_or_else(|e| e.into_inner()).take() else {
            return;
        };
        *hold.held.lock().unwrap_or_else(|e| e.into_inner()) = true;
        hold.wake.notify_all();
        let mut current = self.generation.lock().unwrap_or_else(|e| e.into_inner());
        while *current == generation {
            current = self.generation_changed.wait(current).unwrap_or_else(|e| e.into_inner());
        }
    }

    /// Asks the transmitter for a verification event on this stream (SSF
    /// 1.0 section 8.1.4): it arrives on the stream like any other event,
    /// carrying `state` back when one was given. Needs a started receiver.
    pub fn verify(&self, state: &str) -> Result<()> {
        let (endpoint, stream_id) = {
            let shared = self.state.lock().unwrap();
            (text_of(&shared.config, "verification_endpoint"), text_of(&shared.stream, "stream_id"))
        };
        if endpoint.is_empty() { return Err(fail("ssf", "the transmitter publishes no verification_endpoint")); }
        if stream_id.is_empty() { return Err(fail("ssf", "the receiver has no stream yet: start it first")); }
        let mut body = json!({"stream_id": stream_id});
        if !state.is_empty() { body["state"] = Value::String(state.to_string()); }
        let (status, _) = self.call("POST", &endpoint, Some(&body))?;
        if status != 200 && status != 204 { return Err(fail("ssf", format!("verification answered {status}"))); }
        Ok(())
    }

    /// Tells the PEP whose events this stream carries what the stream is
    /// doing, so its heartbeat's `policyEvents` is true and it polls its own
    /// policies when it cannot hear.
    #[cfg(feature = "pep")]
    fn report_pep_stream(&self, state: Option<crate::pep::EventStream>) {
        if let (Some(pep), Some(state)) = (&self.pep, state) {
            pep.set_event_stream(state);
        }
    }

    fn poll_now(&self) -> Result<bool> {
        let (url, ack, set_errs) = {
            let mut state = self.state.lock().unwrap();
            let url = state.stream.get("delivery").and_then(|value| value.as_object()).map(|delivery| text_of(delivery, "endpoint_url")).unwrap_or_default();
            let ack = std::mem::take(&mut state.ack);
            let set_errs = std::mem::take(&mut state.errs);
            (url, ack, set_errs)
        };
        let mut body = Map::new();
        body.insert("maxEvents".to_string(), json!(self.max_events));
        body.insert("returnImmediately".to_string(), Value::Bool(true));
        if !ack.is_empty() { body.insert("ack".to_string(), json!(ack)); }
        if !set_errs.is_empty() { body.insert("setErrs".to_string(), Value::Object(set_errs.clone())); }
        let (status, parsed) = match self.call("POST", &url, Some(&Value::Object(body))) {
            Ok(value) => value,
            Err(err) => { self.restore(ack, set_errs); return Err(err); }
        };
        if status != 200 {
            self.restore(ack, set_errs);
            let mut text = parsed.to_string();
            if text.len() > 300 { text.truncate(300); }
            return Err(fail("ssf", format!("the poll answered {status}: {text}")));
        }
        let sets = parsed.get("sets").and_then(|value| value.as_object()).cloned().unwrap_or_default();
        for (jti, token) in sets {
            let text = token.as_str().unwrap_or("").to_string();
            if let Err(err) = self.handle(&jti, &text) {
                self.log.warn(&format!("ssf: SET {jti} refused: {err}"));
                let code = if err.code == "signature" { "invalid_key" } else { "invalid_request" };
                self.state.lock().unwrap().errs.insert(jti, json!({"err": code, "description": err.message}));
                continue;
            }
            self.state.lock().unwrap().ack.push(jti);
        }
        Ok(parsed.get("moreAvailable").and_then(|value| value.as_bool()).unwrap_or(false))
    }

    fn restore(&self, ack: Vec<String>, set_errs: Map<String, Value>) {
        let mut state = self.state.lock().unwrap();
        let mut merged = ack;
        merged.append(&mut state.ack);
        state.ack = merged;
        let mut errs = set_errs;
        for (key, value) in std::mem::take(&mut state.errs) { errs.insert(key, value); }
        state.errs = errs;
    }

    fn handle(&self, jti: &str, token: &str) -> Result<()> {
        let mut keys = self.jwks(false)?;
        let verified = match verify_compact_jws(token, &keys) {
            Ok(value) => value,
            Err(err) => {
                let message = err.message.clone();
                if message.contains("publishes no") || message.contains("does not verify") {
                    keys = self.jwks(true)?;
                    verify_compact_jws(token, &keys)?
                } else {
                    return Err(err);
                }
            }
        };
        let (header, payload) = verified;
        if let Some(typ) = header.get("typ") {
            if typ.as_str().unwrap_or(&typ.to_string()).to_ascii_lowercase() != "secevent+jwt" {
                return Err(fail("validation", format!("the SET's typ is {typ}")));
            }
        }
        let (issuer, stream) = {
            let state = self.state.lock().unwrap();
            (text_of(&state.config, "issuer"), state.stream.clone())
        };
        let got_iss = payload.get("iss").map(|value| value.as_str().unwrap_or(&value.to_string()).to_string()).unwrap_or_else(|| "null".to_string());
        if payload.get("iss").and_then(|value| value.as_str()).unwrap_or("") != issuer {
            return Err(fail("validation", format!("the SET was issued by {got_iss}, not {issuer}")));
        }
        let want = audience_list(stream.get("aud"));
        let got = audience_list(payload.get("aud"));
        if !want.is_empty() && !got.iter().any(|item| want.iter().any(|wanted| item == wanted)) {
            return Err(fail("validation", format!("the SET is for {}, not this stream", got.join(", "))));
        }
        if payload.get("jti").is_some() && text_value(payload.get("jti")) != jti {
            return Err(fail("validation", "the SET's jti is not the one it was delivered under"));
        }
        let events = payload.get("events").and_then(|value| value.as_object()).cloned().unwrap_or_default();
        if events.is_empty() { return Err(fail("validation", "the SET carries no events")); }
        for (event_type, body) in events {
            let sub = if payload.get("sub_id").is_some() { payload.get("sub_id").cloned().unwrap_or(Value::Null) } else { body.get("subject").cloned().unwrap_or(Value::Null) };
            let subject = subject_of(&sub, &issuer);
            let sessions = self.signed_in_by(self.sessions_for(&event_type, &subject), payload.get("iat").and_then(|value| value.as_f64()));
            let mut ended = self.end_on.iter().any(|item| item == &event_type) && !sessions.is_empty();
            let mut event = SignalEvent {
                event_type: event_type.clone(),
                payload: body,
                subject,
                jti: jti.to_string(),
                sessions: sessions.clone(),
                ended,
                iat: payload.get("iat").and_then(|value| value.as_f64()),
                txn: payload.get("txn").and_then(|value| value.as_str()).map(|value| value.to_string()),
            };
            if ended {
                let before: Vec<_> = sessions.iter().map(|local_id| self.index.marker(local_id)).collect();
                if let Err(err) = (self.on_end)(&sessions, &event) {
                    self.log.error(&format!("ssf: onEndSessions threw for {event_type} (SET {jti} is still acknowledged): {err}"));
                    ended = false;
                    event.ended = false;
                }
                if ended {
                    // A sign-in tracked again while the callback ran is a
                    // new one, and stays followed: each is taken, under the
                    // subject lock, only while it still carries the marker
                    // read before.
                    for (local_id, marker) in sessions.iter().zip(&before) {
                        if let Some(marker) = marker { self.forget_with(local_id, Some(marker)); }
                    }
                }
            }
            let handlers = {
                let state = self.state.lock().unwrap();
                let mut handlers = state.handlers.get(&event_type).cloned().unwrap_or_default();
                if let Some(star) = state.handlers.get("*") { handlers.extend(star.clone()); }
                handlers
            };
            for handler in handlers {
                if let Err(err) = handler(&event) {
                    self.log.error(&format!("ssf: a handler for {event_type} threw (SET {jti} is still acknowledged): {err}"));
                }
            }
        }
        Ok(())
    }

    fn sessions_for(&self, event_type: &str, subject: &HashMap<String, String>) -> Vec<String> {
        if event_type == events::event("verification") || event_type == events::event("stream_updated") { return Vec::new(); }
        let mut by_session = Vec::new();
        if let Some(idp_session) = subject.get("idp_session") {
            if !idp_session.is_empty() {
                let person = subject.get("person").map(String::as_str).unwrap_or("");
                let found = self.index.by_idp_session_of(idp_session, person);
                // Only CAEP session-revoked is about one session; every other
                // event naming `{user, session}` is about the whole account.
                if event_type == events::event("session_revoked") { return found; }
                by_session = found;
            }
        }
        if let Some(person) = subject.get("person") { if !person.is_empty() { return self.index.by_person(person); } }
        if let Some(email) = subject.get("email") { if !email.is_empty() { return self.index.by_email(email); } }
        // An account-wide event that names only a session: every session of
        // the people who own a session there, and that session's alone when
        // nobody does.
        let mut owners: Vec<String> = by_session.iter().filter_map(|local_id| self.index.get(local_id)).map(|session| session.person).filter(|person| !person.is_empty()).collect();
        owners.sort();
        owners.dedup();
        if owners.is_empty() {
            return by_session;
        }
        let mut out: Vec<String> = owners.iter().flat_map(|person| self.index.by_person(person)).collect();
        for local_id in by_session {
            if !out.contains(&local_id) {
                out.push(local_id);
            }
        }
        out
    }

    /// A SET ends only sessions signed in at or before the earlier of its
    /// `iat` and its arrival plus a minute; a session whose sign-in time is
    /// unknown counts as covered.
    fn signed_in_by(&self, sessions: Vec<String>, iat: Option<f64>) -> Vec<String> {
        let arrival = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0);
        let iat_ms = iat.filter(|at| at.is_finite() && *at > 0.0 && *at < (u64::MAX / 1000) as f64).map(|at| (at * 1000.0) as u64).unwrap_or(arrival);
        let cutoff = iat_ms.min(arrival).saturating_add(60_000);
        sessions.into_iter().filter(|local_id| self.index.created_at_ms(local_id).map_or(true, |at| at <= cutoff)).collect()
    }


    fn discover(&self) -> Result<Map<String, Value>> {
        let url = format!("{}/.well-known/ssf-configuration", self.transmitter);
        let (status, parsed) = self.call("GET", &url, None)?;
        let config = parsed.as_object().cloned().unwrap_or_default();
        if status != 200 || text_of(&config, "configuration_endpoint").is_empty() || text_of(&config, "jwks_uri").is_empty() {
            return Err(fail("ssf", format!("{url} answered {status} without a usable transmitter configuration")));
        }
        if let Some(supported) = config.get("delivery_methods_supported").and_then(|value| value.as_array()) {
            if !supported.iter().any(|item| item.as_str() == Some(POLL_METHOD)) {
                return Err(fail("ssf", "the transmitter does not offer poll delivery (RFC 8936)"));
            }
        }
        Ok(config)
    }

    fn jwks(&self, force: bool) -> Result<Vec<Map<String, Value>>> {
        {
            let state = self.state.lock().unwrap();
            if !force && !state.keys.is_empty() && state.keys_at.is_some_and(|at| at.elapsed() < Duration::from_secs(3600)) {
                return Ok(state.keys.clone());
            }
        }
        let uri = text_of(&self.state.lock().unwrap().config, "jwks_uri");
        let (status, parsed) = self.call("GET", &uri, None)?;
        let body = parsed.as_object().cloned().unwrap_or_default();
        let mut keys = Vec::new();
        if let Some(list) = body.get("keys").and_then(|value| value.as_array()) {
            for item in list {
                if let Some(key) = item.as_object() { keys.push(key.clone()); }
            }
        }
        if status != 200 || (keys.is_empty() && body.get("keys").is_none()) {
            return Err(fail("ssf", format!("the transmitter's JWKS answered {status}")));
        }
        let mut state = self.state.lock().unwrap();
        state.keys = keys.clone();
        state.keys_at = Some(Instant::now());
        Ok(keys)
    }

    fn ensure_stream(&self) -> Result<Map<String, Value>> {
        let endpoint = text_of(&self.state.lock().unwrap().config, "configuration_endpoint");
        let (status, parsed) = self.call("GET", &endpoint, None)?;
        if status == 200 {
            let all = match &parsed {
                Value::Array(list) => list.clone(),
                Value::Object(_) => vec![parsed.clone()],
                _ => Vec::new(),
            };
            for item in all {
                let Some(stream) = item.as_object() else { continue };
                if text_of(stream, "stream_id").is_empty() { continue; }
                let method = stream.get("delivery").and_then(|value| value.as_object()).map(|delivery| text_of(delivery, "method")).unwrap_or_default();
                if method == POLL_METHOD { return Ok(self.with_requested_events(stream.clone(), &endpoint)); }
            }
        } else if status != 404 {
            let mut text = parsed.to_string();
            if text.len() > 300 { text.truncate(300); }
            return Err(fail("ssf", format!("listing the streams at {endpoint} answered {status}: {text}")));
        }
        let mut body = Map::new();
        body.insert("delivery".to_string(), json!({"method": POLL_METHOD}));
        body.insert("events_requested".to_string(), json!(self.events_requested));
        if !self.description.is_empty() { body.insert("description".to_string(), json!(self.description)); }
        let (status, parsed) = self.call("POST", &endpoint, Some(&Value::Object(body)))?;
        let stream = parsed.as_object().cloned().unwrap_or_default();
        if (status != 200 && status != 201) || text_of(&stream, "stream_id").is_empty() {
            let mut text = parsed.to_string();
            if text.len() > 300 { text.truncate(300); }
            return Err(fail("ssf", format!("creating a stream at {endpoint} answered {status}: {text}")));
        }
        Ok(stream)
    }

    /// A stream found rather than created can predate an event type this
    /// receiver asks for now: the embedded PEP's `pep-policies-changed`,
    /// added once the configuration gained a `pep` section (or moved from
    /// `central` to `local`). Reused as it was, the transmitter never sends
    /// that type and the PEP hears of a change only on its fallback poll.
    /// PATCH merges the missing types in (SSF 1.0, updating a stream). A
    /// transmitter that refuses leaves the stream as it was, and the refusal
    /// goes to the log's `error`; the receiver still starts.
    fn with_requested_events(&self, stream: Map<String, Value>, endpoint: &str) -> Map<String, Value> {
        let listed = |name: &str| stream.get(name).and_then(Value::as_array).map(|list| list.iter().filter_map(|v| v.as_str().map(str::to_string)).collect::<Vec<_>>());
        let Some(requested) = listed("events_requested").or_else(|| listed("events_delivered")) else {
            return stream;
        };
        let missing: Vec<String> = self.events_requested.iter().filter(|e| !requested.contains(e)).cloned().collect();
        if missing.is_empty() {
            return stream;
        }
        let stream_id = text_of(&stream, "stream_id");
        let mut merged = requested;
        merged.extend(missing.iter().cloned());
        let body = json!({"stream_id": stream_id, "events_requested": merged});
        let line = match self.call("PATCH", endpoint, Some(&body)) {
            Ok((200, Value::Object(mut updated))) if text_of(&updated, "stream_id") == stream_id => {
                if !updated.contains_key("delivery") {
                    if let Some(delivery) = stream.get("delivery") {
                        updated.insert("delivery".into(), delivery.clone());
                    }
                }
                return updated;
            }
            Ok((status, parsed)) => {
                let mut text = parsed.to_string();
                if text.len() > 300 { text.truncate(300); }
                format!("ssf: adding {} to stream {stream_id} answered {status}: {text}", missing.join(", "))
            }
            Err(err) => format!("ssf: adding {} to stream {stream_id} failed: {err}", missing.join(", ")),
        };
        self.log.error(&line);
        stream
    }

    fn call(&self, method: &str, url: &str, body: Option<&Value>) -> Result<(u16, Value)> {
        let payload = body.map(|value| value.to_string());
        let mut headers = vec![("accept", "application/json")];
        if payload.is_some() { headers.push(("content-type", "application/json")); }
        let answer = httpclient::send(url, method, &headers, payload.as_deref(), self.tls.as_ref(), "ssf")?;
        let parsed = if answer.body.is_empty() { Value::Null } else { serde_json::from_str(&answer.body).unwrap_or(Value::String(answer.body)) };
        Ok((answer.status, parsed))
    }
}

fn text_of(map: &Map<String, Value>, key: &str) -> String {
    map.get(key).and_then(|value| value.as_str()).unwrap_or("").to_string()
}

fn text_value(value: Option<&Value>) -> String {
    value.and_then(|item| item.as_str()).unwrap_or("").to_string()
}

fn delivery_url(stream: &Map<String, Value>) -> String {
    stream.get("delivery").and_then(|value| value.as_object()).map(|delivery| text_of(delivery, "endpoint_url")).unwrap_or_default()
}

fn audience_list(value: Option<&Value>) -> Vec<String> {
    match value {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(list)) => list.iter().map(|item| item.as_str().unwrap_or("").to_string()).filter(|item| !item.is_empty()).collect(),
        Some(Value::String(text)) => if text.is_empty() { Vec::new() } else { vec![text.clone()] },
        Some(other) => {
            let text = other.to_string();
            if text.is_empty() { Vec::new() } else { vec![text] }
        }
    }
}
