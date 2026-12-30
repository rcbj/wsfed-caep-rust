// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

use crate::names::DEFAULT_SUBJECT_ATTRIBUTE;
use crate::token::Login;
use chrono::{DateTime, Utc};
use crate::token_cache::SealedIndex;
use serde_json::{json, Value};
use std::sync::Arc;

const MAIL: &[&str] = &[
    "urn:oid:0.9.2342.19200300.100.1.3",
    "mail",
    "email",
    "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress",
];

#[derive(Clone)]
pub struct Session {
    pub local_id: String,
    pub person: String,
    pub email: String,
    pub idp_session: String,
    pub expires_at: Option<DateTime<Utc>>,
}

/// The local session id (the application's session handle) is redacted.
impl std::fmt::Debug for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Session")
            .field("local_id", &crate::token_cache::redact(&self.local_id))
            .field("person", &self.person)
            .field("email", &self.email)
            .field("idp_session", &self.idp_session)
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

impl Session {
    fn to_value(&self) -> Value {
        json!({"local_id": self.local_id, "person": self.person, "email": self.email, "idp_session": self.idp_session, "expires_at_ms": self.expires_at.map(|at| at.timestamp_millis())})
    }

    fn from_value(value: &Value) -> Option<Self> {
        let text = |name: &str| value.get(name).and_then(Value::as_str).unwrap_or("").to_string();
        Some(Self {
            local_id: value.get("local_id")?.as_str()?.to_string(),
            person: text("person"),
            email: text("email"),
            idp_session: text("idp_session"),
            expires_at: value.get("expires_at_ms").and_then(Value::as_i64).and_then(DateTime::<Utc>::from_timestamp_millis),
        })
    }

    fn live(&self, now: DateTime<Utc>) -> bool {
        self.expires_at.is_none_or(|expires| expires > now)
    }
}

/// Which local sessions belong to which person, SEALED (#90): every record
/// is AES-256-GCM under a key generated for the index and held only in
/// memory, and records are found by HMACs of the local id, person, email
/// and IdP session, never by the values themselves. Bounded: past
/// `max_entries` the oldest-written record goes. Clones share one index.
#[derive(Clone)]
pub struct MemorySessionIndex {
    sealed: Arc<SealedIndex>,
}

impl std::fmt::Debug for MemorySessionIndex {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MemorySessionIndex").field("entries", &self.sealed.len()).finish()
    }
}

impl MemorySessionIndex {
    pub fn new(max_entries: usize) -> Self {
        Self { sealed: Arc::new(SealedIndex::new("wsfed-caep/sessions", if max_entries == 0 { 100_000 } else { max_entries })) }
    }

    pub fn add(&self, mut session: Session) {
        if !session.email.is_empty() { session.email = session.email.to_ascii_lowercase(); }
        let facets = [("person", session.person.as_str()), ("email", session.email.as_str()), ("idp_session", session.idp_session.as_str())];
        // The expiry lets the bound remove an expired session first.
        self.sealed.put_until(&session.local_id, &session.to_value(), &facets, session.expires_at.map(|at| at.timestamp_millis()).filter(|at| *at > 0).map(|at| at as u64));
    }

    /// Whether `local_id` is tracked and not past its expiry.
    pub fn contains(&self, local_id: &str) -> bool {
        self.get(local_id).is_some()
    }

    pub fn remove(&self, local_id: &str) {
        self.sealed.remove(local_id);
    }

    /// What is tracked under `local_id`, when it is not past its expiry.
    pub fn get(&self, local_id: &str) -> Option<Session> {
        self.sealed.get(local_id).as_ref().and_then(Session::from_value).filter(|session| session.live(Utc::now()))
    }

    /// The local sessions whose identity provider session is `idp_session`
    /// and, when `person` is not empty, whose person is `person` (or
    /// unknown): an event about one person's session never ends another's.
    pub fn by_idp_session_of(&self, idp_session: &str, person: &str) -> Vec<String> {
        self.find("idp_session", idp_session, |session| person.is_empty() || session.person.is_empty() || session.person == person)
    }

    /// Removes `local_id` and answers what was tracked under it.
    pub fn take(&self, local_id: &str) -> Option<Session> {
        self.sealed.take(local_id).as_ref().and_then(Session::from_value)
    }

    /// The live sessions of a facet that `matches`; an expired one found on the way is dropped.
    fn find(&self, kind: &str, value: &str, matches: impl Fn(&Session) -> bool) -> Vec<String> {
        let now = Utc::now();
        let mut out = Vec::new();
        for session in self.sealed.find(kind, value).iter().filter_map(Session::from_value) {
            if !session.live(now) {
                self.sealed.remove(&session.local_id);
            } else if matches(&session) {
                out.push(session.local_id);
            }
        }
        out
    }

    pub fn by_person(&self, person: &str) -> Vec<String> {
        self.find("person", person, |_| true)
    }

    pub fn by_email(&self, email: &str) -> Vec<String> {
        self.find("email", &email.to_ascii_lowercase(), |_| true)
    }

    /// When `local_id` was first tracked (its sign-in), if it is.
    pub fn created_at_ms(&self, local_id: &str) -> Option<u64> {
        self.sealed.created_at_ms(local_id)
    }

    /// The marker of `local_id`'s last write (every track changes it).
    pub fn marker(&self, local_id: &str) -> Option<String> {
        self.sealed.marker(local_id)
    }

    /// Takes `local_id` only while it still carries `marker`: atomic
    /// against a track landing at any moment before the delete.
    pub fn take_if_marker(&self, local_id: &str, marker: &str) -> Option<Session> {
        self.sealed.take_if_marker(local_id, marker).as_ref().and_then(Session::from_value)
    }

    pub fn by_idp_session(&self, idp_session: &str) -> Vec<String> {
        self.find("idp_session", idp_session, |_| true)
    }

    /// Every stored text, for a test that looks at what is held.
    pub fn sealed_entries(&self) -> Vec<String> {
        self.sealed.raw()
    }
}

pub fn tracked_from(local_id: &str, login: Option<&Login>, subject_attribute: &str, expires_at: Option<DateTime<Utc>>) -> Session {
    let subject_attribute = if subject_attribute.is_empty() { DEFAULT_SUBJECT_ATTRIBUTE } else { subject_attribute };
    let person = login.and_then(|item| item.attributes.get(subject_attribute)).and_then(|values| values.first()).cloned().unwrap_or_default();
    let mut email = String::new();
    if let Some(login) = login {
        for name in MAIL {
            if let Some(value) = login.attributes.get(*name).and_then(|values| values.first()) {
                if !value.is_empty() { email = value.clone(); break; }
            }
        }
        if email.is_empty() && login.name_id_format.as_deref() == Some("urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress") {
            email = login.name_id.clone();
        }
    }
    Session {
        local_id: local_id.to_string(),
        person,
        email,
        idp_session: login.and_then(|item| item.session_index.clone()).unwrap_or_default(),
        expires_at: expires_at.or_else(|| login.and_then(|item| item.session_not_on_or_after)),
    }
}
