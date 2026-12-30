// SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
// SPDX-License-Identifier: MIT

use crate::error::{fail, Result};
use crate::token_cache::SlotHasher;
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

/// Remembers which assertions have been accepted, by an HMAC of the
/// assertion id (under a key generated for the cache and held only in
/// memory), never the id itself. Clones share one cache.
#[derive(Clone)]
pub struct MemoryReplayCache {
    max: usize,
    seen: std::sync::Arc<Mutex<HashMap<String, i64>>>,
    slots: std::sync::Arc<SlotHasher>,
}

impl MemoryReplayCache {
    pub fn new(max_entries: usize) -> Self {
        Self { max: if max_entries == 0 { 10000 } else { max_entries }, seen: std::sync::Arc::new(Mutex::new(HashMap::new())), slots: std::sync::Arc::new(SlotHasher::new("wsfed-caep/replay")) }
    }

    pub fn check_and_record(&self, assertion_id: &str, expires_at_ms: i64) -> Result<bool> {
        let slot = self.slots.slot("assertion", assertion_id);
        let mut seen = self.seen.lock().unwrap();
        let now = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as i64).unwrap_or(0);
        seen.retain(|_, expires| *expires > now);
        if let Some(until) = seen.get(&slot) {
            if *until > now {
                return Ok(true);
            }
        }
        if seen.len() >= self.max {
            return Err(fail("replay", "the replay cache is full"));
        }
        seen.insert(slot, expires_at_ms);
        Ok(false)
    }
}
