//! Shared mutable state between the listener accept loop and the operator side.

use std::collections::{HashMap, VecDeque};

use super::loot::{C2Credential, LootStore};
use super::session::{Evidence, SessionMode, TaskStatus};

pub(crate) struct OutgoingTask {
    pub id: u64,
    pub op: String,
    pub args: serde_json::Value,
}

pub(crate) struct SessionInner {
    pub id: u64,
    pub mode: SessionMode,
    pub peer: String,
    pub fingerprint: String,
    pub connected_at: u64,
    pub connected: bool,
    pub outgoing: VecDeque<OutgoingTask>,
}

pub(crate) struct TaskInner {
    pub status: TaskStatus,
    pub result: Option<Evidence>,
    pub session_id: u64,
    pub op: String,
}

pub(crate) struct SharedState {
    pub sessions: HashMap<u64, SessionInner>,
    pub tasks: HashMap<u64, TaskInner>,
    /// Fingerprint -> 33-byte compressed public key, for challenge verification.
    pub allowed_keys: HashMap<String, Vec<u8>>,
    pub loot: LootStore,
    pub creds: Vec<C2Credential>,
    /// Allowed peer IPs; empty means allow all.
    pub scope: Vec<String>,
    pub simulation: bool,
    pub closed: bool,
    pub next_session_id: u64,
    pub next_task_id: u64,
}

impl SharedState {
    pub fn new() -> Self {
        SharedState {
            sessions: HashMap::new(),
            tasks: HashMap::new(),
            allowed_keys: HashMap::new(),
            loot: LootStore::new(),
            creds: Vec::new(),
            scope: Vec::new(),
            simulation: false,
            closed: false,
            next_session_id: 1,
            next_task_id: 1,
        }
    }
}
