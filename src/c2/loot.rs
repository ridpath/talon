//! A structured store for post-exploitation output: files, screenshots and
//! credentials, queryable instead of scattered across the filesystem.

use std::path::Path;

use serde::{Deserialize, Serialize};

use super::error::C2Error;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LootItem {
    pub id: u64,
    pub kind: String,
    pub name: String,
    pub sha256: String,
    pub data: Vec<u8>,
    pub source: String,
    pub note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct C2Credential {
    pub id: u64,
    pub username: String,
    pub password: String,
    pub host: String,
    pub source: String,
    pub note: String,
}

#[derive(Debug, Default, Clone)]
pub struct LootStore {
    items: Vec<LootItem>,
    next_id: u64,
}

impl LootStore {
    pub fn new() -> Self {
        LootStore::default()
    }

    pub fn add(&mut self, kind: &str, name: &str, data: Vec<u8>, source: &str, note: &str) -> u64 {
        let id = self.next_id;
        self.next_id += 1;
        self.items.push(LootItem {
            id,
            kind: kind.to_string(),
            name: name.to_string(),
            sha256: super::certs::sha256_hex(&data),
            data,
            source: source.to_string(),
            note: note.to_string(),
        });
        id
    }

    pub fn add_file(&mut self, name: &str, data: Vec<u8>, source: &str) -> u64 {
        self.add("file", name, data, source, "")
    }

    pub fn add_screenshot(&mut self, data: Vec<u8>, source: &str) -> u64 {
        self.add("screenshot", "screenshot.png", data, source, "")
    }

    pub fn list(&self) -> Vec<LootItem> {
        self.items.clone()
    }

    pub fn get(&self, id: u64) -> Option<LootItem> {
        self.items.iter().find(|i| i.id == id).cloned()
    }

    pub fn len(&self) -> usize {
        self.items.len()
    }

    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    /// Persist every item to `dir`, returning the written file paths.
    pub fn write_to_dir(&self, dir: &str) -> Result<Vec<String>, C2Error> {
        let base = Path::new(dir);
        std::fs::create_dir_all(base)?;
        let mut written = Vec::new();
        for item in &self.items {
            let name = format!("{:04}_{}_{}", item.id, item.kind, item.name);
            let path = base.join(name);
            std::fs::write(&path, &item.data)?;
            written.push(path.to_string_lossy().to_string());
        }
        Ok(written)
    }
}
