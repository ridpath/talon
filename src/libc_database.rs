use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;

/// Run a blocking HTTP call on a thread of its own.
///
/// `reqwest::blocking` builds a tokio runtime internally and drops it when the
/// call finishes. Dropping a runtime inside another runtime is refused by
/// tokio, so calling the blocking client from script code (which is evaluated
/// on a tokio thread) aborted the process. A thread of its own has no runtime
/// context, which is what the blocking client expects.
fn off_runtime<T, F>(work: F) -> Result<T, String>
where
    F: FnOnce() -> Result<T, String> + Send + 'static,
    T: Send + 'static,
{
    match std::thread::spawn(work).join() {
        Ok(result) => result,
        Err(payload) => std::panic::resume_unwind(payload),
    }
}

const LIBC_RIP_API: &str = "https://libc.rip/api";
const LIBC_BLUKAT_API: &str = "https://libc.blukat.me/d";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LibcMatch {
    pub id: String,
    /// The ELF build ID the service reports for this libc, when it reports one.
    #[serde(default)]
    pub buildid: String,
    pub md5: String,
    pub sha1: String,
    pub sha256: String,
    pub download_url: String,
    pub symbols: HashMap<String, u64>,
}

#[derive(Debug, Clone)]
pub struct LibcDatabase {
    cache_dir: PathBuf,
}

impl LibcDatabase {
    pub fn new() -> Result<Self, String> {
        let home = directories::UserDirs::new()
            .ok_or("Could not find home directory")?
            .home_dir()
            .to_path_buf();
        let cache_dir = home.join(".talon").join("libc");

        fs::create_dir_all(&cache_dir)
            .map_err(|e| format!("Failed to create libc cache directory: {}", e))?;

        Ok(LibcDatabase { cache_dir })
    }

    pub fn search(&self, symbols: HashMap<String, u64>) -> Result<Vec<LibcMatch>, String> {
        if symbols.is_empty() {
            return Err("No symbols provided for search".to_string());
        }

        let client = reqwest::blocking::Client::builder()
            .timeout(std::time::Duration::from_secs(30))
            .build()
            .map_err(|e| format!("Failed to create HTTP client: {}", e))?;

        let url = format!("{}/find", LIBC_RIP_API);
        let wanted: Vec<String> = {
            let mut names: Vec<String> = symbols.keys().cloned().collect();
            names.sort();
            names
        };
        let body = find_request_body(&symbols);

        let response = client
            .post(&url)
            .json(&body)
            .send()
            .map_err(|e| format!("Failed to query libc.rip: {}", e))?;

        if !response.status().is_success() {
            let status = response.status();
            let detail = response.text().unwrap_or_default();
            return Err(format!(
                "libc.rip returned status {} for {}: {}",
                status,
                wanted.join(", "),
                detail.trim()
            ));
        }

        let text = response
            .text()
            .map_err(|e| format!("Failed to read libc.rip response: {}", e))?;
        parse_find_response(&text)
    }

    pub fn search_one(&self, symbol: &str, address: u64) -> Result<Vec<LibcMatch>, String> {
        let mut symbols = HashMap::new();

        let offset = address & 0xFFF;
        symbols.insert(symbol.to_string(), offset);

        self.search(symbols)
    }

    pub fn download(&self, libc_match: &LibcMatch) -> Result<PathBuf, String> {
        let filename = format!("libc6_{}.so", libc_match.id);
        let local_path = self.cache_dir.join(&filename);

        if local_path.exists() {
            log::info!("Libc already cached: {}", local_path.display());
            return Ok(local_path);
        }

        log::info!("Downloading libc from: {}", libc_match.download_url);

        let client = reqwest::blocking::Client::builder()
            .timeout(std::time::Duration::from_secs(120))
            .build()
            .map_err(|e| format!("Failed to create HTTP client: {}", e))?;

        let response = client
            .get(&libc_match.download_url)
            .send()
            .map_err(|e| format!("Failed to download libc: {}", e))?;

        if !response.status().is_success() {
            return Err(format!(
                "Download failed with status: {}",
                response.status()
            ));
        }

        let bytes = response
            .bytes()
            .map_err(|e| format!("Failed to read response bytes: {}", e))?;

        fs::write(&local_path, &bytes)
            .map_err(|e| format!("Failed to write libc to disk: {}", e))?;

        log::info!("Libc downloaded to: {}", local_path.display());
        Ok(local_path)
    }

    pub fn get_symbols(&self, libc_path: &str) -> Result<HashMap<String, u64>, String> {
        use goblin::elf::Elf;

        let data = fs::read(libc_path).map_err(|e| format!("Failed to read libc file: {}", e))?;

        let elf = Elf::parse(&data).map_err(|e| format!("Failed to parse ELF: {}", e))?;

        let mut symbols = HashMap::new();

        for sym in &elf.syms {
            if sym.st_value > 0 {
                if let Some(name) = elf.strtab.get_at(sym.st_name) {
                    symbols.insert(name.to_string(), sym.st_value);
                }
            }
        }

        Ok(symbols)
    }

    pub fn find_symbol(&self, libc_path: &str, symbol_name: &str) -> Result<u64, String> {
        let symbols = self.get_symbols(libc_path)?;

        symbols
            .get(symbol_name)
            .copied()
            .ok_or_else(|| format!("Symbol '{}' not found in libc", symbol_name))
    }
}

/// The body libc.rip's `/find` endpoint expects.
///
/// The offsets go inside a `symbols` object, each as a hex string, and the
/// service compares only the low 12 bits. Posting a bare name-to-number map is
/// rejected with "must provide at least one filter", which is what this used to
/// do.
pub fn find_request_body(symbols: &HashMap<String, u64>) -> serde_json::Value {
    let body_symbols: serde_json::Map<String, serde_json::Value> = symbols
        .iter()
        .map(|(name, offset)| {
            (
                name.clone(),
                serde_json::Value::String(format!("{:#x}", offset & 0xfff)),
            )
        })
        .collect();
    let mut body = serde_json::Map::new();
    body.insert(
        "symbols".to_string(),
        serde_json::Value::Object(body_symbols),
    );
    serde_json::Value::Object(body)
}

/// Read the reply of `/find`.
///
/// Every offset is a hex string such as `"0x80e50"`. A value that cannot be
/// read is left out of that candidate rather than turned into a wrong number,
/// and a reply that is not the documented array is an error.
pub fn parse_find_response(json: &str) -> Result<Vec<LibcMatch>, String> {
    let results: Vec<LibcRipResult> = serde_json::from_str(json)
        .map_err(|e| format!("Failed to parse libc.rip response: {}", e))?;

    let mut matches = Vec::new();
    for result in results {
        let mut symbols = HashMap::new();
        for (name, text) in result.symbols {
            let digits = text
                .trim()
                .strip_prefix("0x")
                .or_else(|| text.trim().strip_prefix("0X"))
                .unwrap_or(text.trim());
            if digits.is_empty() || !digits.chars().all(|c| c.is_ascii_hexdigit()) {
                continue;
            }
            if let Ok(offset) = u64::from_str_radix(digits, 16) {
                symbols.insert(name, offset);
            }
        }
        matches.push(LibcMatch {
            id: result.id,
            buildid: result.buildid,
            md5: result.md5,
            sha1: result.sha1,
            sha256: result.sha256,
            download_url: result.download_url,
            symbols,
        });
    }
    Ok(matches)
}

#[derive(Debug, Deserialize)]
struct LibcRipResult {
    id: String,
    #[serde(default)]
    buildid: String,
    md5: String,
    sha1: String,
    sha256: String,
    download_url: String,
    /// Offsets as the service sends them: hex strings such as "0x80e50".
    #[serde(default)]
    symbols: HashMap<String, String>,
}

pub fn libc_search(symbol: &str, leaked_addr: u64) -> Result<Vec<LibcMatch>, String> {
    let symbol = symbol.to_string();
    off_runtime(move || {
        let db = LibcDatabase::new()?;
        db.search_one(&symbol, leaked_addr)
    })
}

pub fn libc_search_multi(symbols: HashMap<String, u64>) -> Result<Vec<LibcMatch>, String> {
    off_runtime(move || {
        let db = LibcDatabase::new()?;
        db.search(symbols)
    })
}

pub fn libc_download(id_or_url: &str) -> Result<PathBuf, String> {
    if id_or_url.starts_with("http://") || id_or_url.starts_with("https://") {
        let url = id_or_url.to_string();
        return off_runtime(move || {
            let db = LibcDatabase::new()?;
            let libc_match = LibcMatch {
                id: "custom".to_string(),
                buildid: String::new(),
                md5: String::new(),
                sha1: String::new(),
                sha256: String::new(),
                download_url: url,
                symbols: HashMap::new(),
            };
            db.download(&libc_match)
        });
    }
    Err("Please use libc_search first to get download URL".to_string())
}

pub fn libc_symbols(libc_path: &str) -> Result<HashMap<String, u64>, String> {
    let db = LibcDatabase::new()?;
    db.get_symbols(libc_path)
}

pub fn libc_symbol(libc_path: &str, symbol_name: &str) -> Result<u64, String> {
    let db = LibcDatabase::new()?;
    db.find_symbol(libc_path, symbol_name)
}

pub fn libc_offset(libc_path: &str, symbol1: &str, symbol2: &str) -> Result<i64, String> {
    let db = LibcDatabase::new()?;
    let addr1 = db.find_symbol(libc_path, symbol1)?;
    let addr2 = db.find_symbol(libc_path, symbol2)?;
    Ok((addr2 as i64) - (addr1 as i64))
}
