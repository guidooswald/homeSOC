use std::collections::{HashMap, HashSet, VecDeque};
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Sender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, UNIX_EPOCH};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::models::{
    HashProviderResult, ProcessHashCheckResult, ProcessRiskFactor, ProcessSecuritySummary,
    ThreatIntelKeyStatus, ThreatIntelKeysUpdate,
};

const MAX_SIGNATURE_CACHE: usize = 2048;
const MAX_ONLINE_CACHE: usize = 512;
const MAX_HASH_FILE_BYTES: u64 = 512 * 1024 * 1024;
const VT_RATE_LIMIT_MAX: usize = 4;
const VT_RATE_LIMIT_WINDOW: Duration = Duration::from_secs(60);
const MAX_API_KEY_LEN: usize = 256;
const KEYS_FILENAME: &str = "threat_intel_keys.json";

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct FileFingerprint {
    pub path_lower: String,
    pub size: u64,
    pub modified_ms: i64,
}

#[derive(Debug, Clone)]
pub struct LocalSignatureInfo {
    pub status: String, // "trusted" | "catalog_trusted" | "untrusted" | "unsigned" | "unavailable" | "pending"
    pub signer: Option<String>,
    pub detail: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct StoredThreatIntelKeys {
    #[serde(default)]
    virustotal_api_key: Option<String>,
    #[serde(default)]
    malwarebazaar_auth_key: Option<String>,
}

#[derive(Debug, Clone)]
pub struct OfflineSecurityInput<'a> {
    pub pid: u32,
    pub name: &'a str,
    pub exe_path: Option<&'a str>,
    pub parent_pid: Option<u32>,
    pub parent_name: Option<&'a str>,
    pub has_external_connection: bool,
}

struct SecurityState {
    sig_cache: HashMap<String, (FileFingerprint, LocalSignatureInfo)>,
    sig_in_flight: HashSet<String>,
    online_cache: HashMap<String, (FileFingerprint, ProcessHashCheckResult)>,
    pid_online_cache: HashMap<u32, ProcessHashCheckResult>,
    vt_request_times: VecDeque<Instant>,
}

pub struct ProcessSecurityEngine {
    data_dir: PathBuf,
    http_client: reqwest::Client,
    state: Arc<Mutex<SecurityState>>,
    worker_tx: Sender<String>,
}

impl ProcessSecurityEngine {
    pub fn new(data_dir: PathBuf) -> Self {
        let http_client = reqwest::Client::builder()
            .user_agent(concat!("HomeSOC/", env!("CARGO_PKG_VERSION")))
            .timeout(Duration::from_secs(10))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());

        let state = Arc::new(Mutex::new(SecurityState {
            sig_cache: HashMap::new(),
            sig_in_flight: HashSet::new(),
            online_cache: HashMap::new(),
            pid_online_cache: HashMap::new(),
            vt_request_times: VecDeque::new(),
        }));

        let (worker_tx, worker_rx) = mpsc::channel::<String>();
        let worker_state = state.clone();

        let _ = std::thread::Builder::new()
            .name("homesoc-sig-verify".to_string())
            .spawn(move || {
                while let Ok(exe_path) = worker_rx.recv() {
                    let path_key = exe_path.to_ascii_lowercase();
                    let fp = fingerprint_for_path(Path::new(&exe_path));
                    let sig = verify_authenticode_offline(Path::new(&exe_path));
                    if let Ok(mut guard) = worker_state.lock() {
                        guard.sig_in_flight.remove(&path_key);
                        if let Some(fp) = fp {
                            if guard.sig_cache.len() >= MAX_SIGNATURE_CACHE {
                                guard.sig_cache.clear();
                            }
                            guard.sig_cache.insert(path_key, (fp, sig));
                        }
                    }
                }
            });

        Self {
            data_dir,
            http_client,
            state,
            worker_tx,
        }
    }

    /// Strict offline evaluation for the 1s snapshot loop — zero outbound network requests.
    pub fn evaluate_process_offline(&self, input: &OfflineSecurityInput<'_>) -> ProcessSecuritySummary {
        if input.pid == 0 || input.exe_path.is_none() {
            return compute_process_security(
                input,
                &LocalSignatureInfo {
                    status: "unavailable".to_string(),
                    signer: None,
                    detail: Some("Kernel idle / unmapped image".to_string()),
                },
                None,
                None,
                None,
            );
        }

        let exe = input.exe_path.unwrap_or_default();
        let path_key = exe.to_ascii_lowercase();
        let current_fp = fingerprint_for_path(Path::new(exe));

        let mut cached_sig: Option<LocalSignatureInfo> = None;
        let mut cached_online: Option<ProcessHashCheckResult> = None;
        let mut should_enqueue = false;

        if let Ok(mut guard) = self.state.lock() {
            if let Some((fp, sig)) = guard.sig_cache.get(&path_key) {
                let valid = current_fp.as_ref().is_some_and(|cur| cur == fp);
                if valid {
                    cached_sig = Some(sig.clone());
                } else {
                    guard.sig_cache.remove(&path_key);
                }
            }

            if cached_sig.is_none() && !guard.sig_in_flight.contains(&path_key) {
                guard.sig_in_flight.insert(path_key.clone());
                should_enqueue = true;
            }

            if let Some((fp, res)) = guard.online_cache.get(&path_key) {
                if current_fp.as_ref().is_some_and(|cur| cur == fp) {
                    cached_online = Some(res.clone());
                }
            }
        }

        if should_enqueue {
            if self.worker_tx.send(exe.to_string()).is_err() {
                if let Ok(mut guard) = self.state.lock() {
                    guard.sig_in_flight.remove(&path_key);
                }
            }
        }

        let sig = cached_sig.unwrap_or_else(|| LocalSignatureInfo {
            status: "pending".to_string(),
            signer: None,
            detail: Some("Verifying local Authenticode signature offline...".to_string()),
        });

        let (online_sha, providers) = match &cached_online {
            Some(res) => (Some(res.sha256.as_str()), Some(res.providers.as_slice())),
            None => (None, None),
        };

        compute_process_security(input, &sig, online_sha, providers, None)
    }

    pub fn get_cached_hash_check(
        &self,
        pid: u32,
        exe_path: Option<&str>,
    ) -> Option<ProcessHashCheckResult> {
        let guard = self.state.lock().ok()?;
        if let Some(exe) = exe_path {
            let path_key = exe.to_ascii_lowercase();
            if let (Some(cur_fp), Some((fp, res))) =
                (fingerprint_for_path(Path::new(exe)), guard.online_cache.get(&path_key))
            {
                if &cur_fp == fp {
                    let mut cloned = res.clone();
                    cloned.pid = pid;
                    cloned.from_cache = true;
                    return Some(cloned);
                }
            }
        }
        guard.pid_online_cache.get(&pid).map(|res| {
            let mut cloned = res.clone();
            cloned.from_cache = true;
            cloned
        })
    }

    pub fn get_key_status(&self) -> ThreatIntelKeyStatus {
        let keys = read_keys_file(&self.data_dir).unwrap_or_default();
        ThreatIntelKeyStatus {
            has_virustotal_key: keys
                .virustotal_api_key
                .as_deref()
                .is_some_and(|k| !k.trim().is_empty()),
            has_malwarebazaar_key: keys
                .malwarebazaar_auth_key
                .as_deref()
                .is_some_and(|k| !k.trim().is_empty()),
        }
    }

    pub fn save_keys(&self, update: ThreatIntelKeysUpdate) -> Result<ThreatIntelKeyStatus, String> {
        let mut keys = read_keys_file(&self.data_dir).unwrap_or_default();

        if let Some(vt) = update.virustotal_api_key {
            let trimmed = vt.trim().to_string();
            if trimmed.is_empty() {
                keys.virustotal_api_key = None;
            } else {
                validate_api_key(&trimmed, "VirusTotal API key")?;
                keys.virustotal_api_key = Some(trimmed);
            }
        }

        if let Some(mb) = update.malwarebazaar_auth_key {
            let trimmed = mb.trim().to_string();
            if trimmed.is_empty() {
                keys.malwarebazaar_auth_key = None;
            } else {
                validate_api_key(&trimmed, "MalwareBazaar Auth-Key")?;
                keys.malwarebazaar_auth_key = Some(trimmed);
            }
        }

        write_keys_file(&self.data_dir, &keys)?;

        Ok(ThreatIntelKeyStatus {
            has_virustotal_key: keys.virustotal_api_key.is_some(),
            has_malwarebazaar_key: keys.malwarebazaar_auth_key.is_some(),
        })
    }

    /// Explicitly click-triggered online hash reputation check.
    /// Computes SHA-256 locally and queries Team Cymru MHR, CIRCL Hashlookup, and optional user-keyed VT/MalwareBazaar.
    pub async fn check_process_hash(
        &self,
        pid: u32,
        name: String,
        exe_path: String,
        parent_pid: Option<u32>,
        parent_name: Option<String>,
        has_external_connection: bool,
        force_refresh: bool,
    ) -> Result<ProcessHashCheckResult, String> {
        let path_obj = PathBuf::from(&exe_path);
        let fp = fingerprint_for_path(&path_obj).ok_or_else(|| {
            format!("Cannot inspect executable metadata for '{exe_path}' (file missing or inaccessible)")
        })?;
        let path_key = fp.path_lower.clone();

        if !force_refresh {
            if let Ok(guard) = self.state.lock() {
                if let Some((cached_fp, cached_res)) = guard.online_cache.get(&path_key) {
                    if cached_fp == &fp {
                        let mut res = cached_res.clone();
                        res.pid = pid;
                        res.from_cache = true;
                        return Ok(res);
                    }
                }
            }
        }

        // Compute SHA-256 and ensure local Authenticode verification is ready on blocking thread pool.
        let path_for_io = path_obj.clone();
        let cached_sig_opt = {
            self.state
                .lock()
                .ok()
                .and_then(|g| g.sig_cache.get(&path_key).filter(|(f, _)| f == &fp).map(|(_, s)| s.clone()))
        };

        let (sha256, sig) = tokio::task::spawn_blocking(move || -> Result<(String, LocalSignatureInfo), String> {
            let hash = compute_file_sha256(&path_for_io)?;
            let sig_info = cached_sig_opt.unwrap_or_else(|| verify_authenticode_offline(&path_for_io));
            Ok((hash, sig_info))
        })
        .await
        .map_err(|e| format!("Failed to join hashing task: {e}"))??;

        if let Ok(mut guard) = self.state.lock() {
            if guard.sig_cache.len() >= MAX_SIGNATURE_CACHE {
                guard.sig_cache.clear();
            }
            guard.sig_cache.insert(path_key.clone(), (fp.clone(), sig.clone()));
        }

        let keys = read_keys_file(&self.data_dir).unwrap_or_default();

        // Respect VirusTotal free-tier rate limits (4 requests / 60s sliding window)
        let vt_key_to_use = match keys.virustotal_api_key.as_deref() {
            Some(k) if !k.trim().is_empty() => {
                if self.try_acquire_vt_slot() {
                    Ok(k.trim().to_string())
                } else {
                    Err("VirusTotal free-tier rate limit reached (max 4 lookups/minute) — wait briefly and retry.")
                }
            }
            _ => Err(""),
        };

        let cymru_fut = query_team_cymru_mhr(sha256.clone());
        let circl_fut = query_circl_hashlookup(&self.http_client, &sha256);
        let vt_fut = async {
            match &vt_key_to_use {
                Ok(key) => query_virustotal(&self.http_client, &sha256, key).await,
                Err("") => HashProviderResult {
                    provider: "virustotal".to_string(),
                    display_name: "VirusTotal API v3".to_string(),
                    status: "skipped".to_string(),
                    summary: "No VirusTotal API key configured (optional free key in Settings)".to_string(),
                    detail: None,
                    detections: None,
                    total_engines: None,
                    detection_pct: None,
                    trust_score: None,
                    tags: Vec::new(),
                    permalink: Some(format!("https://www.virustotal.com/gui/file/{sha256}")),
                },
                Err(rate_msg) => HashProviderResult {
                    provider: "virustotal".to_string(),
                    display_name: "VirusTotal API v3".to_string(),
                    status: "rate_limited".to_string(),
                    summary: rate_msg.to_string(),
                    detail: None,
                    detections: None,
                    total_engines: None,
                    detection_pct: None,
                    trust_score: None,
                    tags: Vec::new(),
                    permalink: Some(format!("https://www.virustotal.com/gui/file/{sha256}")),
                },
            }
        };
        let mb_fut = async {
            match keys.malwarebazaar_auth_key.as_deref() {
                Some(key) if !key.trim().is_empty() => {
                    query_malwarebazaar(&self.http_client, &sha256, key.trim()).await
                }
                _ => HashProviderResult {
                    provider: "malwarebazaar".to_string(),
                    display_name: "MalwareBazaar (abuse.ch)".to_string(),
                    status: "skipped".to_string(),
                    summary: "No MalwareBazaar Auth-Key configured (optional free key in Settings)".to_string(),
                    detail: None,
                    detections: None,
                    total_engines: None,
                    detection_pct: None,
                    trust_score: None,
                    tags: Vec::new(),
                    permalink: Some(format!("https://bazaar.abuse.ch/sample/{sha256}/")),
                },
            }
        };

        let (cymru_res, circl_res, vt_res, mb_res) = tokio::join!(cymru_fut, circl_fut, vt_fut, mb_fut);
        let providers = vec![cymru_res, circl_res, vt_res, mb_res];

        let input = OfflineSecurityInput {
            pid,
            name: &name,
            exe_path: Some(&exe_path),
            parent_pid,
            parent_name: parent_name.as_deref(),
            has_external_connection,
        };
        let online_verdict = Some(summarize_online_verdict(&providers));
        let security = compute_process_security(
            &input,
            &sig,
            Some(&sha256),
            Some(&providers),
            online_verdict,
        );

        let result = ProcessHashCheckResult {
            pid,
            name,
            exe_path,
            file_size: fp.size,
            sha256,
            checked_at: Utc::now().to_rfc3339(),
            from_cache: false,
            security,
            providers,
        };

        if let Ok(mut guard) = self.state.lock() {
            if guard.online_cache.len() >= MAX_ONLINE_CACHE {
                guard.online_cache.clear();
            }
            guard.online_cache.insert(path_key, (fp, result.clone()));
            if guard.pid_online_cache.len() >= MAX_ONLINE_CACHE {
                guard.pid_online_cache.clear();
            }
            guard.pid_online_cache.insert(pid, result.clone());
        }

        Ok(result)
    }

    fn try_acquire_vt_slot(&self) -> bool {
        let Ok(mut guard) = self.state.lock() else {
            return false;
        };
        let now = Instant::now();
        while let Some(&front) = guard.vt_request_times.front() {
            if now.duration_since(front) >= VT_RATE_LIMIT_WINDOW {
                guard.vt_request_times.pop_front();
            } else {
                break;
            }
        }
        if guard.vt_request_times.len() >= VT_RATE_LIMIT_MAX {
            return false;
        }
        guard.vt_request_times.push_back(now);
        true
    }
}

pub fn fingerprint_for_path(path: &Path) -> Option<FileFingerprint> {
    let meta = fs::metadata(path).ok()?;
    if !meta.is_file() {
        return None;
    }
    let modified_ms = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_millis().min(i64::MAX as u128) as i64)
        .unwrap_or(0);
    Some(FileFingerprint {
        path_lower: path.to_string_lossy().to_ascii_lowercase(),
        size: meta.len(),
        modified_ms,
    })
}

pub fn compute_file_sha256(path: &Path) -> Result<String, String> {
    let meta = fs::metadata(path)
        .map_err(|e| format!("Failed to read file metadata for {}: {e}", path.display()))?;
    if !meta.is_file() {
        return Err(format!("Target path is not a regular file: {}", path.display()));
    }
    if meta.len() > MAX_HASH_FILE_BYTES {
        return Err(format!(
            "Executable size ({} MiB) exceeds 512 MiB hashing limit",
            meta.len() / (1024 * 1024)
        ));
    }

    let mut file = File::open(path)
        .map_err(|e| format!("Failed to open {} for hashing: {e}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| format!("Failed while reading {}: {e}", path.display()))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let digest = hasher.finalize();
    Ok(hex_lower(&digest))
}

fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn hex_upper(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02X}");
    }
    out
}

pub fn validate_api_key(key: &str, label: &str) -> Result<(), String> {
    if key.is_empty() {
        return Err(format!("{label} cannot be empty"));
    }
    if key.len() > MAX_API_KEY_LEN {
        return Err(format!("{label} exceeds maximum length ({MAX_API_KEY_LEN} chars)"));
    }
    if key.chars().any(|c| c.is_control() || c.is_whitespace() || !c.is_ascii()) {
        return Err(format!(
            "{label} contains invalid whitespace, non-ASCII, or control characters"
        ));
    }
    Ok(())
}

fn read_keys_file(data_dir: &Path) -> Option<StoredThreatIntelKeys> {
    let path = data_dir.join(KEYS_FILENAME);
    let raw = fs::read_to_string(path).ok()?;
    serde_json::from_str::<StoredThreatIntelKeys>(&raw).ok()
}

fn write_keys_file(data_dir: &Path, keys: &StoredThreatIntelKeys) -> Result<(), String> {
    fs::create_dir_all(data_dir)
        .map_err(|e| format!("Failed to create config directory {}: {e}", data_dir.display()))?;
    let target = data_dir.join(KEYS_FILENAME);
    let tmp = data_dir.join(format!("{KEYS_FILENAME}.tmp"));
    let body = serde_json::to_string_pretty(keys)
        .map_err(|e| format!("Failed to serialize threat-intel keys: {e}"))?;
    fs::write(&tmp, body.as_bytes())
        .map_err(|e| format!("Failed to write temporary key file: {e}"))?;
    if target.exists() {
        let _ = fs::remove_file(&target);
    }
    fs::rename(&tmp, &target)
        .map_err(|e| format!("Failed to finalize threat-intel key file: {e}"))?;
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathRiskTier {
    Normal,
    UserAppWritable,
    StagingDir,
}

const KNOWN_SYSTEM_EXES: &[&str] = &[
    "svchost.exe",
    "lsass.exe",
    "csrss.exe",
    "services.exe",
    "winlogon.exe",
    "wininit.exe",
    "smss.exe",
    "explorer.exe",
    "spoolsv.exe",
    "taskhostw.exe",
    "conhost.exe",
    "dllhost.exe",
    "dwm.exe",
    "lsaiso.exe",
    "cmd.exe",
    "powershell.exe",
    "rundll32.exe",
    "regsvr32.exe",
    "mshta.exe",
    "wscript.exe",
    "cscript.exe",
    "certutil.exe",
    "bitsadmin.exe",
];

const LOTL_BINARIES: &[&str] = &[
    "powershell.exe",
    "pwsh.exe",
    "cmd.exe",
    "wscript.exe",
    "cscript.exe",
    "mshta.exe",
    "rundll32.exe",
    "regsvr32.exe",
    "certutil.exe",
    "bitsadmin.exe",
    "msiexec.exe",
    "curl.exe",
];

const SUSPICIOUS_LOTL_PARENTS: &[&str] = &[
    "winword.exe",
    "excel.exe",
    "powerpnt.exe",
    "outlook.exe",
    "onenote.exe",
    "acrord32.exe",
    "acrobat.exe",
    "msedge.exe",
    "chrome.exe",
    "firefox.exe",
    "brave.exe",
];

fn normalize_win_path(p: &str) -> String {
    p.replace('/', "\\").to_ascii_lowercase()
}

fn system_root_lower() -> String {
    std::env::var("SystemRoot")
        .or_else(|_| std::env::var("WINDIR"))
        .map(|s| normalize_win_path(&s))
        .unwrap_or_else(|_| "c:\\windows".to_string())
}

pub fn check_masquerading(name: &str, exe_path: &str) -> bool {
    let exe_lower = normalize_win_path(exe_path);
    let file_name = exe_lower
        .rsplit('\\')
        .next()
        .unwrap_or_default()
        .to_string();
    let proc_lower = name.trim().to_ascii_lowercase();

    let candidate = if KNOWN_SYSTEM_EXES.contains(&file_name.as_str()) {
        file_name.as_str()
    } else if KNOWN_SYSTEM_EXES.contains(&proc_lower.as_str()) {
        proc_lower.as_str()
    } else {
        return false;
    };

    let sysroot = system_root_lower();
    let sysroot_prefix = format!("{}\\", sysroot.trim_end_matches('\\'));
    let default_prefix = "c:\\windows\\";

    let in_windows_root = |prefix: &str| -> bool {
        if candidate == "explorer.exe" {
            return exe_lower == format!("{prefix}explorer.exe")
                || exe_lower.starts_with(&format!("{prefix}syswow64\\"))
                || exe_lower.starts_with(&format!("{prefix}winsxs\\"));
        }
        exe_lower.starts_with(&format!("{prefix}system32\\"))
            || exe_lower.starts_with(&format!("{prefix}syswow64\\"))
            || exe_lower.starts_with(&format!("{prefix}winsxs\\"))
            || (candidate == "powershell.exe"
                && (exe_lower.starts_with(&format!("{prefix}system32\\windowspowershell\\"))
                    || exe_lower.starts_with(&format!("{prefix}syswow64\\windowspowershell\\"))))
    };

    !(in_windows_root(&sysroot_prefix) || in_windows_root(default_prefix))
}

pub fn classify_path_risk(exe_path: &str) -> PathRiskTier {
    let p = normalize_win_path(exe_path);
    const STAGING_MARKERS: &[&str] = &[
        "\\appdata\\local\\temp\\",
        "\\windows\\temp\\",
        "\\temp\\",
        "\\tmp\\",
        "\\downloads\\",
        "\\users\\public\\",
        "\\$recycle.bin\\",
        "\\perflogs\\",
        "\\intel\\logs\\",
    ];
    if STAGING_MARKERS.iter().any(|m| p.contains(m)) {
        return PathRiskTier::StagingDir;
    }

    const USER_WRITABLE_MARKERS: &[&str] = &[
        "\\appdata\\local\\",
        "\\appdata\\roaming\\",
        "\\programdata\\",
    ];
    if USER_WRITABLE_MARKERS.iter().any(|m| p.contains(m)) {
        return PathRiskTier::UserAppWritable;
    }

    PathRiskTier::Normal
}

pub fn is_lotl_binary(name: &str, exe_path: Option<&str>) -> bool {
    let n = name.trim().to_ascii_lowercase();
    if LOTL_BINARIES.contains(&n.as_str()) {
        return true;
    }
    if let Some(p) = exe_path {
        let base = normalize_win_path(p);
        if let Some(fname) = base.rsplit('\\').next() {
            return LOTL_BINARIES.contains(&fname);
        }
    }
    false
}

pub fn summarize_online_verdict(providers: &[HashProviderResult]) -> String {
    let any_malicious = providers.iter().any(|p| p.status == "malicious");
    if any_malicious {
        return "malicious".to_string();
    }
    let any_suspicious = providers.iter().any(|p| p.status == "suspicious");
    if any_suspicious {
        return "suspicious".to_string();
    }
    let vt_clean = providers
        .iter()
        .any(|p| p.provider == "virustotal" && p.status == "known_good");
    let circl_known_good = providers
        .iter()
        .any(|p| p.provider == "circl_hashlookup" && p.status == "known_good");
    if vt_clean && circl_known_good {
        return "clean".to_string();
    }
    if circl_known_good || vt_clean {
        return "known_good".to_string();
    }
    let any_queried_ok = providers
        .iter()
        .any(|p| p.status == "not_found");
    if any_queried_ok {
        return "unknown".to_string();
    }
    "error".to_string()
}

pub fn compute_process_security(
    input: &OfflineSecurityInput<'_>,
    sig: &LocalSignatureInfo,
    sha256: Option<&str>,
    providers: Option<&[HashProviderResult]>,
    online_verdict: Option<String>,
) -> ProcessSecuritySummary {
    if input.pid == 0 || input.exe_path.is_none() {
        let reasons = vec![ProcessRiskFactor {
            severity: "info".to_string(),
            code: "SYSTEM_IMAGE".to_string(),
            title: "Protected / Kernel Process".to_string(),
            detail: sig
                .detail
                .clone()
                .unwrap_or_else(|| "Windows kernel or protected process; executable path unavailable.".to_string()),
        }];
        return ProcessSecuritySummary {
            rating: "system".to_string(),
            score: 0,
            signature_status: "unavailable".to_string(),
            signer: None,
            signature_detail: sig.detail.clone(),
            is_lotl_binary: is_lotl_binary(input.name, input.exe_path),
            suspicious_path: false,
            masquerading: false,
            online_checked: providers.is_some(),
            online_verdict,
            sha256: sha256.map(str::to_string),
            reasons,
        };
    }

    let exe_path = input.exe_path.unwrap_or_default();
    let mut score: i32 = 0;
    let mut reasons: Vec<ProcessRiskFactor> = Vec::new();

    if input.pid == 4 {
        reasons.push(ProcessRiskFactor {
            severity: "info".to_string(),
            code: "KERNEL_SYSTEM_PID".to_string(),
            title: "Windows Kernel (PID 4)".to_string(),
            detail: "Network sockets under PID 4 belong to kernel-mode drivers such as srv2.sys (SMB 445) or http.sys (HTTP/WinRM); binary verification targets ntoskrnl.exe.".to_string(),
        });
    }

    // 1. Authenticode signature state
    match sig.status.as_str() {
        "trusted" | "catalog_trusted" => {
            let signer_lbl = sig
                .signer
                .as_deref()
                .filter(|s| !s.is_empty())
                .unwrap_or("Trusted Windows Publisher");
            let method = if sig.status == "catalog_trusted" {
                "Windows Security Catalog"
            } else {
                "Embedded Authenticode"
            };
            reasons.push(ProcessRiskFactor {
                severity: "info".to_string(),
                code: "SIGNED_TRUSTED".to_string(),
                title: format!("Signed by {signer_lbl}"),
                detail: format!("Verified locally via {method} (offline trust check, zero CRL network calls)."),
            });
        }
        "untrusted" => {
            score += 45;
            reasons.push(ProcessRiskFactor {
                severity: "high".to_string(),
                code: "SIGNATURE_UNTRUSTED".to_string(),
                title: "Invalid or untrusted digital signature".to_string(),
                detail: sig
                    .detail
                    .clone()
                    .unwrap_or_else(|| "Authenticode verification failed (tampered, expired, or untrusted root).".to_string()),
            });
        }
        "unsigned" => {
            let pts = if input.has_external_connection { 30 } else { 20 };
            score += pts;
            reasons.push(ProcessRiskFactor {
                severity: "warning".to_string(),
                code: "UNSIGNED_BINARY".to_string(),
                title: "Executable is unsigned".to_string(),
                detail: if input.has_external_connection {
                    "No Authenticode or catalog signature found, and the process communicates with external internet hosts."
                } else {
                    "No Authenticode or Windows catalog signature found on disk."
                }
                .to_string(),
            });
        }
        _ => {
            reasons.push(ProcessRiskFactor {
                severity: "info".to_string(),
                code: "SIGNATURE_PENDING".to_string(),
                title: "Signature check queued".to_string(),
                detail: "Offline WinVerifyTrust inspection is queued in the background worker.".to_string(),
            });
        }
    }

    // 2. System binary masquerading
    let masquerading = check_masquerading(input.name, exe_path);
    if masquerading {
        score += 55;
        reasons.push(ProcessRiskFactor {
            severity: "critical".to_string(),
            code: "SYSTEM_MASQUERADING".to_string(),
            title: "System binary name outside Windows directory".to_string(),
            detail: format!(
                "'{}' uses a protected Windows system executable name while running from '{}'.",
                input.name, exe_path
            ),
        });
    }

    // 3. Staging / user-writable path heuristics
    let path_tier = classify_path_risk(exe_path);
    let mut suspicious_path = false;
    match path_tier {
        PathRiskTier::StagingDir => {
            suspicious_path = true;
            score += if input.has_external_connection { 40 } else { 30 };
            reasons.push(ProcessRiskFactor {
                severity: "high".to_string(),
                code: "STAGING_PATH".to_string(),
                title: "Running from temporary or download staging directory".to_string(),
                detail: format!(
                    "Executable resides in a transient folder ({exe_path}), a common malware drop location."
                ),
            });
        }
        PathRiskTier::UserAppWritable => {
            if matches!(sig.status.as_str(), "unsigned" | "untrusted") {
                suspicious_path = true;
                score += 15;
                reasons.push(ProcessRiskFactor {
                    severity: "warning".to_string(),
                    code: "USER_WRITABLE_UNSIGNED".to_string(),
                    title: "Unsigned binary in user-writable AppData/ProgramData".to_string(),
                    detail: format!(
                        "Unsigned executable running from user-writable location ({exe_path})."
                    ),
                });
            }
        }
        PathRiskTier::Normal => {}
    }

    // 4. Living-off-the-Land (LotL) + parent process check
    let lotl = is_lotl_binary(input.name, Some(exe_path));
    if lotl && input.has_external_connection {
        score += 20;
        reasons.push(ProcessRiskFactor {
            severity: "warning".to_string(),
            code: "LOTL_EXTERNAL_IO".to_string(),
            title: "Living-off-the-Land binary communicating externally".to_string(),
            detail: format!(
                "'{}' is a built-in script/admin tool talking to external IPs. Its signed binary hash is legitimate, so verify the activity or script manually.",
                input.name
            ),
        });
    }

    if lotl {
        if let Some(parent_name) = input.parent_name {
            let parent_lower = parent_name.trim().to_ascii_lowercase();
            if SUSPICIOUS_LOTL_PARENTS.contains(&parent_lower.as_str()) {
                score += 35;
                reasons.push(ProcessRiskFactor {
                    severity: "high".to_string(),
                    code: "SUSPICIOUS_PARENT_LOTL".to_string(),
                    title: format!("Script/tool spawned by {parent_name}"),
                    detail: format!(
                        "Built-in utility '{}' was launched by '{}' (PID {}). Browser or Office spawns of script engines warrant closer inspection.",
                        input.name,
                        parent_name,
                        input.parent_pid.unwrap_or(0)
                    ),
                });
            }
        }
    }

    // 5. Merge online hash reputation results (only if user explicitly triggered check)
    let mut force_malicious = false;
    let mut force_suspicious = false;
    let mut has_critical_or_high = reasons
        .iter()
        .any(|r| r.severity == "critical" || r.severity == "high");

    if let Some(provider_list) = providers {
        for p in provider_list {
            match p.provider.as_str() {
                "malwarebazaar" if p.status == "malicious" => {
                    force_malicious = true;
                    has_critical_or_high = true;
                    reasons.push(ProcessRiskFactor {
                        severity: "critical".to_string(),
                        code: "MALWAREBAZAAR_HIT".to_string(),
                        title: "Known malware in MalwareBazaar".to_string(),
                        detail: p.summary.clone(),
                    });
                }
                "circl_hashlookup" if p.status == "malicious" => {
                    force_malicious = true;
                    has_critical_or_high = true;
                    reasons.push(ProcessRiskFactor {
                        severity: "critical".to_string(),
                        code: "CIRCL_KNOWN_MALICIOUS".to_string(),
                        title: "Flagged KnownMalicious in CIRCL Hashlookup".to_string(),
                        detail: p.summary.clone(),
                    });
                }
                "circl_hashlookup" if p.status == "known_good" => {
                    if !has_critical_or_high {
                        score -= 15;
                    }
                    reasons.push(ProcessRiskFactor {
                        severity: "info".to_string(),
                        code: "CIRCL_KNOWN_GOOD".to_string(),
                        title: "Recognized in CIRCL NSRL/Hashlookup".to_string(),
                        detail: p.summary.clone(),
                    });
                }
                "team_cymru_mhr" if p.status == "malicious" => {
                    let pct = p.detection_pct.unwrap_or(0);
                    if pct >= 20 {
                        force_malicious = true;
                        has_critical_or_high = true;
                        reasons.push(ProcessRiskFactor {
                            severity: "critical".to_string(),
                            code: "CYMRU_MHR_HIGH".to_string(),
                            title: format!("Team Cymru MHR: {pct}% AV detection rate"),
                            detail: p.summary.clone(),
                        });
                    } else if pct > 0 {
                        force_suspicious = true;
                        has_critical_or_high = true;
                        score = score.max(65);
                        reasons.push(ProcessRiskFactor {
                            severity: "high".to_string(),
                            code: "CYMRU_MHR_LOW".to_string(),
                            title: format!("Team Cymru MHR: {pct}% AV detection rate"),
                            detail: p.summary.clone(),
                        });
                    }
                }
                "virustotal" if p.status == "malicious" => {
                    force_malicious = true;
                    has_critical_or_high = true;
                    reasons.push(ProcessRiskFactor {
                        severity: "critical".to_string(),
                        code: "VIRUSTOTAL_MALICIOUS".to_string(),
                        title: "VirusTotal multi-engine malware detection".to_string(),
                        detail: p.summary.clone(),
                    });
                }
                "virustotal" if p.status == "suspicious" => {
                    force_suspicious = true;
                    has_critical_or_high = true;
                    score = score.max(65);
                    reasons.push(ProcessRiskFactor {
                        severity: "high".to_string(),
                        code: "VIRUSTOTAL_SUSPICIOUS".to_string(),
                        title: "VirusTotal low-count / suspicious detection".to_string(),
                        detail: p.summary.clone(),
                    });
                }
                "virustotal" if p.status == "known_good" => {
                    reasons.push(ProcessRiskFactor {
                        severity: "info".to_string(),
                        code: "VIRUSTOTAL_CLEAN".to_string(),
                        title: "0 detections on VirusTotal".to_string(),
                        detail: p.summary.clone(),
                    });
                }
                _ => {}
            }
        }
    }

    if force_malicious {
        score = score.max(95);
    }
    let clamped_score = score.clamp(0, 100) as u8;

    let rating = if force_malicious {
        "malicious"
    } else if force_suspicious || clamped_score >= 55 || masquerading || sig.status == "untrusted" {
        "suspicious"
    } else if clamped_score >= 20 || sig.status == "unsigned" || sig.status == "pending" {
        "unverified"
    } else if matches!(sig.status.as_str(), "trusted" | "catalog_trusted") && clamped_score < 20 {
        "verified"
    } else {
        "unverified"
    };

    let computed_online_verdict = online_verdict.or_else(|| providers.map(summarize_online_verdict));

    ProcessSecuritySummary {
        rating: rating.to_string(),
        score: clamped_score,
        signature_status: sig.status.clone(),
        signer: sig.signer.clone(),
        signature_detail: sig.detail.clone(),
        is_lotl_binary: lotl,
        suspicious_path,
        masquerading,
        online_checked: providers.is_some(),
        online_verdict: computed_online_verdict,
        sha256: sha256.map(str::to_string),
        reasons,
    }
}

// ---------------------------------------------------------------------------
// Offline Authenticode & Windows Catalog verification (zero network calls)
// ---------------------------------------------------------------------------

#[cfg(target_os = "windows")]
fn to_wide_z(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

#[cfg(target_os = "windows")]
fn decode_wide_z(slice: &[u16]) -> String {
    let end = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
    String::from_utf16_lossy(&slice[..end]).trim().to_string()
}

#[cfg(target_os = "windows")]
fn format_wintrust_error(code: i32) -> String {
    let u = code as u32;
    let label = match u {
        0x800B0100 => "No signature found (TRUST_E_NOSIGNATURE)",
        0x800B0101 => "Certificate validity period expired (CERT_E_EXPIRED)",
        0x800B0109 => "Untrusted root certificate authority (CERT_E_UNTRUSTEDROOT)",
        0x800B010C => "Certificate revoked (CERT_E_REVOKED)",
        0x800B0111 => "Signer explicitly distrusted (TRUST_E_EXPLICIT_DISTRUST)",
        0x80096010 => "File digest mismatch / altered binary (TRUST_E_BAD_DIGEST)",
        _ => "Authenticode trust verification failed",
    };
    format!("{label} [0x{u:08X}]")
}

#[cfg(target_os = "windows")]
fn extract_signer_cn(file_path: &Path) -> Option<String> {
    use std::ffi::c_void;
    use windows_sys::Win32::Security::Cryptography::{
        CertCloseStore, CertFindCertificateInStore, CertFreeCertificateContext, CertGetNameStringW,
        CryptMsgClose, CryptMsgGetParam, CryptQueryObject, CERT_CONTEXT, CERT_FIND_SUBJECT_CERT,
        CERT_INFO, CERT_NAME_SIMPLE_DISPLAY_TYPE, CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED,
        CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED, CERT_QUERY_FORMAT_FLAG_ALL,
        CERT_QUERY_OBJECT_FILE, CMSG_SIGNER_INFO, CMSG_SIGNER_INFO_PARAM, HCERTSTORE,
        PKCS_7_ASN_ENCODING, X509_ASN_ENCODING,
    };

    let wide_path = to_wide_z(&file_path.to_string_lossy());
    let mut store: HCERTSTORE = std::ptr::null_mut();
    let mut msg: *mut c_void = std::ptr::null_mut();

    let ok = unsafe {
        CryptQueryObject(
            CERT_QUERY_OBJECT_FILE,
            wide_path.as_ptr().cast(),
            CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED | CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED,
            CERT_QUERY_FORMAT_FLAG_ALL,
            0,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut store,
            &mut msg,
            std::ptr::null_mut(),
        )
    };

    if ok == 0 || store.is_null() || msg.is_null() {
        unsafe {
            if !msg.is_null() {
                CryptMsgClose(msg);
            }
            if !store.is_null() {
                CertCloseStore(store, 0);
            }
        }
        return None;
    }

    let mut signer_name: Option<String> = None;
    unsafe {
        let mut signer_info_size: u32 = 0;
        if CryptMsgGetParam(
            msg,
            CMSG_SIGNER_INFO_PARAM,
            0,
            std::ptr::null_mut(),
            &mut signer_info_size,
        ) != 0
            && signer_info_size > 0
        {
            let mut buf = vec![0u8; signer_info_size as usize];
            if CryptMsgGetParam(
                msg,
                CMSG_SIGNER_INFO_PARAM,
                0,
                buf.as_mut_ptr().cast(),
                &mut signer_info_size,
            ) != 0
            {
                let signer_info = &*(buf.as_ptr() as *const CMSG_SIGNER_INFO);
                let mut cert_info: CERT_INFO = std::mem::zeroed();
                cert_info.Issuer = signer_info.Issuer;
                cert_info.SerialNumber = signer_info.SerialNumber;
                let cert_ctx: *mut CERT_CONTEXT = CertFindCertificateInStore(
                    store,
                    X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
                    0,
                    CERT_FIND_SUBJECT_CERT,
                    (&cert_info as *const CERT_INFO).cast(),
                    std::ptr::null(),
                );
                if !cert_ctx.is_null() {
                    let mut name_buf = [0u16; 256];
                    let chars = CertGetNameStringW(
                        cert_ctx,
                        CERT_NAME_SIMPLE_DISPLAY_TYPE,
                        0,
                        std::ptr::null(),
                        name_buf.as_mut_ptr(),
                        name_buf.len() as u32,
                    );
                    if chars > 1 {
                        let s = decode_wide_z(&name_buf);
                        if !s.is_empty() {
                            signer_name = Some(s);
                        }
                    }
                    CertFreeCertificateContext(cert_ctx);
                }
            }
        }
        CryptMsgClose(msg);
        CertCloseStore(store, 0);
    }

    signer_name
}

#[cfg(target_os = "windows")]
fn verify_via_windows_catalog(path: &Path) -> Option<LocalSignatureInfo> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Foundation::HANDLE;
    use windows_sys::Win32::Security::Cryptography::Catalog::{
        CryptCATAdminAcquireContext, CryptCATAdminAcquireContext2,
        CryptCATAdminCalcHashFromFileHandle, CryptCATAdminCalcHashFromFileHandle2,
        CryptCATAdminEnumCatalogFromHash, CryptCATAdminReleaseCatalogContext,
        CryptCATAdminReleaseContext, CryptCATCatalogInfoFromContext, CATALOG_INFO,
    };
    use windows_sys::Win32::Security::Cryptography::BCRYPT_SHA256_ALGORITHM;
    use windows_sys::Win32::Security::WinTrust::{
        WinVerifyTrust, WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_CATALOG_INFO, WINTRUST_DATA,
        WINTRUST_DATA_0, WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_CHOICE_CATALOG,
        WTD_REVOCATION_CHECK_NONE, WTD_REVOKE_NONE, WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY,
        WTD_UI_NONE,
    };

    let file = File::open(path).ok()?;
    let raw_handle = file.as_raw_handle() as HANDLE;

    let mut cat_admin: isize = 0;
    let mut used_sha256 = true;
    if unsafe {
        CryptCATAdminAcquireContext2(
            &mut cat_admin,
            std::ptr::null(),
            BCRYPT_SHA256_ALGORITHM,
            std::ptr::null(),
            0,
        )
    } == 0
    {
        used_sha256 = false;
        if unsafe { CryptCATAdminAcquireContext(&mut cat_admin, std::ptr::null(), 0) } == 0 {
            return None;
        }
    }

    let mut hash_len: u32 = 64;
    let mut hash_buf = vec![0u8; 64];
    let hash_ok = unsafe {
        if used_sha256 {
            CryptCATAdminCalcHashFromFileHandle2(
                cat_admin,
                raw_handle,
                &mut hash_len,
                hash_buf.as_mut_ptr(),
                0,
            )
        } else {
            CryptCATAdminCalcHashFromFileHandle(raw_handle, &mut hash_len, hash_buf.as_mut_ptr(), 0)
        }
    };

    if hash_ok == 0 || hash_len == 0 || (hash_len as usize) > hash_buf.len() {
        unsafe {
            CryptCATAdminReleaseContext(cat_admin, 0);
        }
        return None;
    }
    hash_buf.truncate(hash_len as usize);

    let mut prev_cat: isize = 0;
    let cat_info_handle = unsafe {
        CryptCATAdminEnumCatalogFromHash(
            cat_admin,
            hash_buf.as_ptr(),
            hash_len,
            0,
            &mut prev_cat,
        )
    };

    if cat_info_handle == 0 {
        unsafe {
            CryptCATAdminReleaseContext(cat_admin, 0);
        }
        return None;
    }

    let mut cat_info: CATALOG_INFO = unsafe { std::mem::zeroed() };
    cat_info.cbStruct = std::mem::size_of::<CATALOG_INFO>() as u32;
    let got_info = unsafe { CryptCATCatalogInfoFromContext(cat_info_handle, &mut cat_info, 0) };
    let cat_path_str = if got_info != 0 {
        decode_wide_z(&cat_info.wszCatalogFile)
    } else {
        String::new()
    };

    if cat_path_str.is_empty() {
        unsafe {
            CryptCATAdminReleaseCatalogContext(cat_admin, cat_info_handle, 0);
            CryptCATAdminReleaseContext(cat_admin, 0);
        }
        return None;
    }

    let cat_path_w = to_wide_z(&cat_path_str);
    let member_tag_w = to_wide_z(&hex_upper(&hash_buf));
    let member_file_w = to_wide_z(&path.to_string_lossy());

    let mut wci: WINTRUST_CATALOG_INFO = unsafe { std::mem::zeroed() };
    wci.cbStruct = std::mem::size_of::<WINTRUST_CATALOG_INFO>() as u32;
    wci.pcwszCatalogFilePath = cat_path_w.as_ptr();
    wci.pcwszMemberTag = member_tag_w.as_ptr();
    wci.pcwszMemberFilePath = member_file_w.as_ptr();
    wci.hMemberFile = raw_handle;
    wci.pbCalculatedFileHash = hash_buf.as_mut_ptr();
    wci.cbCalculatedFileHash = hash_len;
    wci.hCatAdmin = cat_admin;

    let mut wtd: WINTRUST_DATA = unsafe { std::mem::zeroed() };
    wtd.cbStruct = std::mem::size_of::<WINTRUST_DATA>() as u32;
    wtd.dwUIChoice = WTD_UI_NONE;
    wtd.fdwRevocationChecks = WTD_REVOKE_NONE;
    wtd.dwUnionChoice = WTD_CHOICE_CATALOG;
    wtd.Anonymous = WINTRUST_DATA_0 {
        pCatalog: &mut wci,
    };
    wtd.dwStateAction = WTD_STATEACTION_VERIFY;
    wtd.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE;

    let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    let status = unsafe {
        WinVerifyTrust(
            (-1isize) as *mut core::ffi::c_void,
            &mut action,
            (&mut wtd as *mut WINTRUST_DATA).cast(),
        )
    };
    wtd.dwStateAction = WTD_STATEACTION_CLOSE;
    unsafe {
        WinVerifyTrust(
            (-1isize) as *mut core::ffi::c_void,
            &mut action,
            (&mut wtd as *mut WINTRUST_DATA).cast(),
        );
        CryptCATAdminReleaseCatalogContext(cat_admin, cat_info_handle, 0);
        CryptCATAdminReleaseContext(cat_admin, 0);
    }

    let signer = extract_signer_cn(Path::new(&cat_path_str))
        .or_else(|| Some("Microsoft Windows Catalog".to_string()));

    if status == 0 {
        Some(LocalSignatureInfo {
            status: "catalog_trusted".to_string(),
            signer,
            detail: Some(format!("Verified via catalog {}", cat_path_str)),
        })
    } else {
        Some(LocalSignatureInfo {
            status: "untrusted".to_string(),
            signer,
            detail: Some(format_wintrust_error(status)),
        })
    }
}

#[cfg(target_os = "windows")]
pub fn verify_authenticode_offline(path: &Path) -> LocalSignatureInfo {
    use windows_sys::Win32::Security::WinTrust::{
        WinVerifyTrust, WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_DATA, WINTRUST_DATA_0,
        WINTRUST_FILE_INFO, WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_CHOICE_FILE,
        WTD_REVOCATION_CHECK_NONE, WTD_REVOKE_NONE, WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY,
        WTD_UI_NONE,
    };

    const TRUST_E_NOSIGNATURE: i32 = 0x800B0100u32 as i32;
    const TRUST_E_SUBJECT_FORM_UNKNOWN: i32 = 0x800B0003u32 as i32;
    const TRUST_E_PROVIDER_UNKNOWN: i32 = 0x800B0001u32 as i32;

    if !path.is_file() {
        return LocalSignatureInfo {
            status: "unavailable".to_string(),
            signer: None,
            detail: Some("Executable file is not readable on disk".to_string()),
        };
    }

    let wide_path = to_wide_z(&path.to_string_lossy());
    let mut file_info: WINTRUST_FILE_INFO = unsafe { std::mem::zeroed() };
    file_info.cbStruct = std::mem::size_of::<WINTRUST_FILE_INFO>() as u32;
    file_info.pcwszFilePath = wide_path.as_ptr();

    let mut wtd: WINTRUST_DATA = unsafe { std::mem::zeroed() };
    wtd.cbStruct = std::mem::size_of::<WINTRUST_DATA>() as u32;
    wtd.dwUIChoice = WTD_UI_NONE;
    wtd.fdwRevocationChecks = WTD_REVOKE_NONE;
    wtd.dwUnionChoice = WTD_CHOICE_FILE;
    wtd.Anonymous = WINTRUST_DATA_0 {
        pFile: &mut file_info,
    };
    wtd.dwStateAction = WTD_STATEACTION_VERIFY;
    // Offline-only flags prevent Windows Crypto from issuing CRL/OCSP/AIA HTTP requests.
    wtd.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE;

    let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    let status = unsafe {
        WinVerifyTrust(
            (-1isize) as *mut core::ffi::c_void,
            &mut action,
            (&mut wtd as *mut WINTRUST_DATA).cast(),
        )
    };
    wtd.dwStateAction = WTD_STATEACTION_CLOSE;
    unsafe {
        WinVerifyTrust(
            (-1isize) as *mut core::ffi::c_void,
            &mut action,
            (&mut wtd as *mut WINTRUST_DATA).cast(),
        );
    }

    if status == 0 {
        return LocalSignatureInfo {
            status: "trusted".to_string(),
            signer: extract_signer_cn(path),
            detail: Some("Embedded Authenticode signature verified offline".to_string()),
        };
    }

    if matches!(
        status,
        TRUST_E_NOSIGNATURE | TRUST_E_SUBJECT_FORM_UNKNOWN | TRUST_E_PROVIDER_UNKNOWN
    ) {
        if let Some(cat_res) = verify_via_windows_catalog(path) {
            return cat_res;
        }
        return LocalSignatureInfo {
            status: "unsigned".to_string(),
            signer: None,
            detail: Some("No embedded Authenticode signature or Windows catalog match".to_string()),
        };
    }

    LocalSignatureInfo {
        status: "untrusted".to_string(),
        signer: extract_signer_cn(path),
        detail: Some(format_wintrust_error(status)),
    }
}

#[cfg(not(target_os = "windows"))]
pub fn verify_authenticode_offline(_path: &Path) -> LocalSignatureInfo {
    LocalSignatureInfo {
        status: "unavailable".to_string(),
        signer: None,
        detail: Some("Authenticode verification requires Windows".to_string()),
    }
}

// ---------------------------------------------------------------------------
// Click-triggered online SHA-256 hash database providers
// ---------------------------------------------------------------------------

pub fn parse_cymru_txt_record(txt: &str) -> Option<(i64, u8)> {
    let cleaned = txt.trim().trim_matches('"');
    let mut parts = cleaned.split_whitespace();
    let ts: i64 = parts.next()?.parse().ok()?;
    let pct_u16: u16 = parts.next()?.parse().ok()?;
    let pct = pct_u16.min(100) as u8;
    Some((ts, pct))
}

#[cfg(target_os = "windows")]
async fn query_team_cymru_mhr(sha256: String) -> HashProviderResult {
    if sha256.len() != 64 || !sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
        return HashProviderResult {
            provider: "team_cymru_mhr".to_string(),
            display_name: "Team Cymru MHR".to_string(),
            status: "error".to_string(),
            summary: "Invalid SHA-256 digest length".to_string(),
            detail: None,
            detections: None,
            total_engines: None,
            detection_pct: None,
            trust_score: None,
            tags: Vec::new(),
            permalink: None,
        };
    }

    let qname = format!("{}.{}.hash.cymru.com", &sha256[..32], &sha256[32..]);
    let res = tokio::task::spawn_blocking(move || query_dns_txt_windows(&qname)).await;

    match res {
        Ok(Ok(Some(records))) => {
            for txt in &records {
                if let Some((unix_ts, pct)) = parse_cymru_txt_record(txt) {
                    let seen_str = DateTime::<Utc>::from_timestamp(unix_ts, 0)
                        .map(|dt| dt.format("%Y-%m-%d %H:%M UTC").to_string())
                        .unwrap_or_else(|| format!("unix:{unix_ts}"));
                    return HashProviderResult {
                        provider: "team_cymru_mhr".to_string(),
                        display_name: "Team Cymru MHR".to_string(),
                        status: "malicious".to_string(),
                        summary: format!("{pct}% AV detection across Cymru MHR sensors"),
                        detail: Some(format!("Last seen in Cymru Malware Hash Registry: {seen_str}")),
                        detections: None,
                        total_engines: None,
                        detection_pct: Some(pct),
                        trust_score: None,
                        tags: vec![format!("mhr:{pct}%")],
                        permalink: None,
                    };
                }
            }
            HashProviderResult {
                provider: "team_cymru_mhr".to_string(),
                display_name: "Team Cymru MHR".to_string(),
                status: "not_found".to_string(),
                summary: "Not listed in Team Cymru Malware Hash Registry".to_string(),
                detail: None,
                detections: None,
                total_engines: None,
                detection_pct: None,
                trust_score: None,
                tags: Vec::new(),
                permalink: None,
            }
        }
        Ok(Ok(None)) => HashProviderResult {
            provider: "team_cymru_mhr".to_string(),
            display_name: "Team Cymru MHR".to_string(),
            status: "not_found".to_string(),
            summary: "Not listed in Team Cymru Malware Hash Registry".to_string(),
            detail: Some("Hash absent from MHR (not a malware match).".to_string()),
            detections: None,
            total_engines: None,
            detection_pct: None,
            trust_score: None,
            tags: Vec::new(),
            permalink: None,
        },
        Ok(Err(err)) => HashProviderResult {
            provider: "team_cymru_mhr".to_string(),
            display_name: "Team Cymru MHR".to_string(),
            status: "error".to_string(),
            summary: format!("DNS TXT lookup failed: {err}"),
            detail: None,
            detections: None,
            total_engines: None,
            detection_pct: None,
            trust_score: None,
            tags: Vec::new(),
            permalink: None,
        },
        Err(e) => HashProviderResult {
            provider: "team_cymru_mhr".to_string(),
            display_name: "Team Cymru MHR".to_string(),
            status: "error".to_string(),
            summary: format!("DNS worker join failed: {e}"),
            detail: None,
            detections: None,
            total_engines: None,
            detection_pct: None,
            trust_score: None,
            tags: Vec::new(),
            permalink: None,
        },
    }
}

#[cfg(target_os = "windows")]
fn query_dns_txt_windows(qname: &str) -> Result<Option<Vec<String>>, String> {
    use windows_sys::Win32::NetworkManagement::Dns::{
        DnsFree, DnsFreeRecordList, DnsQuery_W, DNS_QUERY_STANDARD, DNS_RECORDA, DNS_RECORDW,
        DNS_TYPE_TEXT,
    };

    const DNS_ERROR_RCODE_NAME_ERROR: u32 = 9003;
    const DNS_INFO_NO_RECORDS: u32 = 9501;

    let wide = to_wide_z(qname);
    let mut results: *mut DNS_RECORDW = std::ptr::null_mut();
    let status = unsafe {
        DnsQuery_W(
            wide.as_ptr(),
            DNS_TYPE_TEXT,
            DNS_QUERY_STANDARD,
            std::ptr::null_mut(),
            (&mut results as *mut *mut DNS_RECORDW).cast::<*mut DNS_RECORDA>(),
            std::ptr::null_mut(),
        )
    };

    if status == DNS_ERROR_RCODE_NAME_ERROR || status == DNS_INFO_NO_RECORDS {
        if !results.is_null() {
            unsafe {
                DnsFree(results.cast(), DnsFreeRecordList);
            }
        }
        return Ok(None);
    }

    if status != 0 {
        if !results.is_null() {
            unsafe {
                DnsFree(results.cast(), DnsFreeRecordList);
            }
        }
        return Err(format!("Win32 DnsQuery_W error {status}"));
    }

    let mut out = Vec::new();
    let mut cur = results;
    while !cur.is_null() {
        let rec = unsafe { &*cur };
        if rec.wType == DNS_TYPE_TEXT {
            let txt_data = unsafe { &rec.Data.TXT };
            let count = txt_data.dwStringCount as usize;
            let base_ptr = txt_data.pStringArray.as_ptr();
            let mut combined = String::new();
            for i in 0..count {
                let wstr = unsafe { *base_ptr.add(i) };
                if !wstr.is_null() {
                    let mut len = 0usize;
                    while len < 512 && unsafe { *wstr.add(len) } != 0 {
                        len += 1;
                    }
                    let slice = unsafe { std::slice::from_raw_parts(wstr, len) };
                    combined.push_str(&String::from_utf16_lossy(slice));
                }
            }
            if !combined.trim().is_empty() {
                out.push(combined);
            }
        }
        cur = rec.pNext;
    }

    if !results.is_null() {
        unsafe {
            DnsFree(results.cast(), DnsFreeRecordList);
        }
    }

    if out.is_empty() {
        Ok(None)
    } else {
        Ok(Some(out))
    }
}

#[cfg(not(target_os = "windows"))]
async fn query_team_cymru_mhr(_sha256: String) -> HashProviderResult {
    HashProviderResult {
        provider: "team_cymru_mhr".to_string(),
        display_name: "Team Cymru MHR".to_string(),
        status: "skipped".to_string(),
        summary: "Win32 DNS query skipped on non-Windows host".to_string(),
        detail: None,
        detections: None,
        total_engines: None,
        detection_pct: None,
        trust_score: None,
        tags: Vec::new(),
        permalink: None,
    }
}

pub fn parse_circl_response_json(val: &serde_json::Value) -> HashProviderResult {
    // CRITICAL: Always inspect KnownMalicious BEFORE treating any NSRL/CIRCL hit as known_good!
    let known_malicious = match val.get("KnownMalicious") {
        Some(serde_json::Value::String(s)) if !s.trim().is_empty() => Some(s.trim().to_string()),
        Some(serde_json::Value::Array(arr)) if !arr.is_empty() => {
            let joined: Vec<String> = arr
                .iter()
                .filter_map(|v| v.as_str().map(|s| s.trim().to_string()))
                .filter(|s| !s.is_empty())
                .collect();
            if joined.is_empty() {
                None
            } else {
                Some(joined.join(", "))
            }
        }
        _ => None,
    };

    let trust_score = val
        .get("hashlookup:trust")
        .and_then(|v| v.as_u64())
        .map(|n| n.min(100) as u8);
    let file_name = val
        .get("FileName")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let product_name = val
        .get("ProductCode")
        .and_then(|pc| pc.get("ProductName"))
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let db_name = val
        .get("db")
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    if let Some(mal_src) = known_malicious {
        return HashProviderResult {
            provider: "circl_hashlookup".to_string(),
            display_name: "CIRCL Hashlookup".to_string(),
            status: "malicious".to_string(),
            summary: format!("Flagged KnownMalicious ({mal_src})"),
            detail: file_name.map(|f| format!("Sample entry: {f}")),
            detections: None,
            total_engines: None,
            detection_pct: None,
            trust_score,
            tags: vec![format!("malicious:{mal_src}")],
            permalink: None,
        };
    }

    let mut meta_parts = Vec::new();
    if let Some(f) = &file_name {
        meta_parts.push(f.clone());
    }
    if let Some(p) = &product_name {
        meta_parts.push(p.clone());
    }
    if let Some(d) = &db_name {
        meta_parts.push(format!("db:{d}"));
    }

    let summary = match (trust_score, meta_parts.is_empty()) {
        (Some(t), false) => format!("Known software file (trust {t}/100): {}", meta_parts[0]),
        (Some(t), true) => format!("Known software file in CIRCL database (trust {t}/100)"),
        (None, false) => format!("Known software file: {}", meta_parts[0]),
        (None, true) => "Known software file in CIRCL Hashlookup".to_string(),
    };

    HashProviderResult {
        provider: "circl_hashlookup".to_string(),
        display_name: "CIRCL Hashlookup".to_string(),
        status: "known_good".to_string(),
        summary,
        detail: if meta_parts.is_empty() {
            None
        } else {
            Some(meta_parts.join(" · "))
        },
        detections: None,
        total_engines: None,
        detection_pct: None,
        trust_score,
        tags: db_name.into_iter().collect(),
        permalink: None,
    }
}

async fn query_circl_hashlookup(client: &reqwest::Client, sha256: &str) -> HashProviderResult {
    let url = format!("https://hashlookup.circl.lu/lookup/sha256/{sha256}");
    let resp = client
        .get(&url)
        .header(reqwest::header::ACCEPT, "application/json")
        .timeout(Duration::from_secs(8))
        .send()
        .await;

    match resp {
        Ok(r) if r.status() == reqwest::StatusCode::NOT_FOUND => HashProviderResult {
            provider: "circl_hashlookup".to_string(),
            display_name: "CIRCL Hashlookup".to_string(),
            status: "not_found".to_string(),
            summary: "Not present in CIRCL NSRL / Hashlookup dataset".to_string(),
            detail: Some("Many new apps/updates are not yet indexed in NSRL.".to_string()),
            detections: None,
            total_engines: None,
            detection_pct: None,
            trust_score: None,
            tags: Vec::new(),
            permalink: Some(url),
        },
        Ok(r) if r.status().is_success() => match r.json::<serde_json::Value>().await {
            Ok(val) => {
                let mut res = parse_circl_response_json(&val);
                res.permalink = Some(url);
                res
            }
            Err(e) => HashProviderResult {
                provider: "circl_hashlookup".to_string(),
                display_name: "CIRCL Hashlookup".to_string(),
                status: "error".to_string(),
                summary: format!("Failed to parse CIRCL JSON response: {e}"),
                detail: None,
                detections: None,
                total_engines: None,
                detection_pct: None,
                trust_score: None,
                tags: Vec::new(),
                permalink: Some(url),
            },
        },
        Ok(r) => HashProviderResult {
            provider: "circl_hashlookup".to_string(),
            display_name: "CIRCL Hashlookup".to_string(),
            status: "error".to_string(),
            summary: format!("CIRCL HTTP {}", r.status().as_u16()),
            detail: None,
            detections: None,
            total_engines: None,
            detection_pct: None,
            trust_score: None,
            tags: Vec::new(),
            permalink: Some(url),
        },
        Err(e) => HashProviderResult {
            provider: "circl_hashlookup".to_string(),
            display_name: "CIRCL Hashlookup".to_string(),
            status: "error".to_string(),
            summary: format!("CIRCL request failed: {e}"),
            detail: None,
            detections: None,
            total_engines: None,
            detection_pct: None,
            trust_score: None,
            tags: Vec::new(),
            permalink: Some(url),
        },
    }
}

pub fn parse_virustotal_response_json(
    val: &serde_json::Value,
    sha256: &str,
) -> HashProviderResult {
    let attrs = val.get("data").and_then(|d| d.get("attributes"));
    let stats = attrs.and_then(|a| a.get("last_analysis_stats"));

    let malicious = stats
        .and_then(|s| s.get("malicious"))
        .and_then(|v| v.as_u64())
        .unwrap_or(0) as u32;
    let suspicious = stats
        .and_then(|s| s.get("suspicious"))
        .and_then(|v| v.as_u64())
        .unwrap_or(0) as u32;
    let harmless = stats
        .and_then(|s| s.get("harmless"))
        .and_then(|v| v.as_u64())
        .unwrap_or(0) as u32;
    let undetected = stats
        .and_then(|s| s.get("undetected"))
        .and_then(|v| v.as_u64())
        .unwrap_or(0) as u32;

    let total = malicious + suspicious + harmless + undetected;
    let threat_label = attrs
        .and_then(|a| a.get("popular_threat_classification"))
        .and_then(|t| t.get("suggested_threat_label"))
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let meaningful_name = attrs
        .and_then(|a| a.get("meaningful_name"))
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let mut tags = Vec::new();
    if let Some(t) = &threat_label {
        tags.push(t.clone());
    }
    if let Some(m) = &meaningful_name {
        tags.push(m.clone());
    }

    let (status, summary) = if malicious >= 4 {
        (
            "malicious",
            format!("{malicious}/{total} security vendors flagged this file as malicious"),
        )
    } else if malicious > 0 || suspicious >= 2 {
        (
            "suspicious",
            format!(
                "{malicious}/{total} malicious, {suspicious} suspicious vendor verdicts"
            ),
        )
    } else if total > 0 {
        (
            "known_good",
            format!("0/{total} security vendors flagged this hash"),
        )
    } else {
        (
            "not_found",
            "No VirusTotal analysis statistics available".to_string(),
        )
    };

    let pct = if total > 0 {
        Some(((malicious as f64 / total as f64) * 100.0).round().min(100.0) as u8)
    } else {
        None
    };

    HashProviderResult {
        provider: "virustotal".to_string(),
        display_name: "VirusTotal API v3".to_string(),
        status: status.to_string(),
        summary,
        detail: threat_label.map(|t| format!("Suggested threat label: {t}")),
        detections: Some(malicious),
        total_engines: if total > 0 { Some(total) } else { None },
        detection_pct: pct,
        trust_score: None,
        tags,
        permalink: Some(format!("https://www.virustotal.com/gui/file/{sha256}")),
    }
}

async fn query_virustotal(
    client: &reqwest::Client,
    sha256: &str,
    api_key: &str,
) -> HashProviderResult {
    let api_url = format!("https://www.virustotal.com/api/v3/files/{sha256}");
    let web_url = format!("https://www.virustotal.com/gui/file/{sha256}");
    let resp = client
        .get(&api_url)
        .header("x-apikey", api_key)
        .header(reqwest::header::ACCEPT, "application/json")
        .timeout(Duration::from_secs(10))
        .send()
        .await;

    match resp {
        Ok(r) if r.status() == reqwest::StatusCode::NOT_FOUND => HashProviderResult {
            provider: "virustotal".to_string(),
            display_name: "VirusTotal API v3".to_string(),
            status: "not_found".to_string(),
            summary: "Hash not yet observed in VirusTotal".to_string(),
            detail: None,
            detections: None,
            total_engines: None,
            detection_pct: None,
            trust_score: None,
            tags: Vec::new(),
            permalink: Some(web_url),
        },
        Ok(r)
            if r.status() == reqwest::StatusCode::UNAUTHORIZED
                || r.status() == reqwest::StatusCode::FORBIDDEN =>
        {
            HashProviderResult {
                provider: "virustotal".to_string(),
                display_name: "VirusTotal API v3".to_string(),
                status: "error".to_string(),
                summary: "Invalid or unauthorized VirusTotal API key".to_string(),
                detail: None,
                detections: None,
                total_engines: None,
                detection_pct: None,
                trust_score: None,
                tags: Vec::new(),
                permalink: Some(web_url),
            }
        }
        Ok(r) if r.status() == reqwest::StatusCode::TOO_MANY_REQUESTS => HashProviderResult {
            provider: "virustotal".to_string(),
            display_name: "VirusTotal API v3".to_string(),
            status: "rate_limited".to_string(),
            summary: "VirusTotal API quota exceeded (HTTP 429)".to_string(),
            detail: None,
            detections: None,
            total_engines: None,
            detection_pct: None,
            trust_score: None,
            tags: Vec::new(),
            permalink: Some(web_url),
        },
        Ok(r) if r.status().is_success() => match r.json::<serde_json::Value>().await {
            Ok(val) => parse_virustotal_response_json(&val, sha256),
            Err(e) => HashProviderResult {
                provider: "virustotal".to_string(),
                display_name: "VirusTotal API v3".to_string(),
                status: "error".to_string(),
                summary: format!("Failed to parse VirusTotal response: {e}"),
                detail: None,
                detections: None,
                total_engines: None,
                detection_pct: None,
                trust_score: None,
                tags: Vec::new(),
                permalink: Some(web_url),
            },
        },
        Ok(r) => HashProviderResult {
            provider: "virustotal".to_string(),
            display_name: "VirusTotal API v3".to_string(),
            status: "error".to_string(),
            summary: format!("VirusTotal HTTP {}", r.status().as_u16()),
            detail: None,
            detections: None,
            total_engines: None,
            detection_pct: None,
            trust_score: None,
            tags: Vec::new(),
            permalink: Some(web_url),
        },
        Err(e) => HashProviderResult {
            provider: "virustotal".to_string(),
            display_name: "VirusTotal API v3".to_string(),
            status: "error".to_string(),
            summary: format!("VirusTotal request failed: {e}"),
            detail: None,
            detections: None,
            total_engines: None,
            detection_pct: None,
            trust_score: None,
            tags: Vec::new(),
            permalink: Some(web_url),
        },
    }
}

pub fn parse_malwarebazaar_response_json(
    val: &serde_json::Value,
    sha256: &str,
) -> HashProviderResult {
    let query_status = val
        .get("query_status")
        .and_then(|v| v.as_str())
        .unwrap_or("unknown");
    let permalink = Some(format!("https://bazaar.abuse.ch/sample/{sha256}/"));

    if query_status == "hash_not_found" {
        return HashProviderResult {
            provider: "malwarebazaar".to_string(),
            display_name: "MalwareBazaar (abuse.ch)".to_string(),
            status: "not_found".to_string(),
            summary: "Not listed in MalwareBazaar malware repository".to_string(),
            detail: None,
            detections: None,
            total_engines: None,
            detection_pct: None,
            trust_score: None,
            tags: Vec::new(),
            permalink,
        };
    }

    if query_status == "ok" {
        let first = val.get("data").and_then(|d| d.as_array()).and_then(|a| a.first());
        let signature = first
            .and_then(|o| o.get("signature"))
            .and_then(|v| v.as_str())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let tags: Vec<String> = first
            .and_then(|o| o.get("tags"))
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|x| x.as_str().map(|s| s.trim().to_string()))
                    .filter(|s| !s.is_empty())
                    .take(6)
                    .collect()
            })
            .unwrap_or_default();

        return HashProviderResult {
            provider: "malwarebazaar".to_string(),
            display_name: "MalwareBazaar (abuse.ch)".to_string(),
            status: "malicious".to_string(),
            summary: match &signature {
                Some(sig) => format!("Known malware sample: {sig}"),
                None => "Known malware sample in MalwareBazaar".to_string(),
            },
            detail: if tags.is_empty() {
                None
            } else {
                Some(format!("Tags: {}", tags.join(", ")))
            },
            detections: None,
            total_engines: None,
            detection_pct: None,
            trust_score: None,
            tags,
            permalink,
        };
    }

    HashProviderResult {
        provider: "malwarebazaar".to_string(),
        display_name: "MalwareBazaar (abuse.ch)".to_string(),
        status: "error".to_string(),
        summary: format!("MalwareBazaar returned status '{query_status}'"),
        detail: None,
        detections: None,
        total_engines: None,
        detection_pct: None,
        trust_score: None,
        tags: Vec::new(),
        permalink,
    }
}

async fn query_malwarebazaar(
    client: &reqwest::Client,
    sha256: &str,
    auth_key: &str,
) -> HashProviderResult {
    let permalink = Some(format!("https://bazaar.abuse.ch/sample/{sha256}/"));
    let resp = client
        .post("https://mb-api.abuse.ch/api/v1/")
        .header("Auth-Key", auth_key)
        .form(&[("query", "get_info"), ("hash", sha256)])
        .timeout(Duration::from_secs(10))
        .send()
        .await;

    match resp {
        Ok(r)
            if r.status() == reqwest::StatusCode::UNAUTHORIZED
                || r.status() == reqwest::StatusCode::FORBIDDEN =>
        {
            HashProviderResult {
                provider: "malwarebazaar".to_string(),
                display_name: "MalwareBazaar (abuse.ch)".to_string(),
                status: "error".to_string(),
                summary: "Invalid MalwareBazaar Auth-Key".to_string(),
                detail: None,
                detections: None,
                total_engines: None,
                detection_pct: None,
                trust_score: None,
                tags: Vec::new(),
                permalink,
            }
        }
        Ok(r) if r.status().is_success() => match r.json::<serde_json::Value>().await {
            Ok(val) => parse_malwarebazaar_response_json(&val, sha256),
            Err(e) => HashProviderResult {
                provider: "malwarebazaar".to_string(),
                display_name: "MalwareBazaar (abuse.ch)".to_string(),
                status: "error".to_string(),
                summary: format!("Failed to parse MalwareBazaar response: {e}"),
                detail: None,
                detections: None,
                total_engines: None,
                detection_pct: None,
                trust_score: None,
                tags: Vec::new(),
                permalink,
            },
        },
        Ok(r) => HashProviderResult {
            provider: "malwarebazaar".to_string(),
            display_name: "MalwareBazaar (abuse.ch)".to_string(),
            status: "error".to_string(),
            summary: format!("MalwareBazaar HTTP {}", r.status().as_u16()),
            detail: None,
            detections: None,
            total_engines: None,
            detection_pct: None,
            trust_score: None,
            tags: Vec::new(),
            permalink,
        },
        Err(e) => HashProviderResult {
            provider: "malwarebazaar".to_string(),
            display_name: "MalwareBazaar (abuse.ch)".to_string(),
            status: "error".to_string(),
            summary: format!("MalwareBazaar request failed: {e}"),
            detail: None,
            detections: None,
            total_engines: None,
            detection_pct: None,
            trust_score: None,
            tags: Vec::new(),
            permalink,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_path_risk_tiers() {
        assert_eq!(
            classify_path_risk(r"C:\Windows\System32\svchost.exe"),
            PathRiskTier::Normal
        );
        assert_eq!(
            classify_path_risk(r"C:\Program Files\Mozilla Firefox\firefox.exe"),
            PathRiskTier::Normal
        );
        assert_eq!(
            classify_path_risk(r"C:\Users\alice\AppData\Local\Discord\app-1.0\Discord.exe"),
            PathRiskTier::UserAppWritable
        );
        assert_eq!(
            classify_path_risk(r"C:\Users\alice\AppData\Local\Temp\dropper.exe"),
            PathRiskTier::StagingDir
        );
        assert_eq!(
            classify_path_risk(r"C:\Users\alice\Downloads\payload.exe"),
            PathRiskTier::StagingDir
        );
        assert_eq!(
            classify_path_risk(r"C:\Users\Public\update.exe"),
            PathRiskTier::StagingDir
        );
    }

    #[test]
    fn detects_system_binary_masquerading() {
        assert!(!check_masquerading(
            "svchost.exe",
            r"C:\Windows\System32\svchost.exe"
        ));
        assert!(!check_masquerading(
            "explorer.exe",
            r"C:\Windows\explorer.exe"
        ));
        assert!(check_masquerading(
            "svchost.exe",
            r"C:\Users\alice\AppData\Roaming\svchost.exe"
        ));
        assert!(check_masquerading(
            "evil.exe",
            r"C:\Temp\lsass.exe"
        ));
        assert!(!check_masquerading(
            "myapp.exe",
            r"C:\Users\alice\AppData\Local\MyApp\myapp.exe"
        ));
    }

    #[test]
    fn computes_offline_risk_ratings_and_lotl_parent_escalation() {
        let trusted_sig = LocalSignatureInfo {
            status: "trusted".to_string(),
            signer: Some("Microsoft Corporation".to_string()),
            detail: None,
        };
        let clean_input = OfflineSecurityInput {
            pid: 4100,
            name: "firefox.exe",
            exe_path: Some(r"C:\Program Files\Mozilla Firefox\firefox.exe"),
            parent_pid: Some(1200),
            parent_name: Some("explorer.exe"),
            has_external_connection: true,
        };
        let clean_res = compute_process_security(&clean_input, &trusted_sig, None, None, None);
        assert_eq!(clean_res.rating, "verified");
        assert!(clean_res.score < 20);

        let unsigned_sig = LocalSignatureInfo {
            status: "unsigned".to_string(),
            signer: None,
            detail: None,
        };
        let staging_input = OfflineSecurityInput {
            pid: 9912,
            name: "helper.exe",
            exe_path: Some(r"C:\Users\alice\Downloads\helper.exe"),
            parent_pid: Some(1200),
            parent_name: Some("explorer.exe"),
            has_external_connection: true,
        };
        let staging_res = compute_process_security(&staging_input, &unsigned_sig, None, None, None);
        assert_eq!(staging_res.rating, "suspicious");
        assert!(staging_res.suspicious_path);
        assert!(staging_res.score >= 55);

        let lotl_input = OfflineSecurityInput {
            pid: 5511,
            name: "powershell.exe",
            exe_path: Some(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"),
            parent_pid: Some(7700),
            parent_name: Some("WINWORD.EXE"),
            has_external_connection: true,
        };
        let lotl_res = compute_process_security(&lotl_input, &trusted_sig, None, None, None);
        assert!(lotl_res.is_lotl_binary);
        assert_eq!(lotl_res.rating, "suspicious");
        assert!(lotl_res.reasons.iter().any(|r| r.code == "SUSPICIOUS_PARENT_LOTL"));
    }

    #[test]
    fn parses_cymru_txt_and_circl_known_malicious_first() {
        assert_eq!(
            parse_cymru_txt_record("\"1797536668 97\""),
            Some((1797536668, 97))
        );
        assert_eq!(parse_cymru_txt_record("1700000000 100"), Some((1700000000, 100)));
        assert_eq!(parse_cymru_txt_record("invalid"), None);

        let eicar_circl = serde_json::json!({
            "FileName": "eicar.com",
            "KnownMalicious": "malshare.com",
            "hashlookup:trust": 100
        });
        let eicar_parsed = parse_circl_response_json(&eicar_circl);
        assert_eq!(eicar_parsed.status, "malicious");

        let clean_circl = serde_json::json!({
            "FileName": "notepad.exe",
            "ProductCode": { "ProductName": "Microsoft Windows" },
            "db": "nsrl_android",
            "hashlookup:trust": 95
        });
        let clean_parsed = parse_circl_response_json(&clean_circl);
        assert_eq!(clean_parsed.status, "known_good");
        assert_eq!(clean_parsed.trust_score, Some(95));
    }

    #[test]
    fn validates_api_keys_strictly() {
        assert!(validate_api_key("vt_valid_abc123", "VT").is_ok());
        assert!(validate_api_key("bad\r\nkey", "VT").is_err());
        assert!(validate_api_key("bad key", "VT").is_err());
        assert!(validate_api_key("", "VT").is_err());
    }

    #[test]
    fn merges_online_malicious_verdict_into_summary() {
        let trusted_sig = LocalSignatureInfo {
            status: "trusted".to_string(),
            signer: Some("Example Corp".to_string()),
            detail: None,
        };
        let input = OfflineSecurityInput {
            pid: 2048,
            name: "app.exe",
            exe_path: Some(r"C:\Program Files\Example\app.exe"),
            parent_pid: None,
            parent_name: None,
            has_external_connection: true,
        };
        let providers = vec![
            HashProviderResult {
                provider: "team_cymru_mhr".to_string(),
                display_name: "Team Cymru MHR".to_string(),
                status: "malicious".to_string(),
                summary: "85% detection".to_string(),
                detail: None,
                detections: None,
                total_engines: None,
                detection_pct: Some(85),
                trust_score: None,
                tags: Vec::new(),
                permalink: None,
            },
        ];
        let summary = compute_process_security(
            &input,
            &trusted_sig,
            Some("abcd"),
            Some(&providers),
            None,
        );
        assert_eq!(summary.rating, "malicious");
        assert!(summary.score >= 95);
        assert_eq!(summary.online_verdict.as_deref(), Some("malicious"));
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn verifies_windows_notepad_offline_without_error() {
        let sys32_notepad = Path::new(r"C:\Windows\System32\notepad.exe");
        if sys32_notepad.exists() {
            let sig = verify_authenticode_offline(sys32_notepad);
            assert!(
                sig.status == "trusted" || sig.status == "catalog_trusted",
                "Expected notepad.exe to verify via embedded or catalog trust, got: {:?}",
                sig
            );
            let sha = compute_file_sha256(sys32_notepad).expect("sha256 should compute");
            assert_eq!(sha.len(), 64);
        }

        let ntoskrnl = Path::new(r"C:\Windows\System32\ntoskrnl.exe");
        if ntoskrnl.exists() {
            let sig = verify_authenticode_offline(ntoskrnl);
            let summary = compute_process_security(
                &OfflineSecurityInput {
                    pid: 4,
                    name: "System",
                    exe_path: Some(r"C:\Windows\System32\ntoskrnl.exe"),
                    parent_pid: None,
                    parent_name: None,
                    has_external_connection: true,
                },
                &sig,
                None,
                None,
                None,
            );
            assert_eq!(summary.rating, "verified");
            assert!(summary.reasons.iter().any(|r| r.code == "KERNEL_SYSTEM_PID"));
        }
    }
}
