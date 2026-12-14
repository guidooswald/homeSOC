use std::collections::HashSet;
use std::path::Path;
use std::process::Command;

#[cfg(target_os = "windows")]
use std::os::windows::process::CommandExt;

use crate::models::InstalledBrowser;

#[cfg(target_os = "windows")]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

struct BrowserSpec {
    id: &'static str,
    name: &'static str,
    exe_names: &'static [&'static str],
    incognito_flag: &'static str,
    rel_paths: &'static [(&'static str, &'static str)],
}

const KNOWN_BROWSERS: &[BrowserSpec] = &[
    BrowserSpec {
        id: "msedge",
        name: "Microsoft Edge",
        exe_names: &["msedge.exe"],
        incognito_flag: "--inprivate",
        rel_paths: &[
            ("ProgramFiles(x86)", r"Microsoft\Edge\Application\msedge.exe"),
            ("ProgramFiles", r"Microsoft\Edge\Application\msedge.exe"),
            ("LocalAppData", r"Microsoft\Edge\Application\msedge.exe"),
        ],
    },
    BrowserSpec {
        id: "chrome",
        name: "Google Chrome",
        exe_names: &["chrome.exe"],
        incognito_flag: "--incognito",
        rel_paths: &[
            ("ProgramFiles", r"Google\Chrome\Application\chrome.exe"),
            ("ProgramFiles(x86)", r"Google\Chrome\Application\chrome.exe"),
            ("LocalAppData", r"Google\Chrome\Application\chrome.exe"),
        ],
    },
    BrowserSpec {
        id: "firefox",
        name: "Mozilla Firefox",
        exe_names: &["firefox.exe"],
        incognito_flag: "-private-window",
        rel_paths: &[
            ("ProgramFiles", r"Mozilla Firefox\firefox.exe"),
            ("ProgramFiles(x86)", r"Mozilla Firefox\firefox.exe"),
            ("LocalAppData", r"Mozilla Firefox\firefox.exe"),
        ],
    },
    BrowserSpec {
        id: "brave",
        name: "Brave",
        exe_names: &["brave.exe"],
        incognito_flag: "--incognito",
        rel_paths: &[
            ("ProgramFiles", r"BraveSoftware\Brave-Browser\Application\brave.exe"),
            ("ProgramFiles(x86)", r"BraveSoftware\Brave-Browser\Application\brave.exe"),
            ("LocalAppData", r"BraveSoftware\Brave-Browser\Application\brave.exe"),
        ],
    },
    BrowserSpec {
        id: "vivaldi",
        name: "Vivaldi",
        exe_names: &["vivaldi.exe"],
        incognito_flag: "--incognito",
        rel_paths: &[
            ("LocalAppData", r"Vivaldi\Application\vivaldi.exe"),
            ("ProgramFiles", r"Vivaldi\Application\vivaldi.exe"),
            ("ProgramFiles(x86)", r"Vivaldi\Application\vivaldi.exe"),
        ],
    },
    BrowserSpec {
        id: "opera",
        name: "Opera",
        exe_names: &["opera.exe", "launcher.exe"],
        incognito_flag: "--private",
        rel_paths: &[
            ("LocalAppData", r"Programs\Opera\opera.exe"),
            ("LocalAppData", r"Programs\Opera GX\opera.exe"),
            ("ProgramFiles", r"Opera\opera.exe"),
        ],
    },
    BrowserSpec {
        id: "librewolf",
        name: "LibreWolf",
        exe_names: &["librewolf.exe"],
        incognito_flag: "-private-window",
        rel_paths: &[
            ("ProgramFiles", r"LibreWolf\librewolf.exe"),
            ("LocalAppData", r"LibreWolf\librewolf.exe"),
        ],
    },
    BrowserSpec {
        id: "chromium",
        name: "Chromium",
        exe_names: &["chromium.exe"],
        incognito_flag: "--incognito",
        rel_paths: &[
            ("LocalAppData", r"Chromium\Application\chrome.exe"),
            ("ProgramFiles", r"Chromium\Application\chrome.exe"),
        ],
    },
];

pub fn validate_http_url(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("URL cannot be empty".to_string());
    }
    if trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err("URL contains invalid whitespace or control characters".to_string());
    }
    let lower = trimmed.to_ascii_lowercase();
    let rest = if let Some(r) = lower.strip_prefix("https://") {
        r
    } else if let Some(r) = lower.strip_prefix("http://") {
        r
    } else {
        return Err("Only http:// and https:// URLs are allowed".to_string());
    };
    let host = rest.split(['/', '?', '#']).next().unwrap_or("");
    if host.is_empty() {
        return Err("URL is missing a host".to_string());
    }
    Ok(trimmed.to_string())
}

fn push_browser(
    out: &mut Vec<InstalledBrowser>,
    seen_paths: &mut HashSet<String>,
    seen_ids: &mut HashSet<String>,
    id: String,
    name: String,
    exe_path: String,
    incognito_flag: String,
) {
    let norm_path = exe_path.to_ascii_lowercase();
    if !seen_paths.insert(norm_path) {
        return;
    }
    let final_id = if seen_ids.insert(id.clone()) {
        id
    } else {
        format!("{id}-{}", seen_paths.len())
    };
    out.push(InstalledBrowser {
        id: final_id,
        name,
        exe_path,
        supports_incognito: !incognito_flag.is_empty(),
        incognito_flag,
    });
}

#[cfg(target_os = "windows")]
fn windows_system_exe(rel_path: &str, fallback: &str) -> std::path::PathBuf {
    if let Some(root) = std::env::var_os("SystemRoot") {
        let candidate = std::path::PathBuf::from(root).join(rel_path);
        if candidate.is_file() {
            return candidate;
        }
    }
    std::path::PathBuf::from(fallback)
}

#[cfg(target_os = "windows")]
fn extract_exe_from_reg_value(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(after_quote) = trimmed.strip_prefix('"') {
        if let Some(end) = after_quote.find('"') {
            let candidate = after_quote[..end].trim();
            if Path::new(candidate).is_file() {
                return Some(candidate.to_string());
            }
        }
    }
    let lower = trimmed.to_ascii_lowercase();
    if let Some(idx) = lower.rfind(".exe") {
        let candidate = trimmed[..idx + 4].trim().trim_matches('"');
        if Path::new(candidate).is_file() {
            return Some(candidate.to_string());
        }
    }
    None
}

#[cfg(target_os = "windows")]
fn discover_registry_browsers(
    out: &mut Vec<InstalledBrowser>,
    seen_paths: &mut HashSet<String>,
    seen_ids: &mut HashSet<String>,
) {
    const REG_ROOTS: &[&str] = &[
        r"HKCU\SOFTWARE\Clients\StartMenuInternet",
        r"HKLM\SOFTWARE\Clients\StartMenuInternet",
        r"HKLM\SOFTWARE\WOW6432Node\Clients\StartMenuInternet",
    ];
    let reg_exe = windows_system_exe(r"System32\reg.exe", "reg");

    for root in REG_ROOTS {
        let mut cmd = Command::new(&reg_exe);
        cmd.args(["query", root, "/s", "/v", ""]);
        cmd.creation_flags(CREATE_NO_WINDOW);
        let Ok(output) = cmd.output() else {
            continue;
        };
        if !output.status.success() {
            continue;
        }
        let stdout = String::from_utf8_lossy(&output.stdout);
        for line in stdout.lines() {
            let line_trim = line.trim();
            if !line_trim.to_ascii_lowercase().contains(".exe") {
                continue;
            }
            let val = line_trim
                .split("REG_SZ")
                .nth(1)
                .or_else(|| line_trim.split("REG_EXPAND_SZ").nth(1))
                .unwrap_or(line_trim);
            let Some(exe_path) = extract_exe_from_reg_value(val) else {
                continue;
            };
            let exe_name = Path::new(&exe_path)
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();

            // Only accept known browser executables from registry discovery to avoid
            // launching arbitrary executables planted under user-writable HKCU keys.
            if let Some(spec) = KNOWN_BROWSERS
                .iter()
                .find(|s| s.exe_names.iter().any(|n| *n == exe_name))
            {
                let display = if exe_path.to_ascii_lowercase().contains("opera gx") {
                    "Opera GX".to_string()
                } else {
                    spec.name.to_string()
                };
                push_browser(
                    out,
                    seen_paths,
                    seen_ids,
                    spec.id.to_string(),
                    display,
                    exe_path,
                    spec.incognito_flag.to_string(),
                );
            }
        }
    }
}

pub fn detect_installed_browsers() -> Vec<InstalledBrowser> {
    let mut out = Vec::new();
    let mut seen_paths = HashSet::new();
    let mut seen_ids = HashSet::new();

    for spec in KNOWN_BROWSERS {
        for &(env_var, rel_path) in spec.rel_paths {
            let Ok(base) = std::env::var(env_var) else {
                continue;
            };
            let full = Path::new(base.trim()).join(rel_path);
            if full.is_file() {
                let exe_str = full.to_string_lossy().to_string();
                let display = if exe_str.to_ascii_lowercase().contains("opera gx") {
                    "Opera GX".to_string()
                } else {
                    spec.name.to_string()
                };
                push_browser(
                    &mut out,
                    &mut seen_paths,
                    &mut seen_ids,
                    spec.id.to_string(),
                    display,
                    exe_str,
                    spec.incognito_flag.to_string(),
                );
            }
        }
    }

    #[cfg(target_os = "windows")]
    discover_registry_browsers(&mut out, &mut seen_paths, &mut seen_ids);

    out.push(InstalledBrowser {
        id: "default".to_string(),
        name: "System Default Browser".to_string(),
        exe_path: String::new(),
        supports_incognito: false,
        incognito_flag: String::new(),
    });

    out
}

pub fn open_url_in_browser(url: &str, browser_id: &str, incognito: bool) -> Result<(), String> {
    let clean_url = validate_http_url(url)?;
    let requested_id = browser_id.trim();
    let browsers = detect_installed_browsers();
    let selected = browsers
        .into_iter()
        .find(|b| b.id.eq_ignore_ascii_case(requested_id))
        .ok_or_else(|| format!("Selected browser '{requested_id}' is not available"))?;

    if selected.id == "default" || selected.exe_path.is_empty() {
        #[cfg(target_os = "windows")]
        {
            let explorer = windows_system_exe("explorer.exe", "explorer.exe");
            Command::new(explorer)
                .arg(&clean_url)
                .creation_flags(CREATE_NO_WINDOW)
                .spawn()
                .map_err(|e| format!("Failed to open default browser: {e}"))?;
            return Ok(());
        }
        #[cfg(not(target_os = "windows"))]
        {
            Command::new("xdg-open")
                .arg(&clean_url)
                .spawn()
                .map_err(|e| format!("Failed to open default browser: {e}"))?;
            return Ok(());
        }
    }

    let mut cmd = Command::new(&selected.exe_path);
    if incognito && selected.supports_incognito && !selected.incognito_flag.is_empty() {
        cmd.arg(&selected.incognito_flag);
    }
    cmd.arg(&clean_url);
    #[cfg(target_os = "windows")]
    cmd.creation_flags(CREATE_NO_WINDOW);

    cmd.spawn()
        .map_err(|e| format!("Failed to launch {}: {e}", selected.name))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_http_and_https_urls_only() {
        assert_eq!(
            validate_http_url("https://192.168.1.1:8443/login").unwrap(),
            "https://192.168.1.1:8443/login"
        );
        assert_eq!(
            validate_http_url("  http://10.0.0.1/  ").unwrap(),
            "http://10.0.0.1/"
        );
        assert!(validate_http_url("file:///C:/Windows/win.ini").is_err());
        assert!(validate_http_url("javascript:alert(1)").is_err());
        assert!(validate_http_url("https://example.com\ncalc.exe").is_err());
        assert!(validate_http_url("https://").is_err());
    }

    #[test]
    fn detects_browsers_including_default_fallback() {
        let browsers = detect_installed_browsers();
        assert!(browsers.iter().any(|b| b.id == "default"));
        #[cfg(target_os = "windows")]
        assert!(
            browsers.len() >= 2,
            "expected at least one installed Windows browser alongside System Default"
        );
    }
}
