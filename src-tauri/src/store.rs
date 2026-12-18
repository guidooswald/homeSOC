use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

use chrono::Utc;
use serde_json::Value;

use crate::models::{
    DeviceMetaUpdate, ImportInventoryResult, ScanResult, StoredDeviceRecord, TrustStatus,
};

pub struct InventoryStore {
    path: PathBuf,
    records: HashMap<String, StoredDeviceRecord>,
}

fn normalize_id(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.contains(':') || trimmed.contains('-') {
        let candidate = trimmed.replace('-', ":");
        if candidate.len() == 17 && candidate.split(':').count() == 6 {
            return candidate.to_ascii_uppercase();
        }
    }
    trimmed.to_string()
}

fn parse_trust_status(val: Option<&Value>) -> Option<TrustStatus> {
    match val.and_then(Value::as_str)?.trim().to_ascii_lowercase().as_str() {
        "safe" => Some(TrustStatus::Safe),
        "unknown" => Some(TrustStatus::Unknown),
        "suspicious" => Some(TrustStatus::Suspicious),
        "untrusted" => Some(TrustStatus::Untrusted),
        _ => None,
    }
}

const MAX_IMPORT_RECORDS: usize = 10_000;
const MAX_CUSTOM_NAME_CHARS: usize = 256;
const MAX_CUSTOM_CATEGORY_CHARS: usize = 128;
const MAX_NOTES_CHARS: usize = 8_192;

fn truncate_chars(s: &str, max_chars: usize) -> String {
    s.chars().take(max_chars).collect()
}

fn opt_non_empty(val: Option<&Value>) -> Option<String> {
    val.and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

fn record_from_object(fallback_id: Option<&str>, obj: &serde_json::Map<String, Value>, now: &str) -> Option<StoredDeviceRecord> {
    let raw_id = opt_non_empty(obj.get("id"))
        .or_else(|| opt_non_empty(obj.get("mac")))
        .or_else(|| opt_non_empty(obj.get("last_mac")))
        .or_else(|| opt_non_empty(obj.get("ip")))
        .or_else(|| opt_non_empty(obj.get("last_ip")))
        .or_else(|| fallback_id.map(str::trim).filter(|s| !s.is_empty()).map(str::to_string))?;

    let id = normalize_id(&raw_id);
    let trust_status = parse_trust_status(obj.get("trust_status")).unwrap_or(TrustStatus::Unknown);
    let custom_name = opt_non_empty(obj.get("custom_name")).map(|s| truncate_chars(&s, MAX_CUSTOM_NAME_CHARS));
    let custom_category = opt_non_empty(obj.get("custom_category")).map(|s| truncate_chars(&s, MAX_CUSTOM_CATEGORY_CHARS));
    let notes = opt_non_empty(obj.get("notes")).map(|s| truncate_chars(&s, MAX_NOTES_CHARS));
    let first_seen = opt_non_empty(obj.get("first_seen")).unwrap_or_else(|| now.to_string());
    let last_seen = opt_non_empty(obj.get("last_seen")).unwrap_or_else(|| now.to_string());
    let last_ip = opt_non_empty(obj.get("last_ip")).or_else(|| opt_non_empty(obj.get("ip")));
    let last_mac = opt_non_empty(obj.get("last_mac"))
        .or_else(|| opt_non_empty(obj.get("mac")))
        .map(|m| normalize_id(&m));
    let last_vendor = opt_non_empty(obj.get("last_vendor")).or_else(|| opt_non_empty(obj.get("vendor")));
    let last_display_name = opt_non_empty(obj.get("last_display_name"))
        .or_else(|| opt_non_empty(obj.get("display_name")))
        .or_else(|| custom_name.clone());

    Some(StoredDeviceRecord {
        id,
        trust_status,
        custom_name,
        custom_category,
        notes,
        first_seen,
        last_seen,
        last_ip,
        last_mac,
        last_vendor,
        last_display_name,
    })
}

fn extract_records_from_array(arr: &[Value], now: &str, out: &mut Vec<StoredDeviceRecord>) {
    for item in arr {
        if let Some(obj) = item.as_object() {
            if let Some(rec) = record_from_object(None, obj, now) {
                out.push(rec);
            }
        }
    }
}

impl InventoryStore {
    pub fn load_from_dir(app_data_dir: &Path) -> Result<Self, String> {
        fs::create_dir_all(app_data_dir)
            .map_err(|e| format!("Failed to create app data directory: {e}"))?;
        let path = app_data_dir.join("inventory.json");
        let records = if path.exists() {
            let content = fs::read_to_string(&path)
                .map_err(|e| format!("Failed to read inventory file: {e}"))?;
            if content.trim().is_empty() {
                HashMap::new()
            } else {
                serde_json::from_str::<HashMap<String, StoredDeviceRecord>>(&content)
                    .map_err(|e| format!("Failed to parse inventory JSON: {e}"))?
            }
        } else {
            HashMap::new()
        };
        Ok(Self { path, records })
    }

    pub fn file_path(&self) -> &Path {
        &self.path
    }

    pub fn len(&self) -> usize {
        self.records.len()
    }

    pub fn get(&self, id: &str) -> Option<&StoredDeviceRecord> {
        self.records.get(id)
    }

    pub fn upsert(&mut self, record: StoredDeviceRecord) {
        self.records.insert(record.id.clone(), record);
    }

    pub fn update_meta(&mut self, update: &DeviceMetaUpdate, now: &str) -> Result<(), String> {
        let key = normalize_id(&update.device_id);
        let entry = self
            .records
            .entry(key.clone())
            .or_insert_with(|| StoredDeviceRecord {
                id: key,
                trust_status: update.trust_status,
                custom_name: None,
                custom_category: None,
                notes: None,
                first_seen: now.to_string(),
                last_seen: now.to_string(),
                last_ip: None,
                last_mac: None,
                last_vendor: None,
                last_display_name: None,
            });
        entry.trust_status = update.trust_status;
        entry.custom_name = update
            .custom_name
            .as_ref()
            .map(|s| truncate_chars(s.trim(), MAX_CUSTOM_NAME_CHARS))
            .filter(|s| !s.is_empty());
        entry.custom_category = update
            .custom_category
            .as_ref()
            .map(|s| truncate_chars(s.trim(), MAX_CUSTOM_CATEGORY_CHARS))
            .filter(|s| !s.is_empty());
        entry.notes = update
            .notes
            .as_ref()
            .map(|s| truncate_chars(s.trim(), MAX_NOTES_CHARS))
            .filter(|s| !s.is_empty());
        if let Some(ref custom) = entry.custom_name {
            entry.last_display_name = Some(custom.clone());
        }
        if entry.last_seen.trim().is_empty() {
            entry.last_seen = now.to_string();
        }
        self.save()
    }

    pub fn import_from_value(&mut self, value: &Value) -> Result<ImportInventoryResult, String> {
        let now = Utc::now().to_rfc3339();
        let mut parsed: Vec<StoredDeviceRecord> = Vec::new();

        if let Some(arr) = value.as_array() {
            extract_records_from_array(arr, &now, &mut parsed);
        } else if let Some(obj) = value.as_object() {
            // Shape 1: HomeSOC Export Bundle v1 ({ inventory: [...], scan_devices: [...] })
            if let Some(inv_arr) = obj.get("inventory").and_then(Value::as_array) {
                extract_records_from_array(inv_arr, &now, &mut parsed);
            }
            if let Some(scan_arr) = obj.get("scan_devices").and_then(Value::as_array) {
                let mut extra = Vec::new();
                extract_records_from_array(scan_arr, &now, &mut extra);
                for rec in extra {
                    if !parsed.iter().any(|existing| existing.id == rec.id) {
                        parsed.push(rec);
                    }
                }
            }
            // Shape 2: Legacy/partial export ({ devices: [...] })
            if parsed.is_empty() {
                if let Some(dev_arr) = obj.get("devices").and_then(Value::as_array) {
                    extract_records_from_array(dev_arr, &now, &mut parsed);
                }
            }
            // Shape 3: Raw inventory.json map ({ "<id>": StoredDeviceRecord, ... })
            if parsed.is_empty() {
                for (key, val) in obj {
                    if let Some(rec_obj) = val.as_object() {
                        if rec_obj.contains_key("trust_status")
                            || rec_obj.contains_key("custom_name")
                            || rec_obj.contains_key("custom_category")
                            || rec_obj.contains_key("notes")
                            || rec_obj.contains_key("last_ip")
                            || rec_obj.contains_key("last_mac")
                        {
                            if let Some(rec) = record_from_object(Some(key), rec_obj, &now) {
                                parsed.push(rec);
                            }
                        }
                    }
                }
            }
        }

        if parsed.is_empty() {
            return Err(
                "No valid HomeSOC device records found in the imported JSON file.".to_string(),
            );
        }
        if parsed.len() > MAX_IMPORT_RECORDS {
            return Err(format!(
                "Import exceeds maximum allowed record count ({MAX_IMPORT_RECORDS})."
            ));
        }

        let mut added_count = 0usize;
        let mut updated_count = 0usize;

        for incoming in parsed {
            if let Some(existing) = self.records.get_mut(&incoming.id) {
                existing.trust_status = incoming.trust_status;
                existing.custom_name = incoming.custom_name.clone();
                existing.custom_category = incoming.custom_category.clone();
                existing.notes = incoming.notes.clone();

                if incoming.first_seen < existing.first_seen || existing.first_seen.is_empty() {
                    existing.first_seen = incoming.first_seen;
                }
                if incoming.last_seen > existing.last_seen {
                    existing.last_seen = incoming.last_seen;
                }
                if existing.last_ip.is_none() {
                    existing.last_ip = incoming.last_ip;
                }
                if existing.last_mac.is_none() {
                    existing.last_mac = incoming.last_mac;
                }
                if existing.last_vendor.is_none() {
                    existing.last_vendor = incoming.last_vendor;
                }
                if let Some(custom) = incoming.custom_name {
                    existing.last_display_name = Some(custom);
                } else if existing.last_display_name.is_none() {
                    existing.last_display_name = incoming.last_display_name;
                }
                updated_count += 1;
            } else {
                self.records.insert(incoming.id.clone(), incoming);
                added_count += 1;
            }
        }

        self.save()?;

        Ok(ImportInventoryResult {
            imported_count: added_count + updated_count,
            added_count,
            updated_count,
            total_records: self.records.len(),
        })
    }

    pub fn all_records(&self) -> Vec<StoredDeviceRecord> {
        let mut items: Vec<StoredDeviceRecord> = self.records.values().cloned().collect();
        items.sort_by(|a, b| b.last_seen.cmp(&a.last_seen));
        items
    }

    pub fn save(&self) -> Result<(), String> {
        let json = serde_json::to_string_pretty(&self.records)
            .map_err(|e| format!("Failed to serialize inventory: {e}"))?;
        let tmp_path = self.path.with_extension("json.tmp");
        fs::write(&tmp_path, json)
            .map_err(|e| format!("Failed to write temporary inventory file: {e}"))?;
        if self.path.exists() {
            let _ = fs::remove_file(&self.path);
        }
        fs::rename(&tmp_path, &self.path)
            .map_err(|e| format!("Failed to commit inventory file: {e}"))?;
        Ok(())
    }

    pub fn save_last_scan(app_data_dir: &Path, result: &ScanResult) -> Result<(), String> {
        fs::create_dir_all(app_data_dir)
            .map_err(|e| format!("Failed to create app data directory: {e}"))?;
        let path = app_data_dir.join("last_scan.json");
        let tmp_path = path.with_extension("json.tmp");
        let json = serde_json::to_string_pretty(result)
            .map_err(|e| format!("Failed to serialize last scan: {e}"))?;
        fs::write(&tmp_path, json)
            .map_err(|e| format!("Failed to write temporary last scan file: {e}"))?;
        if path.exists() {
            let _ = fs::remove_file(&path);
        }
        fs::rename(&tmp_path, &path)
            .map_err(|e| format!("Failed to commit last scan file: {e}"))?;
        Ok(())
    }

    pub fn load_last_scan(
        app_data_dir: &Path,
        store: &InventoryStore,
    ) -> Result<Option<ScanResult>, String> {
        let path = app_data_dir.join("last_scan.json");
        if !path.exists() {
            return Ok(None);
        }
        let content = fs::read_to_string(&path)
            .map_err(|e| format!("Failed to read last scan file: {e}"))?;
        if content.trim().is_empty() {
            return Ok(None);
        }
        let mut result: ScanResult = serde_json::from_str(&content)
            .map_err(|e| format!("Failed to parse last scan JSON: {e}"))?;

        for device in &mut result.devices {
            let norm_id = normalize_id(&device.id);
            if let Some(rec) = store.get(&device.id).or_else(|| store.get(&norm_id)) {
                device.trust_status = rec.trust_status;
                device.custom_name = rec.custom_name.clone();
                device.custom_category = rec.custom_category.clone();
                if let Some(ref custom_cat) = rec.custom_category {
                    device.device_category = custom_cat.clone();
                }
                device.notes = rec.notes.clone();
                if !rec.first_seen.trim().is_empty() {
                    device.first_seen = rec.first_seen.clone();
                }
                if !rec.last_seen.trim().is_empty() {
                    device.last_seen = rec.last_seen.clone();
                }
                device.display_name = crate::scanner::choose_display_name(
                    device.custom_name.as_deref(),
                    device.upnp.as_ref(),
                    device.mdns_hostname.as_deref(),
                    device.netbios.as_ref(),
                    device.hostname.as_deref(),
                    device.vendor.as_deref(),
                    &device.ip,
                );
                device.findings = crate::scanner::build_findings(
                    device.is_gateway,
                    device.is_randomized_mac,
                    device.trust_status,
                    &device.open_ports,
                );
            }
        }

        if let Some(report) = result.drift.clone() {
            crate::baseline::attach_drift_findings_to_devices(&mut result, &report);
        }

        Ok(Some(result))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn persists_meta_and_reloads() {
        let dir = std::env::temp_dir().join("homesoc_store_persist_test");
        let _ = fs::remove_dir_all(&dir);

        {
            let mut store = InventoryStore::load_from_dir(&dir).expect("load");
            store
                .update_meta(
                    &DeviceMetaUpdate {
                        device_id: "00:11:32:a1:60:21".to_string(),
                        trust_status: TrustStatus::Safe,
                        custom_name: Some("Main Synology NAS".to_string()),
                        custom_category: Some("NAS / Storage".to_string()),
                        notes: Some("Rack cabinet".to_string()),
                    },
                    "2026-12-04T10:00:00Z",
                )
                .expect("update_meta");
        }

        let reloaded = InventoryStore::load_from_dir(&dir).expect("reload");
        let rec = reloaded.get("00:11:32:A1:60:21").expect("record persisted");
        assert_eq!(rec.trust_status, TrustStatus::Safe);
        assert_eq!(rec.custom_name.as_deref(), Some("Main Synology NAS"));
        assert_eq!(rec.custom_category.as_deref(), Some("NAS / Storage"));
        assert_eq!(rec.notes.as_deref(), Some("Rack cabinet"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn imports_bundle_legacy_and_raw_map_formats() {
        let dir = std::env::temp_dir().join("homesoc_store_import_test");
        let _ = fs::remove_dir_all(&dir);

        let mut store = InventoryStore::load_from_dir(&dir).expect("load");
        store
            .update_meta(
                &DeviceMetaUpdate {
                    device_id: "AA:BB:CC:DD:EE:01".to_string(),
                    trust_status: TrustStatus::Unknown,
                    custom_name: None,
                    custom_category: None,
                    notes: None,
                },
                "2026-12-01T00:00:00Z",
            )
            .expect("seed");

        // 1. Export bundle v1
        let bundle = json!({
            "app": "HomeSOC",
            "schema_version": 1,
            "inventory": [
                {
                    "id": "aa:bb:cc:dd:ee:01",
                    "trust_status": "safe",
                    "custom_name": "Living Room TV",
                    "notes": "Verified MAC",
                    "first_seen": "2026-12-02T00:00:00Z",
                    "last_seen": "2026-12-04T09:00:00Z"
                }
            ],
            "scan_devices": [
                {
                    "id": "AA:BB:CC:DD:EE:02",
                    "ip": "192.168.1.99",
                    "mac": "AA:BB:CC:DD:EE:02",
                    "vendor": "Test Vendor",
                    "display_name": "Printer",
                    "trust_status": "suspicious",
                    "custom_name": "Hallway Printer",
                    "notes": "Check firmware"
                }
            ]
        });
        let res1 = store.import_from_value(&bundle).expect("bundle import");
        assert_eq!(res1.imported_count, 2);
        assert_eq!(res1.updated_count, 1);
        assert_eq!(res1.added_count, 1);
        let r1 = store.get("AA:BB:CC:DD:EE:01").expect("r1");
        assert_eq!(r1.first_seen, "2026-12-01T00:00:00Z"); // kept earlier first_seen
        assert_eq!(r1.trust_status, TrustStatus::Safe);
        assert_eq!(r1.custom_name.as_deref(), Some("Living Room TV"));

        // 2. Legacy { devices: [...] }
        let legacy = json!({
            "devices": [
                {
                    "id": "AA:BB:CC:DD:EE:03",
                    "ip": "192.168.1.50",
                    "mac": "AA:BB:CC:DD:EE:03",
                    "trust_status": "untrusted",
                    "custom_name": "Rogue IoT",
                    "notes": "Block on router"
                }
            ]
        });
        let res2 = store.import_from_value(&legacy).expect("legacy import");
        assert_eq!(res2.added_count, 1);
        assert_eq!(
            store.get("AA:BB:CC:DD:EE:03").map(|r| r.trust_status),
            Some(TrustStatus::Untrusted)
        );

        // 3. Raw inventory.json map
        let raw_map = json!({
            "AA:BB:CC:DD:EE:04": {
                "id": "AA:BB:CC:DD:EE:04",
                "trust_status": "safe",
                "custom_name": "Bedroom Hue",
                "notes": null,
                "first_seen": "2026-12-04T08:00:00Z",
                "last_seen": "2026-12-04T09:00:00Z"
            }
        });
        let res3 = store.import_from_value(&raw_map).expect("raw map import");
        assert_eq!(res3.added_count, 1);
        assert_eq!(res3.total_records, 4);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rejects_invalid_import_payload() {
        let dir = std::env::temp_dir().join("homesoc_store_invalid_test");
        let _ = fs::remove_dir_all(&dir);
        let mut store = InventoryStore::load_from_dir(&dir).expect("load");
        assert!(store.import_from_value(&json!({"hello": "world"})).is_err());
        assert!(store.import_from_value(&json!([])).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn saves_and_loads_last_scan_with_merged_metadata() {
        use crate::models::DeviceInfo;

        let dir = std::env::temp_dir().join("homesoc_last_scan_merge_test");
        let _ = fs::remove_dir_all(&dir);

        let scan = ScanResult {
            cidr: "192.168.1.0/24".to_string(),
            started_at: "2026-12-04T10:00:00Z".to_string(),
            finished_at: "2026-12-04T10:00:10Z".to_string(),
            duration_ms: 10000,
            devices: vec![DeviceInfo {
                id: "00:11:32:A1:60:21".to_string(),
                ip: "192.168.1.11".to_string(),
                mac: Some("00:11:32:A1:60:21".to_string()),
                vendor: Some("Synology Inc".to_string()),
                is_randomized_mac: false,
                is_gateway: false,
                is_local_host: false,
                hostname: Some("oswnas".to_string()),
                display_name: "oswnas".to_string(),
                device_category: "NAS / Storage".to_string(),
                os_hint: Some("Linux".to_string()),
                latency_ms: Some(1),
                ttl: Some(64),
                open_ports: vec![],
                mdns_hostname: None,
                mdns_services: vec![],
                upnp: None,
                netbios: None,
                dhcp: None,
                unicast_mdns: None,
                findings: vec![],
                trust_status: TrustStatus::Unknown,
                custom_name: None,
                custom_category: None,
                notes: None,
                first_seen: "2026-12-04T10:00:00Z".to_string(),
                last_seen: "2026-12-04T10:00:10Z".to_string(),
                online: true,
            }],
            drift: None,
        };

        InventoryStore::save_last_scan(&dir, &scan).expect("save last scan");

        let mut store = InventoryStore::load_from_dir(&dir).expect("load store");
        store
            .update_meta(
                &DeviceMetaUpdate {
                    device_id: "00:11:32:A1:60:21".to_string(),
                    trust_status: TrustStatus::Safe,
                    custom_name: Some("Home Synology".to_string()),
                    custom_category: Some("Media / TV".to_string()),
                    notes: Some("Primary NAS".to_string()),
                },
                "2026-12-04T10:05:00Z",
            )
            .expect("update meta");

        let loaded = InventoryStore::load_last_scan(&dir, &store)
            .expect("load last scan")
            .expect("some scan");
        assert_eq!(loaded.devices.len(), 1);
        let d = &loaded.devices[0];
        assert_eq!(d.trust_status, TrustStatus::Safe);
        assert_eq!(d.custom_name.as_deref(), Some("Home Synology"));
        assert_eq!(d.custom_category.as_deref(), Some("Media / TV"));
        assert_eq!(d.device_category, "Media / TV");
        assert_eq!(d.notes.as_deref(), Some("Primary NAS"));
        assert_eq!(d.display_name, "Home Synology");

        let _ = fs::remove_dir_all(&dir);
    }
}
