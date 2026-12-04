use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

use crate::models::{DeviceMetaUpdate, StoredDeviceRecord};

pub struct InventoryStore {
    path: PathBuf,
    records: HashMap<String, StoredDeviceRecord>,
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

    pub fn get(&self, id: &str) -> Option<&StoredDeviceRecord> {
        self.records.get(id)
    }

    pub fn upsert(&mut self, record: StoredDeviceRecord) {
        self.records.insert(record.id.clone(), record);
    }

    pub fn update_meta(&mut self, update: &DeviceMetaUpdate, now: &str) -> Result<(), String> {
        let entry = self
            .records
            .entry(update.device_id.clone())
            .or_insert_with(|| StoredDeviceRecord {
                id: update.device_id.clone(),
                trust_status: update.trust_status,
                custom_name: None,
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
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        entry.notes = update
            .notes
            .as_ref()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        self.save()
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
}
