use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use chrono::Utc;

use crate::models::{
    WifiAdapterInfo, WifiBandRecommendation, WifiChannelScore, WifiNetworkEntry, WifiOverlapPair,
    WifiScanSnapshot,
};
use crate::scanner::oui::lookup_mac;

pub const STATION_RETENTION_SECS: u64 = 60;

static LAST_ACTIVE_SCAN: OnceLock<Mutex<Option<Instant>>> = OnceLock::new();
static SEEN_BSS_CACHE: OnceLock<Mutex<HashMap<String, (WifiNetworkEntry, Instant)>>> =
    OnceLock::new();

fn last_active_scan_lock() -> &'static Mutex<Option<Instant>> {
    LAST_ACTIVE_SCAN.get_or_init(|| Mutex::new(None))
}

fn seen_bss_cache_lock() -> &'static Mutex<HashMap<String, (WifiNetworkEntry, Instant)>> {
    SEEN_BSS_CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

pub fn merge_retained_bss_entries(
    cache: &mut HashMap<String, (WifiNetworkEntry, Instant)>,
    fresh: HashMap<String, WifiNetworkEntry>,
    connected_bssid: Option<&str>,
    now: Instant,
    retention: Duration,
) -> Vec<WifiNetworkEntry> {
    for (bssid, mut entry) in fresh {
        entry.last_seen_secs_ago = 0;
        cache.insert(bssid, (entry, now));
    }

    cache.retain(|_, (_, last_seen)| now.saturating_duration_since(*last_seen) <= retention);

    let mut networks: Vec<WifiNetworkEntry> = cache
        .values()
        .map(|(entry, last_seen)| {
            let mut item = entry.clone();
            item.last_seen_secs_ago = now.saturating_duration_since(*last_seen).as_secs();
            item.connected = connected_bssid.is_some_and(|cb| cb == item.bssid);
            item
        })
        .collect();

    networks.sort_by(|a, b| {
        b.connected
            .cmp(&a.connected)
            .then_with(|| b.rssi_dbm.cmp(&a.rssi_dbm))
            .then_with(|| a.ssid.to_lowercase().cmp(&b.ssid.to_lowercase()))
    });

    networks
}

pub fn scan_wifi(active_scan: bool, wait_ms: u64) -> Result<WifiScanSnapshot, String> {
    #[cfg(windows)]
    {
        scan_wifi_windows(active_scan, wait_ms)
    }

    #[cfg(not(windows))]
    {
        let _ = (active_scan, wait_ms);
        Err("Wi-Fi scanning is only supported on Windows.".to_string())
    }
}

pub fn freq_to_band_and_channel(freq_mhz: u32) -> (String, u16) {
    if (2412..=2472).contains(&freq_mhz) {
        let ch = ((freq_mhz - 2407) / 5) as u16;
        return ("2.4ghz".to_string(), ch);
    }
    if freq_mhz == 2484 {
        return ("2.4ghz".to_string(), 14);
    }
    if (5160..=5885).contains(&freq_mhz) {
        let ch = ((freq_mhz - 5000) / 5) as u16;
        return ("5ghz".to_string(), ch);
    }
    if freq_mhz == 5935 {
        return ("6ghz".to_string(), 2);
    }
    if (5955..=7115).contains(&freq_mhz) {
        let ch = ((freq_mhz - 5950) / 5) as u16;
        return ("6ghz".to_string(), ch);
    }
    if freq_mhz >= 5900 {
        ("6ghz".to_string(), 1)
    } else if freq_mhz >= 4900 {
        ("5ghz".to_string(), 36)
    } else {
        ("2.4ghz".to_string(), 1)
    }
}

pub fn channel_to_freq_mhz(band: &str, channel: u16) -> u32 {
    match band {
        "2.4ghz" => {
            if channel == 14 {
                2484
            } else {
                2407 + (channel as u32) * 5
            }
        }
        "5ghz" => 5000 + (channel as u32) * 5,
        "6ghz" => {
            if channel == 2 {
                5935
            } else {
                5950 + (channel as u32) * 5
            }
        }
        _ => 2412,
    }
}

#[derive(Debug, Default)]
pub struct ParsedBeaconIes {
    pub channel_width_mhz: u16,
    pub center_channel: u16,
    pub center_freq_mhz: u32,
    pub country_code: Option<String>,
    pub bss_load_stations: Option<u16>,
    pub channel_utilization_pct: Option<u8>,
    pub wps_enabled: bool,
    pub security_from_ies: Option<String>,
    pub auth_from_ies: Option<String>,
    pub cipher_from_ies: Option<String>,
    pub pmf_status: Option<String>,
    pub roaming_standards: Vec<String>,
    pub ht_present: bool,
    pub vht_present: bool,
    pub he_present: bool,
    pub eht_present: bool,
}

fn decode_rsn_cipher_suite(oui: &[u8]) -> Option<&'static str> {
    if oui.len() < 4 {
        return None;
    }
    if oui[0..3] == [0x00, 0x0F, 0xAC] {
        match oui[3] {
            1 => Some("WEP-40"),
            2 => Some("TKIP"),
            4 => Some("CCMP-128"),
            5 => Some("WEP-104"),
            6 => Some("BIP-CMAC-128"),
            8 => Some("GCMP-128"),
            9 => Some("GCMP-256"),
            10 => Some("CCMP-256"),
            _ => None,
        }
    } else if oui[0..3] == [0x00, 0x50, 0xF2] {
        match oui[3] {
            1 => Some("WEP-40"),
            2 => Some("TKIP"),
            4 => Some("CCMP"),
            _ => None,
        }
    } else {
        None
    }
}

fn decode_rsn_akm_suite(oui: &[u8]) -> Option<(&'static str, &'static str)> {
    if oui.len() < 4 {
        return None;
    }
    if oui[0..3] == [0x00, 0x0F, 0xAC] {
        match oui[3] {
            1 => Some(("WPA2-Enterprise", "802.1X")),
            2 => Some(("WPA2-Personal", "PSK")),
            3 => Some(("WPA2-Enterprise", "FT-802.1X")),
            4 => Some(("WPA2-Personal", "FT-PSK")),
            5 => Some(("WPA2-Enterprise", "802.1X-SHA256")),
            6 => Some(("WPA2-Personal", "PSK-SHA256")),
            8 => Some(("WPA3-Personal", "SAE")),
            9 => Some(("WPA3-Personal", "FT-SAE")),
            12 => Some(("WPA3-Enterprise", "Suite-B-192")),
            18 => Some(("OWE", "OWE")),
            24 => Some(("WPA3-Personal", "SAE-EXT")),
            _ => None,
        }
    } else if oui[0..3] == [0x00, 0x50, 0xF2] {
        match oui[3] {
            1 => Some(("WPA-Enterprise", "802.1X")),
            2 => Some(("WPA-Personal", "PSK")),
            _ => None,
        }
    } else {
        None
    }
}

fn parse_rsn_ie(data: &[u8], out: &mut ParsedBeaconIes) {
    if data.len() < 8 {
        return;
    }
    let mut offset = 2usize; // version (2 bytes)
    let group_cipher = decode_rsn_cipher_suite(&data[offset..offset + 4]);
    offset += 4;

    if offset + 2 > data.len() {
        return;
    }
    let pairwise_count = u16::from_le_bytes([data[offset], data[offset + 1]]) as usize;
    offset += 2;

    let mut pairwise_ciphers: Vec<&'static str> = Vec::new();
    for _ in 0..pairwise_count {
        if offset + 4 > data.len() {
            return;
        }
        if let Some(c) = decode_rsn_cipher_suite(&data[offset..offset + 4]) {
            if !pairwise_ciphers.contains(&c) {
                pairwise_ciphers.push(c);
            }
        }
        offset += 4;
    }

    if offset + 2 > data.len() {
        return;
    }
    let akm_count = u16::from_le_bytes([data[offset], data[offset + 1]]) as usize;
    offset += 2;

    let mut sec_labels: Vec<&'static str> = Vec::new();
    let mut akm_labels: Vec<&'static str> = Vec::new();
    for _ in 0..akm_count {
        if offset + 4 > data.len() {
            return;
        }
        if let Some((sec, akm)) = decode_rsn_akm_suite(&data[offset..offset + 4]) {
            if !sec_labels.contains(&sec) {
                sec_labels.push(sec);
            }
            if !akm_labels.contains(&akm) {
                akm_labels.push(akm);
            }
        }
        offset += 4;
    }

    if !sec_labels.is_empty() {
        if sec_labels.contains(&"WPA3-Personal") && sec_labels.contains(&"WPA2-Personal") {
            out.security_from_ies = Some("WPA2/WPA3-Personal".to_string());
        } else if sec_labels.contains(&"WPA3-Personal") {
            out.security_from_ies = Some("WPA3-Personal".to_string());
        } else if sec_labels.contains(&"WPA3-Enterprise") {
            out.security_from_ies = Some("WPA3-Enterprise".to_string());
        } else if sec_labels.contains(&"WPA2-Personal") {
            out.security_from_ies = Some("WPA2-Personal".to_string());
        } else if sec_labels.contains(&"WPA2-Enterprise") {
            out.security_from_ies = Some("WPA2-Enterprise".to_string());
        } else {
            out.security_from_ies = Some(sec_labels.join("/"));
        }
    } else {
        out.security_from_ies = Some("WPA2".to_string());
    }

    if !akm_labels.is_empty() {
        out.auth_from_ies = Some(akm_labels.join("+"));
    }

    if !pairwise_ciphers.is_empty() {
        out.cipher_from_ies = Some(pairwise_ciphers.join("/"));
    } else if let Some(gc) = group_cipher {
        out.cipher_from_ies = Some(gc.to_string());
    }

    // RSN Capabilities (2 bytes): bit 6 (0x0040) = MFPR, bit 7 (0x0080) = MFPC
    if offset + 2 <= data.len() {
        let caps = u16::from_le_bytes([data[offset], data[offset + 1]]);
        let mfpr = (caps & 0x0040) != 0;
        let mfpc = (caps & 0x0080) != 0;
        out.pmf_status = Some(if mfpr {
            "Required".to_string()
        } else if mfpc {
            "Capable".to_string()
        } else {
            "Disabled".to_string()
        });
    }
}

pub fn parse_beacon_ies(
    ie_bytes: &[u8],
    band: &str,
    primary_channel: u16,
    primary_freq_mhz: u32,
) -> ParsedBeaconIes {
    let mut out = ParsedBeaconIes {
        channel_width_mhz: 20,
        center_channel: primary_channel,
        center_freq_mhz: primary_freq_mhz,
        ..Default::default()
    };

    let mut ht_sec_offset: Option<u8> = None;
    let mut vht_width_code: Option<u8> = None;
    let mut vht_seg0: Option<u8> = None;
    let mut vht_seg1: Option<u8> = None;
    let mut has_wpa1 = false;
    let mut eht_width_mhz: Option<u16> = None;
    let mut eht_center_ch: Option<u8> = None;
    let mut he6_width_mhz: Option<u16> = None;
    let mut he6_center_ch: Option<u8> = None;

    let mut idx = 0usize;
    while idx + 2 <= ie_bytes.len() {
        let eid = ie_bytes[idx];
        let elen = ie_bytes[idx + 1] as usize;
        let body_start = idx + 2;
        if body_start + elen > ie_bytes.len() {
            break;
        }
        let body = &ie_bytes[body_start..body_start + elen];
        idx = body_start + elen;

        match eid {
            // Country Information (IE 7)
            7 if body.len() >= 3 => {
                let cc = &body[0..2];
                if cc.iter().all(|b| b.is_ascii_alphabetic()) {
                    out.country_code = Some(String::from_utf8_lossy(cc).to_ascii_uppercase());
                }
            }
            // QBSS Load (IE 11)
            11 if body.len() >= 5 => {
                let stations = u16::from_le_bytes([body[0], body[1]]);
                let raw_util = body[2] as u32;
                let util_pct = ((raw_util * 100 + 127) / 255).min(100) as u8;
                out.bss_load_stations = Some(stations);
                out.channel_utilization_pct = Some(util_pct);
            }
            // HT Capabilities (IE 45)
            45 if body.len() >= 2 => {
                out.ht_present = true;
                let cap = u16::from_le_bytes([body[0], body[1]]);
                if (cap & 0x0002) != 0 && out.channel_width_mhz < 40 {
                    // Supported Channel Width bit 1: 40 MHz capable; wait for HT Operation for actual width
                }
            }
            // RSN (IE 48)
            48 => {
                parse_rsn_ie(body, &mut out);
            }
            // Mobility Domain (IE 54 -> 802.11r Fast BSS Transition)
            54 if !body.is_empty() => {
                if !out.roaming_standards.iter().any(|s| s == "802.11r") {
                    out.roaming_standards.push("802.11r".to_string());
                }
            }
            // HT Operation (IE 61)
            61 if body.len() >= 2 => {
                out.ht_present = true;
                let info1 = body[1];
                let sec_offset = info1 & 0x03;
                let sta_width = (info1 & 0x04) != 0;
                if sta_width && (sec_offset == 1 || sec_offset == 3) {
                    ht_sec_offset = Some(sec_offset);
                }
            }
            // RM Enabled Capabilities (IE 70 -> 802.11k)
            70 if !body.is_empty() => {
                if !out.roaming_standards.iter().any(|s| s == "802.11k") {
                    out.roaming_standards.push("802.11k".to_string());
                }
            }
            // Extended Capabilities (IE 127 -> byte 2 bit 3 = BSS Transition / 802.11v)
            127 if body.len() >= 3 => {
                if (body[2] & 0x08) != 0 && !out.roaming_standards.iter().any(|s| s == "802.11v") {
                    out.roaming_standards.push("802.11v".to_string());
                }
            }
            // VHT Capabilities (IE 191)
            191 if !body.is_empty() => {
                out.vht_present = true;
            }
            // VHT Operation (IE 192)
            192 if body.len() >= 3 => {
                out.vht_present = true;
                vht_width_code = Some(body[0]);
                vht_seg0 = Some(body[1]);
                vht_seg1 = Some(body[2]);
            }
            // Vendor Specific (IE 221)
            221 if body.len() >= 4 => {
                if body[0..4] == [0x00, 0x50, 0xF2, 0x01] {
                    has_wpa1 = true;
                } else if body[0..4] == [0x00, 0x50, 0xF2, 0x04] {
                    out.wps_enabled = true;
                }
            }
            // Extension Elements (IE 255)
            255 if !body.is_empty() => {
                let ext_id = body[0];
                let ext = &body[1..];
                match ext_id {
                    // HE Capabilities (35)
                    35 => {
                        out.he_present = true;
                    }
                    // HE Operation (36)
                    36 => {
                        out.he_present = true;
                        // HE Operation Parameters (3 bytes) + BSS Color (1) + Basic MCS (2) = 6 bytes
                        if ext.len() >= 6 {
                            let op_params =
                                u32::from_le_bytes([ext[0], ext[1], ext[2], 0]);
                            let vht_op_info_present = (op_params & (1 << 14)) != 0;
                            let co_hosted_bssid_present = (op_params & (1 << 15)) != 0;
                            let six_ghz_op_info_present = (op_params & (1 << 17)) != 0;

                            let mut off = 6usize;
                            if vht_op_info_present {
                                off += 3;
                            }
                            if co_hosted_bssid_present {
                                off += 1;
                            }
                            // 6 GHz Operation Information (5 bytes):
                            // Primary Ch (1), Control (1: bits 0-1 width), Center Seg 0 (1), Center Seg 1 (1), Min Rate (1)
                            if six_ghz_op_info_present && off + 5 <= ext.len() {
                                let ctrl = ext[off + 1];
                                let seg0 = ext[off + 2];
                                let seg1 = ext[off + 3];
                                let w = match ctrl & 0x03 {
                                    0 => 20,
                                    1 => 40,
                                    2 => 80,
                                    3 => {
                                        if seg1 > 0 && seg1.abs_diff(seg0) == 8 {
                                            160
                                        } else if seg1 > 0 {
                                            160
                                        } else {
                                            80
                                        }
                                    }
                                    _ => 20,
                                };
                                he6_width_mhz = Some(w);
                                if w == 160 && seg1 > 0 {
                                    he6_center_ch = Some(seg1);
                                } else if seg0 > 0 {
                                    he6_center_ch = Some(seg0);
                                }
                            }
                        }
                    }
                    // EHT Operation (106)
                    106 => {
                        out.eht_present = true;
                        // EHT Op Params (1) + Basic EHT MCS (4); if bit 0 of params set -> EHT Op Info (3 or 5 bytes)
                        if ext.len() >= 8 && (ext[0] & 0x01) != 0 {
                            let ctrl = ext[5];
                            let seg0 = ext[6];
                            let seg1 = ext[7];
                            let w = match ctrl & 0x07 {
                                0 => 20,
                                1 => 40,
                                2 => 80,
                                3 => 160,
                                4 => 320,
                                _ => 20,
                            };
                            eht_width_mhz = Some(w);
                            if (w == 320 || w == 160) && seg1 > 0 {
                                eht_center_ch = Some(seg1);
                            } else if seg0 > 0 {
                                eht_center_ch = Some(seg0);
                            }
                        }
                    }
                    // EHT Capabilities (108)
                    108 => {
                        out.eht_present = true;
                    }
                    _ => {}
                }
            }
            _ => {}
        }
    }

    if has_wpa1 {
        if let Some(sec) = &out.security_from_ies {
            if !sec.contains("WPA/") && !sec.starts_with("WPA-") {
                out.security_from_ies = Some(format!("WPA/{sec}"));
            }
        } else {
            out.security_from_ies = Some("WPA-Personal".to_string());
        }
    }

    // Resolve final center frequency and channel width in precedence: EHT -> HE 6 GHz -> VHT -> HT
    if let (Some(w), Some(ch)) = (eht_width_mhz, eht_center_ch) {
        out.channel_width_mhz = w;
        out.center_channel = ch as u16;
        out.center_freq_mhz = channel_to_freq_mhz(band, ch as u16);
    } else if band == "6ghz" {
        if let (Some(w), Some(ch)) = (he6_width_mhz, he6_center_ch) {
            out.channel_width_mhz = w;
            out.center_channel = ch as u16;
            out.center_freq_mhz = channel_to_freq_mhz("6ghz", ch as u16);
        }
    } else if let Some(w_code) = vht_width_code {
        match w_code {
            1 => {
                // 80 MHz (or 160/80+80 if seg1 indicates)
                let s0 = vht_seg0.unwrap_or(0);
                let s1 = vht_seg1.unwrap_or(0);
                if s1 > 0 && s0 > 0 && s1.abs_diff(s0) == 8 {
                    out.channel_width_mhz = 160;
                    out.center_channel = s1 as u16;
                    out.center_freq_mhz = channel_to_freq_mhz(band, s1 as u16);
                } else if s0 > 0 {
                    out.channel_width_mhz = 80;
                    out.center_channel = s0 as u16;
                    out.center_freq_mhz = channel_to_freq_mhz(band, s0 as u16);
                }
            }
            2 | 3 => {
                out.channel_width_mhz = 160;
                if let Some(s1) = vht_seg1.filter(|&c| c > 0) {
                    out.center_channel = s1 as u16;
                    out.center_freq_mhz = channel_to_freq_mhz(band, s1 as u16);
                } else if let Some(s0) = vht_seg0.filter(|&c| c > 0) {
                    out.center_channel = s0 as u16;
                    out.center_freq_mhz = channel_to_freq_mhz(band, s0 as u16);
                }
            }
            _ => {
                // VHT Op width == 0 means 20/40 MHz controlled by HT Op
                if let Some(sec_off) = ht_sec_offset {
                    out.channel_width_mhz = 40;
                    if sec_off == 1 {
                        out.center_freq_mhz = primary_freq_mhz + 10;
                        out.center_channel = primary_channel.saturating_add(2);
                    } else if sec_off == 3 {
                        out.center_freq_mhz = primary_freq_mhz.saturating_sub(10);
                        out.center_channel = primary_channel.saturating_sub(2);
                    }
                }
            }
        }
    } else if let Some(sec_off) = ht_sec_offset {
        out.channel_width_mhz = 40;
        if sec_off == 1 {
            out.center_freq_mhz = primary_freq_mhz + 10;
            out.center_channel = primary_channel.saturating_add(2);
        } else if sec_off == 3 {
            out.center_freq_mhz = primary_freq_mhz.saturating_sub(10);
            out.center_channel = primary_channel.saturating_sub(2);
        }
    }

    out
}

fn wifi_generation_from_phy_and_ies(
    phy_name: &str,
    band: &str,
    ies: &ParsedBeaconIes,
) -> (String, String) {
    if ies.eht_present || phy_name == "802.11be" {
        return ("802.11be".to_string(), "Wi-Fi 7".to_string());
    }
    if ies.he_present || phy_name == "802.11ax" {
        let gen = if band == "6ghz" {
            "Wi-Fi 6E"
        } else {
            "Wi-Fi 6"
        };
        return ("802.11ax".to_string(), gen.to_string());
    }
    if ies.vht_present || phy_name == "802.11ac" {
        return ("802.11ac".to_string(), "Wi-Fi 5".to_string());
    }
    if ies.ht_present || phy_name == "802.11n" {
        return ("802.11n".to_string(), "Wi-Fi 4".to_string());
    }
    let gen = match phy_name {
        "802.11g" => "Wi-Fi 3 (g)",
        "802.11a" => "Wi-Fi 2 (a)",
        "802.11b" => "Wi-Fi 1 (b)",
        _ => "Legacy",
    };
    (phy_name.to_string(), gen.to_string())
}

fn rssi_to_signal_pct(rssi_dbm: i32) -> u8 {
    if rssi_dbm >= -50 {
        100
    } else if rssi_dbm <= -100 {
        0
    } else {
        (2 * (rssi_dbm + 100)).clamp(0, 100) as u8
    }
}

fn candidate_span_5ghz(ch: u16, width_mhz: u16) -> (f64, f64) {
    let center_mhz: f64 = match width_mhz {
        40 => match ch {
            36 | 40 => 5190.0,
            44 | 48 => 5230.0,
            52 | 56 => 5270.0,
            60 | 64 => 5310.0,
            100 | 104 => 5510.0,
            108 | 112 => 5550.0,
            116 | 120 => 5590.0,
            124 | 128 => 5630.0,
            132 | 136 => 5670.0,
            149 | 153 => 5755.0,
            157 | 161 => 5795.0,
            _ => channel_to_freq_mhz("5ghz", ch) as f64,
        },
        80 => match ch {
            36 | 40 | 44 | 48 => 5210.0,
            52 | 56 | 60 | 64 => 5290.0,
            100 | 104 | 108 | 112 => 5530.0,
            116 | 120 | 124 | 128 => 5610.0,
            132 | 136 | 140 => 5690.0,
            149 | 153 | 157 | 161 => 5775.0,
            _ => channel_to_freq_mhz("5ghz", ch) as f64,
        },
        160 => match ch {
            36..=64 => 5250.0,
            100..=128 => 5570.0,
            _ => channel_to_freq_mhz("5ghz", ch) as f64,
        },
        _ => channel_to_freq_mhz("5ghz", ch) as f64,
    };

    let eff_width = if width_mhz == 80 && ch == 165 {
        20.0
    } else if width_mhz == 40 && (ch == 140 || ch == 165) {
        20.0
    } else {
        width_mhz as f64
    };
    (center_mhz - eff_width / 2.0, center_mhz + eff_width / 2.0)
}

fn candidate_span_6ghz(ch: u16, width_mhz: u16) -> (f64, f64) {
    let center_mhz = if width_mhz == 80 {
        let block = ((ch.saturating_sub(1)) / 16) * 16 + 7;
        channel_to_freq_mhz("6ghz", block) as f64
    } else if width_mhz == 160 {
        let block = ((ch.saturating_sub(1)) / 32) * 32 + 15;
        channel_to_freq_mhz("6ghz", block) as f64
    } else if width_mhz == 40 {
        let block = ((ch.saturating_sub(1)) / 8) * 8 + 3;
        channel_to_freq_mhz("6ghz", block) as f64
    } else {
        channel_to_freq_mhz("6ghz", ch) as f64
    };
    (
        center_mhz - width_mhz as f64 / 2.0,
        center_mhz + width_mhz as f64 / 2.0,
    )
}

fn rssi_interference_weight(rssi_dbm: i32) -> f64 {
    let norm = ((rssi_dbm + 95) as f64 / 55.0).clamp(0.12, 1.0);
    0.35 + norm * 0.85
}

pub fn analyze_wifi_spectrum(
    networks: &mut [WifiNetworkEntry],
    supported_bands: &[String],
) -> (Vec<WifiOverlapPair>, Vec<WifiBandRecommendation>) {
    for net in networks.iter_mut() {
        net.overlapping_bssids.clear();
        net.overlap_severity = "none".to_string();
    }

    let mut overlaps: Vec<WifiOverlapPair> = Vec::new();
    let len = networks.len();
    for i in 0..len {
        for j in (i + 1)..len {
            if networks[i].band != networks[j].band {
                continue;
            }
            let a_start = networks[i].freq_start_mhz;
            let a_end = networks[i].freq_end_mhz;
            let b_start = networks[j].freq_start_mhz;
            let b_end = networks[j].freq_end_mhz;

            if a_start < b_end && b_start < a_end {
                let overlap_mhz = (a_end.min(b_end) - a_start.max(b_start)).max(0.0);
                if overlap_mhz < 0.5 {
                    continue;
                }
                let co_channel = networks[i].channel == networks[j].channel;
                let overlap_type = if co_channel {
                    "co-channel".to_string()
                } else {
                    "adjacent".to_string()
                };
                let max_rssi = networks[i].rssi_dbm.max(networks[j].rssi_dbm);
                let min_width = networks[i]
                    .channel_width_mhz
                    .min(networks[j].channel_width_mhz) as f64;
                let ratio = (overlap_mhz / min_width.max(20.0)).clamp(0.0, 1.0);
                let severity = if (!co_channel && ratio >= 0.4 && max_rssi >= -76)
                    || max_rssi >= -67
                {
                    "high"
                } else if max_rssi >= -80 || ratio >= 0.35 {
                    "medium"
                } else {
                    "low"
                }
                .to_string();

                let bssid_a = networks[i].bssid.clone();
                let bssid_b = networks[j].bssid.clone();
                networks[i].overlapping_bssids.push(bssid_b);
                networks[j].overlapping_bssids.push(bssid_a);

                let set_sev = |cur: &mut String, co: bool| {
                    if *cur == "none" || (!co && *cur == "co-channel") {
                        // Prefer surfacing adjacent-channel overlap loudly when co+adj both happen, or co-channel when only co-channel.
                        *cur = if co {
                            "co-channel".to_string()
                        } else {
                            "adjacent".to_string()
                        };
                    }
                };
                set_sev(&mut networks[i].overlap_severity, co_channel);
                set_sev(&mut networks[j].overlap_severity, co_channel);

                overlaps.push(WifiOverlapPair {
                    band: networks[i].band.clone(),
                    bssid_a: networks[i].bssid.clone(),
                    ssid_a: networks[i].ssid.clone(),
                    channel_a: networks[i].channel,
                    width_a: networks[i].channel_width_mhz,
                    rssi_a: networks[i].rssi_dbm,
                    bssid_b: networks[j].bssid.clone(),
                    ssid_b: networks[j].ssid.clone(),
                    channel_b: networks[j].channel,
                    width_b: networks[j].channel_width_mhz,
                    rssi_b: networks[j].rssi_dbm,
                    overlap_type,
                    overlap_mhz: (overlap_mhz * 10.0).round() / 10.0,
                    severity,
                });
            }
        }
    }

    overlaps.sort_by(|a, b| {
        let rank = |s: &str| match s {
            "high" => 0,
            "medium" => 1,
            _ => 2,
        };
        rank(&a.severity)
            .cmp(&rank(&b.severity))
            .then_with(|| b.overlap_mhz.total_cmp(&a.overlap_mhz))
    });

    let mut recommendations = Vec::new();
    let bands = ["2.4ghz", "5ghz", "6ghz"];
    for band in bands {
        let band_nets: Vec<&WifiNetworkEntry> =
            networks.iter().filter(|n| n.band == band).collect();
        let supported = supported_bands.iter().any(|b| b == band) || !band_nets.is_empty();
        let connected_net = band_nets.iter().copied().find(|n| n.connected);
        let overlap_count = overlaps.iter().filter(|o| o.band == band).count();

        let eval_width: u16 = match band {
            "2.4ghz" => 20,
            "5ghz" => connected_net.map(|n| n.channel_width_mhz).unwrap_or(80),
            "6ghz" => connected_net.map(|n| n.channel_width_mhz).unwrap_or(80),
            _ => 20,
        };

        let candidates: Vec<(u16, bool, bool)> = match band {
            "2.4ghz" => (1u16..=13u16)
                .map(|ch| (ch, false, matches!(ch, 1 | 6 | 11)))
                .collect(),
            "5ghz" => [
                36, 40, 44, 48, 52, 56, 60, 64, 100, 104, 108, 112, 116, 120, 124, 128, 132, 136,
                140, 149, 153, 157, 161, 165,
            ]
            .into_iter()
            .map(|ch| {
                let is_dfs = (52..=144).contains(&ch);
                (ch, is_dfs, !is_dfs)
            })
            .collect(),
            "6ghz" => [5, 21, 37, 53, 69, 85, 101, 117, 133, 149, 165, 181, 197, 213]
                .into_iter()
                .map(|ch| (ch, false, true))
                .collect(),
            _ => Vec::new(),
        };

        let mut channel_scores: Vec<WifiChannelScore> = Vec::with_capacity(candidates.len());
        for (ch, is_dfs, is_preferred) in &candidates {
            let (cand_start, cand_end) = match band {
                "2.4ghz" => {
                    let f = channel_to_freq_mhz("2.4ghz", *ch) as f64;
                    (f - 11.0, f + 11.0)
                }
                "5ghz" => candidate_span_5ghz(*ch, eval_width),
                "6ghz" => candidate_span_6ghz(*ch, eval_width),
                _ => (0.0, 0.0),
            };

            let mut penalty = 0.0f64;
            let mut co_count = 0usize;
            let mut adj_count = 0usize;
            let mut strongest: Option<i32> = None;

            for net in &band_nets {
                // Exclude the connected BSSID so the user's own AP doesn't count as interference against itself.
                if let Some(conn) = connected_net {
                    if net.bssid == conn.bssid {
                        continue;
                    }
                }
                if net.freq_start_mhz < cand_end && cand_start < net.freq_end_mhz {
                    let ov = (cand_end.min(net.freq_end_mhz) - cand_start.max(net.freq_start_mhz))
                        .max(0.0);
                    if ov < 0.5 {
                        continue;
                    }
                    let w = rssi_interference_weight(net.rssi_dbm);
                    strongest = Some(match strongest {
                        Some(prev) => prev.max(net.rssi_dbm),
                        None => net.rssi_dbm,
                    });
                    if net.channel == *ch {
                        co_count += 1;
                        let util_factor = net
                            .channel_utilization_pct
                            .map(|u| 1.0 + (u as f64 / 100.0) * 0.4)
                            .unwrap_or(1.0);
                        penalty += 26.0 * w * util_factor;
                    } else {
                        adj_count += 1;
                        let ratio = (ov / (cand_end - cand_start).max(20.0)).clamp(0.15, 1.0);
                        let adj_mult = if band == "2.4ghz" { 38.0 } else { 24.0 };
                        penalty += adj_mult * w * ratio;
                    }
                }
            }

            if band == "2.4ghz" && !*is_preferred {
                penalty += 6.0;
            }
            if *is_dfs {
                penalty += 3.0;
            }

            let score = (100.0 - penalty).round().clamp(0.0, 100.0) as u8;
            channel_scores.push(WifiChannelScore {
                channel: *ch,
                freq_mhz: channel_to_freq_mhz(band, *ch),
                score,
                co_channel_count: co_count,
                adjacent_count: adj_count,
                strongest_interference_dbm: strongest,
                is_dfs: *is_dfs,
                is_preferred: *is_preferred,
            });
        }

        // Restrict 2.4 GHz recommendations to Ch 1..=11 by default (universal regulatory domain)
        let best = channel_scores
            .iter()
            .filter(|c| band != "2.4ghz" || c.channel <= 11)
            .max_by(|a, b| {
                a.score
                    .cmp(&b.score)
                    .then_with(|| a.is_preferred.cmp(&b.is_preferred))
                    .then_with(|| b.is_dfs.cmp(&a.is_dfs))
                    .then_with(|| b.channel.cmp(&a.channel))
            })
            .cloned()
            .unwrap_or(WifiChannelScore {
                channel: match band {
                    "2.4ghz" => 1,
                    "5ghz" => 36,
                    _ => 37,
                },
                freq_mhz: channel_to_freq_mhz(
                    band,
                    match band {
                        "2.4ghz" => 1,
                        "5ghz" => 36,
                        _ => 37,
                    },
                ),
                score: 100,
                co_channel_count: 0,
                adjacent_count: 0,
                strongest_interference_dbm: None,
                is_dfs: false,
                is_preferred: true,
            });

        let current_channel = connected_net.map(|n| n.channel);
        let current_width_mhz = connected_net.map(|n| n.channel_width_mhz);
        let current_score = current_channel
            .and_then(|ch| channel_scores.iter().find(|s| s.channel == ch).map(|s| s.score));

        let should_switch = match (current_channel, current_score) {
            (Some(cur_ch), Some(cur_sc)) => {
                if cur_ch == best.channel {
                    false
                } else if band == "2.4ghz"
                    && !matches!(cur_ch, 1 | 6 | 11)
                    && matches!(best.channel, 1 | 6 | 11)
                    && best.score >= cur_sc
                {
                    true
                } else {
                    best.score >= cur_sc.saturating_add(8)
                }
            }
            _ => false,
        };

        let reason = if !supported {
            format!("Adapter does not report {band} support and no {band} beacons were observed.")
        } else if band_nets.is_empty() {
            format!(
                "No competing networks detected on {band} — Channel {} ({eval_width} MHz) is completely clear.",
                best.channel
            )
        } else if let (Some(cur_ch), Some(cur_sc)) = (current_channel, current_score) {
            if should_switch {
                if band == "2.4ghz" && !matches!(cur_ch, 1 | 6 | 11) {
                    format!(
                        "Connected AP uses Ch {cur_ch} (non-standard 2.4 GHz channel causing adjacent-channel interference; score {cur_sc}/100). Switch to non-overlapping Ch {} (score {}/100).",
                        best.channel, best.score
                    )
                } else {
                    format!(
                        "Ch {cur_ch} has contention (score {cur_sc}/100). Channel {} ({eval_width} MHz) is cleaner with score {}/100 ({} co-ch, {} adj).",
                        best.channel, best.score, best.co_channel_count, best.adjacent_count
                    )
                }
            } else {
                format!(
                    "Connected on Ch {cur_ch} ({eval_width} MHz, score {cur_sc}/100) — already optimal or near-optimal (best Ch {}: {}/100).",
                    best.channel, best.score
                )
            }
        } else {
            format!(
                "Best clear channel for {band}: Ch {} ({eval_width} MHz, score {}/100; {} co-ch, {} adj).",
                best.channel, best.score, best.co_channel_count, best.adjacent_count
            )
        };

        recommendations.push(WifiBandRecommendation {
            band: band.to_string(),
            supported,
            network_count: band_nets.len(),
            overlap_count,
            current_channel,
            current_width_mhz,
            current_score,
            recommended_channel: best.channel,
            recommended_width_mhz: eval_width,
            recommended_score: best.score,
            should_switch,
            reason,
            channel_scores,
        });
    }

    (overlaps, recommendations)
}

#[cfg(windows)]
mod win_impl {
    use super::*;
    use std::ffi::c_void;
    use std::ptr::{null, null_mut};
    use windows_sys::core::GUID;
    use windows_sys::Win32::Foundation::{ERROR_SUCCESS, HANDLE};
    use windows_sys::Win32::NetworkManagement::WiFi::{
        dot11_BSS_type_any, dot11_BSS_type_independent, dot11_BSS_type_infrastructure,
        dot11_phy_type_dsss, dot11_phy_type_eht, dot11_phy_type_erp, dot11_phy_type_fhss,
        dot11_phy_type_he, dot11_phy_type_hrdsss, dot11_phy_type_ht, dot11_phy_type_ofdm,
        dot11_phy_type_vht, wlan_interface_state_ad_hoc_network_formed,
        wlan_interface_state_associating, wlan_interface_state_authenticating,
        wlan_interface_state_connected, wlan_interface_state_disconnected,
        wlan_interface_state_disconnecting, wlan_interface_state_discovering,
        wlan_intf_opcode_channel_number, wlan_intf_opcode_current_connection,
        wlan_intf_opcode_rssi, WlanCloseHandle, WlanEnumInterfaces, WlanFreeMemory,
        WlanGetAvailableNetworkList, WlanGetInterfaceCapability, WlanGetNetworkBssList,
        WlanOpenHandle, WlanQueryInterface, WlanScan, DOT11_AUTH_ALGORITHM, DOT11_AUTH_ALGO_80211_OPEN,
        DOT11_AUTH_ALGO_80211_SHARED_KEY, DOT11_AUTH_ALGO_OWE, DOT11_AUTH_ALGO_RSNA,
        DOT11_AUTH_ALGO_RSNA_PSK, DOT11_AUTH_ALGO_WPA, DOT11_AUTH_ALGO_WPA3,
        DOT11_AUTH_ALGO_WPA3_ENT, DOT11_AUTH_ALGO_WPA3_SAE, DOT11_AUTH_ALGO_WPA_NONE,
        DOT11_AUTH_ALGO_WPA_PSK, DOT11_BSS_TYPE, DOT11_CIPHER_ALGORITHM, DOT11_CIPHER_ALGO_CCMP,
        DOT11_CIPHER_ALGO_CCMP_256, DOT11_CIPHER_ALGO_GCMP, DOT11_CIPHER_ALGO_GCMP_256,
        DOT11_CIPHER_ALGO_NONE, DOT11_CIPHER_ALGO_TKIP, DOT11_CIPHER_ALGO_WEP,
        DOT11_CIPHER_ALGO_WEP104, DOT11_CIPHER_ALGO_WEP40, DOT11_PHY_TYPE,
        WLAN_AVAILABLE_NETWORK_LIST, WLAN_BSS_ENTRY, WLAN_BSS_LIST, WLAN_CONNECTION_ATTRIBUTES,
        WLAN_INTERFACE_CAPABILITY, WLAN_INTERFACE_INFO_LIST, WLAN_INTERFACE_STATE,
    };

    struct WlanHandle(HANDLE);
    impl Drop for WlanHandle {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    WlanCloseHandle(self.0, null());
                }
            }
        }
    }

    struct WlanMem<T>(*mut T);
    impl<T> Drop for WlanMem<T> {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    WlanFreeMemory(self.0 as *const c_void);
                }
            }
        }
    }

    fn guid_to_string(g: &GUID) -> String {
        format!(
            "{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
            g.data1,
            g.data2,
            g.data3,
            g.data4[0],
            g.data4[1],
            g.data4[2],
            g.data4[3],
            g.data4[4],
            g.data4[5],
            g.data4[6],
            g.data4[7],
        )
    }

    fn utf16_z_to_string(buf: &[u16]) -> String {
        let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        String::from_utf16_lossy(&buf[..len]).trim().to_string()
    }

    fn mac_to_string(bytes: [u8; 6]) -> String {
        format!(
            "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5]
        )
    }

    fn phy_to_name(phy: DOT11_PHY_TYPE) -> &'static str {
        #[allow(non_upper_case_globals)]
        match phy {
            dot11_phy_type_fhss => "802.11-FHSS",
            dot11_phy_type_dsss => "802.11-DSSS",
            dot11_phy_type_ofdm => "802.11a",
            dot11_phy_type_hrdsss => "802.11b",
            dot11_phy_type_erp => "802.11g",
            dot11_phy_type_ht => "802.11n",
            dot11_phy_type_vht => "802.11ac",
            dot11_phy_type_he => "802.11ax",
            dot11_phy_type_eht => "802.11be",
            _ => "802.11",
        }
    }

    fn state_to_str(state: WLAN_INTERFACE_STATE) -> &'static str {
        #[allow(non_upper_case_globals)]
        match state {
            wlan_interface_state_connected => "connected",
            wlan_interface_state_ad_hoc_network_formed => "ad_hoc",
            wlan_interface_state_disconnecting => "disconnecting",
            wlan_interface_state_disconnected => "disconnected",
            wlan_interface_state_associating => "associating",
            wlan_interface_state_discovering => "discovering",
            wlan_interface_state_authenticating => "authenticating",
            _ => "not_ready",
        }
    }

    fn auth_to_str(auth: DOT11_AUTH_ALGORITHM) -> &'static str {
        match auth {
            DOT11_AUTH_ALGO_80211_OPEN => "Open",
            DOT11_AUTH_ALGO_80211_SHARED_KEY => "WEP Shared",
            DOT11_AUTH_ALGO_WPA => "WPA-Enterprise",
            DOT11_AUTH_ALGO_WPA_PSK => "WPA-Personal",
            DOT11_AUTH_ALGO_WPA_NONE => "WPA-None",
            DOT11_AUTH_ALGO_RSNA => "WPA2-Enterprise",
            DOT11_AUTH_ALGO_RSNA_PSK => "WPA2-Personal",
            DOT11_AUTH_ALGO_WPA3 => "WPA3-Enterprise-192",
            DOT11_AUTH_ALGO_WPA3_SAE => "WPA3-Personal",
            DOT11_AUTH_ALGO_OWE => "OWE",
            DOT11_AUTH_ALGO_WPA3_ENT => "WPA3-Enterprise",
            _ => "Unknown",
        }
    }

    fn cipher_to_str(cipher: DOT11_CIPHER_ALGORITHM) -> &'static str {
        match cipher {
            DOT11_CIPHER_ALGO_NONE => "None",
            DOT11_CIPHER_ALGO_WEP40 => "WEP-40",
            DOT11_CIPHER_ALGO_TKIP => "TKIP",
            DOT11_CIPHER_ALGO_CCMP => "CCMP",
            DOT11_CIPHER_ALGO_WEP104 => "WEP-104",
            DOT11_CIPHER_ALGO_GCMP => "GCMP",
            DOT11_CIPHER_ALGO_GCMP_256 => "GCMP-256",
            DOT11_CIPHER_ALGO_CCMP_256 => "CCMP-256",
            DOT11_CIPHER_ALGO_WEP => "WEP",
            _ => "Unknown",
        }
    }

    fn bss_type_to_str(bt: DOT11_BSS_TYPE) -> &'static str {
        #[allow(non_upper_case_globals)]
        match bt {
            dot11_BSS_type_infrastructure => "Infrastructure",
            dot11_BSS_type_independent => "Ad-Hoc",
            _ => "Any",
        }
    }

    fn infer_supported_bands(desc: &str, phys: &[String]) -> Vec<String> {
        let mut bands = Vec::new();
        let has_24 = phys.iter().any(|p| {
            matches!(
                p.as_str(),
                "802.11b" | "802.11g" | "802.11n" | "802.11ax" | "802.11be" | "802.11-DSSS"
            )
        });
        let has_5 = phys.iter().any(|p| {
            matches!(
                p.as_str(),
                "802.11a" | "802.11n" | "802.11ac" | "802.11ax" | "802.11be"
            )
        });
        if has_24 || phys.is_empty() {
            bands.push("2.4ghz".to_string());
        }
        if has_5 {
            bands.push("5ghz".to_string());
        }
        let d_low = desc.to_ascii_lowercase();
        let has_6e_hint = d_low.contains("6e")
            || d_low.contains("wifi 7")
            || d_low.contains("wi-fi 7")
            || d_low.contains("8852ce")
            || d_low.contains("ax210")
            || d_low.contains("ax211")
            || d_low.contains("ax411")
            || d_low.contains("be200")
            || d_low.contains("be202")
            || d_low.contains("mt7922")
            || d_low.contains("mt7925")
            || d_low.contains("qcnfa765")
            || phys.iter().any(|p| p == "802.11be");
        if has_6e_hint {
            bands.push("6ghz".to_string());
        }
        bands
    }

    pub fn scan_wifi_windows(active_scan: bool, wait_ms: u64) -> Result<WifiScanSnapshot, String> {
        unsafe {
            let mut negotiated_ver = 0u32;
            let mut raw_handle: HANDLE = null_mut();
            let rc = WlanOpenHandle(2, null(), &mut negotiated_ver, &mut raw_handle);
            if rc != ERROR_SUCCESS {
                return Err(format!(
                    "WlanOpenHandle failed (Win32 error {rc}). Ensure the WLAN AutoConfig service (Wlansvc) is running."
                ));
            }
            let client = WlanHandle(raw_handle);

            let mut iface_list_ptr: *mut WLAN_INTERFACE_INFO_LIST = null_mut();
            let rc = WlanEnumInterfaces(client.0, null(), &mut iface_list_ptr);
            if rc != ERROR_SUCCESS || iface_list_ptr.is_null() {
                return Err(format!("WlanEnumInterfaces failed (Win32 error {rc})."));
            }
            let _iface_mem = WlanMem(iface_list_ptr);

            let iface_count = (*iface_list_ptr).dwNumberOfItems as usize;
            if iface_count == 0 {
                return Ok(WifiScanSnapshot {
                    scanned_at: Utc::now().to_rfc3339(),
                    scan_triggered: false,
                    adapter: None,
                    adapters: Vec::new(),
                    networks: Vec::new(),
                    overlaps: Vec::new(),
                    recommendations: vec![
                        WifiBandRecommendation {
                            band: "2.4ghz".to_string(),
                            supported: false,
                            network_count: 0,
                            overlap_count: 0,
                            current_channel: None,
                            current_width_mhz: None,
                            current_score: None,
                            recommended_channel: 1,
                            recommended_width_mhz: 20,
                            recommended_score: 100,
                            should_switch: false,
                            reason: "No Wi-Fi adapter found on this system.".to_string(),
                            channel_scores: Vec::new(),
                        },
                    ],
                    status_note: Some("No Wi-Fi adapter detected by Windows WLAN service.".to_string()),
                    retention_secs: STATION_RETENTION_SECS,
                });
            }

            let ifaces =
                std::slice::from_raw_parts((*iface_list_ptr).InterfaceInfo.as_ptr(), iface_count);

            let mut adapters: Vec<(GUID, WifiAdapterInfo)> = Vec::with_capacity(iface_count);
            for info in ifaces {
                let desc = utf16_z_to_string(&info.strInterfaceDescription);
                let guid = info.InterfaceGuid;
                let guid_str = guid_to_string(&guid);
                let state = state_to_str(info.isState).to_string();

                let mut supported_phys: Vec<String> = Vec::new();
                let mut cap_ptr: *mut WLAN_INTERFACE_CAPABILITY = null_mut();
                if WlanGetInterfaceCapability(client.0, &guid, null(), &mut cap_ptr) == ERROR_SUCCESS
                    && !cap_ptr.is_null()
                {
                    let _cap_mem = WlanMem(cap_ptr);
                    let n = ((*cap_ptr).dwNumberOfSupportedPhys as usize).min(64);
                    let phys_slice =
                        std::slice::from_raw_parts((*cap_ptr).dot11PhyTypes.as_ptr(), n);
                    for p in phys_slice {
                        let name = phy_to_name(*p).to_string();
                        if !supported_phys.contains(&name) {
                            supported_phys.push(name);
                        }
                    }
                }
                let mut supported_bands = infer_supported_bands(&desc, &supported_phys);

                let mut connected_ssid = None;
                let mut connected_bssid = None;
                let mut connected_channel = None;
                let connected_band = None;
                let mut connected_rssi_dbm = None;
                let mut connected_signal_pct = None;
                let mut connected_rx_kbps = None;
                let mut connected_tx_kbps = None;
                let mut connected_phy = None;
                let mut connected_auth = None;
                let mut connected_cipher = None;

                let mut conn_size = 0u32;
                let mut conn_ptr: *mut c_void = null_mut();
                if WlanQueryInterface(
                    client.0,
                    &guid,
                    wlan_intf_opcode_current_connection,
                    null(),
                    &mut conn_size,
                    &mut conn_ptr,
                    null_mut(),
                ) == ERROR_SUCCESS
                    && !conn_ptr.is_null()
                    && (conn_size as usize) >= std::mem::size_of::<WLAN_CONNECTION_ATTRIBUTES>()
                {
                    let _conn_mem = WlanMem(conn_ptr);
                    let attrs = &*(conn_ptr as *const WLAN_CONNECTION_ATTRIBUTES);
                    let assoc = &attrs.wlanAssociationAttributes;
                    let ssid_len = (assoc.dot11Ssid.uSSIDLength as usize).min(32);
                    let ssid = String::from_utf8_lossy(&assoc.dot11Ssid.ucSSID[..ssid_len])
                        .trim_end_matches('\0')
                        .to_string();
                    if !ssid.is_empty() {
                        connected_ssid = Some(ssid);
                    }
                    connected_bssid = Some(mac_to_string(assoc.dot11Bssid));
                    connected_phy = Some(phy_to_name(assoc.dot11PhyType).to_string());
                    connected_signal_pct = Some(assoc.wlanSignalQuality.min(100) as u8);
                    connected_rx_kbps = Some(assoc.ulRxRate);
                    connected_tx_kbps = Some(assoc.ulTxRate);
                    if attrs.wlanSecurityAttributes.bSecurityEnabled != 0 {
                        connected_auth =
                            Some(auth_to_str(attrs.wlanSecurityAttributes.dot11AuthAlgorithm).to_string());
                        connected_cipher = Some(
                            cipher_to_str(attrs.wlanSecurityAttributes.dot11CipherAlgorithm)
                                .to_string(),
                        );
                    } else {
                        connected_auth = Some("Open".to_string());
                        connected_cipher = Some("None".to_string());
                    }

                    let mut ch_size = 0u32;
                    let mut ch_ptr: *mut c_void = null_mut();
                    if WlanQueryInterface(
                        client.0,
                        &guid,
                        wlan_intf_opcode_channel_number,
                        null(),
                        &mut ch_size,
                        &mut ch_ptr,
                        null_mut(),
                    ) == ERROR_SUCCESS
                        && !ch_ptr.is_null()
                        && (ch_size as usize) >= std::mem::size_of::<u32>()
                    {
                        let _ch_mem = WlanMem(ch_ptr);
                        let ch_num = *(ch_ptr as *const u32);
                        connected_channel = Some(ch_num as u16);
                    }

                    let mut rssi_size = 0u32;
                    let mut rssi_ptr: *mut c_void = null_mut();
                    if WlanQueryInterface(
                        client.0,
                        &guid,
                        wlan_intf_opcode_rssi,
                        null(),
                        &mut rssi_size,
                        &mut rssi_ptr,
                        null_mut(),
                    ) == ERROR_SUCCESS
                        && !rssi_ptr.is_null()
                        && (rssi_size as usize) >= std::mem::size_of::<i32>()
                    {
                        let _rssi_mem = WlanMem(rssi_ptr);
                        let rssi_val = *(rssi_ptr as *const i32);
                        connected_rssi_dbm = Some(rssi_val);
                    }
                }

                // Ensure connected band guess is normalized once we inspect BSS list
                let _ = &mut supported_bands;
                adapters.push((
                    guid,
                    WifiAdapterInfo {
                        guid: guid_str,
                        description: desc,
                        state,
                        supported_phys,
                        supported_bands,
                        connected_ssid,
                        connected_bssid,
                        connected_channel,
                        connected_band,
                        connected_rssi_dbm,
                        connected_signal_pct,
                        connected_rx_kbps,
                        connected_tx_kbps,
                        connected_phy,
                        connected_auth,
                        connected_cipher,
                    },
                ));
            }

            let primary_idx = adapters
                .iter()
                .position(|(_, a)| a.state == "connected")
                .unwrap_or(0);
            let primary_guid = adapters[primary_idx].0;

            // If caller requested a blocking probe (wait_ms > 0), trigger WlanScan BEFORE reading
            // so the sleep captures fresh beacons. During continuous polling (wait_ms == 0), read
            // the completed BSS list FIRST and trigger the next background WlanScan AFTER reading
            // so the driver doesn't flush its cache mid-read.
            let mut scan_triggered = false;
            if active_scan && wait_ms > 0 {
                let scan_rc = WlanScan(client.0, &primary_guid, null(), null(), null());
                if scan_rc == ERROR_SUCCESS {
                    scan_triggered = true;
                    if let Ok(mut guard) = last_active_scan_lock().lock() {
                        *guard = Some(Instant::now());
                    }
                    std::thread::sleep(std::time::Duration::from_millis(wait_ms.min(2500)));
                }
            }

            // Build SSID -> security fallback map from WlanGetAvailableNetworkList
            let mut avail_sec_by_ssid: HashMap<String, (String, String, bool)> = HashMap::new();
            let mut avail_ptr: *mut WLAN_AVAILABLE_NETWORK_LIST = null_mut();
            if WlanGetAvailableNetworkList(client.0, &primary_guid, 0x0000_0003, null(), &mut avail_ptr)
                == ERROR_SUCCESS
                && !avail_ptr.is_null()
            {
                let _avail_mem = WlanMem(avail_ptr);
                let count = (*avail_ptr).dwNumberOfItems as usize;
                let items = std::slice::from_raw_parts((*avail_ptr).Network.as_ptr(), count);
                for item in items {
                    let slen = (item.dot11Ssid.uSSIDLength as usize).min(32);
                    let ssid = String::from_utf8_lossy(&item.dot11Ssid.ucSSID[..slen])
                        .trim_end_matches('\0')
                        .to_string();
                    let sec_enabled = item.bSecurityEnabled != 0;
                    let auth = auth_to_str(item.dot11DefaultAuthAlgorithm).to_string();
                    let cipher = cipher_to_str(item.dot11DefaultCipherAlgorithm).to_string();
                    avail_sec_by_ssid
                        .entry(ssid)
                        .or_insert((auth, cipher, sec_enabled));
                }
            }

            // Read full per-AP BSS list (BSSID, RSSI, center freq, capabilities, raw 802.11 IEs)
            let mut bss_list_ptr: *mut WLAN_BSS_LIST = null_mut();
            let bss_rc = WlanGetNetworkBssList(
                client.0,
                &primary_guid,
                null(),
                dot11_BSS_type_any,
                0,
                null(),
                &mut bss_list_ptr,
            );

            let mut by_bssid: HashMap<String, WifiNetworkEntry> = HashMap::new();
            let connected_bssid_lower = adapters[primary_idx]
                .1
                .connected_bssid
                .as_ref()
                .map(|s| s.to_ascii_lowercase());

            if bss_rc == ERROR_SUCCESS && !bss_list_ptr.is_null() {
                let _bss_mem = WlanMem(bss_list_ptr);
                let total_bytes = (*bss_list_ptr).dwTotalSize as usize;
                let base_addr = bss_list_ptr as usize;
                let count = (*bss_list_ptr).dwNumberOfItems as usize;
                let entries =
                    std::slice::from_raw_parts((*bss_list_ptr).wlanBssEntries.as_ptr(), count);

                for entry in entries {
                    let bssid = mac_to_string(entry.dot11Bssid);
                    let ssid_len = (entry.dot11Ssid.uSSIDLength as usize).min(32);
                    let raw_ssid = String::from_utf8_lossy(&entry.dot11Ssid.ucSSID[..ssid_len])
                        .trim_end_matches('\0')
                        .to_string();
                    let hidden = raw_ssid.is_empty();
                    let ssid = if hidden {
                        "<HIDDEN_SSID>".to_string()
                    } else {
                        raw_ssid.clone()
                    };

                    let primary_freq_mhz = entry.ulChCenterFrequency / 1000;
                    let (band, channel) = freq_to_band_and_channel(primary_freq_mhz);

                    // Safely slice 802.11 Information Elements (offset is relative to this WLAN_BSS_ENTRY)
                    let entry_addr = (entry as *const WLAN_BSS_ENTRY) as usize;
                    let entry_rel = entry_addr.saturating_sub(base_addr);
                    let ie_rel = entry.ulIeOffset as usize;
                    let ie_len = entry.ulIeSize as usize;
                    let ie_slice: &[u8] = match entry_rel
                        .checked_add(ie_rel)
                        .and_then(|start| start.checked_add(ie_len).map(|end| (start, end)))
                    {
                        Some((_start, end)) if end <= total_bytes && ie_len > 0 => {
                            let ptr = (entry as *const WLAN_BSS_ENTRY as *const u8).add(ie_rel);
                            std::slice::from_raw_parts(ptr, ie_len)
                        }
                        _ => &[],
                    };

                    let ies = parse_beacon_ies(ie_slice, &band, channel, primary_freq_mhz);
                    let raw_phy = phy_to_name(entry.dot11BssPhyType);
                    let (phy_type, wifi_generation) =
                        wifi_generation_from_phy_and_ies(raw_phy, &band, &ies);

                    // Bit 4 of 802.11 Capability Information is Privacy
                    let privacy_bit = (entry.usCapabilityInformation & 0x0010) != 0;
                    let (security, auth_suite, cipher_suite) = if let Some(sec) = &ies.security_from_ies
                    {
                        (sec.clone(), ies.auth_from_ies.clone(), ies.cipher_from_ies.clone())
                    } else if let Some((auth, cipher, sec_en)) = avail_sec_by_ssid.get(&raw_ssid) {
                        if *sec_en {
                            (auth.clone(), Some(auth.clone()), Some(cipher.clone()))
                        } else {
                            ("Open".to_string(), Some("Open".to_string()), Some("None".to_string()))
                        }
                    } else if privacy_bit {
                        ("WEP / Protected".to_string(), None, Some("WEP".to_string()))
                    } else {
                        ("Open".to_string(), Some("Open".to_string()), Some("None".to_string()))
                    };

                    // Basic rate set max (in 0.5 Mbps units)
                    let rate_len = (entry.wlanRateSet.uRateSetLength as usize).min(126);
                    let max_legacy_mbps = entry.wlanRateSet.usRateSet[..rate_len]
                        .iter()
                        .map(|r| (*r & 0x7fff) as f32 * 0.5)
                        .fold(0.0f32, f32::max);

                    let max_rate_mbps = match phy_type.as_str() {
                        "802.11be" => max_legacy_mbps.max(match ies.channel_width_mhz {
                            320 => 5764.0,
                            160 => 2882.0,
                            80 => 1441.0,
                            40 => 688.0,
                            _ => 344.0,
                        }),
                        "802.11ax" => max_legacy_mbps.max(match ies.channel_width_mhz {
                            160 => 2402.0,
                            80 => 1201.0,
                            40 => 574.0,
                            _ => 287.0,
                        }),
                        "802.11ac" => max_legacy_mbps.max(match ies.channel_width_mhz {
                            160 => 1733.0,
                            80 => 867.0,
                            40 => 400.0,
                            _ => 173.0,
                        }),
                        "802.11n" => max_legacy_mbps.max(if ies.channel_width_mhz >= 40 {
                            300.0
                        } else {
                            144.4
                        }),
                        _ => max_legacy_mbps,
                    };

                    let is_connected = connected_bssid_lower
                        .as_ref()
                        .is_some_and(|cb| cb == &bssid);
                    let rssi_dbm = if is_connected {
                        adapters[primary_idx].1.connected_rssi_dbm.unwrap_or(entry.lRssi)
                    } else {
                        entry.lRssi
                    };
                    let signal_pct = if entry.uLinkQuality > 0 {
                        entry.uLinkQuality.min(100) as u8
                    } else {
                        rssi_to_signal_pct(rssi_dbm)
                    };

                    let (vendor, is_randomized_mac) = lookup_mac(&bssid);
                    let half_w = if band == "2.4ghz" && ies.channel_width_mhz == 20 {
                        11.0
                    } else {
                        ies.channel_width_mhz as f64 / 2.0
                    };
                    let freq_start_mhz = ies.center_freq_mhz as f64 - half_w;
                    let freq_end_mhz = ies.center_freq_mhz as f64 + half_w;
                    let beacon_interval_ms = ((entry.usBeaconPeriod as u32 * 1024) / 1000) as u16;
                    let ap_uptime_secs = entry.ullTimestamp / 1_000_000;

                    let entry_model = WifiNetworkEntry {
                        id: bssid.clone(),
                        ssid,
                        hidden,
                        bssid: bssid.clone(),
                        vendor,
                        is_randomized_mac,
                        connected: is_connected,
                        band,
                        channel,
                        center_channel: ies.center_channel,
                        primary_freq_mhz,
                        center_freq_mhz: ies.center_freq_mhz,
                        channel_width_mhz: ies.channel_width_mhz,
                        freq_start_mhz,
                        freq_end_mhz,
                        rssi_dbm,
                        signal_pct,
                        phy_type,
                        wifi_generation,
                        bss_type: bss_type_to_str(entry.dot11BssType).to_string(),
                        security,
                        auth_suite,
                        cipher_suite,
                        pmf_status: ies.pmf_status,
                        wps_enabled: ies.wps_enabled,
                        country_code: ies.country_code,
                        beacon_interval_ms,
                        max_rate_mbps,
                        bss_load_stations: ies.bss_load_stations,
                        channel_utilization_pct: ies.channel_utilization_pct,
                        roaming_standards: ies.roaming_standards,
                        overlapping_bssids: Vec::new(),
                        overlap_severity: "none".to_string(),
                        ap_uptime_secs,
                        last_seen_secs_ago: 0,
                    };

                    by_bssid
                        .entry(bssid)
                        .and_modify(|existing| {
                            if entry_model.rssi_dbm > existing.rssi_dbm || entry_model.connected {
                                *existing = entry_model.clone();
                            }
                        })
                        .or_insert(entry_model);
                }
            }

            let now = Instant::now();
            let mut networks: Vec<WifiNetworkEntry> = match seen_bss_cache_lock().lock() {
                Ok(mut cache) => merge_retained_bss_entries(
                    &mut cache,
                    by_bssid,
                    connected_bssid_lower.as_deref(),
                    now,
                    Duration::from_secs(STATION_RETENTION_SECS),
                ),
                Err(_) => {
                    let mut fallback: Vec<WifiNetworkEntry> = by_bssid.into_values().collect();
                    fallback.sort_by(|a, b| {
                        b.connected
                            .cmp(&a.connected)
                            .then_with(|| b.rssi_dbm.cmp(&a.rssi_dbm))
                            .then_with(|| a.ssid.to_lowercase().cmp(&b.ssid.to_lowercase()))
                    });
                    fallback
                }
            };

            // Enrich connected adapter band & channel from matched BSS entry
            if let Some(conn_entry) = networks.iter().find(|n| n.connected) {
                adapters[primary_idx].1.connected_band = Some(conn_entry.band.clone());
                adapters[primary_idx].1.connected_channel = Some(conn_entry.channel);
                if !adapters[primary_idx]
                    .1
                    .supported_bands
                    .contains(&conn_entry.band)
                {
                    adapters[primary_idx]
                        .1
                        .supported_bands
                        .push(conn_entry.band.clone());
                }
            } else if let Some(ch) = adapters[primary_idx].1.connected_channel {
                adapters[primary_idx].1.connected_band = Some(if ch <= 14 {
                    "2.4ghz".to_string()
                } else {
                    "5ghz".to_string()
                });
            }

            for n in &networks {
                if !adapters[primary_idx].1.supported_bands.contains(&n.band) {
                    adapters[primary_idx].1.supported_bands.push(n.band.clone());
                }
            }

            // Canonical band order
            let band_order = |b: &str| match b {
                "2.4ghz" => 0,
                "5ghz" => 1,
                _ => 2,
            };
            adapters[primary_idx]
                .1
                .supported_bands
                .sort_by_key(|b| band_order(b));

            let supported_bands = adapters[primary_idx].1.supported_bands.clone();
            let (overlaps, recommendations) =
                analyze_wifi_spectrum(&mut networks, &supported_bands);

            let adapter_infos: Vec<WifiAdapterInfo> =
                adapters.into_iter().map(|(_, a)| a).collect();
            let primary_adapter = adapter_infos.get(primary_idx).cloned();

            if active_scan && wait_ms == 0 {
                let should_trigger = {
                    let guard = last_active_scan_lock().lock().ok();
                    match guard.as_deref() {
                        Some(Some(prev)) => prev.elapsed().as_millis() >= 3500,
                        _ => true,
                    }
                };
                if should_trigger {
                    let scan_rc = WlanScan(client.0, &primary_guid, null(), null(), null());
                    if scan_rc == ERROR_SUCCESS {
                        scan_triggered = true;
                        if let Ok(mut guard) = last_active_scan_lock().lock() {
                            *guard = Some(Instant::now());
                        }
                    }
                }
            }

            let status_note = if networks.is_empty() {
                if bss_rc != ERROR_SUCCESS {
                    Some(format!(
                        "WlanGetNetworkBssList returned Win32 error {bss_rc}. Ensure Location permissions and Wi-Fi radio are enabled."
                    ))
                } else {
                    Some("No visible Wi-Fi networks returned by driver cache. Click [↻ SCAN NOW] to force an active beacon probe.".to_string())
                }
            } else {
                None
            };

            Ok(WifiScanSnapshot {
                scanned_at: Utc::now().to_rfc3339(),
                scan_triggered,
                adapter: primary_adapter,
                adapters: adapter_infos,
                networks,
                overlaps,
                recommendations,
                status_note,
                retention_secs: STATION_RETENTION_SECS,
            })
        }
    }
}

#[cfg(windows)]
use win_impl::scan_wifi_windows;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_frequencies_across_all_three_bands() {
        assert_eq!(freq_to_band_and_channel(2412), ("2.4ghz".to_string(), 1));
        assert_eq!(freq_to_band_and_channel(2427), ("2.4ghz".to_string(), 4));
        assert_eq!(freq_to_band_and_channel(2437), ("2.4ghz".to_string(), 6));
        assert_eq!(freq_to_band_and_channel(2462), ("2.4ghz".to_string(), 11));
        assert_eq!(freq_to_band_and_channel(2484), ("2.4ghz".to_string(), 14));

        assert_eq!(freq_to_band_and_channel(5180), ("5ghz".to_string(), 36));
        assert_eq!(freq_to_band_and_channel(5240), ("5ghz".to_string(), 48));
        assert_eq!(freq_to_band_and_channel(5500), ("5ghz".to_string(), 100));
        assert_eq!(freq_to_band_and_channel(5745), ("5ghz".to_string(), 149));

        assert_eq!(freq_to_band_and_channel(5955), ("6ghz".to_string(), 1));
        assert_eq!(freq_to_band_and_channel(5975), ("6ghz".to_string(), 5));
        assert_eq!(freq_to_band_and_channel(6135), ("6ghz".to_string(), 37));
    }

    #[test]
    fn parses_ies_for_width_security_qbss_roaming_and_wps() {
        let mut ies = Vec::new();
        // Country "DE " (IE 7)
        ies.extend_from_slice(&[7, 6, b'D', b'E', b' ', 1, 13, 20]);
        // QBSS Load (IE 11): 5 stations, ~50% util (128/255)
        ies.extend_from_slice(&[11, 5, 5, 0, 128, 0, 0]);
        // RSN (IE 48): WPA3-SAE + CCMP-128 + MFPR
        ies.extend_from_slice(&[
            48, 20, 1, 0, // version
            0x00, 0x0F, 0xAC, 4, // group CCMP
            1, 0, 0x00, 0x0F, 0xAC, 4, // pairwise CCMP
            1, 0, 0x00, 0x0F, 0xAC, 8, // AKM SAE
            0x40, 0x00, // RSN caps: MFPR
        ]);
        // Mobility Domain (54 -> 11r) + RM Cap (70 -> 11k) + Ext Cap (127 -> 11v bit 3 of byte 2)
        ies.extend_from_slice(&[54, 3, 1, 2, 0]);
        ies.extend_from_slice(&[70, 5, 0, 0, 0, 0, 0]);
        ies.extend_from_slice(&[127, 4, 0, 0, 0x08, 0]);
        // VHT Op (IE 192): width=1 (80 MHz), seg0=42, seg1=0
        ies.extend_from_slice(&[192, 5, 1, 42, 0, 0, 0]);
        // WPS Vendor IE (221)
        ies.extend_from_slice(&[221, 5, 0x00, 0x50, 0xF2, 0x04, 0x00]);
        // HE Capabilities (255 + ext 35)
        ies.extend_from_slice(&[255, 2, 35, 0]);

        let parsed = parse_beacon_ies(&ies, "5ghz", 48, 5240);
        assert_eq!(parsed.country_code.as_deref(), Some("DE"));
        assert_eq!(parsed.bss_load_stations, Some(5));
        assert_eq!(parsed.channel_utilization_pct, Some(50));
        assert_eq!(parsed.security_from_ies.as_deref(), Some("WPA3-Personal"));
        assert_eq!(parsed.auth_from_ies.as_deref(), Some("SAE"));
        assert_eq!(parsed.pmf_status.as_deref(), Some("Required"));
        assert_eq!(parsed.channel_width_mhz, 80);
        assert_eq!(parsed.center_channel, 42);
        assert_eq!(parsed.center_freq_mhz, 5210);
        assert!(parsed.wps_enabled);
        assert!(parsed.he_present);
        assert_eq!(
            parsed.roaming_standards,
            vec!["802.11r".to_string(), "802.11k".to_string(), "802.11v".to_string()]
        );
    }

    fn mk_test_ap(
        bssid: &str,
        ssid: &str,
        band: &str,
        ch: u16,
        center_freq_mhz: u32,
        width_mhz: u16,
        rssi: i32,
        connected: bool,
    ) -> WifiNetworkEntry {
        let half = width_mhz as f64 / 2.0;
        WifiNetworkEntry {
            id: bssid.to_string(),
            ssid: ssid.to_string(),
            hidden: false,
            bssid: bssid.to_string(),
            vendor: None,
            is_randomized_mac: false,
            connected,
            band: band.to_string(),
            channel: ch,
            center_channel: ch,
            primary_freq_mhz: channel_to_freq_mhz(band, ch),
            center_freq_mhz,
            channel_width_mhz: width_mhz,
            freq_start_mhz: center_freq_mhz as f64 - half,
            freq_end_mhz: center_freq_mhz as f64 + half,
            rssi_dbm: rssi,
            signal_pct: rssi_to_signal_pct(rssi),
            phy_type: "802.11ax".to_string(),
            wifi_generation: "Wi-Fi 6".to_string(),
            bss_type: "Infrastructure".to_string(),
            security: "WPA2-Personal".to_string(),
            auth_suite: None,
            cipher_suite: None,
            pmf_status: None,
            wps_enabled: false,
            country_code: None,
            beacon_interval_ms: 102,
            max_rate_mbps: 867.0,
            bss_load_stations: None,
            channel_utilization_pct: None,
            roaming_standards: Vec::new(),
            overlapping_bssids: Vec::new(),
            overlap_severity: "none".to_string(),
            ap_uptime_secs: 3600,
            last_seen_secs_ago: 0,
        }
    }

    #[test]
    fn detects_adjacent_and_wide_channel_overlaps_and_recommends_clear_channel() {
        let mut nets = vec![
            // Connected on 2.4 GHz Ch 4 (overlaps Ch 1 and Ch 6)
            mk_test_ap("00:11:22:33:44:01", "MyHome", "2.4ghz", 4, 2427, 22, -52, true),
            mk_test_ap("00:11:22:33:44:02", "Neighbor1", "2.4ghz", 1, 2412, 22, -62, false),
            mk_test_ap("00:11:22:33:44:03", "Neighbor6", "2.4ghz", 6, 2437, 22, -64, false),
            // Two separate 20 MHz 5 GHz APs on 36 and 40 should NOT overlap
            mk_test_ap("00:11:22:33:44:04", "FiveA", "5ghz", 36, 5180, 20, -60, false),
            mk_test_ap("00:11:22:33:44:05", "FiveB", "5ghz", 40, 5200, 20, -65, false),
        ];

        let supported = vec!["2.4ghz".to_string(), "5ghz".to_string(), "6ghz".to_string()];
        let (overlaps, recs) = analyze_wifi_spectrum(&mut nets, &supported);

        assert_eq!(overlaps.len(), 2);
        assert!(overlaps.iter().all(|o| o.band == "2.4ghz" && o.overlap_type == "adjacent"));
        assert_eq!(nets[0].overlapping_bssids.len(), 2);
        assert_eq!(nets[3].overlap_severity, "none");
        assert_eq!(nets[4].overlap_severity, "none");

        let rec_24 = recs.iter().find(|r| r.band == "2.4ghz").unwrap();
        assert_eq!(rec_24.recommended_channel, 11);
        assert!(rec_24.should_switch);

        // Now widen FiveA to 80 MHz (centered on 5210): must overlap FiveB on Ch 40!
        nets[3].center_freq_mhz = 5210;
        nets[3].channel_width_mhz = 80;
        nets[3].freq_start_mhz = 5170.0;
        nets[3].freq_end_mhz = 5250.0;
        let (overlaps2, _) = analyze_wifi_spectrum(&mut nets, &supported);
        assert!(overlaps2.iter().any(|o| o.band == "5ghz"));
    }

    #[test]
    fn retains_unseen_stations_for_60s_and_prunes_after_expiry() {
        let mut cache = HashMap::new();
        let t0 = Instant::now();
        let retention = Duration::from_secs(STATION_RETENTION_SECS);

        let mut fresh1 = HashMap::new();
        fresh1.insert(
            "00:11:22:33:44:aa".to_string(),
            mk_test_ap("00:11:22:33:44:aa", "StationA", "2.4ghz", 1, 2412, 22, -62, false),
        );
        fresh1.insert(
            "00:11:22:33:44:bb".to_string(),
            mk_test_ap("00:11:22:33:44:bb", "StationB", "5ghz", 36, 5180, 80, -58, true),
        );

        let out0 = merge_retained_bss_entries(
            &mut cache,
            fresh1,
            Some("00:11:22:33:44:bb"),
            t0,
            retention,
        );
        assert_eq!(out0.len(), 2);
        assert!(out0.iter().all(|n| n.last_seen_secs_ago == 0));

        // At t+30s only StationB is in the fresh driver scan; StationA must remain retained
        let mut fresh2 = HashMap::new();
        fresh2.insert(
            "00:11:22:33:44:bb".to_string(),
            mk_test_ap("00:11:22:33:44:bb", "StationB", "5ghz", 36, 5180, 80, -59, true),
        );
        let out30 = merge_retained_bss_entries(
            &mut cache,
            fresh2,
            Some("00:11:22:33:44:bb"),
            t0 + Duration::from_secs(30),
            retention,
        );
        assert_eq!(out30.len(), 2);
        let st_a_30 = out30.iter().find(|n| n.ssid == "StationA").unwrap();
        assert_eq!(st_a_30.last_seen_secs_ago, 30);

        // Exactly at 60s boundary StationA is still retained (not > 60s)
        let out60 = merge_retained_bss_entries(
            &mut cache,
            HashMap::new(),
            None,
            t0 + Duration::from_secs(60),
            retention,
        );
        assert_eq!(out60.len(), 2);
        let st_a_60 = out60.iter().find(|n| n.ssid == "StationA").unwrap();
        assert_eq!(st_a_60.last_seen_secs_ago, 60);

        // At 61s StationA has been unseen for >60s and must be removed, while StationB (seen at t+30s, 31s ago) stays
        let out61 = merge_retained_bss_entries(
            &mut cache,
            HashMap::new(),
            None,
            t0 + Duration::from_secs(61),
            retention,
        );
        assert_eq!(out61.len(), 1);
        assert_eq!(out61[0].ssid, "StationB");
        assert_eq!(out61[0].last_seen_secs_ago, 31);
        assert!(!out61[0].connected);
    }

    #[cfg(windows)]
    #[test]
    fn live_windows_wlan_scan_returns_adapter_and_networks() {
        let snap = scan_wifi(false, 0).expect("live Win32 WLAN scan should succeed");
        assert!(snap.adapter.is_some());
        let adapter = snap.adapter.unwrap();
        assert!(!adapter.supported_bands.is_empty());
        assert!(!snap.recommendations.is_empty());
    }
}
