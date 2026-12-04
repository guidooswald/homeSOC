use std::sync::OnceLock;

use mac_oui::Oui;

static OUI_DB: OnceLock<Option<Oui>> = OnceLock::new();

fn get_oui_db() -> Option<&'static Oui> {
    OUI_DB
        .get_or_init(|| Oui::default().ok())
        .as_ref()
}

pub fn is_locally_administered_mac(mac: &str) -> bool {
    let Some(first_hex) = mac.split([':', '-']).next() else {
        return false;
    };
    let Ok(first_octet) = u8::from_str_radix(first_hex, 16) else {
        return false;
    };
    // Bit 1 (0x02) = locally administered (U/L), Bit 0 (0x01) = unicast/multicast (I/G)
    (first_octet & 0x02) != 0 && (first_octet & 0x01) == 0
}

fn fallback_vendor(mac_upper: &str) -> Option<&'static str> {
    let prefix = mac_upper.get(0..8)?;
    match prefix {
        "00:15:5D" => Some("Microsoft Hyper-V"),
        "00:0C:29" | "00:50:56" | "00:05:69" => Some("VMware"),
        "08:00:27" | "0A:00:27" => Some("Oracle VirtualBox"),
        "52:54:00" => Some("QEMU / KVM Virtual NIC"),
        "02:42:AC" => Some("Docker Container Bridge"),
        _ => None,
    }
}

pub fn lookup_mac(mac: &str) -> (Option<String>, bool) {
    let normalized = mac.trim().to_ascii_uppercase().replace('-', ":");
    let randomized = is_locally_administered_mac(&normalized);

    if let Some(fb) = fallback_vendor(&normalized) {
        return (Some(fb.to_string()), randomized);
    }

    if let Some(db) = get_oui_db() {
        if let Ok(Some(entry)) = db.lookup_by_mac(&normalized) {
            let name = entry.company_name.trim();
            if !name.is_empty() {
                return (Some(name.to_string()), randomized);
            }
        }
    }

    (None, randomized)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_known_vendor_and_laa() {
        let (vendor, laa) = lookup_mac("B8:27:EB:12:34:56");
        assert!(!laa);
        assert!(
            vendor
                .as_deref()
                .map(|v| v.to_ascii_lowercase().contains("raspberry"))
                .unwrap_or(false),
            "expected Raspberry Pi vendor, got {vendor:?}"
        );

        let (docker_vendor, docker_laa) = lookup_mac("02:42:AC:11:00:02");
        assert!(docker_laa);
        assert_eq!(docker_vendor.as_deref(), Some("Docker Container Bridge"));

        assert!(is_locally_administered_mac("DA:A1:19:00:00:01"));
        assert!(!is_locally_administered_mac("00:11:22:33:44:55"));
    }
}
