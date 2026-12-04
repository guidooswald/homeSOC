use std::collections::{HashMap, HashSet};
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use mdns_sd::{ServiceDaemon, ServiceEvent};

use crate::models::MdnsService;

const DIRECT_SERVICE_TYPES: &[&str] = &[
    "_services._dns-sd._udp.local.",
    "_http._tcp.local.",
    "_https._tcp.local.",
    "_ssh._tcp.local.",
    "_smb._tcp.local.",
    "_airplay._tcp.local.",
    "_raop._tcp.local.",
    "_hap._tcp.local.",
    "_googlecast._tcp.local.",
    "_ipp._tcp.local.",
    "_printer._tcp.local.",
    "_companion-link._tcp.local.",
    "_spotify-connect._tcp.local.",
    "_workstation._tcp.local.",
    "_device-info._tcp.local.",
    "_homekit._tcp.local.",
    "_sonos._tcp.local.",
];

#[derive(Debug, Default)]
pub struct MdnsDiscoveryMap {
    pub hostnames: HashMap<Ipv4Addr, String>,
    pub services: HashMap<Ipv4Addr, Vec<MdnsService>>,
}

pub fn discover_mdns(window: Duration, cancel: &Arc<AtomicBool>) -> MdnsDiscoveryMap {
    let mut map = MdnsDiscoveryMap::default();
    let Ok(daemon) = ServiceDaemon::new() else {
        return map;
    };

    let mut receivers = Vec::new();
    let mut browsed_types: HashSet<String> = HashSet::new();

    for st in DIRECT_SERVICE_TYPES {
        if browsed_types.insert((*st).to_string()) {
            if let Ok(rx) = daemon.browse(st) {
                receivers.push(rx);
            }
        }
    }

    let deadline = Instant::now() + window;
    let mut seen_services: HashSet<(Ipv4Addr, String, String, u16)> = HashSet::new();

    while Instant::now() < deadline && !cancel.load(Ordering::Relaxed) {
        let mut any_event = false;
        let mut new_types = Vec::new();

        for rx in &receivers {
            while let Ok(event) = rx.try_recv() {
                any_event = true;
                match event {
                    ServiceEvent::ServiceFound(ty, fullname) => {
                        if ty == "_services._dns-sd._udp.local." {
                            let candidate = if fullname.ends_with(".local.") {
                                fullname
                            } else {
                                format!("{fullname}.local.")
                            };
                            if !browsed_types.contains(&candidate) {
                                new_types.push(candidate);
                            }
                        }
                    }
                    ServiceEvent::ServiceResolved(info) => {
                        let hostname = Some(info.get_hostname().trim_end_matches('.').to_string())
                            .filter(|s| !s.is_empty());
                        let service_type = info.get_type().trim_end_matches('.').to_string();
                        let instance_name = info
                            .get_fullname()
                            .strip_suffix(info.get_type())
                            .unwrap_or(info.get_fullname())
                            .trim_end_matches('.')
                            .to_string();
                        let port = info.get_port();
                        let txt: Vec<(String, String)> = info
                            .get_properties()
                            .iter()
                            .map(|prop| (prop.key().to_string(), prop.val_str().to_string()))
                            .collect();

                        for addr in info.get_addresses_v4() {
                            if let Some(ref hn) = hostname {
                                map.hostnames.entry(*addr).or_insert_with(|| hn.clone());
                            }
                            if seen_services.insert((
                                *addr,
                                service_type.clone(),
                                instance_name.clone(),
                                port,
                            )) {
                                map.services.entry(*addr).or_default().push(MdnsService {
                                    service_type: service_type.clone(),
                                    instance_name: instance_name.clone(),
                                    hostname: hostname.clone(),
                                    port,
                                    txt: txt.clone(),
                                });
                            }
                        }
                    }
                    _ => {}
                }
            }
        }

        for new_ty in new_types {
            if browsed_types.len() < 40 && browsed_types.insert(new_ty.clone()) {
                if let Ok(rx) = daemon.browse(&new_ty) {
                    receivers.push(rx);
                }
            }
        }

        if !any_event {
            std::thread::sleep(Duration::from_millis(40));
        }
    }

    let _ = daemon.shutdown();
    map
}
