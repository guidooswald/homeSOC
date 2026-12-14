use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use base64::Engine as _;
use chrono::Utc;
use reqwest::Client;
use rustls::pki_types::ServerName;
use rustls::ClientConfig;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio_rustls::TlsConnector;

use crate::dhcp_sniffer::DhcpMonitor;
use crate::models::{
    DeepInvestigationProgress, DeepInvestigationRequest, DeepInvestigationResult, DeviceHypothesis,
    DhcpFingerprint, HttpDeepFingerprint, NetbiosInfo, OnlineMacLookup, PortInfo, SecurityFinding,
    SmbInfo, SnmpInfo, UnicastMdnsProbe, WebIntelItem, WsDiscoveryInfo,
};
use crate::scanner::arp::{icmp_ping, infer_os_from_ttl};
use crate::scanner::mobile_id;
use crate::scanner::netbios::query_netbios;
use crate::scanner::ports::{
    clean_banner, extract_html_title, is_http_port, is_tls_port, port_risk_note, probe_banner,
    probe_http, probe_tls_and_http, service_name, CertCaptureVerifier,
};

static ACTIVE_CANCELS: OnceLock<Mutex<HashMap<String, Arc<AtomicBool>>>> = OnceLock::new();

fn cancels_map() -> &'static Mutex<HashMap<String, Arc<AtomicBool>>> {
    ACTIVE_CANCELS.get_or_init(|| Mutex::new(HashMap::new()))
}

pub fn register_investigation_cancel(device_id: &str) -> Arc<AtomicBool> {
    let token = Arc::new(AtomicBool::new(false));
    if let Ok(mut guard) = cancels_map().lock() {
        if let Some(prev) = guard.insert(device_id.to_string(), token.clone()) {
            prev.store(true, Ordering::Relaxed);
        }
    }
    token
}

pub fn cancel_deep_investigation(device_id: &str) -> bool {
    if let Ok(guard) = cancels_map().lock() {
        if let Some(token) = guard.get(device_id) {
            token.store(true, Ordering::Relaxed);
            return true;
        }
    }
    false
}

fn clear_investigation_cancel(device_id: &str, token: &Arc<AtomicBool>) {
    if let Ok(mut guard) = cancels_map().lock() {
        if let Some(existing) = guard.get(device_id) {
            if Arc::ptr_eq(existing, token) {
                guard.remove(device_id);
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn build_investigation_snapshot(
    req: &DeepInvestigationRequest,
    target_ip: Ipv4Addr,
    started_at: &str,
    elapsed_ms: u64,
    cancelled: bool,
    ports_scanned: u32,
    open_ports: &[PortInfo],
    reverse_dns: Option<&str>,
    ping_rtt_ms: Option<u32>,
    ping_ttl: Option<u8>,
    os_hint: Option<&str>,
    netbios: Option<&NetbiosInfo>,
    snmp: Option<&SnmpInfo>,
    ws_discovery: Option<&WsDiscoveryInfo>,
    smb: Option<&SmbInfo>,
    http_fingerprints: &[HttpDeepFingerprint],
    mac_lookup: Option<&OnlineMacLookup>,
    web_intel: &[WebIntelItem],
    port_insights: &[crate::models::PortInsight],
    gateway_ptr: Option<&str>,
    unicast_mdns: Option<&UnicastMdnsProbe>,
    dhcp: Option<&DhcpFingerprint>,
    probe_notes: &[String],
) -> DeepInvestigationResult {
    let hypotheses = synthesize_hypotheses(
        req,
        open_ports,
        http_fingerprints,
        snmp,
        ws_discovery,
        smb,
        os_hint,
        mac_lookup,
        web_intel,
        unicast_mdns,
        dhcp,
    );

    let suggested_category = hypotheses
        .first()
        .filter(|h| h.confidence >= 55)
        .map(|h| h.category.clone());

    let mut findings = crate::scanner::build_findings(
        req.is_gateway,
        req.is_randomized_mac,
        req.trust_status,
        open_ports,
    );
    findings.extend(build_deep_findings(
        snmp,
        smb,
        ws_discovery,
        http_fingerprints,
        open_ports,
    ));

    DeepInvestigationResult {
        device_id: req.device_id.clone(),
        ip: target_ip.to_string(),
        started_at: started_at.to_string(),
        finished_at: Utc::now().to_rfc3339(),
        duration_ms: elapsed_ms,
        cancelled,
        ports_scanned,
        open_ports: open_ports.to_vec(),
        reverse_dns: reverse_dns.map(str::to_string),
        ping_rtt_ms,
        ping_ttl,
        os_hint: os_hint.map(str::to_string),
        netbios: netbios.cloned(),
        snmp: snmp.cloned(),
        ws_discovery: ws_discovery.cloned(),
        smb: smb.cloned(),
        http_fingerprints: http_fingerprints.to_vec(),
        mac_lookup: mac_lookup.cloned(),
        web_intel: web_intel.to_vec(),
        hypotheses,
        suggested_category,
        port_insights: port_insights.to_vec(),
        gateway_ptr: gateway_ptr.map(str::to_string),
        unicast_mdns: unicast_mdns.cloned(),
        dhcp: dhcp.cloned(),
        findings,
        probe_notes: probe_notes.to_vec(),
    }
}

pub async fn run_deep_investigation<F>(
    req: DeepInvestigationRequest,
    cancel: Arc<AtomicBool>,
    dhcp_monitor: Option<Arc<DhcpMonitor>>,
    mut on_progress: F,
) -> Result<DeepInvestigationResult, String>
where
    F: FnMut(DeepInvestigationProgress) + Send,
{
    let target_ip: Ipv4Addr = req
        .ip
        .trim()
        .parse()
        .map_err(|_| format!("Invalid target IPv4 address: '{}'", req.ip))?;

    let started_at = Utc::now().to_rfc3339();
    let timer = Instant::now();
    let mut probe_notes: Vec<String> = Vec::new();
    let mut open_ports: Vec<PortInfo> = Vec::new();
    let mut http_fingerprints: Vec<HttpDeepFingerprint> = Vec::new();
    let mut port_insights: Vec<crate::models::PortInsight> = Vec::new();

    // Stage 1: Fast LAN protocol & mobile identity probes (~1s)
    on_progress(DeepInvestigationProgress {
        device_id: req.device_id.clone(),
        stage: "protocol_probes".to_string(),
        message: "Probing SNMP v2c, WS-Discovery/ONVIF, SMB2, NetBIOS, ICMP & mobile signals..."
            .to_string(),
        percent: 2,
        ports_scanned: 0,
        total_ports: 65535,
        open_ports_found: 0,
        partial: None,
    });

    let (snmp, ws_discovery, smb, ping_res, rdns, nb_fresh) = if !cancel.load(Ordering::Relaxed) {
        let snmp_fut = probe_snmp_v2c(target_ip);
        let wsd_fut = probe_ws_discovery(target_ip);
        let smb_fut = probe_smb2_negotiate(target_ip);
        let ping_fut = tokio::task::spawn_blocking(move || icmp_ping(target_ip, 800));
        let dns_fut = tokio::task::spawn_blocking(move || {
            dns_lookup::lookup_addr(&IpAddr::V4(target_ip))
                .ok()
                .filter(|h| !h.is_empty() && h != &target_ip.to_string())
        });
        let nb_fut = tokio::task::spawn_blocking(move || query_netbios(target_ip));

        let (snmp, wsd, smb, ping_r, dns_r, nb_r) =
            tokio::join!(snmp_fut, wsd_fut, smb_fut, ping_fut, dns_fut, nb_fut);

        (
            snmp,
            wsd,
            smb,
            ping_r.ok().flatten(),
            dns_r.ok().flatten(),
            nb_r.ok().flatten(),
        )
    } else {
        (None, None, None, None, None, None)
    };

    let ping_rtt_ms = ping_res.as_ref().map(|p| p.rtt_ms);
    let ping_ttl = ping_res.as_ref().map(|p| p.ttl);
    let mut os_hint = smb
        .as_ref()
        .and_then(|s| s.os_guess.clone())
        .or_else(|| ping_ttl.map(|ttl| infer_os_from_ttl(ttl).to_string()))
        .or_else(|| req.os_hint.clone());
    let netbios = nb_fresh.or_else(|| req.netbios.clone());
    let mut reverse_dns = rdns.or_else(|| req.hostname.clone());

    let mut gateway_ptr: Option<String> = None;
    let mut unicast_mdns: Option<UnicastMdnsProbe> = None;
    let mut dhcp: Option<DhcpFingerprint> = None;

    if !cancel.load(Ordering::Relaxed)
        && mobile_id::needs_mobile_identity_probe(
            req.is_gateway,
            req.is_randomized_mac,
            reverse_dns.as_deref(),
            None,
            netbios.as_ref(),
            req.upnp.as_ref(),
            &open_ports,
            os_hint.as_deref(),
            ping_ttl,
            &req.mdns_services,
        )
    {
        let gateway_ip_parsed = req
            .gateway_ip
            .as_deref()
            .and_then(|s| s.trim().parse::<Ipv4Addr>().ok());
        let need_gw_ptr = reverse_dns.is_none();
        let (gw_res, umdns_res) = tokio::join!(
            async {
                if need_gw_ptr {
                    if let Some(gw) = gateway_ip_parsed {
                        mobile_id::query_gateway_ptr(gw, target_ip).await
                    } else {
                        None
                    }
                } else {
                    None
                }
            },
            mobile_id::probe_unicast_mdns(target_ip)
        );

        dhcp = dhcp_monitor
            .as_ref()
            .and_then(|m| m.lookup(req.mac.as_deref(), Some(&target_ip.to_string())));

        if let Some(ref gptr) = gw_res {
            probe_notes.push(format!("Gateway DNS PTR returned hostname: {gptr}"));
            if reverse_dns.is_none() {
                reverse_dns = Some(gptr.clone());
            }
        }
        gateway_ptr = gw_res;

        if reverse_dns.is_none() {
            if let Some(dhn) = dhcp.as_ref().and_then(|d| d.hostname.clone()) {
                reverse_dns = Some(dhn);
            }
        }
        if let Some(specific_os) = umdns_res
            .as_ref()
            .and_then(|u| u.os_guess.clone())
            .or_else(|| dhcp.as_ref().and_then(|d| d.os_guess.clone()))
        {
            os_hint = Some(specific_os);
        }
        unicast_mdns = umdns_res;
    }

    let snap_stage1 = build_investigation_snapshot(
        &req,
        target_ip,
        &started_at,
        timer.elapsed().as_millis() as u64,
        cancel.load(Ordering::Relaxed),
        0,
        &open_ports,
        reverse_dns.as_deref(),
        ping_rtt_ms,
        ping_ttl,
        os_hint.as_deref(),
        netbios.as_ref(),
        snmp.as_ref(),
        ws_discovery.as_ref(),
        smb.as_ref(),
        &http_fingerprints,
        None,
        &[],
        &port_insights,
        gateway_ptr.as_deref(),
        unicast_mdns.as_ref(),
        dhcp.as_ref(),
        &probe_notes,
    );

    on_progress(DeepInvestigationProgress {
        device_id: req.device_id.clone(),
        stage: "protocol_probes".to_string(),
        message: "LAN protocol & mobile probes complete — streaming initial dossier..."
            .to_string(),
        percent: 14,
        ports_scanned: 0,
        total_ports: 65535,
        open_ports_found: 0,
        partial: Some(Box::new(snap_stage1)),
    });

    // Stage 2: Fast Internet OSINT lookups (~1-2s)
    on_progress(DeepInvestigationProgress {
        device_id: req.device_id.clone(),
        stage: "web_intel".to_string(),
        message: "Querying online MAC registry, DuckDuckGo, Wikipedia & Wikidata...".to_string(),
        percent: 16,
        ports_scanned: 0,
        total_ports: 65535,
        open_ports_found: 0,
        partial: None,
    });

    let (mut mac_lookup, mut web_intel, intel_notes) = if !cancel.load(Ordering::Relaxed) {
        query_internet_intel(
            &req,
            &open_ports,
            &http_fingerprints,
            snmp.as_ref(),
            ws_discovery.as_ref(),
        )
        .await
    } else {
        (None, Vec::new(), Vec::new())
    };
    probe_notes.extend(intel_notes);

    let snap_stage2 = build_investigation_snapshot(
        &req,
        target_ip,
        &started_at,
        timer.elapsed().as_millis() as u64,
        cancel.load(Ordering::Relaxed),
        0,
        &open_ports,
        reverse_dns.as_deref(),
        ping_rtt_ms,
        ping_ttl,
        os_hint.as_deref(),
        netbios.as_ref(),
        snmp.as_ref(),
        ws_discovery.as_ref(),
        smb.as_ref(),
        &http_fingerprints,
        mac_lookup.as_ref(),
        &web_intel,
        &port_insights,
        gateway_ptr.as_deref(),
        unicast_mdns.as_ref(),
        dhcp.as_ref(),
        &probe_notes,
    );

    on_progress(DeepInvestigationProgress {
        device_id: req.device_id.clone(),
        stage: "web_intel".to_string(),
        message: format!(
            "Internet intel ready ({} match(es)). Starting 65,535-port TCP sweep...",
            web_intel.len()
        ),
        percent: 28,
        ports_scanned: 0,
        total_ports: 65535,
        open_ports_found: 0,
        partial: Some(Box::new(snap_stage2)),
    });

    // Stage 3: Full 65,535 TCP port sweep using 512 worker tasks
    let next_port = Arc::new(AtomicU32::new(1));
    let scanned_count = Arc::new(AtomicU32::new(0));
    let open_ports_live = Arc::new(AtomicUsize::new(0));
    let open_port_list = Arc::new(Mutex::new(Vec::<u16>::new()));

    let worker_count = 512usize;
    let mut handles = Vec::with_capacity(worker_count);
    for _ in 0..worker_count {
        let next_port = next_port.clone();
        let scanned_count = scanned_count.clone();
        let open_ports_live = open_ports_live.clone();
        let open_port_list = open_port_list.clone();
        let cancel = cancel.clone();

        handles.push(tokio::spawn(async move {
            loop {
                if cancel.load(Ordering::Relaxed) {
                    break;
                }
                let p = next_port.fetch_add(1, Ordering::Relaxed);
                if p > 65535 {
                    break;
                }
                let port = p as u16;
                let addr = SocketAddr::new(IpAddr::V4(target_ip), port);
                if let Ok(Ok(stream)) =
                    tokio::time::timeout(Duration::from_millis(180), TcpStream::connect(addr)).await
                {
                    drop(stream);
                    open_ports_live.fetch_add(1, Ordering::Relaxed);
                    if let Ok(mut guard) = open_port_list.lock() {
                        guard.push(port);
                    }
                }
                scanned_count.fetch_add(1, Ordering::Relaxed);
            }
        }));
    }

    let mut last_reported = 0u32;
    let mut last_open_reported = 0usize;
    loop {
        if handles.iter().all(|h| h.is_finished()) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(120)).await;
        let done = scanned_count.load(Ordering::Relaxed).min(65535);
        let open_now = open_ports_live.load(Ordering::Relaxed);
        let has_new_open = open_now > last_open_reported;

        if has_new_open || done.saturating_sub(last_reported) >= 2048 || cancel.load(Ordering::Relaxed)
        {
            last_reported = done;
            let pct = 30 + ((done as f64 / 65535.0) * 54.0).round() as u8;

            let partial = if has_new_open {
                last_open_reported = open_now;
                let mut live_nums = open_port_list
                    .lock()
                    .map(|g| g.clone())
                    .unwrap_or_default();
                live_nums.sort_unstable();
                live_nums.dedup();
                open_ports = live_nums
                    .iter()
                    .map(|&port| PortInfo {
                        port,
                        protocol: "tcp".to_string(),
                        service: service_name(port).to_string(),
                        banner: None,
                        http_status: None,
                        http_server: None,
                        http_title: None,
                        tls: None,
                        risk_note: port_risk_note(port).map(str::to_string),
                    })
                    .collect();

                Some(Box::new(build_investigation_snapshot(
                    &req,
                    target_ip,
                    &started_at,
                    timer.elapsed().as_millis() as u64,
                    cancel.load(Ordering::Relaxed),
                    done,
                    &open_ports,
                    reverse_dns.as_deref(),
                    ping_rtt_ms,
                    ping_ttl,
                    os_hint.as_deref(),
                    netbios.as_ref(),
                    snmp.as_ref(),
                    ws_discovery.as_ref(),
                    smb.as_ref(),
                    &http_fingerprints,
                    mac_lookup.as_ref(),
                    &web_intel,
                    &port_insights,
                    gateway_ptr.as_deref(),
                    unicast_mdns.as_ref(),
                    dhcp.as_ref(),
                    &probe_notes,
                )))
            } else {
                None
            };

            on_progress(DeepInvestigationProgress {
                device_id: req.device_id.clone(),
                stage: "port_sweep".to_string(),
                message: format!("TCP sweep {done}/65,535 ({open_now} open)"),
                percent: pct.min(84),
                ports_scanned: done,
                total_ports: 65535,
                open_ports_found: open_now,
                partial,
            });
        }
    }

    for h in handles {
        let _ = h.await;
    }

    let ports_scanned = scanned_count.load(Ordering::Relaxed).min(65535);
    let cancelled = cancel.load(Ordering::Relaxed);
    let mut discovered_ports = open_port_list
        .lock()
        .map(|g| g.clone())
        .unwrap_or_default();
    discovered_ports.sort_unstable();
    discovered_ports.dedup();

    // Ensure open_ports reflects any ports found right at the end of the sweep (including on cancel)
    open_ports = discovered_ports
        .iter()
        .map(|&port| PortInfo {
            port,
            protocol: "tcp".to_string(),
            service: service_name(port).to_string(),
            banner: None,
            http_status: None,
            http_server: None,
            http_title: None,
            tls: None,
            risk_note: port_risk_note(port).map(str::to_string),
        })
        .collect();

    // Stage 4: Deep probe on every discovered open port (capped at 128)
    if !cancelled && !discovered_ports.is_empty() {
        on_progress(DeepInvestigationProgress {
            device_id: req.device_id.clone(),
            stage: "service_probe".to_string(),
            message: format!(
                "Probing banners, TLS certificates & HTTP fingerprints ({} open ports)...",
                discovered_ports.len()
            ),
            percent: 85,
            ports_scanned,
            total_ports: 65535,
            open_ports_found: discovered_ports.len(),
            partial: None,
        });

        let max_probe_ports = 128usize;
        if discovered_ports.len() > max_probe_ports {
            probe_notes.push(format!(
                "Open ports truncated for banner/HTTP deep probing ({} found, probed first {}).",
                discovered_ports.len(),
                max_probe_ports
            ));
        }

        let probe_targets: Vec<u16> = discovered_ports.iter().copied().take(max_probe_ports).collect();
        let probe_sem = Arc::new(tokio::sync::Semaphore::new(24));
        let mut port_tasks = Vec::with_capacity(probe_targets.len());

        for port in probe_targets {
            let sem = probe_sem.clone();
            let cancel = cancel.clone();
            port_tasks.push(tokio::spawn(async move {
                let _permit = sem.acquire().await.ok()?;
                if cancel.load(Ordering::Relaxed) {
                    return None;
                }
                Some(deep_probe_single_port(target_ip, port).await)
            }));
        }

        let mut probed_ports = Vec::new();
        for task in port_tasks {
            if let Ok(Some(info)) = task.await {
                probed_ports.push(info);
            }
        }
        if !probed_ports.is_empty() {
            probed_ports.sort_by_key(|p| p.port);
            open_ports = probed_ports;
        }

        let http_ports: Vec<(u16, bool)> = open_ports
            .iter()
            .filter(|p| {
                p.http_status.is_some()
                    || is_http_port(p.port)
                    || (is_tls_port(p.port) && p.tls.is_some())
            })
            .take(8)
            .map(|p| (p.port, is_tls_port(p.port) || p.tls.is_some()))
            .collect();

        if !http_ports.is_empty() && !cancel.load(Ordering::Relaxed) {
            let mut http_tasks = Vec::with_capacity(http_ports.len());
            for (port, use_tls) in http_ports {
                http_tasks.push(tokio::spawn(async move {
                    probe_http_deep(target_ip, port, use_tls).await
                }));
            }
            for task in http_tasks {
                if let Ok(Some(fp)) = task.await {
                    http_fingerprints.push(fp);
                }
            }
            http_fingerprints.sort_by_key(|f| f.port);
        }

        let snap_stage4 = build_investigation_snapshot(
            &req,
            target_ip,
            &started_at,
            timer.elapsed().as_millis() as u64,
            cancel.load(Ordering::Relaxed),
            ports_scanned,
            &open_ports,
            reverse_dns.as_deref(),
            ping_rtt_ms,
            ping_ttl,
            os_hint.as_deref(),
            netbios.as_ref(),
            snmp.as_ref(),
            ws_discovery.as_ref(),
            smb.as_ref(),
            &http_fingerprints,
            mac_lookup.as_ref(),
            &web_intel,
            &port_insights,
            gateway_ptr.as_deref(),
            unicast_mdns.as_ref(),
            dhcp.as_ref(),
            &probe_notes,
        );

        on_progress(DeepInvestigationProgress {
            device_id: req.device_id.clone(),
            stage: "service_probe".to_string(),
            message: "Banners & HTTP fingerprints captured — analyzing open ports...".to_string(),
            percent: 91,
            ports_scanned,
            total_ports: 65535,
            open_ports_found: open_ports.len(),
            partial: Some(Box::new(snap_stage4)),
        });
    }

    // Stage 5: Open port intelligence & supplemental web intel
    if !cancel.load(Ordering::Relaxed) && !open_ports.is_empty() {
        on_progress(DeepInvestigationProgress {
            device_id: req.device_id.clone(),
            stage: "port_intel".to_string(),
            message: format!(
                "Analyzing {} open ports via IANA, Nmap & web lookup...",
                open_ports.len()
            ),
            percent: 93,
            ports_scanned,
            total_ports: 65535,
            open_ports_found: open_ports.len(),
            partial: None,
        });
        let (analyzed, port_notes) = crate::port_intel::analyze_open_ports(
            &req,
            &open_ports,
            &http_fingerprints,
            smb.as_ref(),
            ws_discovery.as_ref(),
            os_hint.as_deref(),
            mac_lookup.as_ref(),
        )
        .await;
        port_insights = analyzed;
        probe_notes.extend(port_notes);

        for p in &mut open_ports {
            if p.service == "TCP Service" {
                if let Some(ins) = port_insights.iter().find(|i| i.port == p.port && i.confidence >= 60)
                {
                    p.service = ins.best_guess.clone();
                }
            }
        }

        // If early Stage 2 had no product strings to search, leverage newly discovered HTTP/SSH banners.
        if web_intel.is_empty()
            && !cancel.load(Ordering::Relaxed)
            && (!http_fingerprints.is_empty()
                || open_ports
                    .iter()
                    .any(|p| p.banner.as_deref().is_some_and(|b| b.contains("SSH-"))))
        {
            let (ml2, wi2, _) = query_internet_intel(
                &req,
                &open_ports,
                &http_fingerprints,
                snmp.as_ref(),
                ws_discovery.as_ref(),
            )
            .await;
            if mac_lookup.is_none() {
                mac_lookup = ml2;
            }
            if !wi2.is_empty() {
                web_intel = wi2;
            }
        }
    }

    let final_cancelled = cancel.load(Ordering::Relaxed);
    let final_result = build_investigation_snapshot(
        &req,
        target_ip,
        &started_at,
        timer.elapsed().as_millis() as u64,
        final_cancelled,
        ports_scanned,
        &open_ports,
        reverse_dns.as_deref(),
        ping_rtt_ms,
        ping_ttl,
        os_hint.as_deref(),
        netbios.as_ref(),
        snmp.as_ref(),
        ws_discovery.as_ref(),
        smb.as_ref(),
        &http_fingerprints,
        mac_lookup.as_ref(),
        &web_intel,
        &port_insights,
        gateway_ptr.as_deref(),
        unicast_mdns.as_ref(),
        dhcp.as_ref(),
        &probe_notes,
    );

    clear_investigation_cancel(&req.device_id, &cancel);

    on_progress(DeepInvestigationProgress {
        device_id: req.device_id.clone(),
        stage: if final_cancelled { "cancelled" } else { "complete" }.to_string(),
        message: if final_cancelled {
            format!("Investigation cancelled after {ports_scanned} ports.")
        } else {
            format!(
                "Deep investigation complete: {} open ports, {} hypotheses.",
                final_result.open_ports.len(),
                final_result.hypotheses.len()
            )
        },
        percent: 100,
        ports_scanned,
        total_ports: 65535,
        open_ports_found: final_result.open_ports.len(),
        partial: Some(Box::new(final_result.clone())),
    });

    Ok(final_result)
}

async fn deep_probe_single_port(ip: Ipv4Addr, port: u16) -> PortInfo {
    let mut tls = None;
    let mut http_status = None;
    let mut http_server = None;
    let mut http_title = None;
    let mut banner = None;

    if is_tls_port(port) {
        let (t, st, srv, ttl) = probe_tls_and_http(ip, port).await;
        tls = t;
        http_status = st;
        http_server = srv;
        http_title = ttl;
    } else if is_http_port(port) {
        let (st, srv, ttl, b) = probe_http(ip, port).await;
        http_status = st;
        http_server = srv;
        http_title = ttl;
        banner = b;
    } else {
        banner = probe_banner(ip, port).await;
        if banner.is_none() {
            // Many custom LAN ports serve HTTP dashboards without sitting on standard ports.
            let (st, srv, ttl, b) = probe_http(ip, port).await;
            http_status = st;
            http_server = srv;
            http_title = ttl;
            banner = b;
        }
    }

    let svc = if http_status.is_some() && service_name(port) == "TCP Service" {
        if tls.is_some() {
            "https-alt".to_string()
        } else {
            "http-alt".to_string()
        }
    } else {
        service_name(port).to_string()
    };

    PortInfo {
        port,
        protocol: "tcp".to_string(),
        service: svc,
        banner,
        http_status,
        http_server,
        http_title,
        tls,
        risk_note: port_risk_note(port).map(str::to_string),
    }
}

async fn fetch_raw_http(ip: Ipv4Addr, port: u16, path: &str, use_tls: bool) -> Option<Vec<u8>> {
    let addr = SocketAddr::new(IpAddr::V4(ip), port);
    let stream = tokio::time::timeout(Duration::from_millis(800), TcpStream::connect(addr))
        .await
        .ok()?
        .ok()?;
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {ip}:{port}\r\nUser-Agent: HomeSOC/0.1\r\nAccept: */*\r\nConnection: close\r\n\r\n"
    );

    let mut buf = Vec::with_capacity(4096);
    if use_tls {
        let verifier = Arc::new(CertCaptureVerifier {
            captured_der: Arc::new(Mutex::new(None)),
        });
        let config = ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth();
        let connector = TlsConnector::from(Arc::new(config));
        let server_name = ServerName::IpAddress(IpAddr::V4(ip).into());
        let mut tls_stream = tokio::time::timeout(
            Duration::from_millis(1000),
            connector.connect(server_name, stream),
        )
        .await
        .ok()?
        .ok()?;
        tokio::time::timeout(
            Duration::from_millis(600),
            tls_stream.write_all(req.as_bytes()),
        )
        .await
        .ok()?
        .ok()?;
        let mut chunk = [0u8; 2048];
        let _ = tokio::time::timeout(Duration::from_millis(900), async {
            while buf.len() < 65_536 {
                match tls_stream.read(&mut chunk).await {
                    Ok(0) => break,
                    Ok(n) => buf.extend_from_slice(&chunk[..n]),
                    Err(_) => break,
                }
            }
        })
        .await;
    } else {
        let mut tcp = stream;
        tokio::time::timeout(Duration::from_millis(600), tcp.write_all(req.as_bytes()))
            .await
            .ok()?
            .ok()?;
        let mut chunk = [0u8; 2048];
        let _ = tokio::time::timeout(Duration::from_millis(900), async {
            while buf.len() < 65_536 {
                match tcp.read(&mut chunk).await {
                    Ok(0) => break,
                    Ok(n) => buf.extend_from_slice(&chunk[..n]),
                    Err(_) => break,
                }
            }
        })
        .await;
    }

    if buf.is_empty() {
        None
    } else {
        Some(buf)
    }
}

async fn probe_http_deep(
    ip: Ipv4Addr,
    port: u16,
    prefer_tls: bool,
) -> Option<HttpDeepFingerprint> {
    let mut use_tls = prefer_tls;
    let mut raw = fetch_raw_http(ip, port, "/", use_tls).await;
    if raw.is_none() && use_tls {
        use_tls = false;
        raw = fetch_raw_http(ip, port, "/", false).await;
    }
    let raw = raw?;
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|p| (p, 4))
        .or_else(|| raw.windows(2).position(|w| w == b"\n\n").map(|p| (p, 2)));
    let (hdr_bytes, body_bytes) = match split {
        Some((p, sep)) => (&raw[..p], &raw[p + sep..]),
        None => (&raw[..], &[][..]),
    };

    let hdr_text = String::from_utf8_lossy(hdr_bytes);
    if !hdr_text.starts_with("HTTP/") {
        return None;
    }

    let status = hdr_text
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok());

    let mut server = None;
    let mut powered_by = None;
    let mut www_authenticate = None;
    let mut location = None;
    let mut cookie_names = Vec::new();

    for line in hdr_text.lines().skip(1) {
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        let key = k.trim().to_ascii_lowercase();
        let val = v.trim();
        if val.is_empty() {
            continue;
        }
        match key.as_str() {
            "server" => server = Some(val.chars().take(120).collect()),
            "x-powered-by" => powered_by = Some(val.chars().take(120).collect()),
            "www-authenticate" => www_authenticate = Some(val.chars().take(120).collect()),
            "location" => location = Some(val.chars().take(160).collect()),
            "set-cookie" => {
                if let Some(name) = val.split('=').next().map(str::trim) {
                    if !name.is_empty() && !cookie_names.iter().any(|c| c == name) {
                        cookie_names.push(name.chars().take(60).collect());
                    }
                }
            }
            _ => {}
        }
    }

    let body_text = String::from_utf8_lossy(body_bytes);
    let title = extract_html_title(&body_text);
    let generator = extract_meta_generator(&body_text);

    // Fetch /favicon.ico and compute Shodan MurmurHash3 + SHA-256
    let mut favicon_mmh3 = None;
    let mut favicon_sha256 = None;
    if let Some(fav_raw) = fetch_raw_http(ip, port, "/favicon.ico", use_tls).await {
        if let Some((fp, fsep)) = fav_raw
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .map(|p| (p, 4))
            .or_else(|| fav_raw.windows(2).position(|w| w == b"\n\n").map(|p| (p, 2)))
        {
            let fhdr = String::from_utf8_lossy(&fav_raw[..fp]);
            let fstatus = fhdr
                .lines()
                .next()
                .and_then(|l| l.split_whitespace().nth(1))
                .and_then(|c| c.parse::<u16>().ok());
            let fbody = &fav_raw[fp + fsep..];
            let looks_html = fbody.starts_with(b"<html")
                || fbody.starts_with(b"<!DOCTYPE")
                || fbody.starts_with(b"<HTML");
            if fstatus == Some(200) && !fbody.is_empty() && !looks_html {
                favicon_mmh3 = Some(compute_shodan_favicon_mmh3(fbody));
                let digest = Sha256::digest(fbody);
                favicon_sha256 = Some(
                    digest
                        .iter()
                        .map(|b| format!("{b:02x}"))
                        .collect::<Vec<_>>()
                        .join(""),
                );
            }
        }
    }

    Some(HttpDeepFingerprint {
        port,
        scheme: if use_tls { "https" } else { "http" }.to_string(),
        status,
        server,
        powered_by,
        www_authenticate,
        title,
        generator,
        location,
        cookie_names,
        favicon_mmh3,
        favicon_sha256,
    })
}

fn extract_meta_generator(html: &str) -> Option<String> {
    let lower = html.to_ascii_lowercase();
    let mut offset = 0usize;
    while let Some(pos) = lower[offset..].find("<meta") {
        let start = offset + pos;
        let Some(end_rel) = lower[start..].find('>') else {
            break;
        };
        let tag = &html[start..start + end_rel + 1];
        let tag_lower = &lower[start..start + end_rel + 1];
        if tag_lower.contains("name=\"generator\"") || tag_lower.contains("name='generator'") {
            if let Some(val) = extract_attr_value(tag, "content") {
                return Some(val.chars().take(120).collect());
            }
        }
        offset = start + end_rel + 1;
    }
    None
}

fn extract_attr_value(tag: &str, attr: &str) -> Option<String> {
    let lower = tag.to_ascii_lowercase();
    let needle_dq = format!("{attr}=\"");
    if let Some(pos) = lower.find(&needle_dq) {
        let start = pos + needle_dq.len();
        let end = tag[start..].find('"')?;
        let val = tag[start..start + end].trim();
        if !val.is_empty() {
            return Some(val.to_string());
        }
    }
    let needle_sq = format!("{attr}='");
    if let Some(pos) = lower.find(&needle_sq) {
        let start = pos + needle_sq.len();
        let end = tag[start..].find('\'')?;
        let val = tag[start..start + end].trim();
        if !val.is_empty() {
            return Some(val.to_string());
        }
    }
    None
}

/// Computes Shodan-compatible MurmurHash3 (32-bit x86, seed 0) over Base64 wrapped every 76 chars with `\n`.
pub fn compute_shodan_favicon_mmh3(raw_icon: &[u8]) -> i32 {
    let encoded = BASE64_STANDARD.encode(raw_icon);
    let mut wrapped = String::with_capacity(encoded.len() + encoded.len() / 76 + 2);
    for chunk in encoded.as_bytes().chunks(76) {
        if let Ok(s) = std::str::from_utf8(chunk) {
            wrapped.push_str(s);
            wrapped.push('\n');
        }
    }
    murmurhash3_x86_32(wrapped.as_bytes(), 0) as i32
}

fn murmurhash3_x86_32(data: &[u8], seed: u32) -> u32 {
    let c1: u32 = 0xcc9e2d51;
    let c2: u32 = 0x1b873593;
    let mut h1 = seed;

    let nblocks = data.len() / 4;
    for i in 0..nblocks {
        let off = i * 4;
        let mut k1 = u32::from_le_bytes([data[off], data[off + 1], data[off + 2], data[off + 3]]);
        k1 = k1.wrapping_mul(c1);
        k1 = k1.rotate_left(15);
        k1 = k1.wrapping_mul(c2);

        h1 ^= k1;
        h1 = h1.rotate_left(13);
        h1 = h1.wrapping_mul(5).wrapping_add(0xe6546b64);
    }

    let tail = &data[nblocks * 4..];
    let mut k1: u32 = 0;
    if tail.len() >= 3 {
        k1 ^= (tail[2] as u32) << 16;
    }
    if tail.len() >= 2 {
        k1 ^= (tail[1] as u32) << 8;
    }
    if !tail.is_empty() {
        k1 ^= tail[0] as u32;
        k1 = k1.wrapping_mul(c1);
        k1 = k1.rotate_left(15);
        k1 = k1.wrapping_mul(c2);
        h1 ^= k1;
    }

    h1 ^= data.len() as u32;
    h1 ^= h1 >> 16;
    h1 = h1.wrapping_mul(0x85ebca6b);
    h1 ^= h1 >> 13;
    h1 = h1.wrapping_mul(0xc2b2ae35);
    h1 ^= h1 >> 16;
    h1
}

// =========================================================================
// SNMP v2c UDP 161 Probe & ASN.1 BER Parser
// =========================================================================

fn ber_tlv(tag: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 4);
    out.push(tag);
    if payload.len() < 128 {
        out.push(payload.len() as u8);
    } else if payload.len() <= 255 {
        out.push(0x81);
        out.push(payload.len() as u8);
    } else {
        out.push(0x82);
        out.push((payload.len() >> 8) as u8);
        out.push((payload.len() & 0xff) as u8);
    }
    out.extend_from_slice(payload);
    out
}

fn ber_oid(arcs: &[u32]) -> Vec<u8> {
    let mut body = Vec::new();
    if arcs.len() >= 2 {
        body.push((arcs[0] * 40 + arcs[1]) as u8);
        for &arc in &arcs[2..] {
            if arc < 128 {
                body.push(arc as u8);
            } else {
                let mut tmp = Vec::new();
                let mut v = arc;
                tmp.push((v & 0x7f) as u8);
                v >>= 7;
                while v > 0 {
                    tmp.push(((v & 0x7f) as u8) | 0x80);
                    v >>= 7;
                }
                tmp.reverse();
                body.extend_from_slice(&tmp);
            }
        }
    }
    ber_tlv(0x06, &body)
}

pub fn build_snmp_v2c_get_request(community: &str, request_id: u32) -> Vec<u8> {
    let oids: [&[u32]; 5] = [
        &[1, 3, 6, 1, 2, 1, 1, 1, 0], // sysDescr
        &[1, 3, 6, 1, 2, 1, 1, 2, 0], // sysObjectID
        &[1, 3, 6, 1, 2, 1, 1, 4, 0], // sysContact
        &[1, 3, 6, 1, 2, 1, 1, 5, 0], // sysName
        &[1, 3, 6, 1, 2, 1, 1, 6, 0], // sysLocation
    ];

    let mut varbind_list_body = Vec::new();
    for oid in oids {
        let mut vb = ber_oid(oid);
        vb.extend_from_slice(&[0x05, 0x00]); // NULL
        varbind_list_body.extend_from_slice(&ber_tlv(0x30, &vb));
    }
    let varbind_list = ber_tlv(0x30, &varbind_list_body);

    let req_bytes = request_id.to_be_bytes();
    let mut pdu_body = Vec::new();
    pdu_body.extend_from_slice(&ber_tlv(0x02, &req_bytes)); // request-id
    pdu_body.extend_from_slice(&ber_tlv(0x02, &[0x00])); // error-status = 0
    pdu_body.extend_from_slice(&ber_tlv(0x02, &[0x00])); // error-index = 0
    pdu_body.extend_from_slice(&varbind_list);
    let pdu = ber_tlv(0xA0, &pdu_body); // GetRequest-PDU

    let mut msg_body = Vec::new();
    msg_body.extend_from_slice(&ber_tlv(0x02, &[0x01])); // version = 1 (SNMPv2c)
    msg_body.extend_from_slice(&ber_tlv(0x04, community.as_bytes()));
    msg_body.extend_from_slice(&pdu);
    ber_tlv(0x30, &msg_body)
}

fn read_ber_tlv(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let &tag = input.first()?;
    let &len_byte = input.get(1)?;
    let (len, hdr_len) = if len_byte < 0x80 {
        (len_byte as usize, 2usize)
    } else {
        let n = (len_byte & 0x7f) as usize;
        if n == 0 || n > 4 || input.len() < 2 + n {
            return None;
        }
        let mut val = 0usize;
        for &b in &input[2..2 + n] {
            val = (val << 8) | (b as usize);
        }
        (val, 2 + n)
    };
    let end = hdr_len.checked_add(len)?;
    if end > input.len() {
        return None;
    }
    Some((tag, &input[hdr_len..end], &input[end..]))
}

fn decode_ber_oid(bytes: &[u8]) -> Option<String> {
    let &first = bytes.first()?;
    let mut arcs = vec![(first / 40) as u32, (first % 40) as u32];
    let mut cur = 0u32;
    for &b in &bytes[1..] {
        cur = (cur << 7) | ((b & 0x7f) as u32);
        if b & 0x80 == 0 {
            arcs.push(cur);
            cur = 0;
        }
    }
    Some(
        arcs.into_iter()
            .map(|a| a.to_string())
            .collect::<Vec<_>>()
            .join("."),
    )
}

pub fn parse_snmp_v2c_response(packet: &[u8]) -> Option<SnmpInfo> {
    let (msg_tag, mut msg_body, _) = read_ber_tlv(packet)?;
    if msg_tag != 0x30 {
        return None;
    }
    let (_, _, rest) = read_ber_tlv(msg_body)?; // version
    msg_body = rest;
    let (_, _, rest) = read_ber_tlv(msg_body)?; // community
    msg_body = rest;
    let (pdu_tag, mut pdu_body, _) = read_ber_tlv(msg_body)?;
    if pdu_tag != 0xA2 {
        return None;
    }
    let (_, _, rest) = read_ber_tlv(pdu_body)?; // request-id
    pdu_body = rest;
    let (_, _, rest) = read_ber_tlv(pdu_body)?; // error-status
    pdu_body = rest;
    let (_, _, rest) = read_ber_tlv(pdu_body)?; // error-index
    pdu_body = rest;
    let (vbl_tag, mut vbl_body, _) = read_ber_tlv(pdu_body)?;
    if vbl_tag != 0x30 {
        return None;
    }

    let mut info = SnmpInfo::default();
    let mut any_field = false;
    while !vbl_body.is_empty() {
        let Ok((vb_tag, vb_val, next_vbl)) = read_ber_tlv(vbl_body).ok_or(()) else {
            break;
        };
        vbl_body = next_vbl;
        if vb_tag != 0x30 {
            continue;
        }
        let Some((oid_tag, oid_bytes, val_slice)) = read_ber_tlv(vb_val) else {
            continue;
        };
        if oid_tag != 0x06 {
            continue;
        }
        let Some(oid) = decode_ber_oid(oid_bytes) else {
            continue;
        };
        let Some((val_tag, val_bytes, _)) = read_ber_tlv(val_slice) else {
            continue;
        };
        if val_tag == 0x80 || val_tag == 0x81 || val_tag == 0x82 || val_tag == 0x05 {
            continue;
        }
        let parsed_val = if val_tag == 0x06 {
            decode_ber_oid(val_bytes)
        } else {
            clean_banner(val_bytes).or_else(|| {
                let s = String::from_utf8_lossy(val_bytes).trim().to_string();
                if s.is_empty() {
                    None
                } else {
                    Some(s.chars().take(240).collect())
                }
            })
        };
        let Some(val) = parsed_val else {
            continue;
        };
        match oid.as_str() {
            "1.3.6.1.2.1.1.1.0" => {
                info.sys_descr = Some(val);
                any_field = true;
            }
            "1.3.6.1.2.1.1.2.0" => {
                info.sys_object_id = Some(val);
                any_field = true;
            }
            "1.3.6.1.2.1.1.4.0" => {
                info.sys_contact = Some(val);
                any_field = true;
            }
            "1.3.6.1.2.1.1.5.0" => {
                info.sys_name = Some(val);
                any_field = true;
            }
            "1.3.6.1.2.1.1.6.0" => {
                info.sys_location = Some(val);
                any_field = true;
            }
            _ => {}
        }
    }

    if any_field {
        Some(info)
    } else {
        None
    }
}

async fn probe_snmp_v2c(ip: Ipv4Addr) -> Option<SnmpInfo> {
    let sock = UdpSocket::bind("0.0.0.0:0").await.ok()?;
    let pkt = build_snmp_v2c_get_request("public", 0x4853_0001);
    sock.send_to(&pkt, SocketAddr::new(IpAddr::V4(ip), 161))
        .await
        .ok()?;
    let mut buf = [0u8; 4096];
    let (n, _) = tokio::time::timeout(Duration::from_millis(900), sock.recv_from(&mut buf))
        .await
        .ok()?
        .ok()?;
    parse_snmp_v2c_response(&buf[..n])
}

// =========================================================================
// WS-Discovery / ONVIF UDP 3702 Probe
// =========================================================================

fn extract_xml_tag_text(xml: &str, tag_suffix: &str) -> Option<String> {
    let lower = xml.to_ascii_lowercase();
    let suffix_lower = tag_suffix.to_ascii_lowercase();
    let mut idx = 0usize;
    while let Some(pos) = lower[idx..].find('<') {
        let tag_start = idx + pos;
        let rest = &lower[tag_start + 1..];
        let Some(gt_rel) = rest.find('>') else {
            break;
        };
        let tag_inner = rest[..gt_rel].trim();
        if !tag_inner.starts_with('/') && !tag_inner.starts_with('?') {
            let name_part = tag_inner.split_whitespace().next().unwrap_or("");
            let local = name_part.rsplit(':').next().unwrap_or(name_part);
            if local == suffix_lower && !tag_inner.ends_with('/') {
                let body_start = tag_start + 1 + gt_rel + 1;
                if let Some(close_pos) = lower[body_start..].find("</") {
                    let close_end_rel = lower[body_start + close_pos..].find('>')?;
                    let close_name = lower
                        [body_start + close_pos + 2..body_start + close_pos + close_end_rel]
                        .trim();
                    let close_local = close_name.rsplit(':').next().unwrap_or(close_name);
                    if close_local == suffix_lower {
                        let content = xml[body_start..body_start + close_pos].trim();
                        if !content.is_empty() {
                            return Some(content.to_string());
                        }
                    }
                }
            }
        }
        idx = tag_start + 1;
    }
    None
}

pub fn parse_ws_discovery_xml(xml: &str) -> Option<WsDiscoveryInfo> {
    let types: Vec<String> = extract_xml_tag_text(xml, "Types")
        .map(|s| s.split_whitespace().map(str::to_string).collect())
        .unwrap_or_default();
    let scopes: Vec<String> = extract_xml_tag_text(xml, "Scopes")
        .map(|s| s.split_whitespace().map(str::to_string).collect())
        .unwrap_or_default();
    let xaddrs: Vec<String> = extract_xml_tag_text(xml, "XAddrs")
        .map(|s| s.split_whitespace().map(str::to_string).collect())
        .unwrap_or_default();
    let endpoint_reference = extract_xml_tag_text(xml, "Address");

    if types.is_empty() && scopes.is_empty() && xaddrs.is_empty() && endpoint_reference.is_none() {
        return None;
    }

    Some(WsDiscoveryInfo {
        types,
        scopes,
        xaddrs,
        endpoint_reference,
    })
}

async fn probe_ws_discovery(ip: Ipv4Addr) -> Option<WsDiscoveryInfo> {
    let probe_xml = concat!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>",
        "<e:Envelope xmlns:e=\"http://www.w3.org/2003/05/soap-envelope\" ",
        "xmlns:w=\"http://schemas.xmlsoap.org/ws/2004/08/addressing\" ",
        "xmlns:d=\"http://schemas.xmlsoap.org/ws/2005/04/discovery\">",
        "<e:Header>",
        "<w:MessageID>uuid:11111111-2222-3333-4444-555555555555</w:MessageID>",
        "<w:To>urn:schemas-xmlsoap-org:ws:2005:04:discovery</w:To>",
        "<w:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</w:Action>",
        "</e:Header>",
        "<e:Body><d:Probe/></e:Body>",
        "</e:Envelope>"
    );

    let sock = UdpSocket::bind("0.0.0.0:0").await.ok()?;
    sock.send_to(probe_xml.as_bytes(), SocketAddr::new(IpAddr::V4(ip), 3702))
        .await
        .ok()?;
    let mut buf = [0u8; 8192];
    let (n, _) = tokio::time::timeout(Duration::from_millis(1000), sock.recv_from(&mut buf))
        .await
        .ok()?
        .ok()?;
    let text = String::from_utf8_lossy(&buf[..n]);
    parse_ws_discovery_xml(&text)
}

// =========================================================================
// SMB2 Negotiate TCP 445 Probe
// =========================================================================

pub fn build_smb2_negotiate_packet() -> Vec<u8> {
    let mut smb2 = Vec::with_capacity(112);
    // SMB2 Header (64 bytes)
    smb2.extend_from_slice(&[0xFE, b'S', b'M', b'B']); // ProtocolId
    smb2.extend_from_slice(&64u16.to_le_bytes()); // StructureSize
    smb2.extend_from_slice(&0u16.to_le_bytes()); // CreditCharge
    smb2.extend_from_slice(&0u32.to_le_bytes()); // Status
    smb2.extend_from_slice(&0u16.to_le_bytes()); // Command: Negotiate (0)
    smb2.extend_from_slice(&1u16.to_le_bytes()); // Credits requested
    smb2.extend_from_slice(&0u32.to_le_bytes()); // Flags
    smb2.extend_from_slice(&0u32.to_le_bytes()); // NextCommand
    smb2.extend_from_slice(&1u64.to_le_bytes()); // MessageId
    smb2.extend_from_slice(&0u32.to_le_bytes()); // Reserved
    smb2.extend_from_slice(&0u32.to_le_bytes()); // TreeId
    smb2.extend_from_slice(&0u64.to_le_bytes()); // SessionId
    smb2.extend_from_slice(&[0u8; 16]); // Signature

    // SMB2 Negotiate Request (36 + 5*2 = 46 bytes)
    let dialects: [u16; 5] = [0x0202, 0x0210, 0x0300, 0x0302, 0x0311];
    smb2.extend_from_slice(&36u16.to_le_bytes()); // StructureSize
    smb2.extend_from_slice(&(dialects.len() as u16).to_le_bytes()); // DialectCount
    smb2.extend_from_slice(&1u16.to_le_bytes()); // SecurityMode (signing enabled)
    smb2.extend_from_slice(&0u16.to_le_bytes()); // Reserved
    smb2.extend_from_slice(&0u32.to_le_bytes()); // Capabilities
    smb2.extend_from_slice(&[0x48, 0x53, 0x4F, 0x43, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12]); // ClientGuid
    smb2.extend_from_slice(&0u32.to_le_bytes()); // NegotiateContextOffset
    smb2.extend_from_slice(&0u16.to_le_bytes()); // NegotiateContextCount
    smb2.extend_from_slice(&0u16.to_le_bytes()); // Reserved2
    for d in dialects {
        smb2.extend_from_slice(&d.to_le_bytes());
    }

    let len = smb2.len() as u32;
    let mut frame = Vec::with_capacity(4 + smb2.len());
    frame.push(0x00); // NetBIOS Session Message
    frame.push(((len >> 16) & 0xff) as u8);
    frame.push(((len >> 8) & 0xff) as u8);
    frame.push((len & 0xff) as u8);
    frame.extend_from_slice(&smb2);
    frame
}

pub fn parse_smb2_negotiate_response(frame: &[u8]) -> Option<SmbInfo> {
    if frame.len() < 4 + 64 + 28 {
        return None;
    }
    let smb2 = &frame[4..];
    if &smb2[0..4] != b"\xFESMB" {
        return None;
    }
    let body = &smb2[64..];
    let struct_size = u16::from_le_bytes([body[0], body[1]]);
    if struct_size != 65 {
        return None;
    }
    let security_mode = u16::from_le_bytes([body[2], body[3]]);
    let dialect_code = u16::from_le_bytes([body[4], body[5]]);
    let guid_bytes = &body[8..24];
    let server_guid = Some(format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        guid_bytes[3], guid_bytes[2], guid_bytes[1], guid_bytes[0],
        guid_bytes[5], guid_bytes[4],
        guid_bytes[7], guid_bytes[6],
        guid_bytes[8], guid_bytes[9],
        guid_bytes[10], guid_bytes[11], guid_bytes[12], guid_bytes[13], guid_bytes[14], guid_bytes[15]
    ));

    let (dialect, os_guess) = match dialect_code {
        0x0202 => ("SMB 2.0.2", Some("Windows Vista / Samba / Legacy NAS")),
        0x0210 => ("SMB 2.1", Some("Windows 7 / Server 2008 R2 / NAS")),
        0x0300 => ("SMB 3.0", Some("Windows 8 / Server 2012 / Samba 4.x")),
        0x0302 => ("SMB 3.0.2", Some("Windows 8.1 / Server 2012 R2 / Samba")),
        0x0311 => ("SMB 3.1.1", Some("Windows 10/11 / Server 2016+ / Modern Samba")),
        other => {
            return Some(SmbInfo {
                dialect: format!("SMB 0x{other:04X}"),
                signing_enabled: (security_mode & 0x01) != 0,
                signing_required: (security_mode & 0x02) != 0,
                server_guid,
                os_guess: None,
            })
        }
    };

    Some(SmbInfo {
        dialect: dialect.to_string(),
        signing_enabled: (security_mode & 0x01) != 0,
        signing_required: (security_mode & 0x02) != 0,
        server_guid,
        os_guess: os_guess.map(str::to_string),
    })
}

async fn probe_smb2_negotiate(ip: Ipv4Addr) -> Option<SmbInfo> {
    let addr = SocketAddr::new(IpAddr::V4(ip), 445);
    let mut stream = tokio::time::timeout(Duration::from_millis(450), TcpStream::connect(addr))
        .await
        .ok()?
        .ok()?;
    let pkt = build_smb2_negotiate_packet();
    tokio::time::timeout(Duration::from_millis(600), stream.write_all(&pkt))
        .await
        .ok()?
        .ok()?;
    let mut buf = [0u8; 1024];
    let n = tokio::time::timeout(Duration::from_millis(800), stream.read(&mut buf))
        .await
        .ok()?
        .ok()?;
    parse_smb2_negotiate_response(&buf[..n])
}

// =========================================================================
// Free Internet Intelligence Lookups (MACLookup, DuckDuckGo, Wikipedia, Wikidata)
// =========================================================================

fn strip_html_tags(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut in_tag = false;
    for ch in input.chars() {
        match ch {
            '<' => in_tag = true,
            '>' => in_tag = false,
            _ if !in_tag => out.push(ch),
            _ => {}
        }
    }
    out.replace("&quot;", "\"")
        .replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&#039;", "'")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

fn build_search_queries(
    req: &DeepInvestigationRequest,
    mac_lookup: Option<&OnlineMacLookup>,
    open_ports: &[PortInfo],
    http_fingerprints: &[HttpDeepFingerprint],
    snmp: Option<&SnmpInfo>,
    ws_discovery: Option<&WsDiscoveryInfo>,
) -> Vec<String> {
    let mut queries = Vec::new();
    let mut seen = HashSet::new();
    let mut push_query = |raw: &str| {
        let cleaned = raw
            .replace(|c: char| !c.is_alphanumeric() && !matches!(c, ' ' | '-' | '_' | '.'), " ")
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        let trimmed = cleaned.trim();
        if trimmed.len() >= 3 && seen.insert(trimmed.to_ascii_lowercase()) {
            queries.push(trimmed.chars().take(80).collect::<String>());
        }
    };

    if let Some(u) = &req.upnp {
        let parts: Vec<&str> = [
            u.manufacturer.as_deref(),
            u.model_name.as_deref(),
            u.model_number.as_deref(),
        ]
        .into_iter()
        .flatten()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
        if !parts.is_empty() {
            push_query(&parts.join(" "));
        }
    }

    if let Some(s) = snmp {
        if let Some(descr) = &s.sys_descr {
            let short: String = descr.split_whitespace().take(6).collect::<Vec<_>>().join(" ");
            push_query(&short);
        }
    }

    let company = mac_lookup
        .and_then(|m| m.company.as_deref())
        .or(req.vendor.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty() && *s != "Private / Randomized");
    if let Some(comp) = company {
        push_query(comp);
    }

    for fp in http_fingerprints {
        if let Some(srv) = &fp.server {
            let token = srv.split('/').next().unwrap_or(srv).trim();
            if token.len() >= 3
                && !matches!(
                    token.to_ascii_lowercase().as_str(),
                    "http" | "https" | "httpd" | "server"
                )
            {
                push_query(token);
                break;
            }
        }
    }

    if let Some(wsd) = ws_discovery {
        for scope in &wsd.scopes {
            if let Some(hw) = scope.split("/hardware/").nth(1) {
                push_query(&hw.replace('%', " "));
                break;
            }
            if let Some(name) = scope.split("/name/").nth(1) {
                push_query(&name.replace('%', " "));
                break;
            }
        }
    }

    for p in open_ports {
        if let Some(b) = &p.banner {
            if b.contains("SSH-") {
                if let Some(software) = b.split("SSH-2.0-").nth(1) {
                    push_query(software.split_whitespace().next().unwrap_or(software));
                    break;
                }
            }
        }
    }

    queries.truncate(3);
    queries
}

async fn query_internet_intel(
    req: &DeepInvestigationRequest,
    open_ports: &[PortInfo],
    http_fingerprints: &[HttpDeepFingerprint],
    snmp: Option<&SnmpInfo>,
    ws_discovery: Option<&WsDiscoveryInfo>,
) -> (Option<OnlineMacLookup>, Vec<WebIntelItem>, Vec<String>) {
    let mut notes = Vec::new();
    let client = match Client::builder()
        .user_agent("HomeSOC/0.1 (LAN Security Monitor)")
        .timeout(Duration::from_secs(5))
        .build()
    {
        Ok(c) => c,
        Err(e) => {
            notes.push(format!("Failed to initialize HTTP client for web intel: {e}"));
            return (None, Vec::new(), notes);
        }
    };

    let mac_lookup = if let Some(mac) = req.mac.as_deref().map(str::trim).filter(|m| !m.is_empty()) {
        fetch_mac_lookup(&client, mac, &mut notes).await
    } else {
        None
    };

    let queries = build_search_queries(
        req,
        mac_lookup.as_ref(),
        open_ports,
        http_fingerprints,
        snmp,
        ws_discovery,
    );

    if queries.is_empty() {
        notes.push("No non-PII vendor or hardware identifiers available for internet search.".to_string());
        return (mac_lookup, Vec::new(), notes);
    }

    let mut intel = Vec::new();
    for (idx, query) in queries.iter().enumerate() {
        if idx == 0 {
            let (ddg, wp, wd) = tokio::join!(
                fetch_duckduckgo(&client, query),
                fetch_wikipedia(&client, query),
                fetch_wikidata(&client, query),
            );
            intel.extend(ddg);
            intel.extend(wp);
            intel.extend(wd);
        } else {
            let (wp, wd) = tokio::join!(
                fetch_wikipedia(&client, query),
                fetch_wikidata(&client, query),
            );
            intel.extend(wp);
            intel.extend(wd);
        }
    }

    if intel.is_empty() {
        notes.push(format!(
            "Internet search returned 0 matches for queries: {}",
            queries.join(", ")
        ));
    }

    // Deduplicate by (source, title)
    let mut seen_titles = HashSet::new();
    intel.retain(|item| {
        seen_titles.insert((
            item.source.clone(),
            item.title.to_ascii_lowercase(),
        ))
    });
    intel.truncate(12);

    (mac_lookup, intel, notes)
}

async fn fetch_mac_lookup(
    client: &Client,
    mac: &str,
    notes: &mut Vec<String>,
) -> Option<OnlineMacLookup> {
    // Send only the 24-bit OUI prefix (6 hex chars) to avoid leaking the device's full MAC address.
    let oui_prefix: String = mac
        .chars()
        .filter(|c| c.is_ascii_hexdigit())
        .take(6)
        .collect::<String>()
        .to_ascii_uppercase();
    if oui_prefix.len() < 6 {
        return None;
    }
    let url = format!("https://api.maclookup.app/v2/macs/{oui_prefix}");
    let resp = match client.get(&url).send().await {
        Ok(r) => r,
        Err(e) => {
            notes.push(format!("Online MAC lookup failed ({e})"));
            return None;
        }
    };
    if !resp.status().is_success() {
        notes.push(format!("Online MAC lookup HTTP {}", resp.status()));
        return None;
    }
    let val: serde_json::Value = resp.json().await.ok()?;
    let success = val.get("success").and_then(|v| v.as_bool()).unwrap_or(false);
    if !success {
        return None;
    }
    Some(OnlineMacLookup {
        mac_prefix: val.get("macPrefix").and_then(|v| v.as_str()).map(str::to_string),
        company: val
            .get("company")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(str::to_string),
        address: val
            .get("address")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(str::to_string),
        country: val
            .get("country")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(str::to_string),
        block_type: val
            .get("blockType")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(str::to_string),
        updated: val
            .get("updated")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(str::to_string),
        is_rand: val.get("isRand").and_then(|v| v.as_bool()).unwrap_or(false),
        is_private: val.get("isPrivate").and_then(|v| v.as_bool()).unwrap_or(false),
    })
}

pub(crate) async fn fetch_duckduckgo(client: &Client, query: &str) -> Vec<WebIntelItem> {
    let Ok(resp) = client
        .get("https://api.duckduckgo.com/")
        .query(&[
            ("q", query),
            ("format", "json"),
            ("no_html", "1"),
            ("skip_disambig", "1"),
        ])
        .send()
        .await
    else {
        return Vec::new();
    };
    let Ok(val) = resp.json::<serde_json::Value>().await else {
        return Vec::new();
    };

    let mut out = Vec::new();
    let heading = val
        .get("Heading")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim();
    let abs = val
        .get("AbstractText")
        .or_else(|| val.get("Abstract"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim();
    let abs_url = val
        .get("AbstractURL")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    if !heading.is_empty() && !abs.is_empty() {
        out.push(WebIntelItem {
            source: "DuckDuckGo".to_string(),
            query: query.to_string(),
            title: heading.to_string(),
            snippet: abs.chars().take(260).collect(),
            url: abs_url,
        });
    } else if let Some(topics) = val.get("RelatedTopics").and_then(|v| v.as_array()) {
        for topic in topics.iter().take(2) {
            let text = topic.get("Text").and_then(|v| v.as_str()).unwrap_or("").trim();
            let first_url = topic
                .get("FirstURL")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            if !text.is_empty() {
                let title = text
                    .split(" - ")
                    .next()
                    .unwrap_or(query)
                    .chars()
                    .take(80)
                    .collect();
                out.push(WebIntelItem {
                    source: "DuckDuckGo".to_string(),
                    query: query.to_string(),
                    title,
                    snippet: text.chars().take(260).collect(),
                    url: first_url,
                });
            }
        }
    }
    out
}

pub(crate) async fn fetch_wikipedia(client: &Client, query: &str) -> Vec<WebIntelItem> {
    let Ok(resp) = client
        .get("https://en.wikipedia.org/w/api.php")
        .query(&[
            ("action", "query"),
            ("list", "search"),
            ("srsearch", query),
            ("srlimit", "3"),
            ("format", "json"),
        ])
        .send()
        .await
    else {
        return Vec::new();
    };
    let Ok(val) = resp.json::<serde_json::Value>().await else {
        return Vec::new();
    };
    let Some(items) = val
        .get("query")
        .and_then(|q| q.get("search"))
        .and_then(|s| s.as_array())
    else {
        return Vec::new();
    };

    items
        .iter()
        .filter_map(|item| {
            let title = item.get("title")?.as_str()?.trim().to_string();
            let raw_snippet = item.get("snippet").and_then(|v| v.as_str()).unwrap_or("");
            let pageid = item.get("pageid").and_then(|v| v.as_u64());
            let url = pageid.map(|id| format!("https://en.wikipedia.org/?curid={id}"));
            Some(WebIntelItem {
                source: "Wikipedia".to_string(),
                query: query.to_string(),
                title,
                snippet: strip_html_tags(raw_snippet).chars().take(260).collect(),
                url,
            })
        })
        .collect()
}

async fn fetch_wikidata(client: &Client, query: &str) -> Vec<WebIntelItem> {
    let Ok(resp) = client
        .get("https://www.wikidata.org/w/api.php")
        .query(&[
            ("action", "wbsearchentities"),
            ("search", query),
            ("language", "en"),
            ("format", "json"),
            ("limit", "3"),
        ])
        .send()
        .await
    else {
        return Vec::new();
    };
    let Ok(val) = resp.json::<serde_json::Value>().await else {
        return Vec::new();
    };
    let Some(items) = val.get("search").and_then(|s| s.as_array()) else {
        return Vec::new();
    };

    items
        .iter()
        .filter_map(|item| {
            let label = item.get("label")?.as_str()?.trim().to_string();
            let desc = item
                .get("description")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim()
                .to_string();
            if desc.is_empty() {
                return None;
            }
            let url = item
                .get("concepturi")
                .and_then(|v| v.as_str())
                .map(str::to_string);
            Some(WebIntelItem {
                source: "Wikidata".to_string(),
                query: query.to_string(),
                title: label,
                snippet: desc.chars().take(260).collect(),
                url,
            })
        })
        .collect()
}

// =========================================================================
// Hypothesis Correlation & Extra Findings
// =========================================================================

pub fn synthesize_hypotheses(
    req: &DeepInvestigationRequest,
    open_ports: &[PortInfo],
    http_fingerprints: &[HttpDeepFingerprint],
    snmp: Option<&SnmpInfo>,
    ws_discovery: Option<&WsDiscoveryInfo>,
    smb: Option<&SmbInfo>,
    os_hint: Option<&str>,
    mac_lookup: Option<&OnlineMacLookup>,
    web_intel: &[WebIntelItem],
    unicast_mdns: Option<&UnicastMdnsProbe>,
    dhcp: Option<&DhcpFingerprint>,
) -> Vec<DeviceHypothesis> {
    struct Bucket {
        category: String,
        score: i32,
        evidence: Vec<String>,
        best_label: Option<String>,
    }

    let mut buckets: BTreeMap<String, Bucket> = BTreeMap::new();
    let add_signal = |buckets: &mut BTreeMap<String, Bucket>,
                      key: &str,
                      category: &str,
                      pts: i32,
                      ev: String,
                      label: Option<String>| {
        let entry = buckets.entry(key.to_string()).or_insert_with(|| Bucket {
            category: category.to_string(),
            score: 0,
            evidence: Vec::new(),
            best_label: None,
        });
        entry.score += pts;
        if entry.best_label.is_none() {
            entry.best_label = label;
        }
        if !entry.evidence.iter().any(|x| x == &ev) {
            entry.evidence.push(ev);
        }
    };

    let vendor_str = mac_lookup
        .and_then(|m| m.company.as_deref())
        .or(req.vendor.as_deref())
        .unwrap_or("")
        .to_ascii_lowercase();

    let port_set: HashSet<u16> = open_ports.iter().map(|p| p.port).collect();

    // Gateway / Router
    if req.is_gateway || port_set.contains(&53) && (port_set.contains(&80) || port_set.contains(&443)) {
        let label = req
            .upnp
            .as_ref()
            .and_then(|u| u.model_name.clone().or_else(|| u.friendly_name.clone()))
            .unwrap_or_else(|| "Network Gateway / Router".to_string());
        if req.is_gateway {
            add_signal(
                &mut buckets,
                "router",
                "Router / Gateway",
                80,
                "Host is configured default gateway".to_string(),
                Some(label.clone()),
            );
        }
        if port_set.contains(&53) {
            add_signal(
                &mut buckets,
                "router",
                "Router / Gateway",
                20,
                "DNS resolver open on TCP/53".to_string(),
                Some(label),
            );
        }
    }

    // ONVIF / IP Camera
    if port_set.contains(&554)
        || port_set.contains(&8554)
        || port_set.contains(&3702)
        || ws_discovery
            .map(|w| {
                w.types.iter().any(|t| {
                    let tl = t.to_ascii_lowercase();
                    tl.contains("networkvideotransmitter") || tl.contains("onvif")
                })
            })
            .unwrap_or(false)
    {
        if port_set.contains(&554) || port_set.contains(&8554) {
            add_signal(
                &mut buckets,
                "camera",
                "Camera / IoT",
                55,
                "RTSP video streaming port open (554/8554)".to_string(),
                Some("IP Security Camera / NVR".to_string()),
            );
        }
        if let Some(wsd) = ws_discovery {
            add_signal(
                &mut buckets,
                "camera",
                "Camera / IoT",
                45,
                format!("WS-Discovery responded ({})", wsd.types.join(", ")),
                Some("ONVIF IP Camera / Network Video Device".to_string()),
            );
        }
    }

    // Printer / Scanner
    if port_set.contains(&9100) || port_set.contains(&515) || port_set.contains(&631) {
        add_signal(
            &mut buckets,
            "printer",
            "Printer / Scanner",
            60,
            "Print spooler port open (9100/631/515)".to_string(),
            Some("Network Printer / MFP".to_string()),
        );
    }

    // NAS / Storage
    let is_nas_vendor = vendor_str.contains("synology")
        || vendor_str.contains("qnap")
        || vendor_str.contains("asustor")
        || vendor_str.contains("terramaster")
        || vendor_str.contains("western digital");
    if is_nas_vendor
        || port_set.contains(&5000)
        || port_set.contains(&5001)
        || port_set.contains(&2049)
        || (port_set.contains(&445) && smb.as_ref().and_then(|s| s.os_guess.as_deref()).unwrap_or("").contains("Samba"))
    {
        let pts = if is_nas_vendor || port_set.contains(&5000) || port_set.contains(&5001) {
            55
        } else {
            30
        };
        add_signal(
            &mut buckets,
            "nas",
            "NAS / Storage",
            pts,
            "NAS management/file-sharing ports (445/2049/5000/5001) or storage vendor"
                .to_string(),
            Some("Network Attached Storage (NAS)".to_string()),
        );
    }

    // Apple Device
    if vendor_str.contains("apple") || port_set.contains(&62078) || port_set.contains(&7000) {
        add_signal(
            &mut buckets,
            "apple",
            "Apple Device",
            65,
            "Apple OUI / AirPlay (7000) / lockdown (62078)".to_string(),
            Some("Apple Mac / iPhone / Apple TV".to_string()),
        );
    }

    if let Some(um) = unicast_mdns {
        let model = um.device_model.as_deref().unwrap_or("");
        let os_g = um.os_guess.as_deref().unwrap_or("");
        if os_g.contains("iOS") || os_g.contains("iPadOS") || os_g.contains("Apple") || !model.is_empty() {
            let lbl = if !model.is_empty() {
                format!("Apple Device ({model})")
            } else {
                os_g.to_string()
            };
            let ev = if !model.is_empty() {
                format!("Unicast mDNS TXT model: {model}")
            } else {
                format!("Unicast mDNS probe: {}", um.friendly_name.as_deref().or(um.hostname.as_deref()).unwrap_or("Apple service"))
            };
            add_signal(&mut buckets, "apple", "Apple Device", 75, ev, Some(lbl));
        }
    }

    if let Some(dh) = dhcp {
        let dg = dh.device_guess.as_deref().unwrap_or("");
        let og = dh.os_guess.as_deref().unwrap_or("");
        if og.contains("Android") {
            let ev = dh
                .vendor_class
                .as_deref()
                .map(|vc| format!("DHCP Option 60: {vc}"))
                .or_else(|| dh.hostname.as_deref().map(|h| format!("DHCP Option 12: {h}")))
                .unwrap_or_else(|| "DHCP Option 55 Android signature".to_string());
            add_signal(
                &mut buckets,
                "android_mobile",
                "Mobile / Randomized",
                80,
                ev,
                Some(if dg.is_empty() { "Android Mobile Device".to_string() } else { dg.to_string() }),
            );
        } else if og.contains("iOS") || og.contains("Apple") {
            let ev = dh
                .hostname
                .as_deref()
                .map(|h| format!("DHCP Option 12: {h}"))
                .unwrap_or_else(|| "DHCP Option 55 Apple iOS/macOS signature".to_string());
            add_signal(
                &mut buckets,
                "apple",
                "Apple Device",
                70,
                ev,
                Some(if dg.is_empty() { "Apple iPhone / iPad".to_string() } else { dg.to_string() }),
            );
        }
    }

    // Windows Workstation
    if port_set.contains(&3389)
        || (port_set.contains(&445) && port_set.contains(&135))
        || os_hint.unwrap_or("").contains("Windows")
    {
        add_signal(
            &mut buckets,
            "windows",
            "Windows Workstation",
            55,
            "Windows SMB/RPC/RDP (445/135/3389) or TTL=128 signature".to_string(),
            Some("Windows PC / Server".to_string()),
        );
    }

    // Linux / Server / VM / Proxmox / ESXi
    if port_set.contains(&22)
        || port_set.contains(&8006)
        || port_set.contains(&9090)
        || port_set.contains(&2375)
        || port_set.contains(&2376)
    {
        let label = if port_set.contains(&8006) {
            "Proxmox VE Hypervisor"
        } else {
            "Linux Server / Appliance"
        };
        add_signal(
            &mut buckets,
            "server",
            "Server / Workstation",
            45,
            "SSH (22) or server management port (8006/9090/2375) open".to_string(),
            Some(label.to_string()),
        );
    }

    // Smart Home / IoT
    if port_set.contains(&1883)
        || port_set.contains(&8123)
        || port_set.contains(&8883)
        || vendor_str.contains("espressif")
        || vendor_str.contains("tuya")
        || vendor_str.contains("shelly")
        || vendor_str.contains("signify")
        || vendor_str.contains("philips")
        || vendor_str.contains("sonos")
    {
        add_signal(
            &mut buckets,
            "iot",
            "Smart Home / IoT",
            55,
            "IoT/Smart Home vendor or MQTT/Home Assistant port".to_string(),
            Some("Smart Home / IoT Device".to_string()),
        );
    }

    // Enrich scores with SNMP, HTTP fingerprints, and Web Intel
    if let Some(s) = snmp {
        if let Some(descr) = &s.sys_descr {
            let dl = descr.to_ascii_lowercase();
            let (key, cat, lbl) = if dl.contains("routeros")
                || dl.contains("openwrt")
                || dl.contains("cisco")
                || dl.contains("ubiquiti")
                || dl.contains("fritz")
                || dl.contains("mikrotik")
            {
                ("router", "Router / Gateway", "Managed Router / Switch")
            } else if dl.contains("laserjet") || dl.contains("printer") || dl.contains("epson") {
                ("printer", "Printer / Scanner", "Enterprise / Network Printer")
            } else if dl.contains("synology") || dl.contains("qnap") {
                ("nas", "NAS / Storage", "Synology / QNAP NAS")
            } else {
                ("server", "Server / Workstation", "SNMP-Managed Linux/Unix Host")
            };
            add_signal(
                &mut buckets,
                key,
                cat,
                40,
                format!("SNMP sysDescr: {}", descr.chars().take(90).collect::<String>()),
                Some(lbl.to_string()),
            );
        }
    }

    for fp in http_fingerprints {
        let combined = format!(
            "{} {} {}",
            fp.server.as_deref().unwrap_or(""),
            fp.title.as_deref().unwrap_or(""),
            fp.generator.as_deref().unwrap_or("")
        )
        .to_ascii_lowercase();
        if combined.contains("hikvision")
            || combined.contains("dahua")
            || combined.contains("reolink")
            || combined.contains("axis")
        {
            add_signal(
                &mut buckets,
                "camera",
                "Camera / IoT",
                45,
                format!("HTTP UI signature on port {}: {}", fp.port, combined.trim()),
                Some("IP Surveillance Camera / NVR".to_string()),
            );
        } else if combined.contains("home assistant") {
            add_signal(
                &mut buckets,
                "iot",
                "Smart Home / IoT",
                50,
                format!("HTTP UI title 'Home Assistant' on port {}", fp.port),
                Some("Home Assistant Smart Hub".to_string()),
            );
        } else if combined.contains("proxmox") || combined.contains("truenas") || combined.contains("openmediavault") {
            add_signal(
                &mut buckets,
                "server",
                "Server / Workstation",
                45,
                format!("HTTP management UI on port {}: {}", fp.port, combined.trim()),
                Some("Virtualization / Storage Server".to_string()),
            );
        } else if fp.favicon_mmh3.is_some() {
            if let Some((_, first_bucket)) = buckets.iter_mut().next() {
                first_bucket.evidence.push(format!(
                    "HTTP port {} favicon MMH3={} SHA256={}...",
                    fp.port,
                    fp.favicon_mmh3.unwrap_or_default(),
                    fp.favicon_sha256
                        .as_deref()
                        .unwrap_or("")
                        .chars()
                        .take(12)
                        .collect::<String>()
                ));
            }
        }
    }

    if let Some(first_intel) = web_intel.first() {
        let combined = format!("{} {}", first_intel.title, first_intel.snippet).to_ascii_lowercase();
        if combined.contains("router") || combined.contains("networking") {
            add_signal(
                &mut buckets,
                "router",
                "Router / Gateway",
                15,
                format!("Web intel ({}): {}", first_intel.source, first_intel.title),
                None,
            );
        } else if combined.contains("camera") || combined.contains("surveillance") {
            add_signal(
                &mut buckets,
                "camera",
                "Camera / IoT",
                15,
                format!("Web intel ({}): {}", first_intel.source, first_intel.title),
                None,
            );
        } else if combined.contains("semiconductor")
            || combined.contains("microcontroller")
            || combined.contains("iot")
        {
            add_signal(
                &mut buckets,
                "iot",
                "Smart Home / IoT",
                15,
                format!("Web intel ({}): {}", first_intel.source, first_intel.title),
                None,
            );
        }
    }

    if buckets.is_empty() && req.is_randomized_mac {
        add_signal(
            &mut buckets,
            "mobile",
            "Mobile / Randomized",
            45,
            "Randomized locally administered MAC with minimal open services".to_string(),
            Some("Mobile Phone / Tablet (Privacy MAC)".to_string()),
        );
    }

    let mut result: Vec<DeviceHypothesis> = buckets
        .into_values()
        .map(|b| DeviceHypothesis {
            label: b.best_label.unwrap_or_else(|| b.category.clone()),
            category: b.category,
            confidence: b.score.clamp(10, 99) as u8,
            evidence: b.evidence,
        })
        .collect();
    result.sort_by(|a, b| b.confidence.cmp(&a.confidence));
    result.truncate(5);
    result
}

fn build_deep_findings(
    snmp: Option<&SnmpInfo>,
    smb: Option<&SmbInfo>,
    ws_discovery: Option<&WsDiscoveryInfo>,
    http_fingerprints: &[HttpDeepFingerprint],
    open_ports: &[PortInfo],
) -> Vec<SecurityFinding> {
    let mut out = Vec::new();
    if let Some(s) = snmp {
        if s.sys_descr.is_some() || s.sys_name.is_some() {
            out.push(SecurityFinding {
                severity: "warning".to_string(),
                title: "SNMP v2c responds to default 'public' community".to_string(),
                detail: format!(
                    "UDP/161 disclosed system metadata ({}). Disable SNMP or rotate community strings.",
                    s.sys_descr.as_deref().unwrap_or("sysName exposed")
                ),
            });
        }
    }
    if let Some(smb_info) = smb {
        if !smb_info.signing_required {
            out.push(SecurityFinding {
                severity: "info".to_string(),
                title: "SMB message signing not required".to_string(),
                detail: format!(
                    "Negotiated {} (signing enabled={}, required=false). Enforce SMB signing where supported.",
                    smb_info.dialect, smb_info.signing_enabled
                ),
            });
        }
    }
    if let Some(wsd) = ws_discovery {
        if !wsd.xaddrs.is_empty() {
            out.push(SecurityFinding {
                severity: "info".to_string(),
                title: "WS-Discovery / ONVIF management endpoints exposed".to_string(),
                detail: format!("UDP/3702 advertised endpoints: {}", wsd.xaddrs.join(", ")),
            });
        }
    }
    for fp in http_fingerprints {
        if fp.scheme == "http" {
            if let Some(auth) = &fp.www_authenticate {
                if auth.to_ascii_lowercase().starts_with("basic") {
                    out.push(SecurityFinding {
                        severity: "warning".to_string(),
                        title: format!("HTTP Basic Auth over cleartext port {}", fp.port),
                        detail: format!("Challenge '{}' transmits base64 credentials without TLS.", auth),
                    });
                }
            }
        }
    }
    let extra_high_ports: Vec<u16> = open_ports
        .iter()
        .filter(|p| p.port > 1024 && !crate::scanner::ports::STANDARD_PORTS.contains(&p.port))
        .map(|p| p.port)
        .take(8)
        .collect();
    if !extra_high_ports.is_empty() {
        out.push(SecurityFinding {
            severity: "info".to_string(),
            title: "Non-standard high TCP ports discovered".to_string(),
            detail: format!(
                "Full 65,535 sweep found ports outside default profile: {}",
                extra_high_ports
                    .iter()
                    .map(|p| p.to_string())
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{PortInfo, TrustStatus};

    #[test]
    fn encodes_and_parses_snmp_v2c_response() {
        let req = build_snmp_v2c_get_request("public", 42);
        // Header starts with SEQUENCE (0x30) and contains "public"
        assert_eq!(req[0], 0x30);
        assert!(req.windows(6).any(|w| w == b"public"));

        // Craft a minimal SNMPv2c GetResponse with sysDescr + sysName
        let oid_descr = ber_oid(&[1, 3, 6, 1, 2, 1, 1, 1, 0]);
        let val_descr = ber_tlv(0x04, b"Linux router 6.1 armv7l");
        let mut vb1 = oid_descr;
        vb1.extend_from_slice(&val_descr);
        let vb1_seq = ber_tlv(0x30, &vb1);

        let oid_name = ber_oid(&[1, 3, 6, 1, 2, 1, 1, 5, 0]);
        let val_name = ber_tlv(0x04, b"core-gw");
        let mut vb2 = oid_name;
        vb2.extend_from_slice(&val_name);
        let vb2_seq = ber_tlv(0x30, &vb2);

        let mut vbl = Vec::new();
        vbl.extend_from_slice(&vb1_seq);
        vbl.extend_from_slice(&vb2_seq);
        let vbl_seq = ber_tlv(0x30, &vbl);

        let mut pdu = Vec::new();
        pdu.extend_from_slice(&ber_tlv(0x02, &[42]));
        pdu.extend_from_slice(&ber_tlv(0x02, &[0]));
        pdu.extend_from_slice(&ber_tlv(0x02, &[0]));
        pdu.extend_from_slice(&vbl_seq);
        let resp_pdu = ber_tlv(0xA2, &pdu);

        let mut msg = Vec::new();
        msg.extend_from_slice(&ber_tlv(0x02, &[1]));
        msg.extend_from_slice(&ber_tlv(0x04, b"public"));
        msg.extend_from_slice(&resp_pdu);
        let full = ber_tlv(0x30, &msg);

        let parsed = parse_snmp_v2c_response(&full).expect("should parse SNMPv2c response");
        assert_eq!(parsed.sys_descr.as_deref(), Some("Linux router 6.1 armv7l"));
        assert_eq!(parsed.sys_name.as_deref(), Some("core-gw"));
    }

    #[test]
    fn parses_ws_discovery_probe_match_xml() {
        let xml = r#"
        <SOAP-ENV:Envelope xmlns:d="http://schemas.xmlsoap.org/ws/2005/04/discovery" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing">
          <SOAP-ENV:Body>
            <d:ProbeMatches><d:ProbeMatch>
              <a:EndpointReference><a:Address>urn:uuid:abc-123</a:Address></a:EndpointReference>
              <d:Types>dn:NetworkVideoTransmitter tds:Device</d:Types>
              <d:Scopes>onvif://www.onvif.org/type/video_encoder onvif://www.onvif.org/hardware/IPC-HDW</d:Scopes>
              <d:XAddrs>http://192.168.1.50/onvif/device_service</d:XAddrs>
            </d:ProbeMatch></d:ProbeMatches>
          </SOAP-ENV:Body>
        </SOAP-ENV:Envelope>"#;

        let parsed = parse_ws_discovery_xml(xml).expect("should parse WS-Discovery XML");
        assert_eq!(
            parsed.types,
            vec!["dn:NetworkVideoTransmitter", "tds:Device"]
        );
        assert_eq!(parsed.endpoint_reference.as_deref(), Some("urn:uuid:abc-123"));
        assert_eq!(
            parsed.xaddrs,
            vec!["http://192.168.1.50/onvif/device_service"]
        );
    }

    #[test]
    fn parses_smb2_negotiate_response() {
        let req = build_smb2_negotiate_packet();
        assert_eq!(&req[4..8], b"\xFESMB");

        let mut resp = vec![0u8; 4 + 64 + 64];
        resp[4..8].copy_from_slice(b"\xFESMB");
        // Response StructureSize = 65
        resp[4 + 64..4 + 66].copy_from_slice(&65u16.to_le_bytes());
        // SecurityMode = 0x03 (enabled + required)
        resp[4 + 66..4 + 68].copy_from_slice(&0x0003u16.to_le_bytes());
        // Dialect = 0x0311 (SMB 3.1.1)
        resp[4 + 68..4 + 70].copy_from_slice(&0x0311u16.to_le_bytes());

        let parsed = parse_smb2_negotiate_response(&resp).expect("should parse SMB2 response");
        assert_eq!(parsed.dialect, "SMB 3.1.1");
        assert!(parsed.signing_enabled);
        assert!(parsed.signing_required);
    }

    #[test]
    fn computes_mmh3_and_synthesizes_hypotheses() {
        // Known deterministic MMH3 hash check (self-consistent across runs)
        let mmh3 = compute_shodan_favicon_mmh3(b"HOMESOC_ICON");
        assert_ne!(mmh3, 0);

        let req = DeepInvestigationRequest {
            device_id: "00:11:22:33:44:55".into(),
            ip: "192.168.1.50".into(),
            mac: Some("00:11:22:33:44:55".into()),
            vendor: Some("Hikvision".into()),
            hostname: None,
            display_name: None,
            os_hint: None,
            is_gateway: false,
            is_randomized_mac: false,
            trust_status: TrustStatus::Unknown,
            upnp: None,
            netbios: None,
            mdns_services: Vec::new(),
            gateway_ip: None,
        };
        let ports = vec![PortInfo {
            port: 554,
            protocol: "tcp".into(),
            service: "rtsp".into(),
            banner: Some("RTSP/1.0 200 OK".into()),
            http_status: None,
            http_server: None,
            http_title: None,
            tls: None,
            risk_note: None,
        }];
        let wsd = WsDiscoveryInfo {
            types: vec!["dn:NetworkVideoTransmitter".into()],
            scopes: vec![],
            xaddrs: vec!["http://192.168.1.50/onvif/device_service".into()],
            endpoint_reference: None,
        };
        let hyps = synthesize_hypotheses(
            &req,
            &ports,
            &[],
            None,
            Some(&wsd),
            None,
            None,
            None,
            &[],
            None,
            None,
        );
        assert!(!hyps.is_empty());
        assert_eq!(hyps[0].category, "Camera / IoT");
    }
}
