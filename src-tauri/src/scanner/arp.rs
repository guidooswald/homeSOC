use std::net::Ipv4Addr;
use std::time::Instant;

use windows_sys::Win32::Foundation::{HANDLE, INVALID_HANDLE_VALUE, NO_ERROR};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    IcmpCloseHandle, IcmpCreateFile, IcmpSendEcho, SendARP,
};

#[cfg(target_pointer_width = "64")]
use windows_sys::Win32::NetworkManagement::IpHelper::ICMP_ECHO_REPLY32 as IcmpReply;
#[cfg(not(target_pointer_width = "64"))]
use windows_sys::Win32::NetworkManagement::IpHelper::ICMP_ECHO_REPLY as IcmpReply;

#[derive(Debug, Clone)]
pub struct ArpHit {
    pub ip: Ipv4Addr,
    pub mac: String,
    pub rtt_ms: u32,
}

#[derive(Debug, Clone)]
pub struct PingResult {
    pub rtt_ms: u32,
    pub ttl: u8,
}

pub fn send_arp(target: Ipv4Addr, src_ip: Option<Ipv4Addr>) -> Option<ArpHit> {
    let dest_ip = u32::from_ne_bytes(target.octets());
    let src = src_ip.map(|ip| u32::from_ne_bytes(ip.octets())).unwrap_or(0);
    let mut mac_buf = [0u8; 8];
    let mut mac_len: u32 = 6;

    let started = Instant::now();
    let status = unsafe {
        SendARP(
            dest_ip,
            src,
            mac_buf.as_mut_ptr() as *mut core::ffi::c_void,
            &mut mac_len,
        )
    };
    let rtt_ms = started.elapsed().as_millis() as u32;

    if status == NO_ERROR && mac_len >= 6 {
        let mac = format!(
            "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
            mac_buf[0], mac_buf[1], mac_buf[2], mac_buf[3], mac_buf[4], mac_buf[5]
        );
        if mac == "00:00:00:00:00:00" {
            return None;
        }
        Some(ArpHit {
            ip: target,
            mac,
            rtt_ms,
        })
    } else {
        None
    }
}

pub fn icmp_ping(target: Ipv4Addr, timeout_ms: u32) -> Option<PingResult> {
    let handle: HANDLE = unsafe { IcmpCreateFile() };
    if handle == INVALID_HANDLE_VALUE || handle.is_null() {
        return None;
    }

    let payload = b"HOMESOC_PING";
    let reply_size = std::mem::size_of::<IcmpReply>() + payload.len() + 64;
    let mut reply_buf = vec![0u8; reply_size];
    let dest_addr = u32::from_ne_bytes(target.octets());

    let count = unsafe {
        IcmpSendEcho(
            handle,
            dest_addr,
            payload.as_ptr() as *const core::ffi::c_void,
            payload.len() as u16,
            std::ptr::null(),
            reply_buf.as_mut_ptr() as *mut core::ffi::c_void,
            reply_size as u32,
            timeout_ms,
        )
    };

    unsafe {
        IcmpCloseHandle(handle);
    }

    if count == 0 {
        return None;
    }

    let reply = unsafe { &*(reply_buf.as_ptr() as *const IcmpReply) };
    if reply.Status == 0 {
        Some(PingResult {
            rtt_ms: reply.RoundTripTime,
            ttl: reply.Options.Ttl,
        })
    } else {
        None
    }
}

pub fn infer_os_from_ttl(ttl: u8) -> &'static str {
    if ttl == 0 {
        "Unknown"
    } else if ttl <= 64 {
        "Linux / macOS / iOS / Android / IoT"
    } else if ttl <= 128 {
        "Windows"
    } else {
        "Network Appliance / Router"
    }
}
