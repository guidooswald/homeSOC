use std::net::{Ipv4Addr, SocketAddrV4, UdpSocket};
use std::time::Duration;

use crate::models::NetbiosInfo;

pub fn build_nbstat_query(tx_id: u16) -> [u8; 50] {
    let mut pkt = [0u8; 50];
    pkt[0..2].copy_from_slice(&tx_id.to_be_bytes());
    // Flags: 0x0000 (standard query)
    // Questions: 1
    pkt[4..6].copy_from_slice(&1u16.to_be_bytes());

    // Encoded NetBIOS wildcard name "*" (0x2A followed by 15 x 0x00) -> 32 bytes
    pkt[12] = 0x20; // length 32
    pkt[13] = b'C'; // 'C' 'K' = 0x2A ('*')
    pkt[14] = b'K';
    for slot in &mut pkt[15..45] {
        *slot = b'A'; // 'A' 'A' = 0x00
    }
    pkt[45] = 0x00; // root label terminator

    // QTYPE = NBSTAT (0x0021)
    pkt[46..48].copy_from_slice(&0x0021u16.to_be_bytes());
    // QCLASS = IN (0x0001)
    pkt[48..50].copy_from_slice(&0x0001u16.to_be_bytes());
    pkt
}

pub fn parse_nbstat_response(buf: &[u8], expected_tx_id: u16) -> Option<NetbiosInfo> {
    if buf.len() < 57 {
        return None;
    }
    let tx_id = u16::from_be_bytes([buf[0], buf[1]]);
    if tx_id != expected_tx_id {
        return None;
    }

    let answer_count = u16::from_be_bytes([buf[6], buf[7]]);
    if answer_count == 0 {
        return None;
    }

    // Skip 12-byte header and question/answer RR name up to RDATA
    let mut pos = 12usize;
    while pos < buf.len() {
        let len = buf[pos];
        if len == 0 {
            pos += 1;
            break;
        }
        if (len & 0xC0) == 0xC0 {
            pos += 2;
            break;
        }
        pos += 1 + len as usize;
    }

    // Question fields if present: check if we are at question or answer
    // In NBSTAT replies, question section is normally 0 (QDCOUNT=0) or echoed.
    let qd_count = u16::from_be_bytes([buf[4], buf[5]]);
    if qd_count > 0 {
        // Skip QTYPE + QCLASS (4 bytes), then skip answer NAME
        pos += 4;
        while pos < buf.len() {
            let len = buf[pos];
            if len == 0 {
                pos += 1;
                break;
            }
            if (len & 0xC0) == 0xC0 {
                pos += 2;
                break;
            }
            pos += 1 + len as usize;
        }
    }

    // Answer RR: TYPE(2) + CLASS(2) + TTL(4) + RDLENGTH(2) = 10 bytes
    if pos + 11 > buf.len() {
        return None;
    }
    let rr_type = u16::from_be_bytes([buf[pos], buf[pos + 1]]);
    if rr_type != 0x0021 {
        return None;
    }
    pos += 10;

    let num_names = buf[pos] as usize;
    pos += 1;

    let mut computer_name: Option<String> = None;
    let mut workgroup: Option<String> = None;
    let mut names = Vec::new();

    for _ in 0..num_names {
        if pos + 18 > buf.len() {
            break;
        }
        let raw_name = &buf[pos..pos + 15];
        let suffix = buf[pos + 15];
        let flags = u16::from_be_bytes([buf[pos + 16], buf[pos + 17]]);
        pos += 18;

        let name = String::from_utf8_lossy(raw_name).trim().to_string();
        if name.is_empty() {
            continue;
        }

        let is_group = (flags & 0x8000) != 0;
        if suffix == 0x00 {
            if is_group && workgroup.is_none() {
                workgroup = Some(name.clone());
            } else if !is_group && computer_name.is_none() {
                computer_name = Some(name.clone());
            }
        } else if suffix == 0x20 && !is_group && computer_name.is_none() {
            computer_name = Some(name.clone());
        }

        let tag = format!("{name}<{suffix:02X}>");
        if !names.contains(&tag) {
            names.push(tag);
        }
    }

    if computer_name.is_none() && workgroup.is_none() && names.is_empty() {
        None
    } else {
        Some(NetbiosInfo {
            computer_name,
            workgroup,
            names,
        })
    }
}

pub fn query_netbios(ip: Ipv4Addr) -> Option<NetbiosInfo> {
    let socket = UdpSocket::bind("0.0.0.0:0").ok()?;
    socket
        .set_read_timeout(Some(Duration::from_millis(350)))
        .ok()?;
    socket
        .set_write_timeout(Some(Duration::from_millis(200)))
        .ok()?;

    let tx_id: u16 = 0x4853; // "HS"
    let pkt = build_nbstat_query(tx_id);
    let addr = SocketAddrV4::new(ip, 137);
    socket.send_to(&pkt, addr).ok()?;

    let mut buf = [0u8; 1024];
    let (len, _) = socket.recv_from(&mut buf).ok()?;
    parse_nbstat_response(&buf[..len], tx_id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_and_parses_nbstat() {
        let query = build_nbstat_query(0x1234);
        assert_eq!(query.len(), 50);
        assert_eq!(&query[46..48], &[0x00, 0x21]);

        let mut resp = Vec::new();
        // Header (QDCOUNT=0, ANCOUNT=1)
        resp.extend_from_slice(&0x1234u16.to_be_bytes());
        resp.extend_from_slice(&0x8400u16.to_be_bytes());
        resp.extend_from_slice(&0u16.to_be_bytes());
        resp.extend_from_slice(&1u16.to_be_bytes());
        resp.extend_from_slice(&0u16.to_be_bytes());
        resp.extend_from_slice(&0u16.to_be_bytes());
        // Name (32-byte CKAA...)
        resp.push(32);
        resp.extend_from_slice(b"CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA");
        resp.push(0);
        // TYPE=0x0021, CLASS=1, TTL=0, RDLENGTH=37
        resp.extend_from_slice(&0x0021u16.to_be_bytes());
        resp.extend_from_slice(&1u16.to_be_bytes());
        resp.extend_from_slice(&0u32.to_be_bytes());
        resp.extend_from_slice(&37u16.to_be_bytes());
        // NUM_NAMES = 2
        resp.push(2);
        // Entry 1: WORKSTATION<00> unique (flags 0x0400)
        resp.extend_from_slice(b"DESKTOP-TEST   ");
        resp.push(0x00);
        resp.extend_from_slice(&0x0400u16.to_be_bytes());
        // Entry 2: WORKGROUP<00> group (flags 0x8400)
        resp.extend_from_slice(b"WORKGROUP      ");
        resp.push(0x00);
        resp.extend_from_slice(&0x8400u16.to_be_bytes());

        let parsed = parse_nbstat_response(&resp, 0x1234).expect("valid nbstat");
        assert_eq!(parsed.computer_name.as_deref(), Some("DESKTOP-TEST"));
        assert_eq!(parsed.workgroup.as_deref(), Some("WORKGROUP"));
        assert_eq!(parsed.names.len(), 2);
    }
}
