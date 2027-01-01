//! DNS packet parsing and serialization.
//!
//! Covers the minimal wire format needed by nanodns: header, single question,
//! uncompressed question names, A records (QTYPE=1, QCLASS=IN), and EDNS0 OPT
//! inspection. Parsing stays decoupled from config, leases, and upstreams.

use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

/// QTYPE A — IPv4 address record.
pub const TYPE_A: u16 = 1;
/// QCLASS IN — Internet.
pub const CLASS_IN: u16 = 1;

// DNS response codes (RCODE). Full set kept for readability and future use.
#[allow(dead_code)]
pub const RCODE_NOERROR: u8 = 0;
#[allow(dead_code)]
pub const RCODE_FORMERR: u8 = 1;
pub const RCODE_SERVFAIL: u8 = 2;
pub const RCODE_NXDOMAIN: u8 = 3;
#[allow(dead_code)]
pub const RCODE_NOTIMP: u8 = 4;
/// Upper 8 bits of EDNS0 extended RCODE for BADVERS (full RCODE = 16).
pub const EXT_RCODE_BADVERS: u8 = 1;

/// Non-fatal DNS packet parse errors; malformed packets are logged/dropped.
#[derive(Debug)]
pub enum DnsError {
    /// Packet is shorter than the 12-byte DNS header.
    TooShort,
    /// Unexpected end of packet while reading fields.
    UnexpectedEof,
    /// Domain name is invalid, too long, or uses unsupported compression.
    BadName,
    /// Packet contains no question entries.
    NoQuestion,
}

impl std::fmt::Display for DnsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = match self {
            DnsError::TooShort => "packet shorter than DNS header",
            DnsError::UnexpectedEof => "unexpected end of packet",
            DnsError::BadName => "invalid domain name",
            DnsError::NoQuestion => "packet contains no question",
        };
        f.write_str(s)
    }
}

impl std::error::Error for DnsError {}

/// DNS header (12 bytes). All counters are parsed even when not all are used.
#[derive(Debug, Clone, Copy)]
#[allow(dead_code)]
pub struct Header {
    pub id: u16,
    pub flags: u16,
    pub qdcount: u16,
    pub ancount: u16,
    pub nscount: u16,
    pub arcount: u16,
}

impl Header {
    /// Return true for queries (QR=0) and false for responses (QR=1).
    pub fn is_query(&self) -> bool {
        self.flags & 0x8000 == 0
    }

    /// OPCODE field from header flags (0 = standard query).
    pub fn opcode(&self) -> u8 {
        ((self.flags >> 11) & 0x0F) as u8
    }
}

/// Question section: name, type, and class.
#[derive(Debug, Clone)]
pub struct Question {
    /// Lowercased dot-separated domain name, e.g. "router.lan".
    pub name: String,
    pub qtype: u16,
    pub qclass: u16,
}

/// Parsed DNS query: header plus the first question.
#[derive(Debug, Clone)]
pub struct Query {
    pub header: Header,
    pub question: Question,
}

/// Parse the 12-byte DNS header from the start of `buf`.
pub fn parse_header(buf: &[u8]) -> Result<Header, DnsError> {
    if buf.len() < 12 {
        return Err(DnsError::TooShort);
    }
    Ok(Header {
        id: u16::from_be_bytes([buf[0], buf[1]]),
        flags: u16::from_be_bytes([buf[2], buf[3]]),
        qdcount: u16::from_be_bytes([buf[4], buf[5]]),
        ancount: u16::from_be_bytes([buf[6], buf[7]]),
        nscount: u16::from_be_bytes([buf[8], buf[9]]),
        arcount: u16::from_be_bytes([buf[10], buf[11]]),
    })
}

/// Read a domain name starting at `pos` without compression pointer support.
///
/// Returns the lowercased name and the offset immediately after the name.
pub fn parse_name(buf: &[u8], mut pos: usize) -> Result<(String, usize), DnsError> {
    let mut labels: Vec<String> = Vec::new();
    let mut total = 0usize;
    loop {
        let len = *buf.get(pos).ok_or(DnsError::UnexpectedEof)? as usize;
        pos += 1;
        if len == 0 {
            break;
        }
        // Compression pointers (top two bits set) are rejected in questions.
        if len & 0xC0 != 0 {
            return Err(DnsError::BadName);
        }
        // RFC 1035: single label length must not exceed 63 octets.
        if len > 63 {
            return Err(DnsError::BadName);
        }
        // RFC 1035: full wire name (including trailing root zero byte) <= 255 octets.
        total += len + 1;
        if total > 254 {
            return Err(DnsError::BadName);
        }
        let end = pos + len;
        let raw = buf.get(pos..end).ok_or(DnsError::UnexpectedEof)?;
        let label = std::str::from_utf8(raw)
            .map_err(|_| DnsError::BadName)?
            .to_ascii_lowercase();
        if !is_valid_label(&label) {
            return Err(DnsError::BadName);
        }
        labels.push(label);
        pos = end;
    }
    Ok((labels.join("."), pos))
}

/// Validate a single hostname label: `a-z 0-9 - _`, no leading or trailing hyphen.
fn is_valid_label(label: &str) -> bool {
    let bytes = label.as_bytes();
    if bytes.is_empty() || bytes.len() > 63 {
        return false;
    }
    if bytes[0] == b'-' || bytes[bytes.len() - 1] == b'-' {
        return false;
    }
    label
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

/// Validate a lowercased dot-separated domain name without trailing dot.
pub fn is_valid_domain_name(name: &str) -> bool {
    !name.is_empty() && name.len() <= 253 && name.split('.').all(is_valid_label)
}

/// Parse a full DNS query: header and first question.
pub fn parse_query(buf: &[u8]) -> Result<Query, DnsError> {
    let header = parse_header(buf)?;
    if header.qdcount == 0 {
        return Err(DnsError::NoQuestion);
    }
    let (name, pos) = parse_name(buf, 12)?;
    let qtype = u16::from_be_bytes([
        *buf.get(pos).ok_or(DnsError::UnexpectedEof)?,
        *buf.get(pos + 1).ok_or(DnsError::UnexpectedEof)?,
    ]);
    let qclass = u16::from_be_bytes([
        *buf.get(pos + 2).ok_or(DnsError::UnexpectedEof)?,
        *buf.get(pos + 3).ok_or(DnsError::UnexpectedEof)?,
    ]);
    Ok(Query {
        header,
        question: Question {
            name,
            qtype,
            qclass,
        },
    })
}

/// Encode a dot-separated domain name into wire label format.
fn encode_name(name: &str, out: &mut Vec<u8>) {
    for label in name.split('.') {
        if label.is_empty() {
            continue;
        }
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
}

/// AA (Authoritative Answer) flag bit in the DNS header.
const FLAG_AA: u16 = 0x0400;

/// Build a response with a single A record answering `query`.
///
/// `ttl` is the record lifetime in seconds.
/// `authoritative` sets the AA bit (true for local-zone answers).
pub fn build_a_response(query: &Query, ip: Ipv4Addr, ttl: u32, authoritative: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(64);

    // Header: echo id, QR=1, copy RD, RA=1, RCODE=0.
    out.extend_from_slice(&query.header.id.to_be_bytes());
    let rd = query.header.flags & 0x0100; // RD bit
    let aa = if authoritative { FLAG_AA } else { 0 };
    let flags: u16 = 0x8000 | aa | rd | 0x0080; // QR=1, [AA], RD, RA=1
    out.extend_from_slice(&flags.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    out.extend_from_slice(&1u16.to_be_bytes()); // ANCOUNT
    out.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    out.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT

    // Question — echoed as normalized.
    encode_name(&query.question.name, &mut out);
    out.extend_from_slice(&query.question.qtype.to_be_bytes());
    out.extend_from_slice(&query.question.qclass.to_be_bytes());

    // Answer: compression pointer back to question name at offset 12 (0xC00C).
    out.extend_from_slice(&[0xC0, 0x0C]);
    out.extend_from_slice(&TYPE_A.to_be_bytes());
    out.extend_from_slice(&CLASS_IN.to_be_bytes());
    out.extend_from_slice(&ttl.to_be_bytes());
    out.extend_from_slice(&4u16.to_be_bytes()); // RDLENGTH
    out.extend_from_slice(&ip.octets());

    out
}

/// Build an error/empty response (no answer section) with the given RCODE.
///
/// `authoritative` sets the AA bit (true for local-zone NXDOMAIN/NODATA).
pub fn build_error_response(query: &Query, rcode: u8, authoritative: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(32);
    out.extend_from_slice(&query.header.id.to_be_bytes());
    let rd = query.header.flags & 0x0100;
    let aa = if authoritative { FLAG_AA } else { 0 };
    let flags: u16 = 0x8000 | aa | rd | 0x0080 | (rcode as u16 & 0x0F);
    out.extend_from_slice(&flags.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT
    out.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT
    out.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    out.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT
    encode_name(&query.question.name, &mut out);
    out.extend_from_slice(&query.question.qtype.to_be_bytes());
    out.extend_from_slice(&query.question.qclass.to_be_bytes());
    out
}

/// Build a header-only error response (`QDCOUNT=0`) when the question cannot or should not be echoed.
pub fn build_header_error_response(header: &Header, rcode: u8) -> Vec<u8> {
    let mut out = Vec::with_capacity(12);
    out.extend_from_slice(&header.id.to_be_bytes());
    let rd = header.flags & 0x0100;
    let flags: u16 = 0x8000 | rd | 0x0080 | u16::from(rcode & 0x0F);
    out.extend_from_slice(&flags.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes()); // QDCOUNT
    out.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT
    out.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    out.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT
    out
}

/// QTYPE OPT (EDNS0, RFC 6891).
const TYPE_OPT: u16 = 41;
/// Standard DNS UDP payload limit without EDNS0 (RFC 1035).
pub const MAX_UDP_STANDARD: usize = 512;
/// Upper bound on UDP responses served by nanodns.
pub const MAX_UDP_EDNS: usize = 4096;

/// Skip over a domain name starting at `pos` (supporting backward compression pointers).
/// Returns the offset immediately after the name.
fn skip_name(buf: &[u8], mut pos: usize) -> Option<usize> {
    let name_start = pos;
    let mut jumped = 0usize;
    loop {
        let len = *buf.get(pos)? as usize;
        if len == 0 {
            return Some(pos + 1);
        }
        if len & 0xC0 == 0xC0 {
            // A compression pointer occupies 2 bytes, terminates the name,
            // and must refer strictly backward to a valid domain name.
            let lo = *buf.get(pos + 1)? as usize;
            let target = ((len & 0x3F) << 8) | lo;
            if target < 12 || target >= name_start {
                return None;
            }
            if !validate_name_target(buf, target, jumped) {
                return None;
            }
            return Some(pos + 2);
        }
        if len & 0xC0 != 0 || len > 63 {
            return None;
        }
        jumped += len + 1;
        // RFC 1035: including the trailing root zero byte, max 255 octets.
        if jumped > 254 {
            return None;
        }
        pos = pos.checked_add(1 + len)?;
    }
}

/// Validate a compression pointer target without allocating or looping.
fn validate_name_target(buf: &[u8], mut pos: usize, mut total: usize) -> bool {
    let mut limit = pos;
    loop {
        let Some(&raw_len) = buf.get(pos) else {
            return false;
        };
        let len = raw_len as usize;
        if len == 0 {
            return true;
        }
        if len & 0xC0 == 0xC0 {
            let Some(&lo) = buf.get(pos + 1) else {
                return false;
            };
            let target = ((len & 0x3F) << 8) | lo as usize;
            if target < 12 || target >= limit {
                return false;
            }
            limit = target;
            pos = target;
            continue;
        }
        if len & 0xC0 != 0 || len > 63 {
            return false;
        }
        total += len + 1;
        if total > 254 {
            return false;
        }
        let Some(next) = pos.checked_add(1 + len) else {
            return false;
        };
        if next > buf.len() {
            return false;
        }
        pos = next;
    }
}

/// EDNS0 option code for Client Subnet (RFC 7871).
const EDNS_OPT_ECS: u16 = 8;

/// Parsed EDNS0 OPT record fields.
#[derive(Debug, Clone, Copy)]
struct OptRecord {
    payload_size: u16,
    ext_rcode: u8,
    version: u8,
    dnssec_ok: bool,
    has_ecs: bool,
}

/// Validate OPT RDATA option TLVs and return whether an EDNS Client Subnet option is present.
fn parse_opt_rdata_has_ecs(mut rdata: &[u8]) -> Result<bool, ()> {
    let mut has_ecs = false;
    while !rdata.is_empty() {
        if rdata.len() < 4 {
            return Err(());
        }
        let code = u16::from_be_bytes([rdata[0], rdata[1]]);
        let len = u16::from_be_bytes([rdata[2], rdata[3]]) as usize;
        rdata = &rdata[4..];
        if len > rdata.len() {
            return Err(());
        }
        if code == EDNS_OPT_ECS {
            has_ecs = true;
        }
        rdata = &rdata[len..];
    }
    Ok(has_ecs)
}

/// Result of inspecting the Additional section for an EDNS0 OPT record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OptStatus {
    /// No OPT record and the Additional section is well-formed (or empty).
    Absent,
    /// A single valid root-owned EDNS version 0 OPT record.
    Version0 {
        payload_size: u16,
        dnssec_ok: bool,
        has_ecs: bool,
    },
    /// A single valid root-owned OPT record with version != 0.
    UnsupportedVersion,
    /// Truncated Additional/OPT section, non-root OPT owner name, or duplicate OPT records.
    Malformed,
}

/// Parsed OPT record and its byte span `[start, end)` inside the packet.
#[derive(Debug, Clone, Copy)]
struct OptSpan {
    opt: OptRecord,
    start: usize,
    end: usize,
}

/// Walk all DNS sections to locate a single valid root-owned OPT record and total message length.
///
/// Returns `Ok((opt_span, message_end))`, or `Err(())` when any section is malformed or contains
/// invalid/duplicate OPT records.
fn walk_opt_span(buf: &[u8]) -> Result<(Option<OptSpan>, usize), ()> {
    let header = parse_header(buf).map_err(|_| ())?;
    let mut pos = 12usize;
    for _ in 0..header.qdcount {
        let next = skip_name(buf, pos).ok_or(())?;
        let end = next.checked_add(4).ok_or(())?;
        if end > buf.len() {
            return Err(());
        }
        pos = end;
    }
    let skip_rrs = usize::from(header.ancount) + usize::from(header.nscount);
    for _ in 0..skip_rrs {
        let next = skip_name(buf, pos).ok_or(())?;
        let rdlen_start = next.checked_add(8).ok_or(())?;
        let rdlen_end = next.checked_add(10).ok_or(())?;
        let rdlen_bytes = buf.get(rdlen_start..rdlen_end).ok_or(())?;
        let rdlen = u16::from_be_bytes([rdlen_bytes[0], rdlen_bytes[1]]) as usize;
        let end = rdlen_end.checked_add(rdlen).ok_or(())?;
        if end > buf.len() {
            return Err(());
        }
        pos = end;
    }
    let mut found = None;
    for _ in 0..header.arcount {
        let name_start = pos;
        let next = skip_name(buf, pos).ok_or(())?;
        let fixed_end = next.checked_add(10).ok_or(())?;
        let fixed = buf.get(next..fixed_end).ok_or(())?;
        let rtype = u16::from_be_bytes([fixed[0], fixed[1]]);
        let rclass = u16::from_be_bytes([fixed[2], fixed[3]]);
        let ext_rcode = fixed[4];
        let version = fixed[5];
        let dnssec_ok = fixed[6] & 0x80 != 0;
        let rdlen = u16::from_be_bytes([fixed[8], fixed[9]]) as usize;
        let end = fixed_end.checked_add(rdlen).ok_or(())?;
        if end > buf.len() {
            return Err(());
        }
        if rtype == TYPE_OPT {
            // RFC 6891 §6.1.1–6.1.2: at most one OPT record, owner name MUST be root (0x00).
            if found.is_some() || next != name_start + 1 || buf[name_start] != 0 {
                return Err(());
            }
            found = Some(OptSpan {
                opt: OptRecord {
                    payload_size: rclass,
                    ext_rcode,
                    version,
                    dnssec_ok,
                    has_ecs: parse_opt_rdata_has_ecs(&buf[fixed_end..end])?,
                },
                start: name_start,
                end,
            });
        }
        pos = end;
    }
    if pos != buf.len() {
        return Err(());
    }
    Ok((found, pos))
}

/// Locate the EDNS0 OPT record in the Additional section along with its byte span `[start, end)`.
///
/// Validates all sections and ensures no trailing bytes follow the last section.
fn find_opt_span(buf: &[u8]) -> Result<Option<OptSpan>, ()> {
    walk_opt_span(buf).map(|(opt, _)| opt)
}

/// Inspect the Additional section for an EDNS0 OPT record.
pub fn inspect_opt(buf: &[u8]) -> OptStatus {
    match find_opt_span(buf) {
        Ok(None) => OptStatus::Absent,
        Ok(Some(span)) if span.opt.version == 0 => OptStatus::Version0 {
            payload_size: span.opt.payload_size,
            dnssec_ok: span.opt.dnssec_ok,
            has_ecs: span.opt.has_ecs,
        },
        Ok(Some(_)) => OptStatus::UnsupportedVersion,
        Err(()) => OptStatus::Malformed,
    }
}

/// Locate the EDNS0 OPT record in the Additional section.
fn parse_opt_record(buf: &[u8]) -> Result<Option<OptRecord>, ()> {
    find_opt_span(buf).map(|found| found.map(|span| span.opt))
}

/// Compute the UDP response size limit from an already-inspected OPT status.
pub fn opt_udp_limit(status: OptStatus) -> usize {
    match status {
        OptStatus::Version0 { payload_size, .. } => {
            (payload_size as usize).clamp(MAX_UDP_STANDARD, MAX_UDP_EDNS)
        }
        _ => MAX_UDP_STANDARD,
    }
}

/// Determine the maximum UDP response size for a query (512 without EDNS0,
/// otherwise the OPT payload size clamped to `[512, 4096]`).
#[cfg(test)]
pub fn udp_response_limit(buf: &[u8]) -> usize {
    opt_udp_limit(inspect_opt(buf))
}

/// Return true when `buf` carries a valid EDNS0 (version 0) OPT record.
#[cfg(test)]
pub fn has_edns(buf: &[u8]) -> bool {
    matches!(inspect_opt(buf), OptStatus::Version0 { .. })
}

/// Return true when `buf` carries a valid OPT record with an unsupported EDNS version (!= 0).
#[cfg(test)]
pub fn has_unsupported_edns_version(buf: &[u8]) -> bool {
    matches!(inspect_opt(buf), OptStatus::UnsupportedVersion)
}

/// Return true when `buf` carries a valid EDNS0 (version 0) OPT record with DO=1.
#[cfg(test)]
pub fn has_edns_do(buf: &[u8]) -> bool {
    matches!(
        inspect_opt(buf),
        OptStatus::Version0 {
            dnssec_ok: true,
            ..
        }
    )
}

/// Rewrite the Question QNAME bytes in `response` to match `query`'s casing.
///
/// Leaves `response` untouched when either packet is not a single-question message,
/// uses compression in the question name, or has a different name/length.
pub fn rewrite_question_name(response: &mut [u8], query: &[u8]) {
    let Ok(req_header) = parse_header(query) else {
        return;
    };
    let Ok(resp_header) = parse_header(response) else {
        return;
    };
    if req_header.qdcount != 1 || resp_header.qdcount != 1 {
        return;
    }
    let mut pos = 12usize;
    loop {
        let Some(&req_len) = query.get(pos) else {
            return;
        };
        let Some(&resp_len) = response.get(pos) else {
            return;
        };
        if req_len != resp_len || req_len & 0xC0 != 0 || req_len > 63 {
            return;
        }
        pos += 1;
        if req_len == 0 {
            break;
        }
        let end = pos + usize::from(req_len);
        let (Some(req_label), Some(resp_label)) = (query.get(pos..end), response.get(pos..end))
        else {
            return;
        };
        if !req_label.eq_ignore_ascii_case(resp_label) {
            return;
        }
        pos = end;
    }
    response[12..pos].copy_from_slice(&query[12..pos]);
}

/// Validate `buf` in a single pass, returning its full RCODE, whether its OPT record carries
/// an EDNS Client Subnet option, and a cache-safe copy without any trailing EDNS0 OPT record.
///
/// Returns `None` when the message has trailing bytes past the last section,
/// any section or OPT record is malformed, carries a non-trailing OPT record
/// (whose removal could invalidate compression offsets), or carries an OPT record
/// with non-zero version or extended RCODE.
pub fn strip_trailing_opt_with_rcode(buf: &[u8]) -> Option<(u16, bool, Vec<u8>)> {
    let (found, _) = walk_opt_span(buf).ok()?;
    let header = parse_header(buf).ok()?;
    let low = header.flags & 0x000F;
    let (high, has_ecs) = found.map_or((0, false), |span| {
        (u16::from(span.opt.ext_rcode), span.opt.has_ecs)
    });
    let rcode = (high << 4) | low;
    let stripped = match found {
        None => buf.to_vec(),
        Some(span) if span.end == buf.len() && span.opt.version == 0 && span.opt.ext_rcode == 0 => {
            let mut out = buf[..span.start].to_vec();
            let arcount = u16::from_be_bytes([out[10], out[11]]);
            if arcount == 0 {
                return None;
            }
            out[10..12].copy_from_slice(&(arcount - 1).to_be_bytes());
            out
        }
        Some(_) => return None,
    };
    Some((rcode, has_ecs, stripped))
}

#[cfg(test)]
pub fn strip_trailing_opt(buf: &[u8]) -> Option<Vec<u8>> {
    strip_trailing_opt_with_rcode(buf).map(|(_, _, out)| out)
}

/// Append a root-owned EDNS0 OPT record (version 0, no options) when no OPT record exists.
pub fn append_edns_opt(response: &mut Vec<u8>, payload_size: u16, ext_rcode: u8, dnssec_ok: bool) {
    if response.len() < 12 || response.len() + 11 > usize::from(u16::MAX) {
        return;
    }
    if !matches!(parse_opt_record(response), Ok(None)) {
        return;
    }
    let arcount = u16::from_be_bytes([response[10], response[11]]);
    if arcount == u16::MAX {
        return;
    }
    response[10..12].copy_from_slice(&(arcount + 1).to_be_bytes());
    response.push(0); // root owner name
    response.extend_from_slice(&TYPE_OPT.to_be_bytes());
    response.extend_from_slice(&payload_size.to_be_bytes());
    let flags_hi = if dnssec_ok { 0x80 } else { 0 };
    response.extend_from_slice(&[ext_rcode, 0, flags_hi, 0]); // ext RCODE, version 0, flags
    response.extend_from_slice(&0u16.to_be_bytes()); // RDLENGTH 0
}

/// Echo a minimal EDNS0 OPT record on locally built responses for an already-inspected query,
/// preserving the client's DO bit.
pub fn append_edns_opt_for_status(status: OptStatus, response: &mut Vec<u8>) {
    if let OptStatus::Version0 { dnssec_ok, .. } = status {
        append_edns_opt(response, MAX_UDP_EDNS as u16, 0, dnssec_ok);
    }
}

/// Echo a minimal EDNS0 OPT record on locally built responses to EDNS0 queries.
#[cfg(test)]
pub fn maybe_append_edns_opt(query_bytes: &[u8], response: &mut Vec<u8>) {
    append_edns_opt_for_status(inspect_opt(query_bytes), response);
}

/// Return the full response RCODE including the upper 8 bits from an EDNS0 OPT record.
///
/// Returns `None` when the header is missing or the Additional/OPT section is malformed.
pub fn response_rcode(buf: &[u8]) -> Option<u16> {
    let header = parse_header(buf).ok()?;
    let low = header.flags & 0x000F;
    let opt = parse_opt_record(buf).ok()?;
    let high = opt.map_or(0, |o| u16::from(o.ext_rcode));
    Some((high << 4) | low)
}

/// Return remaining time until `deadline`, or `TimedOut` once it has elapsed.
pub fn remaining_timeout(deadline: Instant, message: &'static str) -> std::io::Result<Duration> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(std::io::Error::new(std::io::ErrorKind::TimedOut, message));
    }
    Ok(remaining)
}

/// Wrapper enforcing a total deadline across multi-call `Read`/`Write` operations.
pub struct DeadlineIo<'a, T> {
    inner: &'a mut T,
    deadline: Instant,
    message: &'static str,
    set_read_timeout: fn(&mut T, Duration) -> std::io::Result<()>,
    set_write_timeout: fn(&mut T, Duration) -> std::io::Result<()>,
}

impl<'a, T> DeadlineIo<'a, T> {
    pub fn new(
        inner: &'a mut T,
        deadline: Instant,
        message: &'static str,
        set_read_timeout: fn(&mut T, Duration) -> std::io::Result<()>,
        set_write_timeout: fn(&mut T, Duration) -> std::io::Result<()>,
    ) -> Self {
        Self {
            inner,
            deadline,
            message,
            set_read_timeout,
            set_write_timeout,
        }
    }
}

impl<T: std::io::Read> std::io::Read for DeadlineIo<'_, T> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let remaining = remaining_timeout(self.deadline, self.message)?;
        (self.set_read_timeout)(self.inner, remaining)?;
        self.inner.read(buf)
    }
}

impl<T: std::io::Write> std::io::Write for DeadlineIo<'_, T> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let remaining = remaining_timeout(self.deadline, self.message)?;
        (self.set_write_timeout)(self.inner, remaining)?;
        self.inner.write(buf)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        let remaining = remaining_timeout(self.deadline, self.message)?;
        (self.set_write_timeout)(self.inner, remaining)?;
        self.inner.flush()
    }
}

/// Read a single length-prefixed DNS message over TCP (RFC 1035).
pub fn read_tcp_frame(reader: &mut impl std::io::Read) -> std::io::Result<Vec<u8>> {
    let mut prefix = [0; 2];
    reader.read_exact(&mut prefix)?;
    let length = u16::from_be_bytes(prefix) as usize;
    if length < 12 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "short DNS frame",
        ));
    }
    let mut message = vec![0; length];
    reader.read_exact(&mut message)?;
    Ok(message)
}

/// Write a DNS message prefixed with its 2-byte big-endian length in one buffer.
pub fn write_tcp_frame(writer: &mut impl std::io::Write, message: &[u8]) -> std::io::Result<()> {
    let length = u16::try_from(message.len()).map_err(std::io::Error::other)?;
    let mut frame = Vec::with_capacity(2 + message.len());
    frame.extend_from_slice(&length.to_be_bytes());
    frame.extend_from_slice(message);
    writer.write_all(&frame)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a raw query packet for unit tests.
    fn make_query(name: &str, qtype: u16) -> Vec<u8> {
        let mut q = Vec::new();
        q.extend_from_slice(&0x1234u16.to_be_bytes()); // id
        q.extend_from_slice(&0x0100u16.to_be_bytes()); // flags: RD=1
        q.extend_from_slice(&1u16.to_be_bytes()); // qdcount
        q.extend_from_slice(&0u16.to_be_bytes()); // ancount
        q.extend_from_slice(&0u16.to_be_bytes()); // nscount
        q.extend_from_slice(&0u16.to_be_bytes()); // arcount
        encode_name(name, &mut q);
        q.extend_from_slice(&qtype.to_be_bytes());
        q.extend_from_slice(&CLASS_IN.to_be_bytes());
        q
    }

    #[test]
    fn parse_domain_name() {
        let mut buf = Vec::new();
        encode_name("Router.LAN", &mut buf);
        let (name, pos) = parse_name(&buf, 0).unwrap();
        assert_eq!(name, "router.lan"); // lowercased
        assert_eq!(pos, buf.len());
    }

    #[test]
    fn parse_full_query() {
        let raw = make_query("admin.lan", TYPE_A);
        let q = parse_query(&raw).unwrap();
        assert_eq!(q.header.id, 0x1234);
        assert!(q.header.is_query());
        assert_eq!(q.question.name, "admin.lan");
        assert_eq!(q.question.qtype, TYPE_A);
        assert_eq!(q.question.qclass, CLASS_IN);
    }

    #[test]
    fn reject_short_packet() {
        assert!(matches!(parse_header(&[0, 1, 2]), Err(DnsError::TooShort)));
    }

    #[test]
    fn reject_compression_in_question() {
        // Name starting with compression pointer 0xC0.
        let buf = [0xC0u8, 0x0C];
        assert!(matches!(parse_name(&buf, 0), Err(DnsError::BadName)));
    }

    #[test]
    fn reject_too_long_label() {
        // A 64-byte label (> 63) is invalid.
        let mut buf = vec![64u8];
        buf.extend(std::iter::repeat_n(b'a', 64));
        buf.push(0);
        assert!(matches!(parse_name(&buf, 0), Err(DnsError::BadName)));
    }

    #[test]
    fn reject_invalid_label_chars() {
        let mut buf = Vec::new();
        // Label "ab cd" contains an invalid space character.
        buf.push(5u8);
        buf.extend_from_slice(b"ab cd");
        buf.push(0);
        assert!(matches!(parse_name(&buf, 0), Err(DnsError::BadName)));
    }

    #[test]
    fn build_a_response_layout_and_aa() {
        let raw = make_query("router.lan", TYPE_A);
        let q = parse_query(&raw).unwrap();
        let resp = build_a_response(&q, Ipv4Addr::new(192, 168, 4, 1), 60, true);

        // ID preserved
        assert_eq!(u16::from_be_bytes([resp[0], resp[1]]), 0x1234);
        let flags = u16::from_be_bytes([resp[2], resp[3]]);
        assert_eq!(flags & 0x8000, 0x8000); // QR=1
        assert_eq!(flags & 0x0400, 0x0400); // AA=1 (authoritative)
        // ANCOUNT = 1
        assert_eq!(u16::from_be_bytes([resp[6], resp[7]]), 1);
        // Last 4 bytes hold the IPv4 address
        let n = resp.len();
        assert_eq!(&resp[n - 4..], &[192, 168, 4, 1]);
    }

    #[test]
    fn non_authoritative_has_no_aa() {
        let raw = make_query("google.com", TYPE_A);
        let q = parse_query(&raw).unwrap();
        let resp = build_a_response(&q, Ipv4Addr::new(1, 2, 3, 4), 60, false);
        let flags = u16::from_be_bytes([resp[2], resp[3]]);
        assert_eq!(flags & 0x0400, 0); // AA not set
    }

    #[test]
    fn build_error_has_no_answers() {
        let raw = make_query("nope.lan", TYPE_A);
        let q = parse_query(&raw).unwrap();
        let resp = build_error_response(&q, RCODE_NXDOMAIN, true);
        assert_eq!(u16::from_be_bytes([resp[6], resp[7]]), 0); // ANCOUNT=0
        let flags = u16::from_be_bytes([resp[2], resp[3]]);
        assert_eq!((flags & 0x000F) as u8, RCODE_NXDOMAIN);
        assert_eq!(flags & 0x0400, 0x0400); // AA=1
    }

    #[test]
    fn max_domain_name_length_counts_root_byte() {
        // 63 + 1 + 63 + 1 + 63 + 1 + 61 + 1 (root) = 255 octets (valid),
        // + 1 byte = 256 octets on the wire (invalid).
        let build_name = |last_len: usize| {
            let mut buf = Vec::new();
            for _ in 0..3 {
                buf.push(63);
                buf.extend(std::iter::repeat_n(b'a', 63));
            }
            buf.push(last_len as u8);
            buf.extend(std::iter::repeat_n(b'b', last_len));
            buf.push(0);
            buf
        };
        assert!(parse_name(&build_name(61), 0).is_ok()); // 3*64 + 62 = 254 (+ root = 255)
        assert!(matches!(
            parse_name(&build_name(62), 0),
            Err(DnsError::BadName)
        )); // 3*64 + 63 = 255 (+ root = 256)
    }

    #[test]
    fn udp_response_limit_respects_edns0() {
        let plain = make_query("example.com", TYPE_A);
        assert_eq!(udp_response_limit(&plain), 512);

        let with_opt = |payload: u16| {
            let mut q = make_query("example.com", TYPE_A);
            q[10..12].copy_from_slice(&1u16.to_be_bytes()); // ARCOUNT=1
            q.push(0); // root name
            q.extend_from_slice(&TYPE_OPT.to_be_bytes());
            q.extend_from_slice(&payload.to_be_bytes()); // UDP payload size in CLASS
            q.extend_from_slice(&0u32.to_be_bytes()); // TTL / ext RCODE + flags
            q.extend_from_slice(&0u16.to_be_bytes()); // RDLENGTH=0
            q
        };
        assert_eq!(udp_response_limit(&with_opt(1232)), 1232);
        assert_eq!(udp_response_limit(&with_opt(256)), 512);
        assert_eq!(udp_response_limit(&with_opt(8192)), 4096);

        // Malformed ARCOUNT=1 without an OPT record safely falls back to 512.
        let mut broken = make_query("example.com", TYPE_A);
        broken[10..12].copy_from_slice(&1u16.to_be_bytes());
        assert_eq!(udp_response_limit(&broken), 512);
    }

    #[test]
    fn response_rcode_reads_edns0_extended_rcode() {
        let with_opt_ext = |low_rcode: u8, ext_rcode: u8| {
            let mut r = make_query("example.com", TYPE_A);
            r[2] = 0x81; // QR=1, RD=1
            r[3] = 0x80 | (low_rcode & 0x0F);
            r[10..12].copy_from_slice(&1u16.to_be_bytes()); // ARCOUNT=1
            r.push(0); // root name
            r.extend_from_slice(&TYPE_OPT.to_be_bytes());
            r.extend_from_slice(&1232u16.to_be_bytes());
            r.extend_from_slice(&[ext_rcode, 0, 0, 0]); // extended RCODE + version + flags
            r.extend_from_slice(&0u16.to_be_bytes()); // RDLENGTH=0
            r
        };
        assert_eq!(response_rcode(&with_opt_ext(RCODE_NOERROR, 0)), Some(0));
        assert_eq!(response_rcode(&with_opt_ext(RCODE_NXDOMAIN, 0)), Some(3));
        assert_eq!(response_rcode(&with_opt_ext(0, 1)), Some(16)); // BADVERS
        assert_eq!(response_rcode(&with_opt_ext(2, 1)), Some(18)); // BADTIME
        assert_eq!(response_rcode(&[0, 1, 2]), None);

        // Malformed Additional section (ARCOUNT=1 with truncated RR) returns None.
        let mut malformed = make_query("example.com", TYPE_A);
        malformed[2] = 0x81;
        malformed[3] = 0x80;
        malformed[10..12].copy_from_slice(&1u16.to_be_bytes());
        assert_eq!(response_rcode(&malformed), None);

        // Non-root OPT owner name is rejected.
        let mut bad_owner = make_query("example.com", TYPE_A);
        bad_owner[2] = 0x81;
        bad_owner[3] = 0x80;
        bad_owner[10..12].copy_from_slice(&1u16.to_be_bytes());
        encode_name("bad", &mut bad_owner);
        bad_owner.extend_from_slice(&TYPE_OPT.to_be_bytes());
        bad_owner.extend_from_slice(&1232u16.to_be_bytes());
        bad_owner.extend_from_slice(&[1, 0, 0, 0]);
        bad_owner.extend_from_slice(&0u16.to_be_bytes());
        assert_eq!(response_rcode(&bad_owner), None);

        // Duplicate OPT records are rejected.
        let mut dup_opt = with_opt_ext(0, 0);
        dup_opt[10..12].copy_from_slice(&2u16.to_be_bytes());
        dup_opt.push(0);
        dup_opt.extend_from_slice(&TYPE_OPT.to_be_bytes());
        dup_opt.extend_from_slice(&1232u16.to_be_bytes());
        dup_opt.extend_from_slice(&[0, 0, 0, 0]);
        dup_opt.extend_from_slice(&0u16.to_be_bytes());
        assert_eq!(response_rcode(&dup_opt), None);
    }

    #[test]
    fn edns_do_and_opt_append_work() {
        let mut query = make_query("example.com", TYPE_A);
        assert!(!has_edns(&query));
        assert!(!has_edns_do(&query));

        query[10..12].copy_from_slice(&1u16.to_be_bytes());
        query.push(0);
        query.extend_from_slice(&TYPE_OPT.to_be_bytes());
        query.extend_from_slice(&1232u16.to_be_bytes());
        query.extend_from_slice(&[0, 0, 0x80, 0]); // DO=1
        query.extend_from_slice(&0u16.to_be_bytes());
        assert!(has_edns(&query));
        assert!(has_edns_do(&query));

        let parsed = parse_query(&query).unwrap();
        let mut resp = build_a_response(&parsed, Ipv4Addr::new(1, 2, 3, 4), 60, true);
        maybe_append_edns_opt(&query, &mut resp);
        assert_eq!(u16::from_be_bytes([resp[10], resp[11]]), 1);
        assert!(has_edns(&resp));
        assert!(has_edns_do(&resp));
    }

    #[test]
    fn valid_domain_name_rejects_bad_labels_and_length() {
        assert!(is_valid_domain_name("lan"));
        assert!(is_valid_domain_name("router.lan"));
        assert!(is_valid_domain_name("_http._tcp.example.com"));
        assert!(!is_valid_domain_name(""));
        assert!(!is_valid_domain_name("bad host"));
        assert!(!is_valid_domain_name("a..b"));
        assert!(!is_valid_domain_name("-bad.lan"));
        assert!(!is_valid_domain_name("bad-.lan"));
        let too_long = format!(
            "{}.{}.{}.{}",
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(62)
        );
        assert_eq!(too_long.len(), 254);
        assert!(!is_valid_domain_name(&too_long));
    }

    #[test]
    fn build_header_error_has_zero_questions() {
        let header = Header {
            id: 0x4242,
            flags: 0x0100,
            qdcount: 0,
            ancount: 0,
            nscount: 0,
            arcount: 0,
        };
        let resp = build_header_error_response(&header, RCODE_FORMERR);
        assert_eq!(resp.len(), 12);
        assert_eq!(u16::from_be_bytes([resp[0], resp[1]]), 0x4242);
        assert_eq!(resp[2] & 0x81, 0x81); // QR=1, RD=1
        assert_eq!(resp[3] & 0x0F, RCODE_FORMERR);
        assert_eq!(u16::from_be_bytes([resp[4], resp[5]]), 0); // QDCOUNT=0
    }

    #[test]
    fn tcp_frame_roundtrip_and_errors() {
        let msg = make_query("router.lan", TYPE_A);
        let mut wire = Vec::new();
        write_tcp_frame(&mut wire, &msg).unwrap();
        assert_eq!(read_tcp_frame(&mut wire.as_slice()).unwrap(), msg);

        let short = [0u8, 11, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        let err = read_tcp_frame(&mut short.as_slice()).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);

        let oversized = vec![0u8; usize::from(u16::MAX) + 1];
        assert!(write_tcp_frame(&mut Vec::new(), &oversized).is_err());
    }

    #[test]
    fn edns_version_checked_in_udp_response_limit() {
        let mut q = make_query("example.com", TYPE_A);
        q[10..12].copy_from_slice(&1u16.to_be_bytes());
        q.push(0);
        q.extend_from_slice(&TYPE_OPT.to_be_bytes());
        q.extend_from_slice(&4096u16.to_be_bytes());
        q.extend_from_slice(&[0, 1, 0, 0]); // EDNS version 1
        q.extend_from_slice(&0u16.to_be_bytes());
        assert_eq!(udp_response_limit(&q), MAX_UDP_STANDARD);
        assert!(has_unsupported_edns_version(&q));
        assert!(!has_edns(&q));
    }

    #[test]
    fn strip_trailing_opt_and_append_preserve_non_opt_additional() {
        let plain = make_query("example.com", TYPE_A);
        assert_eq!(strip_trailing_opt(&plain), Some(plain.clone()));

        // Response with trailing OPT carrying options (e.g. cookie) is stripped cleanly.
        let mut with_opt = plain.clone();
        with_opt[2] = 0x81;
        with_opt[3] = 0x80;
        with_opt[10..12].copy_from_slice(&1u16.to_be_bytes());
        with_opt.push(0);
        with_opt.extend_from_slice(&TYPE_OPT.to_be_bytes());
        with_opt.extend_from_slice(&1232u16.to_be_bytes());
        with_opt.extend_from_slice(&[0, 0, 0x80, 0]); // DO=1
        with_opt.extend_from_slice(&8u16.to_be_bytes());
        with_opt.extend_from_slice(&[0, 10, 0, 4, 1, 2, 3, 4]); // valid EDNS Cookie TLV
        let stripped = strip_trailing_opt(&with_opt).unwrap();
        assert_eq!(u16::from_be_bytes([stripped[10], stripped[11]]), 0);
        assert!(!has_edns(&stripped));
        assert_eq!(stripped.len(), plain.len());

        // Non-trailing OPT is rejected to avoid invalidating compression pointers.
        let mut non_trailing = with_opt.clone();
        non_trailing[10..12].copy_from_slice(&2u16.to_be_bytes());
        non_trailing.push(0);
        non_trailing.extend_from_slice(&16u16.to_be_bytes()); // TXT
        non_trailing.extend_from_slice(&CLASS_IN.to_be_bytes());
        non_trailing.extend_from_slice(&60u32.to_be_bytes());
        non_trailing.extend_from_slice(&0u16.to_be_bytes());
        assert_eq!(strip_trailing_opt(&non_trailing), None);

        // append_edns_opt works when a non-OPT additional record already exists.
        let mut with_extra = plain;
        with_extra[10..12].copy_from_slice(&1u16.to_be_bytes());
        with_extra.push(0);
        with_extra.extend_from_slice(&16u16.to_be_bytes());
        with_extra.extend_from_slice(&CLASS_IN.to_be_bytes());
        with_extra.extend_from_slice(&60u32.to_be_bytes());
        with_extra.extend_from_slice(&0u16.to_be_bytes());
        append_edns_opt(&mut with_extra, MAX_UDP_EDNS as u16, 0, true);
        assert_eq!(u16::from_be_bytes([with_extra[10], with_extra[11]]), 2);
        assert!(has_edns_do(&with_extra));
    }

    #[test]
    fn deadline_io_stops_when_deadline_elapsed() {
        let elapsed = Instant::now() - Duration::from_millis(1);
        let source = [0u8; 4];
        let mut slice = source.as_slice();
        let mut reader =
            DeadlineIo::new(&mut slice, elapsed, "expired", |_, _| Ok(()), |_, _| Ok(()));
        let mut buf = [0u8; 2];
        let err = std::io::Read::read(&mut reader, &mut buf).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);

        let mut sink = Vec::new();
        let mut writer =
            DeadlineIo::new(&mut sink, elapsed, "expired", |_, _| Ok(()), |_, _| Ok(()));
        let err = std::io::Write::write(&mut writer, &[1, 2]).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
    }

    #[test]
    fn strip_trailing_opt_rejects_trailing_bytes_without_arcount() {
        let mut with_garbage = make_query("example.com", TYPE_A);
        with_garbage[2] = 0x81;
        with_garbage[3] = 0x80;
        with_garbage.extend_from_slice(&[0xDE, 0xAD]);
        assert_eq!(strip_trailing_opt(&with_garbage), None);
        assert_eq!(inspect_opt(&with_garbage), OptStatus::Malformed);
        assert_eq!(response_rcode(&with_garbage), None);
    }

    #[test]
    fn inspect_opt_rejects_truncated_answer_and_bad_compression_pointer() {
        let mut bad_ancount = make_query("example.com", TYPE_A);
        bad_ancount[6..8].copy_from_slice(&1u16.to_be_bytes()); // ANCOUNT=1, no RR
        assert_eq!(inspect_opt(&bad_ancount), OptStatus::Malformed);

        // Compression pointer pointing to header (< 12) is rejected.
        let mut ptr_to_header = make_query("example.com", TYPE_A);
        ptr_to_header[6..8].copy_from_slice(&1u16.to_be_bytes());
        ptr_to_header.extend_from_slice(&[0xC0, 0x00]); // offset 0
        ptr_to_header.extend_from_slice(&TYPE_A.to_be_bytes());
        ptr_to_header.extend_from_slice(&CLASS_IN.to_be_bytes());
        ptr_to_header.extend_from_slice(&60u32.to_be_bytes());
        ptr_to_header.extend_from_slice(&4u16.to_be_bytes());
        ptr_to_header.extend_from_slice(&[1, 2, 3, 4]);
        assert_eq!(inspect_opt(&ptr_to_header), OptStatus::Malformed);

        // Self-referencing / forward compression pointer is rejected.
        let mut ptr_forward = make_query("example.com", TYPE_A);
        let name_offset = ptr_forward.len() as u16;
        ptr_forward[6..8].copy_from_slice(&1u16.to_be_bytes());
        ptr_forward.extend_from_slice(&(0xC000u16 | name_offset).to_be_bytes());
        ptr_forward.extend_from_slice(&TYPE_A.to_be_bytes());
        ptr_forward.extend_from_slice(&CLASS_IN.to_be_bytes());
        ptr_forward.extend_from_slice(&60u32.to_be_bytes());
        ptr_forward.extend_from_slice(&4u16.to_be_bytes());
        ptr_forward.extend_from_slice(&[1, 2, 3, 4]);
        assert_eq!(inspect_opt(&ptr_forward), OptStatus::Malformed);

        // Valid backward pointer to question name at offset 12 succeeds.
        let mut valid_ptr = make_query("example.com", TYPE_A);
        valid_ptr[6..8].copy_from_slice(&1u16.to_be_bytes());
        valid_ptr.extend_from_slice(&[0xC0, 0x0C]);
        valid_ptr.extend_from_slice(&TYPE_A.to_be_bytes());
        valid_ptr.extend_from_slice(&CLASS_IN.to_be_bytes());
        valid_ptr.extend_from_slice(&60u32.to_be_bytes());
        valid_ptr.extend_from_slice(&4u16.to_be_bytes());
        valid_ptr.extend_from_slice(&[1, 2, 3, 4]);
        assert_eq!(inspect_opt(&valid_ptr), OptStatus::Absent);

        // Backward pointer targeting the middle of a label (invalid length byte 'e' = 101) fails.
        let mut ptr_mid_label = make_query("example.com", TYPE_A);
        ptr_mid_label[6..8].copy_from_slice(&1u16.to_be_bytes());
        ptr_mid_label.extend_from_slice(&[0xC0, 0x0D]);
        ptr_mid_label.extend_from_slice(&TYPE_A.to_be_bytes());
        ptr_mid_label.extend_from_slice(&CLASS_IN.to_be_bytes());
        ptr_mid_label.extend_from_slice(&60u32.to_be_bytes());
        ptr_mid_label.extend_from_slice(&4u16.to_be_bytes());
        ptr_mid_label.extend_from_slice(&[1, 2, 3, 4]);
        assert_eq!(inspect_opt(&ptr_mid_label), OptStatus::Malformed);

        // Chained backward compression pointers (RR2 -> RR1 -> QNAME) succeed.
        let mut chained_ptr = valid_ptr.clone();
        chained_ptr[6..8].copy_from_slice(&2u16.to_be_bytes());
        let rr1_name_offset = 29u16; // header (12) + qname (13) + qtype/qclass (4)
        chained_ptr.extend_from_slice(&[1, b'a']);
        chained_ptr.extend_from_slice(&(0xC000u16 | rr1_name_offset).to_be_bytes());
        chained_ptr.extend_from_slice(&TYPE_A.to_be_bytes());
        chained_ptr.extend_from_slice(&CLASS_IN.to_be_bytes());
        chained_ptr.extend_from_slice(&60u32.to_be_bytes());
        chained_ptr.extend_from_slice(&4u16.to_be_bytes());
        chained_ptr.extend_from_slice(&[5, 6, 7, 8]);
        assert_eq!(inspect_opt(&chained_ptr), OptStatus::Absent);
    }

    #[test]
    fn inspect_opt_rejects_malformed_opt_rdata_tlvs() {
        let with_rdata = |rdata: &[u8]| {
            let mut q = make_query("example.com", TYPE_A);
            q[10..12].copy_from_slice(&1u16.to_be_bytes());
            q.push(0);
            q.extend_from_slice(&TYPE_OPT.to_be_bytes());
            q.extend_from_slice(&1232u16.to_be_bytes());
            q.extend_from_slice(&[0, 0, 0, 0]);
            q.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
            q.extend_from_slice(rdata);
            q
        };

        // Trailing 1..3 bytes that cannot form a TLV header.
        assert_eq!(inspect_opt(&with_rdata(&[0, 8])), OptStatus::Malformed);
        // Truncated ECS option length exceeding remaining RDATA.
        assert_eq!(
            inspect_opt(&with_rdata(&[0, 8, 0, 10, 0, 1, 24])),
            OptStatus::Malformed
        );
        // Valid ECS option followed by trailing garbage byte.
        assert_eq!(
            inspect_opt(&with_rdata(&[0, 8, 0, 4, 0, 1, 0, 0, 0xFF])),
            OptStatus::Malformed
        );
        // Valid ECS option passes and reports has_ecs = true.
        assert_eq!(
            inspect_opt(&with_rdata(&[0, 8, 0, 4, 0, 1, 0, 0])),
            OptStatus::Version0 {
                payload_size: 1232,
                dnssec_ok: false,
                has_ecs: true,
            }
        );
    }

    #[test]
    fn rewrite_question_name_matches_query_casing_only_when_equal() {
        let mixed = make_query("ExAmPlE.CoM", TYPE_A);
        let mut resp = make_query("example.com", TYPE_A);
        resp[2] = 0x81;
        resp[3] = 0x80;
        rewrite_question_name(&mut resp, &mixed);
        assert_eq!(&resp[12..25], &mixed[12..25]);

        let other = make_query("otherxx.com", TYPE_A);
        let before = resp.clone();
        rewrite_question_name(&mut resp, &other);
        assert_eq!(resp, before);
    }
}
