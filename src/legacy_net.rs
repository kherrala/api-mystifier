//! **Legacy Network Protocols Division** (catalog code `E-4519`).
//!
//! Your JSON, delivered the way a 1970s–90s network would have carried it. The premise is the
//! joke; the framing is not. Every byte follows the published specification and the output
//! opens in real tools (`tcpdump`, Wireshark). Everything here is a pure function on bytes,
//! uses `std` only, needs no threads, clock or I/O, and builds for `wasm32-unknown-unknown`.
//!
//! # Protocols
//!
//! ## `thicknet` — 10BASE5 "fat Ethernet" (DIX Ethernet II / IEEE 802.3)
//!
//! * The payload is cut into fragments. Each fragment travels in one Ethernet II frame:
//!   destination `02:00:19:99:00:02`, source `02:00:19:99:00:01`, then the EtherType. Both MACs
//!   are locally administered (bit 0x02 of the first octet set) and unicast. The EtherType
//!   defaults to **0x88B5**, the first of the two EtherTypes IEEE Std 802 sets aside for
//!   "local experimental" use (0x88B5/0x88B6). It can be changed with `ethertype=`, which must
//!   be at least 0x0600, and 0x8137 (IPX) is refused.
//! * **Fragment header.** The first 8 bytes of every frame's data field record the true length,
//!   so the decoder can drop the padding:
//!   `"MY"` magic (0x4D 0x59) · fragment index u16 · fragment count u16 · data length u16, all
//!   big-endian. That leaves 1500 − 8 = **1492** payload bytes per frame, the same number as the
//!   RFC 1042 802.2/SNAP MTU. A data field shorter than 46 bytes is zero-padded to the 802.3
//!   minimum. An empty payload still sends one frame (count 1, length 0).
//! * **FCS.** The FCS is CRC-32 as specified for the 802.3 FCS: reflected polynomial 0xEDB88320,
//!   initial value 0xFFFFFFFF, final complement. The check value is CRC("123456789") =
//!   0xCBF43926. The register is appended least-significant octet first, which is the 802.3
//!   transmission order once every octet is sent LSB-first.
//! * **Default output.** A classic libpcap file, little-endian, microsecond timestamps,
//!   version 2.4, snaplen 65535. The link-type field is `0x24000001`: LINKTYPE_ETHERNET (1)
//!   plus libpcap's "FCS length present" bit (0x04000000), with an FCS length of 2 × 16 bits
//!   in the top nibble (masks `LT_FCS_LENGTH_PRESENT` 0x04000000 / `LT_FCS_LENGTH` 0xF0000000,
//!   as read by libpcap and by Wireshark's `wiretap/libpcap.c`). **Every
//!   captured frame includes its 4-byte FCS.** The preamble and SFD are left out, as in every
//!   pcap. Timestamps are deterministic. The first frame is at 1983-06-23 00:00:00 UTC (Unix
//!   425174400, around the IEEE 802.3 approval in June 1983). Each later frame is timed at 10 Mb/s: 100 ns per
//!   bit for preamble, SFD, frame and FCS, plus the 96-bit inter-frame gap.
//! * **`line=manchester`.** This gives the bit stream on the coax. Each frame is sent as 7 ×
//!   0x55 preamble, 0xD5 SFD, then the frame and its FCS, with every octet sent LSB-first.
//!   Each bit is Manchester coded as IEEE 802.3 specifies for 10 Mb/s. The first half of the bit cell
//!   holds the complement of the bit and the second half the bit itself, so **0 = high→low
//!   (`10`) and 1 = low→high (`01`)**, with a transition in the middle of every bit. After
//!   every frame comes an inter-frame gap of 96 bit times of idle. The coax is silent when
//!   idle, which is written as half-bits `00`: a cell with no mid-bit transition, the way a
//!   receiver detects loss of carrier. Half-bit symbols are packed MSB-first into octets,
//!   after a 16-byte header: `"10BASE5\0"` · symbol count u32 · frame count u16 · tap position
//!   u16 (big-endian). The tap position counts the 2.5 m marks on the 500 m trunk, 1..=200.
//!   The last octet's unused bits are zero.
//!
//! ## `ipx` — Novell NetWare IPX, optionally with SPX
//!
//! * **IPX header.** The 30-byte header is big-endian: checksum 0xFFFF (none), length
//!   including the header, transport control 0, packet type, destination net/node/socket,
//!   then source net/node/socket. Packet type is 0 for plain IPX and 5 for SPX.
//! * **Addressing.** Both ends are on network 0x00000019. Each node number is its station's
//!   MAC address, as NetWare does on Ethernet. Sockets are 0x4019 (source) and 0x4099
//!   (destination), both in what Novell documentation calls the dynamic range 0x4000–0x7FFF. That keeps NCP (0x0451) from
//!   claiming bytes that are not NCP.
//! * **Packet size.** An IPX packet is at most **576 bytes**, header included.
//! * **Plain IPX.** Each packet carries the same 8-byte "MY" fragment header, leaving 538 data
//!   bytes per packet.
//! * **`spx=on`.** Each packet adds the 12-byte SPX header after the IPX header (534 data bytes
//!   per packet). The trace runs:
//!   1. A sends a connection request: CC 0xC0 (system + ack required), destination
//!      connection 0xFFFF.
//!   2. B acknowledges with CC 0x80 and an allocation that covers the whole transfer.
//!   3. A sends data packets with DS 0x00 and sequence numbers 0, 1, …. The last packet has
//!      CC 0x50 (end-of-message + ack required).
//!   4. B sends a system ACK.
//!   5. A sends end-of-connection: DS 0xFE, carrying the next sequence number.
//!   6. B answers with the end-of-connection acknowledgement, DS 0xFF.
//!
//!   Connection IDs are A = 0x1983 and B = 0x1990.
//! * **Encapsulations.** The packets go out in Ethernet frames in any of NetWare's four frame
//!   types. `ethernet_ii` uses EtherType 0x8137. `raw_8023` is Novell "raw" 802.3: the
//!   0xFFFF IPX checksum comes straight after the length field. `llc` is 802.2 with DSAP/SSAP
//!   0xE0/0xE0 and UI control 0x03. `snap` is AA AA 03, OUI 00-00-00, type 0x8137.
//!   Output is the same pcap as `thicknet`.
//!
//! ## `arpanet` — BBN Report 1822 host–IMP messages carrying NCP
//!
//! * **Leader.** The original **32-bit leader** (BBN 1822, Appendix A "old-style leader"),
//!   bits numbered from 1 = most significant:
//!   * bit 1: priority
//!   * bit 2: for/from IMP
//!   * bit 3: trace
//!   * bit 4: octal
//!   * bits 5–8: message type
//!   * bits 9–10: host
//!   * bits 11–16: IMP
//!   * bits 17–28: message-id, whose first 8 bits were called the *link* until mid-1973
//!   * bits 29–32: sub-type
//!
//!   The address octet is therefore `host·64 + IMP`. UCLA (host 0 on IMP 1) is 001 and SRI
//!   (host 0 on IMP 2) is 002. Types used: 0 regular and 5 RFNM.
//! * **NCP.** Host-to-host traffic follows the 1972 Host/Host Protocol (RFC 6529). After the
//!   leader comes a 40-bit header: M1 = 0, byte size S, 16-bit byte count C, M2 = 0. That
//!   makes leader + header 72 bits, two 36-bit PDP-10 words.
//!   * UCLA (local) sends STR on control link 0, from send socket 0o1001 (odd) to SRI receive
//!     socket 0o2000 (even), byte size 8.
//!   * SRI answers RTS (link 42, within 2..=71) and ALL in one control message. ALL gives
//!     one message and 8·C bits of allocation per data message.
//!   * UCLA sends data messages on link 42, each followed by the IMP's RFNM.
//!   * UCLA sends CLS, and SRI's CLS confirms it.
//! * **Message size.** A host-to-IMP message is at most **8095 bits including the leader**
//!   (derived: BBN 1822 (1976) gives 8159 bits with the 96-bit leader, i.e. 8063 after it; the
//!   same 8063 after a 32-bit leader is 8095), so at most 8095 − 72 = 8023 text bits: **1002 octets** per data message.
//! * **IMP padding.** IMP-to-host regular messages carry the source IMP's padding: a 1 bit,
//!   then zeros up to the next 16-bit DDP-516 word (BBN 1822 §3.5). RFNMs are bare leaders.
//!   The decoder enforces one outstanding message per link until its RFNM (the classic IMP
//!   discipline; RFC 6529 itself does not mention RFNMs).
//! * **Trace container.** `"BBN-1822"` · version 1 · leader bits 32 · local host · 0 · record
//!   count u32 (big-endian). Each record is: direction (1 = host→IMP, 2 = IMP→host) · 0 ·
//!   bit length u16 · ⌈bits/8⌉ octets. [`listing`] prints it as a period-style octal listing
//!   in 16-bit IMP words.
//!
//! # Robustness
//!
//! Decoders validate everything and return `E-4519` errors. They never panic and never trust
//! a length field. Inputs are capped: payloads at [`MAX_PAYLOAD`], containers at
//! [`MAX_CONTAINER`], frames/messages at [`MAX_RECORDS`].

use std::fmt::{self, Write as _};
use std::str::FromStr;

// ───────────────────────────── errors, limits, cursor ─────────────────────────────

/// Catalog code for every legacy-network error.
pub const ERROR_CODE: &str = "E-4519";
/// Result type used throughout: `(catalog code, message)` on failure.
pub type LegacyResult<T> = Result<T, (&'static str, String)>;

macro_rules! bail {
    ($($t:tt)*) => { return Err((ERROR_CODE, format!($($t)*))) };
}

/// Largest payload [`frame`] accepts (4 MiB).
pub const MAX_PAYLOAD: usize = 4 * 1024 * 1024;
/// Largest container [`unframe`] / [`listing`] accept (16 MiB; Manchester doubles the size).
pub const MAX_CONTAINER: usize = 16 * 1024 * 1024;
/// Most frames / 1822 records a container may hold.
pub const MAX_RECORDS: usize = 70_000;

/// Bounds-checked big/little-endian reader. Every read returns `Err`, never panics.
struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
    what: &'static str,
}

impl<'a> Reader<'a> {
    fn new(buf: &'a [u8], what: &'static str) -> Self {
        Self { buf, pos: 0, what }
    }
    fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }
    fn take(&mut self, n: usize) -> LegacyResult<&'a [u8]> {
        let slice = self
            .pos
            .checked_add(n)
            .and_then(|end| self.buf.get(self.pos..end));
        match slice {
            Some(s) => {
                self.pos += n;
                Ok(s)
            }
            None => bail!(
                "truncated {}: needed {} byte(s) at offset {}, only {} left",
                self.what,
                n,
                self.pos,
                self.remaining()
            ),
        }
    }
    fn array<const N: usize>(&mut self) -> LegacyResult<[u8; N]> {
        let mut a = [0u8; N];
        a.copy_from_slice(self.take(N)?);
        Ok(a)
    }
    fn u8(&mut self) -> LegacyResult<u8> {
        Ok(self.array::<1>()?[0])
    }
    fn be16(&mut self) -> LegacyResult<u16> {
        Ok(u16::from_be_bytes(self.array()?))
    }
    fn be32(&mut self) -> LegacyResult<u32> {
        Ok(u32::from_be_bytes(self.array()?))
    }
    fn rest(&mut self) -> &'a [u8] {
        let r = self.buf.get(self.pos..).unwrap_or(&[]);
        self.pos = self.buf.len();
        r
    }
}

fn mac_str(m: &[u8; 6]) -> String {
    let parts: Vec<String> = m.iter().map(|b| format!("{b:02x}")).collect();
    parts.join(":")
}

fn hex_preview(b: &[u8], max: usize) -> String {
    let mut s: String = b.iter().take(max).map(|x| format!("{x:02x}")).collect();
    if b.len() > max {
        s.push('…');
    }
    s
}

// ───────────────────────────── public API ─────────────────────────────

/// Physical representation for `thicknet`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum Line {
    /// libpcap capture file (LINKTYPE_ETHERNET, frames with FCS).
    #[default]
    Pcap,
    /// Manchester-coded half-bit stream on the coax, in a `10BASE5\0` container.
    Manchester,
}

impl FromStr for Line {
    type Err = (&'static str, String);
    fn from_str(s: &str) -> LegacyResult<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "pcap" | "libpcap" | "" => Ok(Self::Pcap),
            "manchester" | "coax" | "10base5" => Ok(Self::Manchester),
            other => bail!("unknown thicknet line '{other}' (expected pcap or manchester)"),
        }
    }
}

/// The four NetWare Ethernet frame types for IPX.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum IpxEncapsulation {
    /// DIX Ethernet II, EtherType 0x8137 (NetWare `ETHERNET_II`).
    #[default]
    EthernetII,
    /// Novell "raw" 802.3: length field, then the IPX header (`ETHERNET_802.3`).
    Raw8023,
    /// IEEE 802.2 LLC, DSAP/SSAP 0xE0, control 0x03 (`ETHERNET_802.2`).
    Llc,
    /// 802.2 SNAP: AA AA 03, OUI 00-00-00, type 0x8137 (`ETHERNET_SNAP`).
    Snap,
}

impl IpxEncapsulation {
    /// Canonical option value.
    pub fn name(self) -> &'static str {
        match self {
            Self::EthernetII => "ethernet_ii",
            Self::Raw8023 => "raw_8023",
            Self::Llc => "llc",
            Self::Snap => "snap",
        }
    }
    /// NetWare `LOAD … FRAME=` name.
    pub fn netware_frame(self) -> &'static str {
        match self {
            Self::EthernetII => "ETHERNET_II",
            Self::Raw8023 => "ETHERNET_802.3",
            Self::Llc => "ETHERNET_802.2",
            Self::Snap => "ETHERNET_SNAP",
        }
    }
}

impl FromStr for IpxEncapsulation {
    type Err = (&'static str, String);
    fn from_str(s: &str) -> LegacyResult<Self> {
        let norm: String = s
            .trim()
            .to_ascii_lowercase()
            .chars()
            .filter(|c| c.is_ascii_alphanumeric())
            .collect();
        match norm.as_str() {
            "" | "ethernetii" | "ii" | "dix" | "ethernet2" => Ok(Self::EthernetII),
            "raw8023" | "raw" | "ethernet8023" | "novell8023" | "8023" => Ok(Self::Raw8023),
            "llc" | "8022" | "ethernet8022" => Ok(Self::Llc),
            "snap" | "ethernetsnap" => Ok(Self::Snap),
            _ => bail!(
                "unknown IPX encapsulation '{}' (expected ethernet_ii, raw_8023, llc or snap)",
                s.trim()
            ),
        }
    }
}

/// A legacy network framing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LegacyNet {
    /// 10BASE5 Ethernet II frames carrying "MY" fragments.
    Thicknet { line: Line, ethertype: u16 },
    /// NetWare IPX (optionally SPX) in one of four Ethernet encapsulations.
    Ipx {
        encapsulation: IpxEncapsulation,
        spx: bool,
    },
    /// BBN 1822 (32-bit leader) host–IMP messages carrying NCP.
    Arpanet,
}

fn parse_bool(key: &str, v: &str) -> LegacyResult<bool> {
    match v.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" | "" => Ok(true),
        "0" | "false" | "no" | "off" => Ok(false),
        other => bail!("option {key}='{other}' is not a boolean (on/off)"),
    }
}

fn parse_ethertype(v: &str) -> LegacyResult<u16> {
    let t = v.trim();
    let parsed = match t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        Some(h) => u16::from_str_radix(h, 16),
        None => t.parse::<u16>(),
    };
    let Ok(et) = parsed else {
        bail!("ethertype '{t}' is not a 16-bit number (use e.g. 0x88b5)")
    };
    if et < 0x0600 {
        bail!("ethertype 0x{et:04x} is below 0x0600 and would be read as an 802.3 length")
    }
    if et == ETHERTYPE_IPX {
        bail!("ethertype 0x8137 belongs to IPX; use proto=ipx instead")
    }
    Ok(et)
}

impl LegacyNet {
    /// Default `thicknet` (pcap, EtherType 0x88B5).
    pub const THICKNET: Self = Self::Thicknet {
        line: Line::Pcap,
        ethertype: DEFAULT_ETHERTYPE,
    };

    /// Build from a protocol name and `key=value` options, e.g.
    /// `("ipx", &[("encap", "snap"), ("spx", "on")])`. Unknown keys are refused.
    pub fn from_options(proto: &str, opts: &[(&str, &str)]) -> LegacyResult<Self> {
        let proto_l = proto.trim().to_ascii_lowercase();
        let mut out = match proto_l.as_str() {
            "thicknet" | "10base5" | "ethernet" | "fat_ethernet" => Self::THICKNET,
            "ipx" | "spx" | "netware" => Self::Ipx {
                encapsulation: IpxEncapsulation::EthernetII,
                spx: proto_l == "spx",
            },
            "arpanet" | "1822" | "ncp" => Self::Arpanet,
            other => bail!("unknown legacy protocol '{other}' (expected ipx, arpanet or thicknet)"),
        };
        for (k, v) in opts {
            let key = k.trim().to_ascii_lowercase();
            match (&mut out, key.as_str()) {
                (Self::Thicknet { line, .. }, "line") => *line = v.parse()?,
                (Self::Thicknet { ethertype, .. }, "ethertype" | "type") => {
                    *ethertype = parse_ethertype(v)?
                }
                (Self::Ipx { encapsulation, .. }, "encap" | "encapsulation" | "frame") => {
                    *encapsulation = v.parse()?
                }
                (Self::Ipx { spx, .. }, "spx") => *spx = parse_bool("spx", v)?,
                (Self::Arpanet, "leader") => {
                    if v.trim() != "32" {
                        bail!("1822 leader '{}' not supported: only the original 32-bit leader (96-bit 1822L leaders are post-NCP)", v.trim())
                    }
                }
                (_, other) => bail!("option '{other}' does not apply to proto={proto_l}"),
            }
        }
        Ok(out)
    }

    /// Canonical spec string, e.g. `ipx;encap=snap;spx=on`.
    pub fn spec(&self) -> String {
        match self {
            Self::Thicknet { line, ethertype } => format!(
                "thicknet;line={};ethertype=0x{ethertype:04x}",
                match line {
                    Line::Pcap => "pcap",
                    Line::Manchester => "manchester",
                }
            ),
            Self::Ipx { encapsulation, spx } => format!(
                "ipx;encap={};spx={}",
                encapsulation.name(),
                if *spx { "on" } else { "off" }
            ),
            Self::Arpanet => "arpanet;leader=32".to_string(),
        }
    }

    /// MIME type of [`frame`]'s output.
    pub fn content_type(&self) -> &'static str {
        match self {
            Self::Thicknet {
                line: Line::Manchester,
                ..
            } => "application/x-10base5-manchester",
            Self::Thicknet { .. } | Self::Ipx { .. } => "application/vnd.tcpdump.pcap",
            Self::Arpanet => "application/x-bbn1822-trace",
        }
    }
}

/// Parses `proto[;key=value…]` (also `,` or `&` separated), e.g. `thicknet;line=manchester`.
impl FromStr for LegacyNet {
    type Err = (&'static str, String);
    fn from_str(s: &str) -> LegacyResult<Self> {
        let mut parts = s.split([';', ',', '&']).map(str::trim);
        let proto = parts.next().unwrap_or("");
        let mut opts = Vec::new();
        for p in parts.filter(|p| !p.is_empty()) {
            let (k, v) = p.split_once('=').unwrap_or((p, ""));
            opts.push((k, v));
        }
        Self::from_options(proto, &opts)
    }
}

impl fmt::Display for LegacyNet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.spec())
    }
}

/// Encode `payload` in the given legacy framing.
pub fn frame(payload: &[u8], proto: &LegacyNet) -> LegacyResult<Vec<u8>> {
    if payload.len() > MAX_PAYLOAD {
        bail!(
            "payload of {} bytes exceeds the {} byte limit (a 10BASE5 segment carries 10 Mb/s, not your data lake)",
            payload.len(),
            MAX_PAYLOAD
        )
    }
    match *proto {
        LegacyNet::Thicknet { line, ethertype } => {
            if ethertype < 0x0600 || ethertype == ETHERTYPE_IPX {
                bail!("ethertype 0x{ethertype:04x} not usable for thicknet")
            }
            let frames = thicknet_frames(payload, ethertype)?;
            Ok(match line {
                Line::Pcap => pcap_write(&frames),
                Line::Manchester => manchester_encode(&frames, DEFAULT_TAP),
            })
        }
        LegacyNet::Ipx { encapsulation, spx } => {
            Ok(pcap_write(&ipx_frames(payload, encapsulation, spx)?))
        }
        LegacyNet::Arpanet => arpanet_encode(payload),
    }
}

/// Decode any container produced by [`frame`] (auto-detects pcap, Manchester, 1822 trace).
pub fn unframe(bytes: &[u8]) -> LegacyResult<Vec<u8>> {
    match detect(bytes)? {
        Container::Pcap => {
            let pcap = pcap_read(bytes)?;
            let frames: Vec<&[u8]> = pcap.records.iter().map(|r| r.data).collect();
            decode_ethernet_frames(&frames)
        }
        Container::Manchester => {
            let (_, frames) = manchester_decode(bytes)?;
            let refs: Vec<&[u8]> = frames.iter().map(Vec::as_slice).collect();
            decode_ethernet_frames(&refs)
        }
        Container::Trace1822 => arpanet_decode(bytes),
    }
}

/// Sniffer-style decode of any container: Ethernet/LLC/SNAP/IPX/SPX fields per frame, or the
/// 1822 trace as an octal listing. Per-frame defects (bad FCS, …) are reported inline;
/// container-level corruption is an error.
pub fn listing(bytes: &[u8]) -> LegacyResult<String> {
    let mut out = String::new();
    match detect(bytes)? {
        Container::Pcap => {
            let pcap = pcap_read(bytes)?;
            let _ = writeln!(
                out,
                "libpcap {}.{} {}-endian {} snaplen {} linktype {} (ETHERNET){} — {} frame(s)",
                pcap.version.0,
                pcap.version.1,
                if pcap.big_endian { "big" } else { "little" },
                if pcap.nanos { "ns" } else { "µs" },
                pcap.snaplen,
                pcap.network & 0xFFFF,
                if pcap.network & LT_FCS_PRESENT != 0 {
                    ", FCS 4 octets"
                } else {
                    ""
                },
                pcap.records.len()
            );
            let unit: u64 = if pcap.nanos { 1_000_000_000 } else { 1_000_000 };
            let t0 = pcap
                .records
                .first()
                .map(|r| u64::from(r.sec) * unit + u64::from(r.frac))
                .unwrap_or(0);
            for (i, r) in pcap.records.iter().enumerate() {
                let t = (u64::from(r.sec) * unit + u64::from(r.frac)).saturating_sub(t0);
                let ts = format!("+{}.{:06}", t / unit, (t % unit) * 1_000_000 / unit);
                list_frame(&mut out, i + 1, r.data, &ts);
            }
        }
        Container::Manchester => {
            let (info, frames) = manchester_decode(bytes)?;
            let _ = writeln!(
                out,
                "10BASE5 Manchester stream: {} half-bit symbols ({} bit times = {} µs at 10 Mb/s), {} frame(s), MAU tap at {}.{} m of the 500 m trunk",
                info.symbols,
                info.symbols / 2,
                info.symbols / 20,
                frames.len(),
                u32::from(info.tap) * 25 / 10,
                u32::from(info.tap) * 25 % 10,
            );
            for (i, f) in frames.iter().enumerate() {
                list_frame(&mut out, i + 1, f, "preamble+SFD ok");
            }
        }
        Container::Trace1822 => arpanet_listing(bytes, &mut out)?,
    }
    Ok(out)
}

// ───────────────────────────── container detection ─────────────────────────────

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Container {
    Pcap,
    Manchester,
    Trace1822,
}

fn detect(bytes: &[u8]) -> LegacyResult<Container> {
    if bytes.len() > MAX_CONTAINER {
        bail!(
            "container of {} bytes exceeds the {} byte limit",
            bytes.len(),
            MAX_CONTAINER
        )
    }
    let head = bytes.get(..8).unwrap_or(bytes);
    if head.len() >= 4 && PCAP_MAGICS.iter().any(|(m, _, _)| head[..4] == *m) {
        return Ok(Container::Pcap);
    }
    if head == MANCHESTER_MAGIC {
        return Ok(Container::Manchester);
    }
    if head == TRACE_MAGIC {
        return Ok(Container::Trace1822);
    }
    bail!(
        "unrecognised legacy-network container (first bytes {}): expected a pcap magic (a1b2c3d4 / a1b23c4d, either byte order), \"10BASE5\\0\" or \"BBN-1822\"",
        hex_preview(head, 8)
    )
}

// ───────────────────────────── CRC-32 (IEEE 802.3) ─────────────────────────────

const fn crc_table() -> [u32; 256] {
    let mut t = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u32;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 != 0 {
                0xEDB8_8320 ^ (c >> 1)
            } else {
                c >> 1
            };
            k += 1;
        }
        t[i] = c;
        i += 1;
    }
    t
}

static CRC_TABLE: [u32; 256] = crc_table();

/// Raw reflected CRC register update (no initial value, no final complement).
fn crc32_register(mut reg: u32, data: &[u8]) -> u32 {
    for &b in data {
        reg = CRC_TABLE[((reg ^ u32::from(b)) & 0xFF) as usize] ^ (reg >> 8);
    }
    reg
}

/// CRC-32 as used for the IEEE 802.3 FCS (check value `crc32_ieee(b"123456789") == 0xCBF43926`).
pub fn crc32_ieee(data: &[u8]) -> u32 {
    !crc32_register(0xFFFF_FFFF, data)
}

// ───────────────────────────── Ethernet ─────────────────────────────

/// Source station: locally administered, unicast.
pub const MAC_A: [u8; 6] = [0x02, 0x00, 0x19, 0x99, 0x00, 0x01];
/// Destination station.
pub const MAC_B: [u8; 6] = [0x02, 0x00, 0x19, 0x99, 0x00, 0x02];
/// IEEE Std 802 "local experimental" EtherType 1.
pub const DEFAULT_ETHERTYPE: u16 = 0x88B5;
/// Novell IPX EtherType.
pub const ETHERTYPE_IPX: u16 = 0x8137;

const ETH_HEADER: usize = 14;
const ETH_MIN_DATA: usize = 46;
const ETH_MAX_DATA: usize = 1500;
const FCS_LEN: usize = 4;
const ETH_MIN_FRAME: usize = ETH_HEADER + ETH_MIN_DATA + FCS_LEN; // 64
const ETH_MAX_FRAME: usize = ETH_HEADER + ETH_MAX_DATA + FCS_LEN; // 1518

/// Build an Ethernet frame with zero padding to 46 data octets and the FCS appended.
fn eth_frame(dst: [u8; 6], src: [u8; 6], type_len: u16, data: &[u8]) -> Vec<u8> {
    debug_assert!(data.len() <= ETH_MAX_DATA);
    let mut f = Vec::with_capacity(ETH_MAX_FRAME);
    f.extend_from_slice(&dst);
    f.extend_from_slice(&src);
    f.extend_from_slice(&type_len.to_be_bytes());
    f.extend_from_slice(data);
    f.resize(ETH_HEADER + data.len().max(ETH_MIN_DATA), 0);
    let fcs = crc32_ieee(&f);
    f.extend_from_slice(&fcs.to_le_bytes());
    f
}

struct EthFrame<'a> {
    dst: [u8; 6],
    src: [u8; 6],
    type_len: u16,
    /// Data field including any padding, excluding the FCS.
    data: &'a [u8],
    fcs_wire: u32,
    fcs_calc: u32,
}

impl EthFrame<'_> {
    fn fcs_ok(&self) -> bool {
        self.fcs_wire == self.fcs_calc
    }
}

fn parse_eth(frame: &[u8], n: usize) -> LegacyResult<EthFrame<'_>> {
    if frame.len() < ETH_MIN_FRAME {
        bail!(
            "frame #{n} is a runt: {} octets, 802.3 requires at least {ETH_MIN_FRAME} including FCS (collision fragment on the coax?)",
            frame.len()
        )
    }
    if frame.len() > ETH_MAX_FRAME {
        bail!(
            "frame #{n} is {} octets, over the 802.3 maximum of {ETH_MAX_FRAME} including FCS (jabber)",
            frame.len()
        )
    }
    let (body, fcs) = frame.split_at(frame.len() - FCS_LEN);
    let mut r = Reader::new(body, "Ethernet header");
    let dst = r.array()?;
    let src = r.array()?;
    let type_len = r.be16()?;
    Ok(EthFrame {
        dst,
        src,
        type_len,
        data: r.rest(),
        fcs_wire: u32::from_le_bytes([fcs[0], fcs[1], fcs[2], fcs[3]]),
        fcs_calc: crc32_ieee(body),
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FrameKind {
    Thicknet(u16),
    Ipx(IpxEncapsulation),
}

/// Identify the frame type and return the upper-layer bytes (802.3 padding removed where the
/// length field allows; for Ethernet II the upper layer must trim).
fn classify<'a>(f: &EthFrame<'a>, n: usize) -> LegacyResult<(FrameKind, &'a [u8])> {
    let tl = f.type_len;
    if tl >= 0x0600 {
        return Ok(if tl == ETHERTYPE_IPX {
            (FrameKind::Ipx(IpxEncapsulation::EthernetII), f.data)
        } else {
            (FrameKind::Thicknet(tl), f.data)
        });
    }
    if usize::from(tl) > ETH_MAX_DATA {
        bail!("frame #{n}: type/length 0x{tl:04x} is neither an 802.3 length (≤ 1500) nor an EtherType (≥ 0x0600)")
    }
    let Some(llc) = f.data.get(..usize::from(tl)) else {
        bail!(
            "frame #{n}: 802.3 length field {tl} exceeds the {} octets of data in the frame",
            f.data.len()
        )
    };
    match llc {
        [0xFF, 0xFF, ..] => Ok((FrameKind::Ipx(IpxEncapsulation::Raw8023), llc)),
        [0xE0, 0xE0, 0x03, rest @ ..] => Ok((FrameKind::Ipx(IpxEncapsulation::Llc), rest)),
        [0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00, 0x81, 0x37, rest @ ..] => {
            Ok((FrameKind::Ipx(IpxEncapsulation::Snap), rest))
        }
        _ => bail!(
            "frame #{n}: unknown 802.2 encapsulation {} (expected FF FF raw IPX, E0 E0 03 LLC or AA AA 03 00 00 00 81 37 SNAP)",
            hex_preview(llc, 8)
        ),
    }
}

/// Decode a sequence of Ethernet frames (from pcap or Manchester) back to the payload.
fn decode_ethernet_frames(frames: &[&[u8]]) -> LegacyResult<Vec<u8>> {
    if frames.is_empty() {
        bail!("no frames in capture: the coax was silent")
    }
    let mut thick = Reassembler::default();
    let mut ipx: Vec<(usize, &[u8])> = Vec::new();
    let mut kind0: Option<FrameKind> = None;
    for (i, raw) in frames.iter().enumerate() {
        let n = i + 1;
        let f = parse_eth(raw, n)?;
        if !f.fcs_ok() {
            bail!(
                "frame #{n}: bad FCS: expected 0x{:08x}, frame carries 0x{:08x} (CRC error — check the vampire tap)",
                f.fcs_calc,
                f.fcs_wire
            )
        }
        let (kind, upper) = classify(&f, n)?;
        match kind0 {
            None => kind0 = Some(kind),
            Some(k) if k != kind => {
                bail!("frame #{n}: mixed frame types in one capture ({k:?} then {kind:?})")
            }
            Some(_) => {}
        }
        match kind {
            FrameKind::Thicknet(_) => {
                if f.dst != MAC_B || f.src != MAC_A {
                    bail!(
                        "frame #{n}: unexpected stations {} > {} (expected {} > {})",
                        mac_str(&f.src),
                        mac_str(&f.dst),
                        mac_str(&MAC_A),
                        mac_str(&MAC_B)
                    )
                }
                let (hdr, data) = parse_fragment(upper, n)?;
                thick.push(hdr, data, n)?;
            }
            FrameKind::Ipx(_) => ipx.push((n, upper)),
        }
    }
    match kind0 {
        Some(FrameKind::Thicknet(_)) => thick.finish(),
        Some(FrameKind::Ipx(enc)) => decode_ipx_packets(enc, &ipx),
        None => bail!("no frames in capture"),
    }
}

// ───────────────────────────── "MY" fragment header ─────────────────────────────

const FRAG_MAGIC: [u8; 2] = *b"MY";
const FRAG_HEADER: usize = 8;
/// Payload bytes per thicknet frame (1500 − 8 = 1492, the RFC 1042 MTU).
pub const THICKNET_DATA_PER_FRAME: usize = ETH_MAX_DATA - FRAG_HEADER;

#[derive(Clone, Copy, Debug)]
struct FragHeader {
    index: u16,
    count: u16,
}

/// Split into `[header ‖ chunk]` fragments, at least one (empty payload → one empty fragment).
fn split_fragments(payload: &[u8], max_data: usize) -> LegacyResult<Vec<Vec<u8>>> {
    let chunks: Vec<&[u8]> = if payload.is_empty() {
        vec![&[]]
    } else {
        payload.chunks(max_data).collect()
    };
    let Ok(count) = u16::try_from(chunks.len()) else {
        bail!(
            "payload needs {} fragments; the 16-bit fragment counter stops at 65535",
            chunks.len()
        )
    };
    Ok(chunks
        .iter()
        .enumerate()
        .map(|(i, c)| {
            let mut v = Vec::with_capacity(FRAG_HEADER + c.len());
            v.extend_from_slice(&FRAG_MAGIC);
            v.extend_from_slice(&(i as u16).to_be_bytes());
            v.extend_from_slice(&count.to_be_bytes());
            v.extend_from_slice(&(c.len() as u16).to_be_bytes());
            v.extend_from_slice(c);
            v
        })
        .collect())
}

/// Parse a fragment; `b` may carry trailing padding beyond the recorded length.
fn parse_fragment(b: &[u8], n: usize) -> LegacyResult<(FragHeader, &[u8])> {
    let mut r = Reader::new(b, "fragment header");
    let magic: [u8; 2] = r.array()?;
    if magic != FRAG_MAGIC {
        bail!(
            "packet #{n}: fragment header magic {} is not \"MY\" (4d59)",
            hex_preview(&magic, 2)
        )
    }
    let index = r.be16()?;
    let count = r.be16()?;
    let len = usize::from(r.be16()?);
    let rest = r.rest();
    let Some(data) = rest.get(..len) else {
        bail!(
            "packet #{n}: fragment claims {len} data bytes but only {} follow (truncated frame)",
            rest.len()
        )
    };
    if count == 0 || index >= count {
        bail!("packet #{n}: fragment {index} of {count} is out of range")
    }
    Ok((FragHeader { index, count }, data))
}

#[derive(Default)]
struct Reassembler {
    count: Option<u16>,
    next: u16,
    out: Vec<u8>,
}

impl Reassembler {
    fn push(&mut self, h: FragHeader, data: &[u8], n: usize) -> LegacyResult<()> {
        let count = *self.count.get_or_insert(h.count);
        if h.count != count {
            bail!(
                "packet #{n}: fragment count changed from {count} to {}",
                h.count
            )
        }
        if self.next >= count {
            bail!("packet #{n}: extra fragment after the last one ({count} expected)")
        }
        if h.index != self.next {
            bail!(
                "packet #{n}: fragment {} arrived where fragment {} was expected (lost or reordered frame)",
                h.index,
                self.next
            )
        }
        self.next += 1;
        self.out.extend_from_slice(data);
        Ok(())
    }
    fn finish(self) -> LegacyResult<Vec<u8>> {
        match self.count {
            Some(c) if c == self.next => Ok(self.out),
            Some(c) => bail!(
                "capture ends after fragment {} of {c}: payload incomplete",
                self.next
            ),
            None => bail!("no fragments found"),
        }
    }
}

fn thicknet_frames(payload: &[u8], ethertype: u16) -> LegacyResult<Vec<Vec<u8>>> {
    Ok(split_fragments(payload, THICKNET_DATA_PER_FRAME)?
        .iter()
        .map(|frag| eth_frame(MAC_B, MAC_A, ethertype, frag))
        .collect())
}

// ───────────────────────────── libpcap ─────────────────────────────

/// libpcap `LT_FCS_LENGTH_PRESENT` flag in the pcap link-type field.
const LT_FCS_PRESENT: u32 = 0x0400_0000;
/// LINKTYPE_ETHERNET with FCS length 2 × 16 bits (`LT_FCS_DATALINK_EXT(2) | 1`).
pub const PCAP_LINKTYPE_FIELD: u32 = (2 << 28) | LT_FCS_PRESENT | 1;
/// 1983-06-23 00:00:00 UTC: IEEE 802.3 approval.
pub const PCAP_EPOCH: u32 = 425_174_400;
const PCAP_SNAPLEN: u32 = 65_535;

/// (magic bytes as they appear on disk, big_endian, nanosecond)
const PCAP_MAGICS: [([u8; 4], bool, bool); 4] = [
    ([0xD4, 0xC3, 0xB2, 0xA1], false, false),
    ([0xA1, 0xB2, 0xC3, 0xD4], true, false),
    ([0x4D, 0x3C, 0xB2, 0xA1], false, true),
    ([0xA1, 0xB2, 0x3C, 0x4D], true, true),
];

/// Wire time of one frame at 10 Mb/s in ns: preamble+SFD+frame bits plus the 96-bit gap.
fn wire_time_ns(frame_len: usize) -> u64 {
    ((8 + frame_len as u64) * 8 + 96) * 100
}

fn pcap_write(frames: &[Vec<u8>]) -> Vec<u8> {
    let total: usize = frames.iter().map(|f| f.len() + 16).sum();
    let mut out = Vec::with_capacity(24 + total);
    out.extend_from_slice(&0xA1B2_C3D4u32.to_le_bytes());
    out.extend_from_slice(&2u16.to_le_bytes());
    out.extend_from_slice(&4u16.to_le_bytes());
    out.extend_from_slice(&0i32.to_le_bytes()); // thiszone
    out.extend_from_slice(&0u32.to_le_bytes()); // sigfigs
    out.extend_from_slice(&PCAP_SNAPLEN.to_le_bytes());
    out.extend_from_slice(&PCAP_LINKTYPE_FIELD.to_le_bytes());
    let mut t_ns: u64 = 0;
    for f in frames {
        let sec = u64::from(PCAP_EPOCH) + t_ns / 1_000_000_000;
        let usec = (t_ns % 1_000_000_000) / 1_000;
        out.extend_from_slice(&(sec as u32).to_le_bytes());
        out.extend_from_slice(&(usec as u32).to_le_bytes());
        out.extend_from_slice(&(f.len() as u32).to_le_bytes());
        out.extend_from_slice(&(f.len() as u32).to_le_bytes());
        out.extend_from_slice(f);
        t_ns += wire_time_ns(f.len());
    }
    out
}

struct PcapRecord<'a> {
    sec: u32,
    frac: u32,
    data: &'a [u8],
}

struct Pcap<'a> {
    big_endian: bool,
    nanos: bool,
    version: (u16, u16),
    snaplen: u32,
    network: u32,
    records: Vec<PcapRecord<'a>>,
}

fn pcap_read(bytes: &[u8]) -> LegacyResult<Pcap<'_>> {
    let mut r = Reader::new(bytes, "pcap global header");
    let magic: [u8; 4] = r.array()?;
    let Some(&(_, big_endian, nanos)) = PCAP_MAGICS.iter().find(|(m, _, _)| *m == magic) else {
        bail!(
            "bad pcap magic {} (expected a1b2c3d4 or a1b23c4d in either byte order)",
            hex_preview(&magic, 4)
        )
    };
    let rd16 = |b: [u8; 2]| {
        if big_endian {
            u16::from_be_bytes(b)
        } else {
            u16::from_le_bytes(b)
        }
    };
    let rd32 = |b: [u8; 4]| {
        if big_endian {
            u32::from_be_bytes(b)
        } else {
            u32::from_le_bytes(b)
        }
    };
    let version = (rd16(r.array()?), rd16(r.array()?));
    if version.0 != 2 {
        bail!(
            "pcap version {}.{} not supported (expected 2.4)",
            version.0,
            version.1
        )
    }
    let _thiszone = r.array::<4>()?;
    let _sigfigs = r.array::<4>()?;
    let snaplen = rd32(r.array()?);
    let network = rd32(r.array()?);
    let linktype = network & 0xFFFF;
    if linktype != 1 {
        bail!("bad pcap linktype {linktype}: only LINKTYPE_ETHERNET (1) carries 10BASE5 frames")
    }
    if network & 0x03FF_0000 != 0 {
        bail!("bad pcap link-type field 0x{network:08x}: reserved bits set")
    }
    if network & LT_FCS_PRESENT != 0 && network >> 28 != 2 {
        bail!(
            "pcap declares an FCS of {} octets; 802.3 FCS is 4",
            (network >> 28) * 2
        )
    }
    let mut records = Vec::new();
    r.what = "pcap record";
    while r.remaining() > 0 {
        let n = records.len() + 1;
        if n > MAX_RECORDS {
            bail!("capture holds more than {MAX_RECORDS} frames")
        }
        let sec = rd32(r.array()?);
        let frac = rd32(r.array()?);
        let incl = rd32(r.array()?);
        let orig = rd32(r.array()?);
        if nanos && frac >= 1_000_000_000 || !nanos && frac >= 1_000_000 {
            bail!("pcap record #{n}: sub-second timestamp {frac} out of range")
        }
        if incl != orig {
            bail!("pcap record #{n} was captured truncated ({incl} of {orig} octets)")
        }
        if incl as usize > ETH_MAX_FRAME || incl > snaplen {
            bail!("pcap record #{n} is {incl} octets, more than any 802.3 frame (1518) or the snaplen ({snaplen})")
        }
        let data = r.take(incl as usize)?;
        records.push(PcapRecord { sec, frac, data });
    }
    Ok(Pcap {
        big_endian,
        nanos,
        version,
        snaplen,
        network,
        records,
    })
}

// ───────────────────────────── Manchester (10BASE5 coax) ─────────────────────────────

const MANCHESTER_MAGIC: &[u8; 8] = b"10BASE5\0";
const MANCHESTER_HEADER: usize = 16;
/// 7 × 0x55 preamble then the SFD 0xD5.
const PREAMBLE_SFD: [u8; 8] = [0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0xD5];
/// Inter-frame gap in bit times (9.6 µs at 10 Mb/s).
pub const IFG_BITS: usize = 96;
/// 10BASE5 MAU taps sit on the 2.5 m marks of a ≤ 500 m trunk: 200 marks, ≤ 100 taps.
const TAP_MARKS: u16 = 200;
const DEFAULT_TAP: u16 = 1;

struct BitSink {
    bytes: Vec<u8>,
    nbits: usize,
}

impl BitSink {
    fn push(&mut self, bit: bool) {
        if self.nbits.is_multiple_of(8) {
            self.bytes.push(0);
        }
        if bit {
            if let Some(last) = self.bytes.last_mut() {
                *last |= 0x80 >> (self.nbits % 8);
            }
        }
        self.nbits += 1;
    }
    /// One data bit as two half-bit symbols: 0 → `10`, 1 → `01` (IEEE 802.3 7.3.1.1).
    fn manchester(&mut self, bit: bool) {
        self.push(!bit);
        self.push(bit);
    }
    fn octet_lsb_first(&mut self, b: u8) {
        for i in 0..8 {
            self.manchester(b >> i & 1 != 0);
        }
    }
    fn idle(&mut self, bit_times: usize) {
        for _ in 0..2 * bit_times {
            self.push(false);
        }
    }
}

fn manchester_encode(frames: &[Vec<u8>], tap: u16) -> Vec<u8> {
    let bits: usize = frames
        .iter()
        .map(|f| (PREAMBLE_SFD.len() + f.len()) * 8 + IFG_BITS)
        .sum();
    let mut sink = BitSink {
        bytes: Vec::with_capacity(bits / 4 + 1),
        nbits: 0,
    };
    for f in frames {
        for &b in PREAMBLE_SFD.iter().chain(f) {
            sink.octet_lsb_first(b);
        }
        sink.idle(IFG_BITS);
    }
    let mut out = Vec::with_capacity(MANCHESTER_HEADER + sink.bytes.len());
    out.extend_from_slice(MANCHESTER_MAGIC);
    out.extend_from_slice(&(sink.nbits as u32).to_be_bytes());
    out.extend_from_slice(&(frames.len() as u16).to_be_bytes());
    out.extend_from_slice(&tap.to_be_bytes());
    out.extend_from_slice(&sink.bytes);
    out
}

struct ManchesterInfo {
    symbols: u32,
    tap: u16,
}

fn manchester_decode(bytes: &[u8]) -> LegacyResult<(ManchesterInfo, Vec<Vec<u8>>)> {
    let mut r = Reader::new(bytes, "10BASE5 header");
    let magic: [u8; 8] = r.array()?;
    if &magic != MANCHESTER_MAGIC {
        bail!("bad 10BASE5 container magic")
    }
    let symbols = r.be32()?;
    let declared_frames = r.be16()?;
    let tap = r.be16()?;
    if tap == 0 || tap > TAP_MARKS {
        bail!("MAU tap at mark {tap} is not one of the 2.5 m marks of a 500 m 10BASE5 trunk (1..=200)")
    }
    let data = r.rest();
    let sym_count = symbols as usize;
    if !sym_count.is_multiple_of(2) {
        bail!("odd number of half-bit symbols ({symbols}): the last bit cell is incomplete")
    }
    if data.len() != sym_count.div_ceil(8) {
        bail!(
            "10BASE5 header declares {symbols} half-bit symbols ({} octets) but {} octets follow",
            sym_count.div_ceil(8),
            data.len()
        )
    }
    if !sym_count.is_multiple_of(8) {
        if let Some(&last) = data.last() {
            if last & (0xFFu8 >> (sym_count % 8)) != 0 {
                bail!("non-zero filler bits after the last half-bit symbol")
            }
        }
    }
    // Symbol i, MSB-first; caller guarantees i < sym_count.
    let sym = |i: usize| -> u8 { (data[i / 8] >> (7 - i % 8)) & 1 };
    let nbits = sym_count / 2;
    let pair = |bit: usize| (sym(2 * bit), sym(2 * bit + 1));
    let mut frames: Vec<Vec<u8>> = Vec::new();
    let mut bit = 0usize;
    loop {
        let idle_start = bit;
        while bit < nbits && pair(bit) == (0, 0) {
            bit += 1;
        }
        let idle = bit - idle_start;
        if !frames.is_empty() && idle < IFG_BITS {
            bail!(
                "inter-frame gap of {idle} bit times after frame #{} (at bit {idle_start}); IEEE 802.3 requires {IFG_BITS}",
                frames.len()
            )
        }
        if bit >= nbits {
            break;
        }
        let n = frames.len() + 1;
        if n > MAX_RECORDS {
            bail!("more than {MAX_RECORDS} frames on the wire")
        }
        let start_bit = bit;
        let mut octets: Vec<u8> = Vec::new();
        let mut acc = 0u8;
        let mut k = 0usize;
        loop {
            if bit >= nbits {
                bail!("carrier still on at end of stream: frame #{n} (from bit {start_bit}) is not followed by idle")
            }
            let b = match pair(bit) {
                (1, 0) => 0u8,
                (0, 1) => 1u8,
                (0, 0) => break,
                _ => bail!(
                    "Manchester violation at bit {bit} (half-bits 1,1: no mid-bit transition) inside frame #{n}"
                ),
            };
            acc |= b << (k % 8);
            k += 1;
            bit += 1;
            if k.is_multiple_of(8) {
                octets.push(acc);
                acc = 0;
                if octets.len() > PREAMBLE_SFD.len() + ETH_MAX_FRAME {
                    bail!("frame #{n} (from bit {start_bit}) runs past the 802.3 maximum: jabber")
                }
            }
        }
        if !k.is_multiple_of(8) {
            bail!(
                "frame #{n} ends at bit {bit} with {} dribble bit(s): not a whole number of octets",
                k % 8
            )
        }
        if octets.get(..8) != Some(&PREAMBLE_SFD[..]) {
            bail!(
                "frame #{n} (from bit {start_bit}): bad preamble/SFD {} (expected 55×7 d5)",
                hex_preview(&octets, 8)
            )
        }
        octets.drain(..8);
        frames.push(octets);
    }
    if frames.len() != usize::from(declared_frames) {
        bail!(
            "10BASE5 header declares {declared_frames} frame(s) but the stream carries {}",
            frames.len()
        )
    }
    Ok((ManchesterInfo { symbols, tap }, frames))
}

// ───────────────────────────── IPX / SPX ─────────────────────────────

/// Network number shared by both stations.
pub const IPX_NETWORK: u32 = 0x0000_0019;
/// Source socket (dynamic range 0x4000–0x7FFF).
pub const IPX_SOCKET_SRC: u16 = 0x4019;
/// Destination socket (dynamic range).
pub const IPX_SOCKET_DST: u16 = 0x4099;
/// Maximum IPX packet including the 30-byte header.
pub const IPX_MAX_PACKET: usize = 576;
const IPX_HEADER: usize = 30;
const SPX_HEADER: usize = 12;
const IPX_TYPE_UNKNOWN: u8 = 0;
const IPX_TYPE_SPX: u8 = 5;
const SPX_SYSTEM: u8 = 0x80;
const SPX_ACK_REQ: u8 = 0x40;
const SPX_ATTENTION: u8 = 0x20;
const SPX_EOM: u8 = 0x10;
const DS_END: u8 = 0xFE;
const DS_END_ACK: u8 = 0xFF;
/// SPX connection IDs of the two ends.
pub const SPX_CONN_A: u16 = 0x1983;
pub const SPX_CONN_B: u16 = 0x1990;
const SPX_UNKNOWN_CONN: u16 = 0xFFFF;

/// Full IPX address: network, node, socket.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IpxAddr {
    pub network: u32,
    pub node: [u8; 6],
    pub socket: u16,
}

impl IpxAddr {
    fn write(&self, v: &mut Vec<u8>) {
        v.extend_from_slice(&self.network.to_be_bytes());
        v.extend_from_slice(&self.node);
        v.extend_from_slice(&self.socket.to_be_bytes());
    }
    fn read(r: &mut Reader<'_>) -> LegacyResult<Self> {
        Ok(Self {
            network: r.be32()?,
            node: r.array()?,
            socket: r.be16()?,
        })
    }
}

impl fmt::Display for IpxAddr {
    /// NetWare notation `NNNNNNNN:XXXXXXXXXXXX:SSSS`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:08X}:", self.network)?;
        for b in self.node {
            write!(f, "{b:02X}")?;
        }
        write!(f, ":{:04X}", self.socket)
    }
}

const ADDR_A: IpxAddr = IpxAddr {
    network: IPX_NETWORK,
    node: MAC_A,
    socket: IPX_SOCKET_SRC,
};
const ADDR_B: IpxAddr = IpxAddr {
    network: IPX_NETWORK,
    node: MAC_B,
    socket: IPX_SOCKET_DST,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Spx {
    cc: u8,
    ds: u8,
    src_conn: u16,
    dst_conn: u16,
    seq: u16,
    ack: u16,
    alloc: u16,
}

impl Spx {
    fn write(&self, v: &mut Vec<u8>) {
        v.push(self.cc);
        v.push(self.ds);
        for x in [self.src_conn, self.dst_conn, self.seq, self.ack, self.alloc] {
            v.extend_from_slice(&x.to_be_bytes());
        }
    }
    fn read(r: &mut Reader<'_>) -> LegacyResult<Self> {
        Ok(Self {
            cc: r.u8()?,
            ds: r.u8()?,
            src_conn: r.be16()?,
            dst_conn: r.be16()?,
            seq: r.be16()?,
            ack: r.be16()?,
            alloc: r.be16()?,
        })
    }
}

fn ipx_packet(ptype: u8, dst: IpxAddr, src: IpxAddr, spx: Option<Spx>, data: &[u8]) -> Vec<u8> {
    let len = IPX_HEADER + spx.map_or(0, |_| SPX_HEADER) + data.len();
    debug_assert!(len <= IPX_MAX_PACKET);
    let mut v = Vec::with_capacity(len);
    v.extend_from_slice(&0xFFFFu16.to_be_bytes());
    v.extend_from_slice(&(len as u16).to_be_bytes());
    v.push(0); // transport control: hop count, zero at the source
    v.push(ptype);
    dst.write(&mut v);
    src.write(&mut v);
    if let Some(s) = spx {
        s.write(&mut v);
    }
    v.extend_from_slice(data);
    v
}

/// Wrap one IPX packet in an Ethernet frame of the chosen NetWare frame type.
fn wrap_ipx(enc: IpxEncapsulation, dst: [u8; 6], src: [u8; 6], ipx: &[u8]) -> Vec<u8> {
    let with_prefix = |prefix: &[u8]| {
        let mut d = Vec::with_capacity(prefix.len() + ipx.len());
        d.extend_from_slice(prefix);
        d.extend_from_slice(ipx);
        d
    };
    match enc {
        IpxEncapsulation::EthernetII => eth_frame(dst, src, ETHERTYPE_IPX, ipx),
        IpxEncapsulation::Raw8023 => eth_frame(dst, src, ipx.len() as u16, ipx),
        IpxEncapsulation::Llc => {
            let d = with_prefix(&[0xE0, 0xE0, 0x03]);
            eth_frame(dst, src, d.len() as u16, &d)
        }
        IpxEncapsulation::Snap => {
            let d = with_prefix(&[0xAA, 0xAA, 0x03, 0x00, 0x00, 0x00, 0x81, 0x37]);
            eth_frame(dst, src, d.len() as u16, &d)
        }
    }
}

/// Data bytes per plain IPX packet (576 − 30 − 8).
pub const IPX_DATA_PER_PACKET: usize = IPX_MAX_PACKET - IPX_HEADER - FRAG_HEADER;
/// Data bytes per SPX packet (576 − 30 − 12).
pub const SPX_DATA_PER_PACKET: usize = IPX_MAX_PACKET - IPX_HEADER - SPX_HEADER;

fn ipx_frames(payload: &[u8], enc: IpxEncapsulation, spx: bool) -> LegacyResult<Vec<Vec<u8>>> {
    let mut packets: Vec<(bool, Vec<u8>)> = Vec::new(); // (from A, packet)
    if !spx {
        for frag in split_fragments(payload, IPX_DATA_PER_PACKET)? {
            packets.push((
                true,
                ipx_packet(IPX_TYPE_UNKNOWN, ADDR_B, ADDR_A, None, &frag),
            ));
        }
    } else {
        let chunks: Vec<&[u8]> = if payload.is_empty() {
            vec![&[]]
        } else {
            payload.chunks(SPX_DATA_PER_PACKET).collect()
        };
        // Data uses seq 0..n-1 and end-of-connection uses seq n; all must fit in u16.
        let Ok(n) = u16::try_from(chunks.len()) else {
            bail!(
                "payload needs {} SPX packets; the 16-bit sequence number wraps",
                chunks.len()
            )
        };
        if n == u16::MAX {
            bail!("payload needs 65535 SPX packets; no sequence number left for end-of-connection")
        }
        let spx_a = |cc, ds, dst_conn, seq| Spx {
            cc,
            ds,
            src_conn: SPX_CONN_A,
            dst_conn,
            seq,
            ack: 0,
            alloc: 0,
        };
        let spx_b = |cc, ds, seq, ack, alloc| Spx {
            cc,
            ds,
            src_conn: SPX_CONN_B,
            dst_conn: SPX_CONN_A,
            seq,
            ack,
            alloc,
        };
        let pkt_a = |s: Spx, data: &[u8]| {
            (
                true,
                ipx_packet(IPX_TYPE_SPX, ADDR_B, ADDR_A, Some(s), data),
            )
        };
        let pkt_b = |s: Spx| {
            (
                false,
                ipx_packet(IPX_TYPE_SPX, ADDR_A, ADDR_B, Some(s), &[]),
            )
        };
        // Connection request: system + ack required, destination connection unknown.
        packets.push(pkt_a(
            spx_a(SPX_SYSTEM | SPX_ACK_REQ, 0, SPX_UNKNOWN_CONN, 0),
            &[],
        ));
        // Connection acknowledgement; allocation covers every data packet and the end-of-connection.
        packets.push(pkt_b(spx_b(SPX_SYSTEM, 0, 0, 0, n)));
        for (i, c) in chunks.iter().enumerate() {
            let last = i + 1 == chunks.len();
            let cc = if last { SPX_EOM | SPX_ACK_REQ } else { 0 };
            packets.push(pkt_a(spx_a(cc, 0, SPX_CONN_B, i as u16), c));
        }
        packets.push(pkt_b(spx_b(SPX_SYSTEM, 0, 0, n, n)));
        packets.push(pkt_a(spx_a(SPX_ACK_REQ, DS_END, SPX_CONN_B, n), &[]));
        packets.push(pkt_b(spx_b(0, DS_END_ACK, 0, n + 1, n + 1)));
    }
    Ok(packets
        .iter()
        .map(|(from_a, p)| {
            if *from_a {
                wrap_ipx(enc, MAC_B, MAC_A, p)
            } else {
                wrap_ipx(enc, MAC_A, MAC_B, p)
            }
        })
        .collect())
}

struct IpxPacket<'a> {
    checksum: u16,
    len: u16,
    tc: u8,
    ptype: u8,
    dst: IpxAddr,
    src: IpxAddr,
    /// Bytes after the 30-byte header, trimmed to the IPX length.
    body: &'a [u8],
}

/// Parse an IPX packet. `exact` is true for 802.3 encapsulations, where the frame's length
/// field already delimits the packet and must agree with the IPX length.
fn parse_ipx(b: &[u8], exact: bool, n: usize) -> LegacyResult<IpxPacket<'_>> {
    let mut r = Reader::new(b, "IPX header");
    let checksum = r.be16()?;
    let len = r.be16()?;
    let tc = r.u8()?;
    let ptype = r.u8()?;
    let dst = IpxAddr::read(&mut r)?;
    let src = IpxAddr::read(&mut r)?;
    let l = usize::from(len);
    if l < IPX_HEADER {
        bail!("frame #{n}: IPX length {len} is shorter than the 30-byte header")
    }
    if l > b.len() || (exact && l != b.len()) {
        bail!(
            "frame #{n}: IPX length mismatch: header says {len}, frame delivers {} octets",
            b.len()
        )
    }
    let body = b.get(IPX_HEADER..l).unwrap_or(&[]);
    Ok(IpxPacket {
        checksum,
        len,
        tc,
        ptype,
        dst,
        src,
        body,
    })
}

fn decode_ipx_packets(enc: IpxEncapsulation, frames: &[(usize, &[u8])]) -> LegacyResult<Vec<u8>> {
    let exact = enc != IpxEncapsulation::EthernetII;
    let mut parsed = Vec::with_capacity(frames.len());
    for &(n, b) in frames {
        let p = parse_ipx(b, exact, n)?;
        if p.checksum != 0xFFFF {
            bail!(
                "frame #{n}: IPX checksum 0x{:04x}; this stack only speaks 0xFFFF (checksums off, as NetWare intended)",
                p.checksum
            )
        }
        if p.tc > 15 {
            bail!(
                "frame #{n}: IPX transport control {} exceeds 15 hops; packet should have been discarded by a router",
                p.tc
            )
        }
        parsed.push((n, p));
    }
    let Some((_, first)) = parsed.first() else {
        bail!("no IPX packets")
    };
    match first.ptype {
        IPX_TYPE_SPX => decode_spx(&parsed),
        IPX_TYPE_UNKNOWN => {
            let mut re = Reassembler::default();
            for (n, p) in &parsed {
                if p.ptype != IPX_TYPE_UNKNOWN {
                    bail!(
                        "frame #{n}: IPX packet type {} in a plain IPX transfer",
                        p.ptype
                    )
                }
                let (h, data) = parse_fragment(p.body, *n)?;
                re.push(h, data, *n)?;
            }
            re.finish()
        }
        t => bail!("IPX packet type {t} not understood (expected 0 or 5 = SPX)"),
    }
}

fn decode_spx(parsed: &[(usize, IpxPacket<'_>)]) -> LegacyResult<Vec<u8>> {
    let mut initiator: Option<(IpxAddr, u16)> = None;
    let mut peer_conn: Option<u16> = None;
    let mut alloc: Option<u16> = None;
    let mut next_seq: u16 = 0;
    let mut eom_seen = false;
    let mut ended = false;
    let mut out = Vec::new();
    for (n, p) in parsed {
        let n = *n;
        if p.ptype != IPX_TYPE_SPX {
            bail!(
                "frame #{n}: IPX packet type {} inside an SPX connection",
                p.ptype
            )
        }
        let mut r = Reader::new(p.body, "SPX header");
        let s = Spx::read(&mut r)?;
        let data = r.rest();
        let Some((init_addr, conn_a)) = initiator else {
            if s.cc & SPX_SYSTEM == 0 || s.dst_conn != SPX_UNKNOWN_CONN {
                bail!("frame #{n}: SPX trace must start with a connection request (system packet to connection 0xFFFF)")
            }
            initiator = Some((p.src, s.src_conn));
            continue;
        };
        if p.src == init_addr {
            if s.src_conn != conn_a {
                bail!(
                    "frame #{n}: SPX source connection 0x{:04x}, expected 0x{conn_a:04x}",
                    s.src_conn
                )
            }
            if s.cc & SPX_SYSTEM != 0 {
                if !data.is_empty() {
                    bail!("frame #{n}: SPX system packet carries data")
                }
                continue;
            }
            let Some(pc) = peer_conn else {
                bail!("frame #{n}: SPX data before the connection was acknowledged")
            };
            if s.dst_conn != pc {
                bail!(
                    "frame #{n}: SPX destination connection 0x{:04x}, expected 0x{pc:04x}",
                    s.dst_conn
                )
            }
            if ended {
                bail!("frame #{n}: SPX data after end-of-connection")
            }
            if s.seq != next_seq {
                bail!(
                    "frame #{n}: SPX sequence gap: expected sequence {next_seq}, got {}",
                    s.seq
                )
            }
            match alloc {
                Some(a) if s.seq <= a => {}
                _ => bail!(
                    "frame #{n}: SPX sequence {} outside the partner's allocation {:?}",
                    s.seq,
                    alloc
                ),
            }
            match s.ds {
                0 => {
                    if eom_seen {
                        bail!("frame #{n}: SPX data after end-of-message")
                    }
                    out.extend_from_slice(data);
                    eom_seen = s.cc & SPX_EOM != 0;
                }
                DS_END => {
                    if !data.is_empty() {
                        bail!("frame #{n}: SPX end-of-connection carries data")
                    }
                    ended = true;
                }
                other => {
                    bail!("frame #{n}: SPX datastream type 0x{other:02x} not used by this transfer")
                }
            }
            next_seq = next_seq.wrapping_add(1);
        } else {
            // The partner: learn its connection ID and allocation.
            if s.dst_conn != conn_a {
                bail!(
                    "frame #{n}: partner addressed SPX connection 0x{:04x}, expected 0x{conn_a:04x}",
                    s.dst_conn
                )
            }
            match peer_conn {
                None => peer_conn = Some(s.src_conn),
                Some(pc) if pc != s.src_conn => bail!(
                    "frame #{n}: partner changed SPX connection from 0x{pc:04x} to 0x{:04x}",
                    s.src_conn
                ),
                Some(_) => {}
            }
            if s.ds != DS_END_ACK {
                alloc = Some(s.alloc);
            }
            if !data.is_empty() {
                bail!("frame #{n}: unexpected data from the SPX partner")
            }
        }
    }
    if initiator.is_none() {
        bail!("no SPX packets")
    }
    if !eom_seen {
        bail!("SPX message incomplete: no packet carried end-of-message")
    }
    Ok(out)
}

fn list_frame(out: &mut String, n: usize, raw: &[u8], ts: &str) {
    let _ = writeln!(out, "#{n:<5} {ts}  {} octets", raw.len());
    let f = match parse_eth(raw, n) {
        Ok(f) => f,
        Err((_, e)) => {
            let _ = writeln!(out, "       !! {e}");
            return;
        }
    };
    let _ = write!(out, "       {} > {}  ", mac_str(&f.src), mac_str(&f.dst));
    if f.type_len >= 0x0600 {
        let name = match f.type_len {
            ETHERTYPE_IPX => " (IPX)",
            DEFAULT_ETHERTYPE => " (IEEE local experimental 1)",
            0x88B6 => " (IEEE local experimental 2)",
            _ => "",
        };
        let _ = write!(out, "Ethernet II type 0x{:04x}{name}", f.type_len);
    } else {
        let _ = write!(out, "802.3 length {}", f.type_len);
    }
    let _ = writeln!(
        out,
        "  FCS 0x{:08x} {}",
        f.fcs_wire,
        if f.fcs_ok() {
            "ok".to_string()
        } else {
            format!("BAD (expected 0x{:08x})", f.fcs_calc)
        }
    );
    let (kind, upper) = match classify(&f, n) {
        Ok(x) => x,
        Err((_, e)) => {
            let _ = writeln!(out, "       !! {e}");
            return;
        }
    };
    match kind {
        FrameKind::Thicknet(_) => match parse_fragment(upper, n) {
            Ok((h, d)) => {
                let _ = writeln!(
                    out,
                    "       MY fragment {}/{} data {} octets: {}",
                    u32::from(h.index) + 1,
                    h.count,
                    d.len(),
                    hex_preview(d, 16)
                );
            }
            Err((_, e)) => {
                let _ = writeln!(out, "       !! {e}");
            }
        },
        FrameKind::Ipx(enc) => {
            match enc {
                IpxEncapsulation::Llc => {
                    let _ = writeln!(
                        out,
                        "       LLC dsap 0xe0 ssap 0xe0 ctrl 0x03 (UI)  [{}]",
                        enc.netware_frame()
                    );
                }
                IpxEncapsulation::Snap => {
                    let _ = writeln!(out, "       LLC dsap 0xaa ssap 0xaa ctrl 0x03  SNAP oui 00-00-00 type 0x8137  [{}]", enc.netware_frame());
                }
                _ => {
                    let _ = writeln!(out, "       [{}]", enc.netware_frame());
                }
            }
            let ipx = match parse_ipx(upper, enc != IpxEncapsulation::EthernetII, n) {
                Ok(p) => p,
                Err((_, e)) => {
                    let _ = writeln!(out, "       !! {e}");
                    return;
                }
            };
            let _ = writeln!(
                out,
                "       IPX csum 0x{:04x} len {} tc {} type {}{}  {} > {}",
                ipx.checksum,
                ipx.len,
                ipx.tc,
                ipx.ptype,
                if ipx.ptype == IPX_TYPE_SPX {
                    " (SPX)"
                } else {
                    ""
                },
                ipx.src,
                ipx.dst
            );
            if ipx.ptype == IPX_TYPE_SPX {
                let mut r = Reader::new(ipx.body, "SPX header");
                match Spx::read(&mut r) {
                    Ok(s) => {
                        let mut flags = Vec::new();
                        for (bit, name) in [
                            (SPX_SYSTEM, "SYS"),
                            (SPX_ACK_REQ, "ACK"),
                            (SPX_ATTENTION, "ATTN"),
                            (SPX_EOM, "EOM"),
                        ] {
                            if s.cc & bit != 0 {
                                flags.push(name);
                            }
                        }
                        let ds = match s.ds {
                            DS_END => " (end-of-connection)",
                            DS_END_ACK => " (end-of-connection ack)",
                            _ => "",
                        };
                        let data = r.rest();
                        let _ = writeln!(
                            out,
                            "       SPX cc 0x{:02x} [{}] ds 0x{:02x}{ds} conn 0x{:04x} > 0x{:04x} seq {} ack {} alloc {}  data {} octets: {}",
                            s.cc,
                            flags.join(" "),
                            s.ds,
                            s.src_conn,
                            s.dst_conn,
                            s.seq,
                            s.ack,
                            s.alloc,
                            data.len(),
                            hex_preview(data, 16)
                        );
                    }
                    Err((_, e)) => {
                        let _ = writeln!(out, "       !! {e}");
                    }
                }
            } else {
                let _ = writeln!(
                    out,
                    "       data {} octets: {}",
                    ipx.body.len(),
                    hex_preview(ipx.body, 24)
                );
            }
        }
    }
}

// ───────────────────────────── ARPANET: BBN 1822 + NCP ─────────────────────────────

const TRACE_MAGIC: &[u8; 8] = b"BBN-1822";
const TRACE_HEADER: usize = 16;
const DIR_HOST_TO_IMP: u8 = 1;
const DIR_IMP_TO_HOST: u8 = 2;
/// UCLA: host 0 on IMP 1 (address octet host·64 + IMP).
pub const HOST_UCLA: u8 = 0o001;
/// SRI: host 0 on IMP 2.
pub const HOST_SRI: u8 = 0o002;
/// Data link chosen by the receiving NCP (RFC 6529: 2..=71).
pub const NCP_LINK: u8 = 42;
/// UCLA send socket (odd = send).
pub const SOCKET_UCLA_SEND: u32 = 0o1001;
/// SRI receive socket (even = receive).
pub const SOCKET_SRI_RECV: u32 = 0o2000;
/// Maximum host-to-IMP message, leader included (old-style 32-bit leader).
pub const MAX_1822_BITS: usize = 8095;
/// Maximum IMP-to-host message: 8095 plus one bit of source-IMP padding (506 words).
const MAX_1822_BITS_IN: usize = MAX_1822_BITS + 1;
const LEADER_BITS: usize = 32;
const NCP_HEADER_BITS: usize = LEADER_BITS + 40;
/// Text octets per NCP data message: ⌊(8095 − 72) / 8⌋ = 1002.
pub const NCP_TEXT_PER_MESSAGE: usize = (MAX_1822_BITS - NCP_HEADER_BITS) / 8;
const NCP_MAX_CONTROL_TEXT: usize = 120;
const IMP_TYPE_REGULAR: u8 = 0;
const IMP_TYPE_RFNM: u8 = 5;

fn imp_type_name(t: u8, to_imp: bool) -> &'static str {
    if to_imp {
        return match t {
            0 => "REGULAR",
            1 => "ERROR W/O MSG ID",
            2 => "HOST GOING DOWN",
            4 => "NOP",
            8 => "ERROR WITH MSG ID",
            _ => "UNASSIGNED",
        };
    }
    match t {
        0 => "REGULAR",
        1 => "ERROR IN LEADER",
        2 => "IMP GOING DOWN",
        4 => "NOP",
        5 => "RFNM",
        6 => "DEAD HOST STATUS",
        7 => "DESTINATION DEAD",
        8 => "ERROR IN DATA",
        9 => "INCOMPLETE TRANSMISSION",
        10 => "INTERFACE RESET",
        _ => "UNASSIGNED",
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Leader {
    flags: u8,
    mtype: u8,
    host: u8,
    link: u8,
    low: u8,
}

impl Leader {
    fn bytes(mtype: u8, host: u8, link: u8) -> [u8; 4] {
        [mtype & 0x0F, host, link, 0]
    }
    fn parse(b: &[u8]) -> LegacyResult<Self> {
        let mut r = Reader::new(b, "1822 leader");
        let [b0, host, link, low] = r.array::<4>()?;
        Ok(Self {
            flags: b0 >> 4,
            mtype: b0 & 0x0F,
            host,
            link,
            low,
        })
    }
}

/// NCP control command, RFC 6529 §"Control Commands".
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Ncp {
    Nop,
    Rts { recv: u32, send: u32, link: u8 },
    Str { send: u32, recv: u32, size: u8 },
    Cls { mine: u32, yours: u32 },
    All { link: u8, msgs: u16, bits: u32 },
    Gvb { link: u8, fm: u8, fb: u8 },
    Ret { link: u8, msgs: u16, bits: u32 },
    Inr { link: u8 },
    Ins { link: u8 },
    Eco { data: u8 },
    Erp { data: u8 },
    Err { code: u8, data: [u8; 10] },
    Rst,
    Rrp,
}

impl Ncp {
    fn write(&self, v: &mut Vec<u8>) {
        match *self {
            Self::Nop => v.push(0),
            Self::Rts { recv, send, link } => {
                v.push(1);
                v.extend_from_slice(&recv.to_be_bytes());
                v.extend_from_slice(&send.to_be_bytes());
                v.push(link);
            }
            Self::Str { send, recv, size } => {
                v.push(2);
                v.extend_from_slice(&send.to_be_bytes());
                v.extend_from_slice(&recv.to_be_bytes());
                v.push(size);
            }
            Self::Cls { mine, yours } => {
                v.push(3);
                v.extend_from_slice(&mine.to_be_bytes());
                v.extend_from_slice(&yours.to_be_bytes());
            }
            Self::All { link, msgs, bits } | Self::Ret { link, msgs, bits } => {
                v.push(if matches!(self, Self::All { .. }) {
                    4
                } else {
                    6
                });
                v.push(link);
                v.extend_from_slice(&msgs.to_be_bytes());
                v.extend_from_slice(&bits.to_be_bytes());
            }
            Self::Gvb { link, fm, fb } => v.extend_from_slice(&[5, link, fm, fb]),
            Self::Inr { link } => v.extend_from_slice(&[7, link]),
            Self::Ins { link } => v.extend_from_slice(&[8, link]),
            Self::Eco { data } => v.extend_from_slice(&[9, data]),
            Self::Erp { data } => v.extend_from_slice(&[10, data]),
            Self::Err { code, data } => {
                v.extend_from_slice(&[11, code]);
                v.extend_from_slice(&data);
            }
            Self::Rst => v.push(12),
            Self::Rrp => v.push(13),
        }
    }

    fn parse_all(text: &[u8]) -> LegacyResult<Vec<Self>> {
        let mut r = Reader::new(
            text,
            "NCP control command (ERR code 2: short parameter space)",
        );
        let mut cmds = Vec::new();
        while r.remaining() > 0 {
            let op = r.u8()?;
            cmds.push(match op {
                0 => Self::Nop,
                1 => Self::Rts {
                    recv: r.be32()?,
                    send: r.be32()?,
                    link: r.u8()?,
                },
                2 => Self::Str {
                    send: r.be32()?,
                    recv: r.be32()?,
                    size: r.u8()?,
                },
                3 => Self::Cls {
                    mine: r.be32()?,
                    yours: r.be32()?,
                },
                4 => Self::All {
                    link: r.u8()?,
                    msgs: r.be16()?,
                    bits: r.be32()?,
                },
                5 => Self::Gvb {
                    link: r.u8()?,
                    fm: r.u8()?,
                    fb: r.u8()?,
                },
                6 => Self::Ret {
                    link: r.u8()?,
                    msgs: r.be16()?,
                    bits: r.be32()?,
                },
                7 => Self::Inr { link: r.u8()? },
                8 => Self::Ins { link: r.u8()? },
                9 => Self::Eco { data: r.u8()? },
                10 => Self::Erp { data: r.u8()? },
                11 => Self::Err {
                    code: r.u8()?,
                    data: r.array()?,
                },
                12 => Self::Rst,
                13 => Self::Rrp,
                _ => bail!("NCP control opcode {op:03o} (octal) is illegal (ERR code 1)"),
            });
        }
        Ok(cmds)
    }

    fn octal(&self) -> String {
        match *self {
            Self::Nop => "NOP".into(),
            Self::Rts { recv, send, link } => {
                format!("RTS  RECV {recv:011o}  SEND {send:011o}  LINK {link:03o}")
            }
            Self::Str { send, recv, size } => {
                format!("STR  SEND {send:011o}  RECV {recv:011o}  SIZE {size:03o}")
            }
            Self::Cls { mine, yours } => format!("CLS  MINE {mine:011o}  YOURS {yours:011o}"),
            Self::All { link, msgs, bits } => {
                format!("ALL  LINK {link:03o}  MSGS {msgs:06o}  BITS {bits:011o}")
            }
            Self::Gvb { link, fm, fb } => format!("GVB  LINK {link:03o}  FM {fm:03o}  FB {fb:03o}"),
            Self::Ret { link, msgs, bits } => {
                format!("RET  LINK {link:03o}  MSGS {msgs:06o}  BITS {bits:011o}")
            }
            Self::Inr { link } => format!("INR  LINK {link:03o}"),
            Self::Ins { link } => format!("INS  LINK {link:03o}"),
            Self::Eco { data } => format!("ECO  {data:03o}"),
            Self::Erp { data } => format!("ERP  {data:03o}"),
            Self::Err { code, .. } => format!("ERR  CODE {code:03o}"),
            Self::Rst => "RST".into(),
            Self::Rrp => "RRP".into(),
        }
    }
}

/// One host–IMP message as recorded at the local host's interface.
struct Record {
    dir: u8,
    bits: u16,
    data: Vec<u8>,
}

fn ncp_regular(host: u8, link: u8, text: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(9 + text.len());
    m.extend_from_slice(&Leader::bytes(IMP_TYPE_REGULAR, host, link));
    m.push(0); // M1
    m.push(8); // S: byte size
    m.extend_from_slice(&(text.len() as u16).to_be_bytes()); // C
    m.push(0); // M2
    m.extend_from_slice(text);
    m
}

fn control_text(cmds: &[Ncp]) -> Vec<u8> {
    let mut t = Vec::new();
    for c in cmds {
        c.write(&mut t);
    }
    debug_assert!(t.len() <= NCP_MAX_CONTROL_TEXT);
    t
}

fn host_to_imp(msg: Vec<u8>) -> Record {
    Record {
        dir: DIR_HOST_TO_IMP,
        bits: (msg.len() * 8) as u16,
        data: msg,
    }
}

/// IMP-to-host regular message with the source IMP's padding: a 1, then zeros to a 16-bit word.
fn imp_to_host_padded(mut msg: Vec<u8>) -> Record {
    if msg.len().is_multiple_of(2) {
        msg.extend_from_slice(&[0x80, 0x00]);
    } else {
        msg.push(0x80);
    }
    Record {
        dir: DIR_IMP_TO_HOST,
        bits: (msg.len() * 8) as u16,
        data: msg,
    }
}

fn rfnm(host: u8, link: u8) -> Record {
    Record {
        dir: DIR_IMP_TO_HOST,
        bits: LEADER_BITS as u16,
        data: Leader::bytes(IMP_TYPE_RFNM, host, link).to_vec(),
    }
}

fn arpanet_encode(payload: &[u8]) -> LegacyResult<Vec<u8>> {
    let chunks: Vec<&[u8]> = if payload.is_empty() {
        vec![&[]]
    } else {
        payload.chunks(NCP_TEXT_PER_MESSAGE).collect()
    };
    let Ok(msgs) = u16::try_from(chunks.len()) else {
        bail!(
            "payload needs {} NCP messages; ALL's 16-bit message space stops at 65535",
            chunks.len()
        )
    };
    let bits = (payload.len() as u64) * 8;
    let Ok(bits) = u32::try_from(bits) else {
        bail!("payload exceeds ALL's 32-bit bit space")
    };
    let mut recs = vec![
        host_to_imp(ncp_regular(
            HOST_SRI,
            0,
            &control_text(&[Ncp::Str {
                send: SOCKET_UCLA_SEND,
                recv: SOCKET_SRI_RECV,
                size: 8,
            }]),
        )),
        rfnm(HOST_SRI, 0),
        imp_to_host_padded(ncp_regular(
            HOST_SRI,
            0,
            &control_text(&[
                Ncp::Rts {
                    recv: SOCKET_SRI_RECV,
                    send: SOCKET_UCLA_SEND,
                    link: NCP_LINK,
                },
                Ncp::All {
                    link: NCP_LINK,
                    msgs,
                    bits,
                },
            ]),
        )),
    ];
    for c in &chunks {
        recs.push(host_to_imp(ncp_regular(HOST_SRI, NCP_LINK, c)));
        recs.push(rfnm(HOST_SRI, NCP_LINK));
    }
    let cls = |mine, yours| control_text(&[Ncp::Cls { mine, yours }]);
    recs.push(host_to_imp(ncp_regular(
        HOST_SRI,
        0,
        &cls(SOCKET_UCLA_SEND, SOCKET_SRI_RECV),
    )));
    recs.push(rfnm(HOST_SRI, 0));
    recs.push(imp_to_host_padded(ncp_regular(
        HOST_SRI,
        0,
        &cls(SOCKET_SRI_RECV, SOCKET_UCLA_SEND),
    )));

    let mut out =
        Vec::with_capacity(TRACE_HEADER + recs.iter().map(|r| 4 + r.data.len()).sum::<usize>());
    out.extend_from_slice(TRACE_MAGIC);
    out.extend_from_slice(&[1, LEADER_BITS as u8, HOST_UCLA, 0]);
    out.extend_from_slice(&(recs.len() as u32).to_be_bytes());
    for r in &recs {
        out.extend_from_slice(&[r.dir, 0]);
        out.extend_from_slice(&r.bits.to_be_bytes());
        out.extend_from_slice(&r.data);
    }
    Ok(out)
}

struct Trace<'a> {
    local: u8,
    records: Vec<(usize, u8, usize, &'a [u8])>, // (n, dir, bits, octets)
}

fn trace_read(bytes: &[u8]) -> LegacyResult<Trace<'_>> {
    let mut r = Reader::new(bytes, "1822 trace header");
    let magic: [u8; 8] = r.array()?;
    if &magic != TRACE_MAGIC {
        bail!("bad 1822 trace magic")
    }
    let [version, leader_bits, local, reserved] = r.array::<4>()?;
    if version != 1 {
        bail!("1822 trace version {version} not supported")
    }
    if usize::from(leader_bits) != LEADER_BITS {
        bail!("1822 trace uses a {leader_bits}-bit leader; only the original 32-bit leader is supported (1822L 96-bit leaders postdate NCP)")
    }
    if reserved != 0 {
        bail!("1822 trace header reserved octet is {reserved}, expected 0")
    }
    let count = r.be32()? as usize;
    if count > MAX_RECORDS {
        bail!("1822 trace claims {count} messages (limit {MAX_RECORDS})")
    }
    r.what = "1822 trace record";
    let mut records = Vec::with_capacity(count.min(r.remaining() / 4));
    for i in 0..count {
        let n = i + 1;
        let [dir, flags] = r.array::<2>()?;
        let bits = usize::from(r.be16()?);
        if dir != DIR_HOST_TO_IMP && dir != DIR_IMP_TO_HOST {
            bail!("1822 message #{n}: direction {dir} is neither host→IMP (1) nor IMP→host (2)")
        }
        if flags != 0 {
            bail!("1822 message #{n}: reserved record flags {flags}")
        }
        let limit = if dir == DIR_HOST_TO_IMP {
            MAX_1822_BITS
        } else {
            MAX_1822_BITS_IN
        };
        if bits > limit {
            bail!("1822 message #{n} is {bits} bits; the IMP accepts at most {limit} including the leader")
        }
        if bits < LEADER_BITS {
            bail!("1822 message #{n} is {bits} bits, shorter than the 32-bit leader")
        }
        let data = r.take(bits.div_ceil(8))?;
        if bits % 8 != 0 {
            if let Some(&last) = data.last() {
                if last & (0xFFu8 >> (bits % 8)) != 0 {
                    bail!("1822 message #{n}: non-zero filler after bit {bits}")
                }
            }
        }
        records.push((n, dir, bits, data));
    }
    if r.remaining() != 0 {
        bail!(
            "{} stray octet(s) after the last 1822 message",
            r.remaining()
        )
    }
    Ok(Trace { local, records })
}

/// Parsed regular message: (S, text).
fn parse_regular(n: usize, dir: u8, bits: usize, msg: &[u8]) -> LegacyResult<(u8, &[u8])> {
    let mut r = Reader::new(msg, "NCP header");
    let _leader = r.take(4)?;
    let [m1, s, c_hi, c_lo, m2] = r.array::<5>()?;
    if m1 != 0 || m2 != 0 {
        bail!("1822 message #{n}: NCP header filler M1/M2 not zero ({m1:03o}/{m2:03o})")
    }
    if s == 0 {
        bail!("1822 message #{n}: byte size 0")
    }
    let c = usize::from(u16::from_be_bytes([c_hi, c_lo]));
    let text_bits = usize::from(s) * c;
    let need = NCP_HEADER_BITS + text_bits;
    if s != 8 {
        bail!("1822 message #{n}: byte size {s} — this NCP only exchanges 8-bit bytes")
    }
    let rest = r.rest();
    let Some(text) = rest.get(..c) else {
        bail!(
            "1822 message #{n}: byte count {c} but only {} octets of text (truncated message)",
            rest.len()
        )
    };
    if dir == DIR_HOST_TO_IMP {
        if bits != need {
            bail!("1822 message #{n}: {bits} bits on the wire but header accounts for {need}")
        }
    } else {
        // Source-IMP padding: a single 1 then zeros, ending on a 16-bit word boundary.
        let pad = &rest[c..];
        let ok = bits.is_multiple_of(16)
            && bits > need
            && bits - need <= 16
            && pad.first() == Some(&0x80)
            && pad.iter().skip(1).all(|&b| b == 0);
        if !ok {
            bail!("1822 message #{n}: IMP padding after the text is not a 1 followed by zeros to a 16-bit word")
        }
    }
    Ok((s, text))
}

#[derive(Default)]
struct NcpState {
    peer: Option<u8>,
    str_sockets: Option<(u32, u32)>,
    link: Option<u8>,
    alloc_msgs: u32,
    alloc_bits: u64,
    local_closed: bool,
    awaiting_rfnm: Vec<(u8, u8)>,
}

fn arpanet_decode(bytes: &[u8]) -> LegacyResult<Vec<u8>> {
    let trace = trace_read(bytes)?;
    let local = trace.local;
    let mut st = NcpState::default();
    let mut out = Vec::new();
    for &(n, dir, bits, data) in &trace.records {
        let ld = Leader::parse(data)?;
        let to_imp = dir == DIR_HOST_TO_IMP;
        if ld.host == local {
            bail!("1822 message #{n}: local host {local:03o} talking to itself")
        }
        if let Some(p) = st.peer {
            if ld.host != p {
                bail!(
                    "1822 message #{n}: host {:03o} is not the connected peer {p:03o}",
                    ld.host
                )
            }
        }
        match (to_imp, ld.mtype) {
            (false, IMP_TYPE_RFNM) => {
                if bits != LEADER_BITS {
                    bail!("1822 message #{n}: RFNM must be a bare 32-bit leader")
                }
                let key = (ld.host, ld.link);
                let Some(pos) = st.awaiting_rfnm.iter().position(|k| *k == key) else {
                    bail!(
                        "1822 message #{n}: RFNM for host {:03o} link {:03o} with no message outstanding",
                        ld.host,
                        ld.link
                    )
                };
                st.awaiting_rfnm.swap_remove(pos);
                continue;
            }
            (_, IMP_TYPE_REGULAR) => {}
            (_, t) => bail!(
                "1822 message #{n}: {} message type {t} ({})",
                if to_imp { "host-to-IMP" } else { "IMP-to-host" },
                imp_type_name(t, to_imp)
            ),
        }
        let (_, text) = parse_regular(n, dir, bits, data)?;
        if to_imp {
            let key = (ld.host, ld.link);
            if st.awaiting_rfnm.contains(&key) {
                bail!(
                    "1822 message #{n}: sent on link {:03o} before the RFNM for the previous one (one message in flight per link)",
                    ld.link
                )
            }
            st.awaiting_rfnm.push(key);
        }
        if ld.link == 0 {
            if text.len() > NCP_MAX_CONTROL_TEXT {
                bail!(
                    "1822 message #{n}: control message of {} bytes exceeds NCP's 120",
                    text.len()
                )
            }
            for cmd in
                Ncp::parse_all(text).map_err(|(c, e)| (c, format!("1822 message #{n}: {e}")))?
            {
                ncp_control(&mut st, n, to_imp, ld.host, cmd)?;
            }
        } else {
            if !to_imp {
                bail!(
                    "1822 message #{n}: unexpected data from host {:03o} on link {:03o}",
                    ld.host,
                    ld.link
                )
            }
            if st.link != Some(ld.link) || st.local_closed {
                bail!(
                    "1822 message #{n}: data on link {:03o}, which carries no open connection",
                    ld.link
                )
            }
            let tb = text.len() as u64 * 8;
            if st.alloc_msgs == 0 || st.alloc_bits < tb {
                bail!(
                    "1822 message #{n}: NCP allocation exceeded ({} message(s), {} bit(s) left; message needs 1 and {tb})",
                    st.alloc_msgs,
                    st.alloc_bits
                )
            }
            st.alloc_msgs -= 1;
            st.alloc_bits -= tb;
            out.extend_from_slice(text);
        }
    }
    if st.link.is_none() {
        bail!("1822 trace ends before the connection was opened (no STR/RTS exchange)")
    }
    if !st.local_closed {
        bail!("1822 trace ends without CLS: transfer incomplete")
    }
    Ok(out)
}

fn ncp_control(st: &mut NcpState, n: usize, to_imp: bool, host: u8, cmd: Ncp) -> LegacyResult<()> {
    match (to_imp, cmd) {
        (_, Ncp::Nop) => {}
        (true, Ncp::Str { send, recv, size }) => {
            if st.str_sockets.is_some() {
                bail!("1822 message #{n}: second STR")
            }
            if send & 1 != 1 || recv & 1 != 0 {
                bail!(
                    "1822 message #{n}: STR socket genders wrong (send must be odd, receive even)"
                )
            }
            if size != 8 {
                bail!("1822 message #{n}: STR byte size {size}; this NCP only does 8")
            }
            st.str_sockets = Some((send, recv));
            st.peer = Some(host);
        }
        (false, Ncp::Rts { recv, send, link }) => {
            let Some((str_send, str_recv)) = st.str_sockets else {
                bail!("1822 message #{n}: RTS without a pending STR")
            };
            if send != str_send || recv != str_recv {
                bail!("1822 message #{n}: RTS sockets {recv:o}/{send:o} do not match the STR")
            }
            if !(2..=71).contains(&link) {
                bail!("1822 message #{n}: RTS link {link} outside 2..=71")
            }
            st.link = Some(link);
        }
        (false, Ncp::All { link, msgs, bits }) => {
            if st.link != Some(link) {
                bail!("1822 message #{n}: ALL for link {link:03o} with no connection on it")
            }
            st.alloc_msgs = st.alloc_msgs.saturating_add(u32::from(msgs));
            st.alloc_bits = st.alloc_bits.saturating_add(u64::from(bits));
        }
        (true, Ncp::Cls { .. }) => {
            if st.link.is_none() {
                bail!("1822 message #{n}: CLS before the connection opened")
            }
            st.local_closed = true;
        }
        (false, Ncp::Cls { .. }) => {}
        (_, other) => bail!(
            "1822 message #{n}: NCP command {} not expected {} in this transfer",
            other.octal().split_whitespace().next().unwrap_or("?"),
            if to_imp {
                "from the local host"
            } else {
                "from the peer"
            }
        ),
    }
    Ok(())
}

fn octal_words(b: &[u8]) -> Vec<String> {
    b.chunks(2)
        .map(|w| {
            let v = u16::from(w[0]) << 8 | u16::from(*w.get(1).unwrap_or(&0));
            format!("{v:06o}")
        })
        .collect()
}

fn arpanet_listing(bytes: &[u8], out: &mut String) -> LegacyResult<()> {
    let trace = trace_read(bytes)?;
    let _ = writeln!(
        out,
        "BBN 1822 HOST/IMP TRACE   LOCAL HOST {:03o} (HOST {} ON IMP {:02o})   LEADER 32 BITS   MESSAGES {:06o}",
        trace.local,
        trace.local >> 6,
        trace.local & 0o77,
        trace.records.len()
    );
    let _ = writeln!(
        out,
        "ALL NUMBERS OCTAL.  WORDS ARE 16-BIT DDP-516 IMP WORDS."
    );
    for &(n, dir, bits, data) in &trace.records {
        let to_imp = dir == DIR_HOST_TO_IMP;
        let _ = writeln!(
            out,
            "\n{n:06o} {}  BITS {bits:06o}",
            if to_imp { "H>I" } else { "I>H" }
        );
        let Ok(ld) = Leader::parse(data) else {
            let _ = writeln!(out, "       ?? SHORT LEADER");
            continue;
        };
        let lw = octal_words(data.get(..4).unwrap_or(&[]));
        let _ = writeln!(
            out,
            "       LEADER {}  FLG {:02o} TYPE {:02o} {}  HOST {:03o} (H{} IMP {:02o})  LINK {:03o}  SUB {:02o}",
            lw.join(" "),
            ld.flags,
            ld.mtype,
            imp_type_name(ld.mtype, to_imp),
            ld.host,
            ld.host >> 6,
            ld.host & 0o77,
            ld.link,
            ld.low & 0x0F
        );
        if ld.mtype != IMP_TYPE_REGULAR || bits <= LEADER_BITS {
            continue;
        }
        match parse_regular(n, dir, bits, data) {
            Ok((s, text)) => {
                let _ = writeln!(
                    out,
                    "       M1 000  S {s:03o}  C {:06o}  M2 000",
                    text.len()
                );
                if ld.link == 0 {
                    match Ncp::parse_all(text) {
                        Ok(cmds) => {
                            for c in cmds {
                                let _ = writeln!(out, "       NCP  {}", c.octal());
                            }
                        }
                        Err((_, e)) => {
                            let _ = writeln!(out, "       ?? {e}");
                        }
                    }
                } else {
                    let words = octal_words(text);
                    for (i, line) in words.chunks(8).take(4).enumerate() {
                        let _ = writeln!(out, "       {:06o}  {}", i * 8, line.join(" "));
                    }
                    if words.len() > 32 {
                        let _ = writeln!(out, "       ... {:06o} MORE WORDS", words.len() - 32);
                    }
                }
            }
            Err((_, e)) => {
                let _ = writeln!(out, "       ?? {e}");
            }
        }
    }
    Ok(())
}

// ───────────────────────────── tests ─────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    const SIZES: [usize; 6] = [0, 1, 46, 1500, 1501, 4000];

    fn payload(n: usize) -> Vec<u8> {
        (0..n).map(|i| (i * 31 + 7) as u8).collect()
    }

    fn all_variants() -> Vec<LegacyNet> {
        let mut v = vec![
            LegacyNet::THICKNET,
            LegacyNet::Thicknet {
                line: Line::Manchester,
                ethertype: DEFAULT_ETHERTYPE,
            },
            LegacyNet::Arpanet,
        ];
        for enc in [
            IpxEncapsulation::EthernetII,
            IpxEncapsulation::Raw8023,
            IpxEncapsulation::Llc,
            IpxEncapsulation::Snap,
        ] {
            for spx in [false, true] {
                v.push(LegacyNet::Ipx {
                    encapsulation: enc,
                    spx,
                });
            }
        }
        v
    }

    fn pcap_frames(b: &[u8]) -> Vec<Vec<u8>> {
        pcap_read(b)
            .unwrap()
            .records
            .iter()
            .map(|r| r.data.to_vec())
            .collect()
    }

    /// The universal CRC-32 check value (e.g. Greg Cook's CRC catalogue, "CRC-32/ISO-HDLC":
    /// check=0xcbf43926; also `python3 -c 'import zlib; print(hex(zlib.crc32(b"123456789")))'`).
    #[test]
    fn crc32_check_value() {
        assert_eq!(crc32_ieee(b"123456789"), 0xCBF4_3926);
        assert_eq!(crc32_ieee(b""), 0);
    }

    /// IEEE 802.3 receivers run the CRC over frame + FCS and expect the fixed remainder
    /// 0xC704DD7B (the well-known 802.3 CRC "magic number" residue); in the reflected
    /// register that is its bit reversal, 0xDEBB20E3.
    #[test]
    fn fcs_residue_is_the_802_3_magic_number() {
        let reflected = 0xC704_DD7Bu32.reverse_bits();
        assert_eq!(reflected, 0xDEBB_20E3);
        for proto in [
            LegacyNet::THICKNET,
            LegacyNet::Ipx {
                encapsulation: IpxEncapsulation::Snap,
                spx: true,
            },
        ] {
            for f in pcap_frames(&frame(&payload(3000), &proto).unwrap()) {
                assert_eq!(crc32_register(0xFFFF_FFFF, &f), reflected);
            }
        }
    }

    /// A tiny frame written out by hand. The FCS was computed independently:
    /// `python3 -c 'import zlib; f=bytes.fromhex("0200199900020200199900018" "8b54d59000000010001" "41"); print(hex(zlib.crc32(f + bytes(60 - len(f)))))'`
    /// → `0x44926b25`.
    #[test]
    fn known_thicknet_frame_bytes() {
        let out = frame(b"A", &LegacyNet::THICKNET).unwrap();
        let frames = pcap_frames(&out);
        assert_eq!(frames.len(), 1);
        let mut expect = vec![
            0x02, 0x00, 0x19, 0x99, 0x00, 0x02, // dst
            0x02, 0x00, 0x19, 0x99, 0x00, 0x01, // src
            0x88, 0xB5, // EtherType: IEEE local experimental 1
            b'M', b'Y', 0, 0, 0, 1, 0, 1, b'A', // fragment 0 of 1, 1 byte, 'A'
        ];
        expect.resize(60, 0); // pad data field to 46
        expect.extend_from_slice(&KNOWN_FCS.to_le_bytes());
        assert_eq!(frames[0], expect);
        assert_eq!(frames[0].len(), 64);
    }
    const KNOWN_FCS: u32 = 0x4492_6B25;

    #[test]
    fn round_trips_every_variant_and_size() {
        for proto in all_variants() {
            for &n in &SIZES {
                let p = payload(n);
                let enc = frame(&p, &proto).unwrap_or_else(|e| panic!("{proto}: {e:?}"));
                let dec = unframe(&enc).unwrap_or_else(|e| panic!("{proto} n={n}: {e:?}"));
                assert_eq!(dec, p, "{proto} n={n}");
                let l = listing(&enc).unwrap();
                assert!(!l.is_empty());
            }
        }
    }

    #[test]
    fn parse_options() {
        assert_eq!(
            "thicknet".parse::<LegacyNet>().unwrap(),
            LegacyNet::THICKNET
        );
        assert_eq!(
            "thicknet;line=manchester;ethertype=0x88b6"
                .parse::<LegacyNet>()
                .unwrap(),
            LegacyNet::Thicknet {
                line: Line::Manchester,
                ethertype: 0x88B6
            }
        );
        assert_eq!(
            "ipx;encap=ETHERNET_802.2;spx=on"
                .parse::<LegacyNet>()
                .unwrap(),
            LegacyNet::Ipx {
                encapsulation: IpxEncapsulation::Llc,
                spx: true
            }
        );
        assert_eq!("arpanet".parse::<LegacyNet>().unwrap(), LegacyNet::Arpanet);
        for bad in [
            "decnet",
            "ipx;encap=token_ring",
            "thicknet;ethertype=0x0500",
            "thicknet;ethertype=0x8137",
            "arpanet;leader=96",
            "ipx;line=pcap",
        ] {
            let e = bad.parse::<LegacyNet>().unwrap_err();
            assert_eq!(e.0, "E-4519", "{bad}");
        }
        for v in all_variants() {
            assert_eq!(v.spec().parse::<LegacyNet>().unwrap(), v);
        }
    }

    #[test]
    fn pcap_global_header_layout() {
        let out = frame(b"x", &LegacyNet::THICKNET).unwrap();
        assert_eq!(&out[..4], &[0xD4, 0xC3, 0xB2, 0xA1]);
        assert_eq!(&out[4..8], &[2, 0, 4, 0]);
        assert_eq!(u32::from_le_bytes(out[16..20].try_into().unwrap()), 65535);
        assert_eq!(
            u32::from_le_bytes(out[20..24].try_into().unwrap()),
            0x2400_0001
        );
        assert_eq!(
            u32::from_le_bytes(out[24..28].try_into().unwrap()),
            PCAP_EPOCH
        );
    }

    #[test]
    fn thicknet_fragmentation_and_padding() {
        let f = pcap_frames(&frame(&payload(4000), &LegacyNet::THICKNET).unwrap());
        // 4000 = 1492 + 1492 + 1016
        assert_eq!(
            f.iter().map(Vec::len).collect::<Vec<_>>(),
            vec![1518, 1518, 14 + 8 + 1016 + 4]
        );
        let f0 = pcap_frames(&frame(&[], &LegacyNet::THICKNET).unwrap());
        assert_eq!(f0.len(), 1);
        assert_eq!(f0[0].len(), 64);
    }

    #[test]
    fn ipx_header_layout_and_576_fragmentation() {
        let proto = LegacyNet::Ipx {
            encapsulation: IpxEncapsulation::EthernetII,
            spx: false,
        };
        let f = pcap_frames(&frame(&payload(1200), &proto).unwrap());
        // 1200 = 538 + 538 + 124
        assert_eq!(f.len(), 3);
        let ipx = &f[0][14..];
        assert_eq!(&f[0][12..14], &[0x81, 0x37]);
        assert_eq!(&ipx[0..2], &[0xFF, 0xFF]); // checksum
        assert_eq!(u16::from_be_bytes([ipx[2], ipx[3]]), 576); // length incl. header
        assert_eq!(ipx[4], 0); // transport control
        assert_eq!(ipx[5], 0); // packet type
        assert_eq!(&ipx[6..10], &[0, 0, 0, 0x19]); // dst net
        assert_eq!(&ipx[10..16], &MAC_B); // dst node
        assert_eq!(&ipx[16..18], &[0x40, 0x99]); // dst socket
        assert_eq!(&ipx[18..22], &[0, 0, 0, 0x19]);
        assert_eq!(&ipx[22..28], &MAC_A);
        assert_eq!(&ipx[28..30], &[0x40, 0x19]);
        assert_eq!(f[0].len(), 14 + 576 + 4);
        let last = &f[2][14..];
        assert_eq!(
            u16::from_be_bytes([last[2], last[3]]),
            (30 + 8 + 124) as u16
        );
        for fr in &f {
            assert!(fr.len() - 18 <= ETH_MAX_DATA);
        }
    }

    #[test]
    fn encapsulations_distinguishing_bytes() {
        let get = |enc| {
            let proto = LegacyNet::Ipx {
                encapsulation: enc,
                spx: false,
            };
            pcap_frames(&frame(b"hi", &proto).unwrap()).remove(0)
        };
        let ipx_len = 30 + 8 + 2;
        let e2 = get(IpxEncapsulation::EthernetII);
        assert_eq!(&e2[12..16], &[0x81, 0x37, 0xFF, 0xFF]);
        let raw = get(IpxEncapsulation::Raw8023);
        assert_eq!(&raw[12..16], &[0, ipx_len as u8, 0xFF, 0xFF]);
        let llc = get(IpxEncapsulation::Llc);
        assert_eq!(
            &llc[12..19],
            &[0, ipx_len as u8 + 3, 0xE0, 0xE0, 0x03, 0xFF, 0xFF]
        );
        let snap = get(IpxEncapsulation::Snap);
        assert_eq!(
            &snap[12..24],
            &[
                0,
                ipx_len as u8 + 8,
                0xAA,
                0xAA,
                0x03,
                0,
                0,
                0,
                0x81,
                0x37,
                0xFF,
                0xFF
            ]
        );
    }

    #[test]
    fn spx_sequence_numbers() {
        let proto = LegacyNet::Ipx {
            encapsulation: IpxEncapsulation::EthernetII,
            spx: true,
        };
        let f = pcap_frames(&frame(&payload(1500), &proto).unwrap());
        // req, ack, 3 data (534+534+432), sys ack, end, end ack
        assert_eq!(f.len(), 8);
        let spx = |fr: &Vec<u8>| Spx::read(&mut Reader::new(&fr[14 + 30..], "t")).unwrap();
        let req = spx(&f[0]);
        assert_eq!((req.cc, req.dst_conn), (0xC0, 0xFFFF));
        assert_eq!(f[0][14 + 5], 5); // IPX packet type 5 = SPX
        let ack = spx(&f[1]);
        assert_eq!(
            (ack.cc, ack.src_conn, ack.dst_conn, ack.alloc),
            (0x80, SPX_CONN_B, SPX_CONN_A, 3)
        );
        for (i, fr) in f[2..5].iter().enumerate() {
            let s = spx(fr);
            assert_eq!(s.seq, i as u16);
            assert_eq!(s.ds, 0);
            assert_eq!(s.cc, if i == 2 { 0x50 } else { 0 });
        }
        let end = spx(&f[6]);
        assert_eq!((end.ds, end.seq), (0xFE, 3));
        let end_ack = spx(&f[7]);
        assert_eq!((end_ack.ds, end_ack.ack), (0xFF, 4));
    }

    #[test]
    fn spx_sequence_gap_detected() {
        let proto = LegacyNet::Ipx {
            encapsulation: IpxEncapsulation::EthernetII,
            spx: true,
        };
        let mut f = pcap_frames(&frame(&payload(1500), &proto).unwrap());
        f.remove(3); // lose data packet seq 1
        let refs: Vec<&[u8]> = f.iter().map(Vec::as_slice).collect();
        let e = decode_ethernet_frames(&refs).unwrap_err();
        assert!(
            e.1.contains("SPX sequence gap: expected sequence 1, got 2"),
            "{e:?}"
        );
    }

    #[test]
    fn unknown_8022_encapsulation_detected() {
        let fr = eth_frame(MAC_B, MAC_A, 10, &[0x42, 0x42, 0x03, 1, 2, 3, 4, 5, 6, 7]);
        let e = decode_ethernet_frames(&[&fr]).unwrap_err();
        assert!(e.1.contains("unknown 802.2 encapsulation 4242"), "{e:?}");
    }

    #[test]
    fn ipx_length_mismatch_detected() {
        let ipx = ipx_packet(
            0,
            ADDR_B,
            ADDR_A,
            None,
            &split_fragments(b"abc", 538).unwrap()[0],
        );
        let mut bad = ipx.clone();
        bad[3] += 1;
        let fr = eth_frame(MAC_B, MAC_A, ipx.len() as u16, &bad);
        let e = decode_ethernet_frames(&[&fr]).unwrap_err();
        assert!(e.1.contains("IPX length mismatch"), "{e:?}");
    }

    /// Manchester per IEEE 802.3 7.3.1.1: 0 = `10`, 1 = `01`; octets go LSB first. The
    /// preamble 0x55 is sent 1,0,1,0,… → 01 10 01 10 … = 0x66 0x66 (a 5 MHz square wave), and
    /// the SFD 0xD5 ends in the two 1 bits that mark the start of the frame.
    #[test]
    fn manchester_known_octets() {
        let mut s = BitSink {
            bytes: vec![],
            nbits: 0,
        };
        s.octet_lsb_first(0x55);
        assert_eq!(s.bytes, vec![0x66, 0x66]);
        let mut s = BitSink {
            bytes: vec![],
            nbits: 0,
        };
        s.octet_lsb_first(0xD5); // bits LSB-first: 1 0 1 0 1 0 1 1
        assert_eq!(s.bytes, vec![0x66, 0x65]); // 01 10 01 10 | 01 10 01 01
        let out = frame(
            b"",
            &LegacyNet::Thicknet {
                line: Line::Manchester,
                ethertype: DEFAULT_ETHERTYPE,
            },
        )
        .unwrap();
        assert_eq!(&out[..8], b"10BASE5\0");
        let syms = u32::from_be_bytes(out[8..12].try_into().unwrap()) as usize;
        assert_eq!(syms, 2 * ((8 + 64) * 8 + 96));
        assert_eq!(&out[16..30], &[0x66; 14]); // 7 preamble octets
        assert_eq!(&out[30..32], &[0x66, 0x65]); // SFD
        assert!(out[out.len() - 24..].iter().all(|&b| b == 0)); // 96-bit-time IFG idle
    }

    #[test]
    fn manchester_violation_detected() {
        let proto = LegacyNet::Thicknet {
            line: Line::Manchester,
            ethertype: DEFAULT_ETHERTYPE,
        };
        let out = frame(b"hello", &proto).unwrap();
        // Bit cell 100 (inside the frame) occupies symbols 200,201 → byte 16+25, top two bits.
        let mut bad = out.clone();
        bad[16 + 25] |= 0xC0;
        let e = unframe(&bad).unwrap_err();
        assert!(e.1.contains("Manchester violation at bit 100"), "{e:?}");
        // Flipping one half-bit to 0,0 ends the carrier early → dribble or FCS error.
        let mut bad = out.clone();
        bad[16 + 25] &= 0x3F;
        assert!(unframe(&bad).is_err());
    }

    #[test]
    fn tamper_flips_fcs() {
        let out = frame(b"The quick brown fox", &LegacyNet::THICKNET).unwrap();
        let mut bad = out.clone();
        bad[24 + 16 + 20] ^= 0x01; // a data octet of frame 1
        let e = unframe(&bad).unwrap_err();
        assert_eq!(e.0, "E-4519");
        assert!(e.1.contains("bad FCS: expected 0x"), "{e:?}");
        assert!(listing(&bad).unwrap().contains("BAD (expected"));
    }

    #[test]
    fn pcap_header_errors() {
        let out = frame(b"x", &LegacyNet::THICKNET).unwrap();
        let mut bad = out.clone();
        bad[0] = 0;
        assert!(unframe(&bad).unwrap_err().1.contains("unrecognised"));
        let mut bad = out.clone();
        bad[20] = 101; // LINKTYPE_RAW
        assert!(unframe(&bad)
            .unwrap_err()
            .1
            .contains("bad pcap linktype 101"));
        assert!(unframe(&out[..out.len() - 1])
            .unwrap_err()
            .1
            .contains("truncated"));
    }

    /// BBN 1822 Appendix A old-style leader: bits 5–8 type, 9–10 host, 11–16 IMP,
    /// 17–24 link (first 8 bits of message-id). UCLA = 001, SRI = 002.
    #[test]
    fn leader_fields_and_ncp_sequence() {
        let out = frame(b"LO", &LegacyNet::Arpanet).unwrap();
        assert_eq!(
            &out[..16],
            &[b'B', b'B', b'N', b'-', b'1', b'8', b'2', b'2', 1, 32, 1, 0, 0, 0, 0, 8]
        );
        let t = trace_read(&out).unwrap();
        let (_, dir, bits, m) = t.records[0];
        assert_eq!(dir, DIR_HOST_TO_IMP);
        assert_eq!(&m[..4], &[0, 0o002, 0, 0]); // regular, SRI, link 0
        assert_eq!(&m[4..9], &[0, 8, 0, 10, 0]); // M1, S=8, C=10, M2
        assert_eq!(m[9], 2); // STR
        assert_eq!(bits, 72 + 80);
        assert_eq!(t.records[1].3, &[5, 0o002, 0, 0]); // RFNM
        let (_, dir, _, m) = t.records[2];
        assert_eq!(dir, DIR_IMP_TO_HOST);
        assert_eq!(m[9], 1); // RTS
        assert_eq!(m[9 + 9], NCP_LINK);
        assert_eq!(m[19], 4); // ALL
        let (_, _, bits, m) = t.records[3];
        assert_eq!(&m[..4], &[0, 2, NCP_LINK, 0]);
        assert_eq!(bits, 72 + 16);
        assert_eq!(&m[9..], b"LO");
        let l = listing(&out).unwrap();
        assert!(
            l.contains("STR  SEND 00000001001  RECV 00000002000  SIZE 010"),
            "{l}"
        );
        assert!(l.contains("RFNM"));
    }

    #[test]
    fn the_8095_bit_limit() {
        assert_eq!(NCP_TEXT_PER_MESSAGE, 1002);
        const { assert!(NCP_HEADER_BITS + 8 * 1002 <= MAX_1822_BITS) };
        const { assert!(NCP_HEADER_BITS + 8 * 1003 > MAX_1822_BITS) };
        let out = frame(&payload(1003), &LegacyNet::Arpanet).unwrap();
        let t = trace_read(&out).unwrap();
        assert_eq!(t.records[3].2, 72 + 8 * 1002);
        assert_eq!(t.records[5].2, 72 + 8);
        // Forge a 1003-octet data message: 8096 bits > 8095.
        let mut recs = vec![];
        let mut r = Reader::new(&out[16..], "t");
        for _ in 0..3 {
            let h: [u8; 4] = r.array().unwrap();
            let bits = usize::from(u16::from_be_bytes([h[2], h[3]]));
            recs.push((h, r.take(bits.div_ceil(8)).unwrap().to_vec()));
        }
        let mut forged = out[..16].to_vec();
        for (h, d) in &recs {
            forged.extend_from_slice(h);
            forged.extend_from_slice(d);
        }
        let big = ncp_regular(HOST_SRI, NCP_LINK, &payload(1003));
        forged.extend_from_slice(&[1, 0]);
        forged.extend_from_slice(&((big.len() * 8) as u16).to_be_bytes());
        forged.extend_from_slice(&big);
        forged[12..16].copy_from_slice(&4u32.to_be_bytes());
        let e = unframe(&forged).unwrap_err();
        assert!(
            e.1.contains("8096 bits; the IMP accepts at most 8095"),
            "{e:?}"
        );
    }

    #[test]
    fn rfnm_discipline_enforced() {
        let out = frame(&payload(3000), &LegacyNet::Arpanet).unwrap();
        // Drop the RFNM after the first data message (record 5): re-emit the trace without it.
        let t = trace_read(&out).unwrap();
        let mut forged = out[..16].to_vec();
        let mut count = 0u32;
        for (i, &(_, dir, bits, d)) in t.records.iter().enumerate() {
            if i == 4 {
                continue;
            }
            forged.extend_from_slice(&[dir, 0]);
            forged.extend_from_slice(&(bits as u16).to_be_bytes());
            forged.extend_from_slice(d);
            count += 1;
        }
        forged[12..16].copy_from_slice(&count.to_be_bytes());
        let e = unframe(&forged).unwrap_err();
        assert!(e.1.contains("before the RFNM"), "{e:?}");
    }

    /// Mutation fuzzing: every truncation and many single-bit flips of every variant's output
    /// must yield Ok or an E-4519 error from unframe and listing — never a panic.
    #[test]
    fn fuzz_decoders_never_panic() {
        let mut seed: u64 = 0x1983_0623;
        let mut rnd = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        for proto in all_variants() {
            let out = frame(&payload(700), &proto).unwrap();
            let step = (out.len() / 300).max(1);
            for cut in (0..out.len()).step_by(step) {
                for r in [unframe(&out[..cut]).err(), listing(&out[..cut]).err()]
                    .into_iter()
                    .flatten()
                {
                    assert_eq!(r.0, "E-4519");
                }
            }
            for _ in 0..400 {
                let mut m = out.clone();
                for _ in 0..(rnd() % 3 + 1) {
                    let i = (rnd() as usize) % m.len();
                    m[i] ^= 1 << (rnd() % 8);
                }
                if let Err(e) = unframe(&m) {
                    assert_eq!(e.0, "E-4519");
                }
                let _ = listing(&m);
            }
        }
        assert!(unframe(&[]).is_err());
        assert!(listing(b"\xd4\xc3\xb2\xa1").is_err());
    }

    #[test]
    fn size_limits() {
        assert!(frame(&vec![0; MAX_PAYLOAD + 1], &LegacyNet::THICKNET).is_err());
        assert!(unframe(&vec![0; MAX_CONTAINER + 1]).is_err());
    }

    // ───── interop with real tools (skipped when unavailable) ─────

    fn tool(cmd: &str, args: &[&str]) -> Option<String> {
        let out = std::process::Command::new(cmd).args(args).output().ok()?;
        if !out.status.success() {
            eprintln!("{cmd} failed: {}", String::from_utf8_lossy(&out.stderr));
            return None;
        }
        Some(String::from_utf8_lossy(&out.stdout).into_owned())
    }

    fn write_temp(name: &str, bytes: &[u8]) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("legacy_net_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join(name);
        std::fs::write(&p, bytes).unwrap();
        p
    }

    #[test]
    fn tcpdump_reads_our_captures() {
        // Opt-in: the expected strings come from Apple's tcpdump 4.99.1 and other builds word
        // some lines differently. Run with MYSTIFIER_TCPDUMP_TESTS=1 to check interop.
        if std::env::var_os("MYSTIFIER_TCPDUMP_TESTS").is_none() {
            eprintln!("set MYSTIFIER_TCPDUMP_TESTS=1 to run the tcpdump interop check");
            return;
        }
        let tcpdump = ["/usr/sbin/tcpdump", "/usr/bin/tcpdump"]
            .into_iter()
            .find(|p| std::path::Path::new(p).exists());
        let Some(tcpdump) = tcpdump else {
            eprintln!("tcpdump not installed; skipping interop");
            return;
        };
        let cases: Vec<(LegacyNet, &[&str])> = vec![
            (
                LegacyNet::THICKNET,
                &[
                    "ethertype Unknown (0x88b5)",
                    "02:00:19:99:00:01 > 02:00:19:99:00:02",
                ],
            ),
            (
                LegacyNet::Ipx {
                    encapsulation: IpxEncapsulation::EthernetII,
                    spx: false,
                },
                &[
                    "ethertype IPX (0x8137)",
                    "00000019.02:00:19:99:00:01.4019 > 00000019.02:00:19:99:00:02.4099",
                ],
            ),
            (
                LegacyNet::Ipx {
                    encapsulation: IpxEncapsulation::Raw8023,
                    spx: true,
                },
                &["802.3", "IPX", "00000019.02:00:19:99:00:01.4019"],
            ),
            (
                LegacyNet::Ipx {
                    encapsulation: IpxEncapsulation::Llc,
                    spx: false,
                },
                &[
                    "802.3",
                    "dsap IPX (0xe0)",
                    "00000019.02:00:19:99:00:02.4099",
                ],
            ),
            (
                LegacyNet::Ipx {
                    encapsulation: IpxEncapsulation::Snap,
                    spx: false,
                },
                &["802.3", "SNAP", "IPX"],
            ),
        ];
        for (proto, needles) in cases {
            let out = frame(&payload(1600), &proto).unwrap();
            let path = write_temp(
                &format!("{}.pcap", proto.spec().replace([';', '='], "_")),
                &out,
            );
            let Some(text) = tool(tcpdump, &["-nn", "-e", "-v", "-r", path.to_str().unwrap()])
            else {
                eprintln!("tcpdump could not run; skipping interop");
                return;
            };
            eprintln!("--- {proto}\n{text}");
            let frames = pcap_read(&out).unwrap().records.len();
            assert_eq!(
                text.lines()
                    .filter(|l| l.starts_with(|c: char| c.is_ascii_digit()))
                    .count(),
                frames,
                "{proto}\n{text}"
            );
            for n in needles {
                assert!(
                    text.contains(n),
                    "{proto}: tcpdump output lacks {n:?}:\n{text}"
                );
            }
        }
        if let Some(tshark) = [
            "/usr/local/bin/tshark",
            "/opt/homebrew/bin/tshark",
            "/usr/bin/tshark",
        ]
        .into_iter()
        .find(|p| std::path::Path::new(p).exists())
        {
            let out = frame(
                b"hello",
                &LegacyNet::Ipx {
                    encapsulation: IpxEncapsulation::Snap,
                    spx: true,
                },
            )
            .unwrap();
            let path = write_temp("tshark.pcap", &out);
            if let Some(text) = tool(tshark, &["-r", path.to_str().unwrap()]) {
                assert!(text.contains("SPX") || text.contains("IPX"), "{text}");
            }
        }
    }
}
