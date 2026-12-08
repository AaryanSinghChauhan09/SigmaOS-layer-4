#![forbid(unsafe_code)]
// SPDX-License-Identifier: GPL-3.0-or-later
//! SigmaOS-layer-4 — OSI Layer 4 (Transport) component.
//!
//! UDP and TCP segment header encode/decode with real checksum
//! computation (UDP + TCP pseudo-header), flag handling, and bounds
//! validation. Std-only, no placeholder behavior.

use std::fmt;
use std::net::Ipv4Addr;

/// One's-complement internet checksum (same algorithm as IP/UDP/TCP).
#[allow(clippy::chunks_exact_to_as_chunks)] // as_chunks is unstable
pub fn checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut chunks = data.chunks_exact(2);
    for c in &mut chunks {
        sum += u16::from_be_bytes([c[0], c[1]]) as u32;
    }
    let rem = chunks.remainder();
    if !rem.is_empty() {
        sum += (rem[0] as u32) << 8;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn pseudo_header(src: &Ipv4Addr, dst: &Ipv4Addr, proto: u8, len: u16) -> Vec<u8> {
    let mut v = Vec::with_capacity(12);
    v.extend_from_slice(&src.octets());
    v.extend_from_slice(&dst.octets());
    v.push(0);
    v.push(proto);
    v.extend_from_slice(&len.to_be_bytes());
    v
}

// ── UDP ─────────────────────────────────────────────────────────────

/// UDP datagram (header + payload).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UdpDatagram {
    pub src_port: u16,
    pub dst_port: u16,
    pub checksum: u16,
    pub payload: Vec<u8>,
}

impl UdpDatagram {
    pub const HEADER_LEN: usize = 8;

    /// Build with checksum computed over pseudo-header + datagram.
    pub fn new(
        src_port: u16,
        dst_port: u16,
        payload: Vec<u8>,
        src_ip: &Ipv4Addr,
        dst_ip: &Ipv4Addr,
    ) -> Self {
        let len = (Self::HEADER_LEN + payload.len()) as u16;
        let mut d = Self {
            src_port,
            dst_port,
            checksum: 0,
            payload,
        };
        d.checksum = d.compute_checksum(src_ip, dst_ip);
        let _ = len;
        d
    }

    /// Serialize (header only fields; caller appends payload if desired —
    /// `encode` returns the full datagram).
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::HEADER_LEN + self.payload.len());
        out.extend_from_slice(&self.src_port.to_be_bytes());
        out.extend_from_slice(&self.dst_port.to_be_bytes());
        out.extend_from_slice(&((Self::HEADER_LEN + self.payload.len()) as u16).to_be_bytes());
        out.extend_from_slice(&self.checksum.to_be_bytes());
        out.extend_from_slice(&self.payload);
        out
    }

    fn compute_checksum(&self, src: &Ipv4Addr, dst: &Ipv4Addr) -> u16 {
        let len = (Self::HEADER_LEN + self.payload.len()) as u16;
        let mut data = pseudo_header(src, dst, 17, len);
        data.extend_from_slice(&self.encode());
        checksum(&data)
    }

    /// Decode and verify checksum when `verify` is true and checksum != 0.
    pub fn decode(
        buf: &[u8],
        src: &Ipv4Addr,
        dst: &Ipv4Addr,
        verify: bool,
    ) -> Result<Self, LayerFourError> {
        if buf.len() < Self::HEADER_LEN {
            return Err(LayerFourError::Truncated(buf.len()));
        }
        let len = u16::from_be_bytes([buf[4], buf[5]]) as usize;
        if len < Self::HEADER_LEN || buf.len() < len {
            return Err(LayerFourError::BadLength(len));
        }
        let d = Self {
            src_port: u16::from_be_bytes([buf[0], buf[1]]),
            dst_port: u16::from_be_bytes([buf[2], buf[3]]),
            checksum: u16::from_be_bytes([buf[6], buf[7]]),
            payload: buf[Self::HEADER_LEN..len].to_vec(),
        };
        if verify && d.checksum != 0 {
            let mut data = pseudo_header(src, dst, 17, len as u16);
            data.extend_from_slice(&buf[..len]);
            if checksum(&data) != 0 {
                return Err(LayerFourError::BadChecksum);
            }
        }
        Ok(d)
    }
}

// ── TCP ─────────────────────────────────────────────────────────────

/// TCP flag bits.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TcpFlags {
    pub ns: bool,
    pub cwr: bool,
    pub ece: bool,
    pub urg: bool,
    pub ack: bool,
    pub psh: bool,
    pub rst: bool,
    pub syn: bool,
    pub fin: bool,
}

impl TcpFlags {
    const EMPTY: Self = Self {
        ns: false,
        cwr: false,
        ece: false,
        urg: false,
        ack: false,
        psh: false,
        rst: false,
        syn: false,
        fin: false,
    };
    pub const SYN: Self = Self {
        syn: true,
        ..Self::EMPTY
    };
    pub const ACK: Self = Self {
        ack: true,
        ..Self::EMPTY
    };
    pub const FIN_ACK: Self = Self {
        fin: true,
        ack: true,
        ..Self::EMPTY
    };
    pub const RST: Self = Self {
        rst: true,
        ..Self::EMPTY
    };
    pub const PSH_ACK: Self = Self {
        psh: true,
        ack: true,
        ..Self::EMPTY
    };

    fn encode(&self) -> u16 {
        ((self.ns as u16) << 8)
            | ((self.cwr as u16) << 7)
            | ((self.ece as u16) << 6)
            | ((self.urg as u16) << 5)
            | ((self.ack as u16) << 4)
            | ((self.psh as u16) << 3)
            | ((self.rst as u16) << 2)
            | ((self.syn as u16) << 1)
            | (self.fin as u16)
    }

    fn decode(raw: u16) -> Self {
        Self {
            ns: (raw & 0x100) != 0,
            cwr: (raw & 0x80) != 0,
            ece: (raw & 0x40) != 0,
            urg: (raw & 0x20) != 0,
            ack: (raw & 0x10) != 0,
            psh: (raw & 0x08) != 0,
            rst: (raw & 0x04) != 0,
            syn: (raw & 0x02) != 0,
            fin: (raw & 0x01) != 0,
        }
    }
}

/// TCP segment header (no options — data offset 5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TcpHeader {
    pub src_port: u16,
    pub dst_port: u16,
    pub seq: u32,
    pub ack: u32,
    pub data_offset: u8, // in 32-bit words
    pub flags: TcpFlags,
    pub window: u16,
    pub checksum: u16,
    pub urgent: u16,
}

impl TcpHeader {
    pub const HEADER_LEN: usize = 20;

    pub fn new(src_port: u16, dst_port: u16, seq: u32, ack: u32, flags: TcpFlags) -> Self {
        Self {
            src_port,
            dst_port,
            seq,
            ack,
            data_offset: 5,
            flags,
            window: 65535,
            checksum: 0,
            urgent: 0,
        }
    }

    /// Serialize fixed 20-byte header (checksum field zeroed).
    pub fn encode(&self) -> [u8; Self::HEADER_LEN] {
        let mut out = [0u8; Self::HEADER_LEN];
        out[0..2].copy_from_slice(&self.src_port.to_be_bytes());
        out[2..4].copy_from_slice(&self.dst_port.to_be_bytes());
        out[4..8].copy_from_slice(&self.seq.to_be_bytes());
        out[8..12].copy_from_slice(&self.ack.to_be_bytes());
        // NS flag lives in bit 8 of the 16-bit flags field; encode via u16
        let f = self.flags.encode();
        out[12] = ((self.data_offset & 0x0f) << 4) | ((f >> 8) as u8 & 0x01);
        out[13] = f as u8;
        out[14..16].copy_from_slice(&self.window.to_be_bytes());
        out[16..18].copy_from_slice(&self.checksum.to_be_bytes());
        out[18..20].copy_from_slice(&self.urgent.to_be_bytes());
        out
    }

    /// Decode header; returns header and header length in bytes.
    pub fn decode(buf: &[u8]) -> Result<(Self, usize), LayerFourError> {
        if buf.len() < Self::HEADER_LEN {
            return Err(LayerFourError::Truncated(buf.len()));
        }
        let data_offset = (buf[12] >> 4) as usize;
        let hlen = data_offset * 4;
        if hlen < Self::HEADER_LEN || buf.len() < hlen {
            return Err(LayerFourError::BadDataOffset(data_offset));
        }
        let flag_raw = (((buf[12] & 0x01) as u16) << 8) | buf[13] as u16;
        Ok((
            Self {
                src_port: u16::from_be_bytes([buf[0], buf[1]]),
                dst_port: u16::from_be_bytes([buf[2], buf[3]]),
                seq: u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]),
                ack: u32::from_be_bytes([buf[8], buf[9], buf[10], buf[11]]),
                data_offset: data_offset as u8,
                flags: TcpFlags::decode(flag_raw),
                window: u16::from_be_bytes([buf[14], buf[15]]),
                checksum: u16::from_be_bytes([buf[16], buf[17]]),
                urgent: u16::from_be_bytes([buf[18], buf[19]]),
            },
            hlen,
        ))
    }

    /// TCP checksum over pseudo-header + segment (header+payload).
    pub fn compute_checksum(&self, segment: &[u8], src: &Ipv4Addr, dst: &Ipv4Addr) -> u16 {
        let mut data = pseudo_header(src, dst, 6, segment.len() as u16);
        data.extend_from_slice(segment);
        checksum(&data)
    }

    /// Verify checksum of a full segment (header incl. options + payload).
    pub fn verify_checksum(segment: &[u8], src: &Ipv4Addr, dst: &Ipv4Addr) -> bool {
        let mut data = pseudo_header(src, dst, 6, segment.len() as u16);
        data.extend_from_slice(segment);
        checksum(&data) == 0
    }
}

/// Layer-4 errors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LayerFourError {
    Truncated(usize),
    BadLength(usize),
    BadDataOffset(usize),
    BadChecksum,
}

impl fmt::Display for LayerFourError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated(n) => write!(f, "segment truncated: {} bytes", n),
            Self::BadLength(l) => write!(f, "bad length field {}", l),
            Self::BadDataOffset(o) => write!(f, "bad TCP data offset {}", o),
            Self::BadChecksum => write!(f, "checksum mismatch"),
        }
    }
}

impl std::error::Error for LayerFourError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arrange_act_assert_udp_roundtrip() {
        // Arrange
        let src = Ipv4Addr::new(10, 0, 0, 1);
        let dst = Ipv4Addr::new(10, 0, 0, 2);
        let d = UdpDatagram::new(5353, 53, b"query".to_vec(), &src, &dst);
        // Act
        let bytes = d.encode();
        let back = UdpDatagram::decode(&bytes, &src, &dst, true).unwrap();
        // Assert
        assert_eq!(d, back);
    }

    #[test]
    fn udp_checksum_detects_corruption() {
        // Arrange
        let src = Ipv4Addr::LOCALHOST;
        let dst = Ipv4Addr::LOCALHOST;
        let mut bytes = UdpDatagram::new(1, 2, vec![9, 9, 9], &src, &dst).encode();
        // Act
        bytes[8] ^= 0xff; // corrupt payload
                          // Assert
        assert_eq!(
            UdpDatagram::decode(&bytes, &src, &dst, true),
            Err(LayerFourError::BadChecksum)
        );
    }

    #[test]
    fn arrange_act_assert_tcp_flags_roundtrip() {
        // Arrange
        let h = TcpHeader::new(12345, 80, 1000, 2000, TcpFlags::SYN);
        // Act
        let bytes = h.encode();
        let (back, hlen) = TcpHeader::decode(&bytes).unwrap();
        // Assert
        assert_eq!(h, back);
        assert_eq!(hlen, TcpHeader::HEADER_LEN);
        assert!(back.flags.syn);
        assert!(!back.flags.ack);
    }

    #[test]
    fn tcp_checksum_roundtrip() {
        // Arrange
        let src = Ipv4Addr::new(192, 168, 0, 1);
        let dst = Ipv4Addr::new(192, 168, 0, 2);
        let h = TcpHeader::new(5000, 443, 1, 1, TcpFlags::PSH_ACK);
        let mut seg = h.encode().to_vec();
        seg.extend_from_slice(b"GET / HTTP/1.1\r\n\r\n");
        let cksum = h.compute_checksum(&seg, &src, &dst);
        // Act: insert checksum then verify
        seg[16..18].copy_from_slice(&cksum.to_be_bytes());
        // Assert
        assert!(TcpHeader::verify_checksum(&seg, &src, &dst));
        seg[20] ^= 0xff;
        assert!(!TcpHeader::verify_checksum(&seg, &src, &dst));
    }

    #[test]
    fn tcp_rejects_short_and_bad_offset() {
        // Arrange / Act / Assert
        assert!(matches!(
            TcpHeader::decode(&[0u8; 10]),
            Err(LayerFourError::Truncated(10))
        ));
        let mut b = [0u8; 20];
        b[12] = 0x40; // data offset 4 words = 16 < 20
        assert_eq!(TcpHeader::decode(&b), Err(LayerFourError::BadDataOffset(4)));
    }
}
