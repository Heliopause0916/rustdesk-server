//! PROXY protocol (HAProxy protocol) v1/v2 support for hbbs/hbbr.
//!
//! A trusted front-end (nginx stream with `proxy_protocol on` or frp with
//! `proxyProtocolVersion = "v2"`) prepends the real client address in a PROXY
//! protocol header. Header parsing is delegated to the `proxy-header` crate;
//! this module only handles the transport layer: detecting whether a stream
//! starts with a header (so plain clients are passed through unchanged),
//! reading the full header, stripping it from UDP datagrams, and wrapping the
//! TCP stream so bytes already read while probing are not lost.

use crate::common::{is_proxy_trusted, proxy_enabled};
use hbb_common::{
    bytes::{Buf, BytesMut},
    log,
    tokio::{
        io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf},
        net::TcpStream,
    },
};
use proxy_header::{Error as ProxyError, ParseConfig, ProxyHeader};
use std::{
    io::{self, ErrorKind},
    net::{IpAddr, SocketAddr},
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};

/// PROXY protocol v2 magic signature (12 bytes), used only to detect whether a
/// stream or datagram starts with a v2 header.
const V2_SIGNATURE: [u8; 12] = [
    0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A,
];
/// PROXY protocol v1 header prefix, used only to detect a v1 header.
const V1_PREFIX: [u8; 6] = *b"PROXY ";
/// Timeout for a read while the received bytes may still become a header.
/// Direct (non-PROXY) clients are passed through as soon as their bytes can no
/// longer be a header prefix, so this only delays connections that stall in
/// the middle of a header.
const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(30);

/// A CIDR network used by the trusted front-end allow list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Cidr {
    V4(u32, u32),
    V6(u128, u128),
}

impl Cidr {
    fn parse(s: &str) -> Option<Cidr> {
        match s.split_once('/') {
            Some((ip, prefix)) => Self::parse_with_prefix(ip, prefix.parse().ok()?),
            None => match s.trim().parse::<IpAddr>().ok()? {
                IpAddr::V4(ip) => Some(Cidr::V4(u32::from(ip), u32::MAX)),
                IpAddr::V6(ip) => Some(Cidr::V6(u128::from(ip), u128::MAX)),
            },
        }
    }

    fn parse_with_prefix(ip: &str, prefix: u32) -> Option<Cidr> {
        match ip.trim().parse::<IpAddr>().ok()? {
            IpAddr::V4(ip) => {
                if prefix > 32 {
                    return None;
                }
                let mask = if prefix == 0 {
                    0
                } else {
                    u32::MAX << (32 - prefix)
                };
                Some(Cidr::V4(u32::from(ip) & mask, mask))
            }
            IpAddr::V6(ip) => {
                if prefix > 128 {
                    return None;
                }
                let mask = if prefix == 0 {
                    0
                } else {
                    u128::MAX << (128 - prefix)
                };
                Some(Cidr::V6(u128::from(ip) & mask, mask))
            }
        }
    }
}

/// A list of CIDR networks whose peers are allowed to send PROXY headers.
#[derive(Debug, Clone, Default)]
pub struct TrustedCidrs {
    v4: Vec<Cidr>,
    v6: Vec<Cidr>,
}

impl TrustedCidrs {
    /// Parses a comma-separated CIDR list, e.g. `127.0.0.0/8,::1/128`.
    /// Invalid entries are ignored.
    pub fn parse(s: &str) -> TrustedCidrs {
        let mut list = TrustedCidrs::default();
        for entry in s.split(',') {
            if let Some(cidr) = Cidr::parse(entry.trim()) {
                match cidr {
                    Cidr::V4(..) => list.v4.push(cidr),
                    Cidr::V6(..) => list.v6.push(cidr),
                }
            }
        }
        list
    }

    /// The default trusted list: loopback front-ends only.
    pub fn default_list() -> TrustedCidrs {
        Self::parse("127.0.0.0/8,::1/128")
    }

    pub fn is_empty(&self) -> bool {
        self.v4.is_empty() && self.v6.is_empty()
    }

    pub fn contains(&self, addr: &SocketAddr) -> bool {
        match addr {
            SocketAddr::V4(addr) => {
                let ip = u32::from(*addr.ip());
                self.v4
                    .iter()
                    .any(|c| matches!(c, Cidr::V4(net, mask) if ip & mask == *net))
            }
            SocketAddr::V6(addr) => {
                // IPv4-mapped IPv6 peers (e.g. ::ffff:127.0.0.1 on a dual-stack
                // listener) are matched against the IPv4 lists; other IPv6
                // addresses stay in the IPv6 lists.
                if let IpAddr::V4(v4) = addr.ip().to_canonical() {
                    let ip = u32::from(v4);
                    if self
                        .v4
                        .iter()
                        .any(|c| matches!(c, Cidr::V4(net, mask) if ip & mask == *net))
                    {
                        return true;
                    }
                }
                let ip = u128::from(*addr.ip());
                self.v6
                    .iter()
                    .any(|c| matches!(c, Cidr::V6(net, mask) if ip & mask == *net))
            }
        }
    }
}

/// A TCP stream with a pre-read buffer that is emitted before the inner
/// stream, so bytes consumed while probing for a PROXY header are not lost.
pub struct WrappedStream {
    inner: TcpStream,
    pre_read: BytesMut,
}

impl WrappedStream {
    pub fn new(inner: TcpStream, pre_read: BytesMut) -> Self {
        Self { inner, pre_read }
    }
}

impl AsyncRead for WrappedStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.pre_read.is_empty() {
            let n = this.pre_read.len().min(buf.remaining());
            buf.put_slice(&this.pre_read[..n]);
            this.pre_read.advance(n);
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for WrappedStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

/// Reads the rest of a detected PROXY header (v1 or v2) and returns the real
/// client address (or `peer` when the header carries no address) together with
/// a wrapped stream whose pre-read buffer holds the payload that followed the
/// header.
async fn read_header(
    mut stream: TcpStream,
    buf: &mut BytesMut,
    peer: SocketAddr,
) -> io::Result<(SocketAddr, WrappedStream)> {
    loop {
        match ProxyHeader::parse(&buf[..], ParseConfig::default()) {
            Ok((header, consumed)) => {
                let addr = header.proxied_address().map(|a| a.source).unwrap_or(peer);
                let payload = buf.split_off(consumed);
                return Ok((addr, WrappedStream::new(stream, payload)));
            }
            Err(ProxyError::BufferTooShort) => {
                let mut chunk = [0u8; 64];
                let n = match hbb_common::tokio::time::timeout(
                    HEADER_READ_TIMEOUT,
                    stream.read(&mut chunk),
                )
                .await
                {
                    Ok(Ok(n)) => n,
                    Ok(Err(err)) => return Err(err),
                    Err(_) => {
                        return Err(io::Error::new(
                            ErrorKind::TimedOut,
                            "timeout reading a PROXY protocol header",
                        ))
                    }
                };
                if n == 0 {
                    return Err(io::Error::new(
                        ErrorKind::UnexpectedEof,
                        "connection closed in the middle of a PROXY protocol header",
                    ));
                }
                buf.extend_from_slice(&chunk[..n]);
            }
            Err(err) => {
                return Err(io::Error::new(
                    ErrorKind::InvalidData,
                    format!("invalid PROXY protocol header: {err}"),
                ))
            }
        }
    }
}

/// Reads and parses an optional PROXY protocol header from a TCP connection.
///
/// Only call this when PROXY protocol handling is enabled and `peer` is in the
/// trusted CIDR list. Returns the real client address (or `peer` when no valid
/// address was present) and a wrapped stream that preserves any bytes that were
/// read while probing. An error means a detected header was malformed and the
/// caller should close the connection.
pub async fn read_proxy_header(
    stream: TcpStream,
    peer: SocketAddr,
) -> io::Result<(SocketAddr, WrappedStream)> {
    let mut stream = stream;
    let mut probe = [0u8; 12];
    let mut n = 0;
    loop {
        let read = match hbb_common::tokio::time::timeout(
            HEADER_READ_TIMEOUT,
            stream.read(&mut probe[n..]),
        )
        .await
        {
            Ok(res) => res?,
            Err(_) => break, // no data in time: treat as no header
        };
        match read {
            0 => {
                if n == 0 {
                    return Err(io::Error::new(
                        ErrorKind::UnexpectedEof,
                        "connection closed before any data",
                    ));
                }
                break; // partial data then EOF: not a complete header
            }
            m => n += m,
        }
        // Detection only (the header itself is parsed by proxy-header):
        // decide whether the bytes can still become a PROXY header.
        if n >= 6 && probe[..6] == V1_PREFIX {
            let mut buf = BytesMut::from(&probe[..n]);
            return read_header(stream, &mut buf, peer).await;
        }
        if n == 12 && probe == V2_SIGNATURE {
            let mut buf = BytesMut::from(&probe[..n]);
            return read_header(stream, &mut buf, peer).await;
        }
        if n < 12 && probe[..n] == V2_SIGNATURE[..n] {
            continue; // may still become a v2 signature
        }
        if n < 6 && probe[..n] == V1_PREFIX[..n] {
            continue; // may still become a v1 prefix
        }
        break; // cannot be a PROXY header
    }
    Ok((
        peer,
        WrappedStream::new(stream, BytesMut::from(&probe[..n])),
    ))
}

/// Result of checking a UDP datagram for a PROXY v2 header.
#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyDatagram {
    /// No v2 signature: the datagram is left untouched.
    NotProxy,
    /// A valid v2 header was stripped; the payload follows and the real client
    /// address is given.
    Proxied(SocketAddr),
    /// A valid LOCAL v2 header was stripped; the front-end address applies.
    Local,
}

/// Strips a PROXY v2 header from the start of a UDP datagram.
///
/// Each datagram carries its own header. Returns an error (caller should drop
/// the datagram) when the signature matches but the header is malformed or
/// truncated.
#[allow(dead_code)]
pub fn strip_proxy_v2(bytes: &mut BytesMut) -> io::Result<ProxyDatagram> {
    if bytes.len() < V2_SIGNATURE.len() {
        return Ok(ProxyDatagram::NotProxy);
    }
    if bytes[..12] != V2_SIGNATURE {
        return Ok(ProxyDatagram::NotProxy);
    }
    match ProxyHeader::parse(&bytes[..], ParseConfig::default()) {
        Ok((header, consumed)) => {
            let addr = header.proxied_address().map(|a| a.source);
            bytes.advance(consumed);
            match addr {
                Some(addr) => Ok(ProxyDatagram::Proxied(addr)),
                None => Ok(ProxyDatagram::Local),
            }
        }
        Err(err) => Err(io::Error::new(
            ErrorKind::InvalidData,
            format!("invalid PROXY v2 datagram header: {err}"),
        )),
    }
}

/// Result of checking a UDP datagram for a PROXY v2 header with reply-address
/// separation.
#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UdpProxyOutcome {
    /// A valid v2 header was stripped: `logical` is the real client address
    /// taken from the header (used for all logic decisions), `reply` is the
    /// datagram's actual source address (the proxy's per-client-session UDP
    /// socket), where replies must be sent so the proxy can match the session
    /// and forward them to the client.
    Proxied {
        logical: SocketAddr,
        reply: SocketAddr,
    },
    /// PROXY handling is disabled, the source is not trusted, or the datagram
    /// carries no header: the caller must use the source address for both the
    /// logical and the reply role.
    PassThrough,
    /// The signature matched but the header was malformed or truncated: the
    /// caller must drop this datagram.
    Drop,
}

/// Strips a PROXY v2 header from a UDP datagram and separates the logical
/// client address from the reply address.
///
/// `src` is the datagram's actual source address (the front-end UDP socket for
/// this client session). A header is only parsed when PROXY handling is enabled
/// and `src` is in the trusted CIDR list; otherwise the datagram is returned
/// unchanged and `PassThrough` tells the caller to use `src` for both roles. A
/// signature that matches but cannot be parsed is `Drop`.
#[allow(dead_code)]
pub fn strip_udp_proxy(bytes: &mut BytesMut, src: SocketAddr) -> UdpProxyOutcome {
    if !proxy_enabled() || !is_proxy_trusted(&src) {
        return UdpProxyOutcome::PassThrough;
    }
    match strip_proxy_v2(bytes) {
        Ok(ProxyDatagram::Proxied(logical)) => UdpProxyOutcome::Proxied {
            logical,
            reply: src,
        },
        Ok(ProxyDatagram::NotProxy | ProxyDatagram::Local) => UdpProxyOutcome::PassThrough,
        Err(err) => {
            log::warn!("Invalid PROXY v2 datagram from {src}: {err}");
            UdpProxyOutcome::Drop
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hbb_common::{
        bytes::Bytes,
        protobuf::Message as _,
        rendezvous_proto::{RegisterPeer, RendezvousMessage},
        timeout, tokio,
        tokio::io::AsyncWriteExt,
        tokio::net::{TcpListener, TcpStream},
    };
    use proxy_header::{Protocol, ProxiedAddress, ProxyHeader};

    fn header(source: &str, destination: &str) -> ProxiedAddress {
        ProxiedAddress::stream(source.parse().unwrap(), destination.parse().unwrap())
    }

    fn encode_v1(source: &str, destination: &str) -> Vec<u8> {
        let mut buf = Vec::new();
        ProxyHeader::with_address(header(source, destination))
            .encode_v1(&mut buf)
            .unwrap();
        buf
    }

    fn encode_v2(source: &str, destination: &str) -> Vec<u8> {
        let mut buf = Vec::new();
        ProxyHeader::with_address(header(source, destination))
            .encode_v2(&mut buf)
            .unwrap();
        buf
    }

    #[test]
    fn v1_parses_tcp4_and_tcp6() {
        let buf = encode_v1("192.0.2.1:12345", "198.51.100.2:21116");
        let (parsed, consumed) = ProxyHeader::parse(&buf, ParseConfig::default()).unwrap();
        assert_eq!(consumed, buf.len());
        let addr = parsed.proxied_address().unwrap();
        assert_eq!(addr.source, "192.0.2.1:12345".parse().unwrap());
        assert_eq!(addr.protocol, Protocol::Stream);

        let buf = encode_v1("[2001:db8::1]:23456", "[2001:db8::2]:21116");
        let (parsed, _) = ProxyHeader::parse(&buf, ParseConfig::default()).unwrap();
        assert_eq!(
            parsed.proxied_address().unwrap().source,
            "[2001:db8::1]:23456".parse().unwrap()
        );
    }

    #[test]
    fn v1_unknown_has_no_address() {
        let mut buf = Vec::new();
        ProxyHeader::with_local().encode_v1(&mut buf).unwrap();
        let (parsed, _) = ProxyHeader::parse(&buf, ParseConfig::default()).unwrap();
        assert_eq!(parsed.proxied_address(), None);
    }

    #[test]
    fn v2_parses_tcp4_and_tcp6() {
        let buf = encode_v2("203.0.113.9:43210", "127.0.0.1:21116");
        let (parsed, _) = ProxyHeader::parse(&buf, ParseConfig::default()).unwrap();
        let addr = parsed.proxied_address().unwrap();
        assert_eq!(addr.source, "203.0.113.9:43210".parse().unwrap());
        assert_eq!(addr.protocol, Protocol::Stream);

        let buf = encode_v2("[2001:db8::1]:43210", "[::1]:21116");
        let (parsed, _) = ProxyHeader::parse(&buf, ParseConfig::default()).unwrap();
        assert_eq!(
            parsed.proxied_address().unwrap().source,
            "[2001:db8::1]:43210".parse().unwrap()
        );
    }

    #[test]
    fn v2_local_has_no_address() {
        let mut buf = Vec::new();
        ProxyHeader::with_local().encode_v2(&mut buf).unwrap();
        let (parsed, _) = ProxyHeader::parse(&buf, ParseConfig::default()).unwrap();
        assert_eq!(parsed.proxied_address(), None);
    }

    #[test]
    fn malformed_headers_are_errors() {
        // v1 line that is too long / not terminated in time.
        let mut buf = b"PROXY TCP4 ".to_vec();
        buf.extend_from_slice(&[b'1'; 1000]);
        assert!(matches!(
            ProxyHeader::parse(&buf, ParseConfig::default()),
            Err(ProxyError::Invalid)
        ));
        // v2 header with an unsupported address family (0x13) and a full
        // address block: malformed.
        let mut buf = Vec::from(V2_SIGNATURE);
        buf.extend_from_slice(&[0x21, 0x13, 0x00, 0x0C, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        assert!(matches!(
            ProxyHeader::parse(&buf, ParseConfig::default()),
            Err(ProxyError::Invalid)
        ));
        // Truncated header reports BufferTooShort.
        let full = encode_v2("203.0.113.6:54321", "127.0.0.1:21116");
        assert!(matches!(
            ProxyHeader::parse(&full[..full.len() - 1], ParseConfig::default()),
            Err(ProxyError::BufferTooShort)
        ));
        // A TCP4 block shorter than the minimum is reported as incomplete.
        let mut buf = Vec::from(V2_SIGNATURE);
        buf.extend_from_slice(&[0x21, 0x11, 0x00, 0x04, 0, 0, 0, 0]);
        assert!(matches!(
            ProxyHeader::parse(&buf, ParseConfig::default()),
            Err(ProxyError::BufferTooShort)
        ));
    }

    #[test]
    fn udp4_and_udp6_headers_are_stripped() {
        let mut bytes = BytesMut::from(&encode_v2("198.51.100.7:4321", "127.0.0.1:21116")[..]);
        bytes.extend_from_slice(b"PAYLOAD");
        assert_eq!(
            strip_proxy_v2(&mut bytes).unwrap(),
            ProxyDatagram::Proxied("198.51.100.7:4321".parse().unwrap())
        );
        assert_eq!(&bytes[..], b"PAYLOAD");

        let mut bytes = BytesMut::from(&encode_v2("[::2]:4321", "[::1]:21116")[..]);
        bytes.extend_from_slice(b"PAYLOAD2");
        assert_eq!(
            strip_proxy_v2(&mut bytes).unwrap(),
            ProxyDatagram::Proxied("[::2]:4321".parse().unwrap())
        );
        assert_eq!(&bytes[..], b"PAYLOAD2");

        // UDP datagram headers carry the Datagram protocol marker.
        let mut datagram = Vec::new();
        ProxyHeader::with_address(ProxiedAddress {
            protocol: Protocol::Datagram,
            source: "198.51.100.8:9".parse().unwrap(),
            destination: "127.0.0.1:21116".parse().unwrap(),
        })
        .encode_v2(&mut datagram)
        .unwrap();
        let mut bytes = BytesMut::from(&datagram[..]);
        bytes.extend_from_slice(b"PAYLOAD3");
        assert_eq!(
            strip_proxy_v2(&mut bytes).unwrap(),
            ProxyDatagram::Proxied("198.51.100.8:9".parse().unwrap())
        );
        assert_eq!(&bytes[..], b"PAYLOAD3");
    }

    #[test]
    fn udp_without_signature_is_untouched() {
        let mut bytes = BytesMut::from(&b"hello datagram"[..]);
        assert_eq!(strip_proxy_v2(&mut bytes).unwrap(), ProxyDatagram::NotProxy);
        assert_eq!(&bytes[..], b"hello datagram");
        let mut short = BytesMut::from(&b"short"[..]);
        assert_eq!(strip_proxy_v2(&mut short).unwrap(), ProxyDatagram::NotProxy);
    }

    #[test]
    fn udp_truncated_v2_header_is_an_error() {
        // Signature matches but the datagram ends before the full header.
        let mut bytes = BytesMut::from(&V2_SIGNATURE[..]);
        assert!(strip_proxy_v2(&mut bytes).is_err());
        let full = encode_v2("203.0.113.6:54321", "127.0.0.1:21116");
        let mut bytes = BytesMut::from(&full[..full.len() - 2]);
        assert!(strip_proxy_v2(&mut bytes).is_err());
    }

    #[test]
    fn strip_udp_proxy_separates_logical_and_reply() {
        let trusted_src: SocketAddr = "127.0.0.1:34567".parse().unwrap();
        let untrusted_src: SocketAddr = "10.0.0.1:34567".parse().unwrap();
        let real: SocketAddr = "198.51.100.7:4321".parse().unwrap();

        // PROXY disabled: a valid header from a trusted source passes through
        // untouched (the caller keeps the source for both roles).
        std::env::remove_var("PROXY_PROTOCOL");
        let mut bytes = BytesMut::from(&encode_v2("198.51.100.7:4321", "127.0.0.1:21116")[..]);
        bytes.extend_from_slice(b"PAYLOAD");
        assert_eq!(
            strip_udp_proxy(&mut bytes, trusted_src),
            UdpProxyOutcome::PassThrough
        );
        assert!(bytes.starts_with(&V2_SIGNATURE));

        // Enabled + trusted source: logical = real client, reply = datagram
        // source, payload stripped.
        std::env::set_var("PROXY_PROTOCOL", "1");
        let mut bytes = BytesMut::from(&encode_v2("198.51.100.7:4321", "127.0.0.1:21116")[..]);
        bytes.extend_from_slice(b"PAYLOAD");
        assert_eq!(
            strip_udp_proxy(&mut bytes, trusted_src),
            UdpProxyOutcome::Proxied {
                logical: real,
                reply: trusted_src
            }
        );
        assert_eq!(&bytes[..], b"PAYLOAD");

        // Enabled + untrusted source with a header: pass through, no parsing.
        let mut bytes = BytesMut::from(&encode_v2("198.51.100.7:4321", "127.0.0.1:21116")[..]);
        bytes.extend_from_slice(b"PAYLOAD");
        assert_eq!(
            strip_udp_proxy(&mut bytes, untrusted_src),
            UdpProxyOutcome::PassThrough
        );
        assert!(bytes.starts_with(&V2_SIGNATURE));

        // Enabled + no header (plain payload): pass through.
        let mut bytes = BytesMut::from(&b"hello datagram"[..]);
        assert_eq!(
            strip_udp_proxy(&mut bytes, trusted_src),
            UdpProxyOutcome::PassThrough
        );
        assert_eq!(&bytes[..], b"hello datagram");

        // Enabled + signature matches but the header is truncated: Drop.
        let mut bytes = BytesMut::from(&V2_SIGNATURE[..]);
        assert_eq!(
            strip_udp_proxy(&mut bytes, trusted_src),
            UdpProxyOutcome::Drop
        );

        // Leave PROXY_PROTOCOL unset for the rest of the test binary.
        std::env::remove_var("PROXY_PROTOCOL");
    }

    #[test]
    fn cidr_matching() {
        let list = TrustedCidrs::default_list();
        assert!(list.contains(&"127.0.0.1:21116".parse().unwrap()));
        assert!(list.contains(&"127.255.255.255:1".parse().unwrap()));
        assert!(list.contains(&"[::1]:21116".parse().unwrap()));
        // IPv4-mapped IPv6 loopback matches the IPv4 loopback list.
        assert!(list.contains(&"[::ffff:127.0.0.1]:21116".parse().unwrap()));
        assert!(!list.contains(&"10.0.0.1:21116".parse().unwrap()));
        assert!(!list.contains(&"[::2]:21116".parse().unwrap()));

        let list = TrustedCidrs::parse("192.168.1.0/24,10.0.0.0/8");
        assert!(list.contains(&"192.168.1.255:1".parse().unwrap()));
        assert!(!list.contains(&"192.168.2.1:1".parse().unwrap()));
        assert!(list.contains(&"10.255.255.255:1".parse().unwrap()));
        assert!(!list.contains(&"11.0.0.1:1".parse().unwrap()));

        let list = TrustedCidrs::parse("2001:db8::/32");
        assert!(list.contains(&"[2001:db8::1]:1".parse().unwrap()));
        assert!(list.contains(&"[2001:db8:ffff::1]:1".parse().unwrap()));
        assert!(!list.contains(&"[2001:db9::1]:1".parse().unwrap()));

        // A bare IP matches the exact host only; /0 matches the whole family.
        let list = TrustedCidrs::parse("10.1.2.3");
        assert!(list.contains(&"10.1.2.3:1".parse().unwrap()));
        assert!(!list.contains(&"10.1.2.4:1".parse().unwrap()));
        let list = TrustedCidrs::parse("0.0.0.0/0");
        assert!(list.contains(&"8.8.8.8:1".parse().unwrap()));
        assert!(!list.contains(&"[::1]:1".parse().unwrap()));

        // Invalid entries are ignored; no cross-family match.
        let list = TrustedCidrs::parse("not-a-cidr,10.0.0.0/33,192.168.1.0/24");
        assert!(list.contains(&"192.168.1.1:1".parse().unwrap()));
        assert!(!list.contains(&"10.0.0.1:1".parse().unwrap()));
        assert!(TrustedCidrs::parse("bad").is_empty());
    }

    async fn server_probe(header_and_payload: Vec<u8>) -> (SocketAddr, Vec<u8>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client = tokio::spawn(async move {
            let mut stream = TcpStream::connect(addr).await.unwrap();
            stream.write_all(&header_and_payload).await.unwrap();
            drop(stream);
        });
        let (stream, peer) = listener.accept().await.unwrap();
        let (real, mut wrapped) = read_proxy_header(stream, peer).await.unwrap();
        let mut out = Vec::new();
        let _ = wrapped.read_to_end(&mut out).await;
        client.await.unwrap();
        (real, out)
    }

    #[hbb_common::tokio::test]
    async fn non_proxy_bytes_pass_through_without_loss() {
        // Short data (< 12 bytes): passed through with the probe bytes intact.
        let (real, out) = server_probe(b"hello".to_vec()).await;
        assert!(real.ip().is_loopback());
        assert_eq!(out, b"hello");

        // Data longer than 12 bytes that is not a PROXY header.
        let (real, out) = server_probe(b"GET / HTTP/1.1\r\nHost: x\r\n".to_vec()).await;
        assert!(real.ip().is_loopback());
        assert_eq!(out, b"GET / HTTP/1.1\r\nHost: x\r\n");
    }

    #[hbb_common::tokio::test]
    async fn proxy_v1_header_is_parsed_and_stripped() {
        let mut data = encode_v1("203.0.113.5:12345", "127.0.0.1:21116");
        data.extend_from_slice(b"PAYLOAD");
        let (real, out) = server_probe(data).await;
        assert_eq!(real, "203.0.113.5:12345".parse().unwrap());
        assert_eq!(out, b"PAYLOAD");
    }

    #[hbb_common::tokio::test]
    async fn proxy_v2_header_is_parsed_and_stripped() {
        let mut data = encode_v2("203.0.113.6:54321", "127.0.0.1:21116");
        data.extend_from_slice(b"PAYLOAD2");
        let (real, out) = server_probe(data).await;
        assert_eq!(real, "203.0.113.6:54321".parse().unwrap());
        assert_eq!(out, b"PAYLOAD2");
    }

    #[hbb_common::tokio::test]
    async fn malformed_v2_header_is_an_error() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client = tokio::spawn(async move {
            let mut stream = TcpStream::connect(addr).await.unwrap();
            // Signature + PROXY TCP4 with a declared 4-byte block (too short).
            let mut data = Vec::from(V2_SIGNATURE);
            data.extend_from_slice(&[0x21, 0x11, 0x00, 0x04, 0, 0, 0, 0]);
            stream.write_all(&data).await.unwrap();
            drop(stream);
        });
        let (stream, peer) = listener.accept().await.unwrap();
        assert!(read_proxy_header(stream, peer).await.is_err());
        client.await.unwrap();
    }

    #[hbb_common::tokio::test]
    async fn wrapped_stream_frames_with_bytes_codec() {
        // Mirrors the 21116 TCP path: after the PROXY header is parsed, the
        // wrapped stream feeds a Framed<WrappedStream, BytesCodec> that must
        // decode the client frame that followed the header in the same write.
        use hbb_common::futures_util::stream::StreamExt;
        use hbb_common::tokio_util::codec::Framed;
        use hbb_common::{bytes_codec::BytesCodec, tokio_util::codec::Encoder};

        let mut msg = RendezvousMessage::new();
        msg.set_register_peer(RegisterPeer {
            id: "id-123".to_owned(),
            ..Default::default()
        });
        let mut frame = BytesMut::new();
        BytesCodec::new()
            .encode(Bytes::from(msg.write_to_bytes().unwrap()), &mut frame)
            .unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client = tokio::spawn(async move {
            let mut stream = TcpStream::connect(addr).await.unwrap();
            let mut data = encode_v2("198.51.100.8:43210", "127.0.0.1:21116");
            data.extend_from_slice(&frame);
            stream.write_all(&data).await.unwrap();
            drop(stream);
        });
        let (stream, peer) = listener.accept().await.unwrap();
        let (real, wrapped) = read_proxy_header(stream, peer).await.unwrap();
        assert_eq!(real, "198.51.100.8:43210".parse().unwrap());
        let mut framed = Framed::new(wrapped, BytesCodec::new());
        let bytes = timeout(5_000, framed.next())
            .await
            .expect("expected a frame after the PROXY header")
            .expect("no frame after the PROXY header")
            .unwrap();
        assert!(RendezvousMessage::parse_from_bytes(&bytes).is_ok());
        client.await.unwrap();
    }
}
