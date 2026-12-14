//! Outbound webhook egress controls (SC-7, AC-4).
//!
//! Webhook URLs are admin-supplied, so delivery must not become an SSRF
//! primitive. This module holds the address classifier, URL validation for
//! create/update, send-time vetting (resolve once, check every address, then
//! connect only to the checked addresses), the delivery client builder and
//! the fixed error categories that are the only remote-derived strings ever
//! stored for a delivery.

use std::error::Error as StdError;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use url::{Host, Url};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BlockReason {
    Unspecified,
    Loopback,
    LinkLocal,
    Metadata,
    Multicast,
    Broadcast,
}

/// `None` = allowed. IPv6 addresses embedding IPv4 are judged by the
/// embedded address.
pub(crate) fn blocked_reason(ip: IpAddr) -> Option<BlockReason> {
    match ip {
        IpAddr::V4(v4) => blocked_v4(v4),
        IpAddr::V6(v6) => blocked_v6(v6).or_else(|| embedded_v4(v6).and_then(blocked_v4)),
    }
}

fn blocked_v4(ip: Ipv4Addr) -> Option<BlockReason> {
    if [
        Ipv4Addr::new(169, 254, 169, 254),
        Ipv4Addr::new(168, 63, 129, 16),
        Ipv4Addr::new(100, 100, 100, 200),
    ]
    .contains(&ip)
    {
        // Cloud metadata endpoints (AWS/GCP/Azure, Alibaba). Exact
        // addresses only: the rest of 100.64/10 stays allowed.
        Some(BlockReason::Metadata)
    } else if ip.octets()[0] == 0 {
        Some(BlockReason::Unspecified)
    } else if ip.is_loopback() {
        Some(BlockReason::Loopback)
    } else if ip.is_link_local() {
        Some(BlockReason::LinkLocal)
    } else if ip.is_multicast() {
        Some(BlockReason::Multicast)
    } else if ip.is_broadcast() {
        Some(BlockReason::Broadcast)
    } else {
        None
    }
}

fn blocked_v6(ip: Ipv6Addr) -> Option<BlockReason> {
    let seg = ip.segments();
    if ip == Ipv6Addr::UNSPECIFIED {
        Some(BlockReason::Unspecified)
    } else if ip == Ipv6Addr::LOCALHOST {
        Some(BlockReason::Loopback)
    } else if (seg[0] & 0xffc0) == 0xfe80 {
        Some(BlockReason::LinkLocal)
    } else if (seg[0] & 0xff00) == 0xff00 {
        Some(BlockReason::Multicast)
    } else if ip == Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254)
        || ip == Ipv6Addr::new(0xfd20, 0x00ce, 0, 0, 0, 0, 0, 0x0254)
    {
        Some(BlockReason::Metadata)
    } else {
        None
    }
}

/// IPv4 embedded in an IPv6 address, for: `::ffff:0:0/96` (mapped), `::/96`
/// (compatible), `::ffff:0:0:0/96` (SIIT), `64:ff9b::/96` (NAT64
/// well-known prefix), `2002::/16` (6to4, address in
/// segments 1-2) and `2001:0::/32` (Teredo, client address is the bitwise NOT
/// of the last 32 bits).
fn embedded_v4(ip: Ipv6Addr) -> Option<Ipv4Addr> {
    let s = ip.segments();
    let from = |hi: u16, lo: u16| {
        Ipv4Addr::new(
            (hi >> 8) as u8,
            (hi & 0xff) as u8,
            (lo >> 8) as u8,
            (lo & 0xff) as u8,
        )
    };
    let tail = from(s[6], s[7]);
    let zero_prefix = s[..5].iter().all(|&x| x == 0);
    let v4_mapped_or_compat = zero_prefix && (s[5] == 0xffff || s[5] == 0);
    let siit = s[..4].iter().all(|&x| x == 0) && s[4] == 0xffff && s[5] == 0;
    let nat64 = s[0] == 0x64 && s[1] == 0xff9b && s[2..6].iter().all(|&x| x == 0);
    if v4_mapped_or_compat || siit || nat64 {
        Some(tail)
    } else if s[0] == 0x2002 {
        Some(from(s[1], s[2]))
    } else if s[0] == 0x2001 && s[1] == 0 {
        Some(from(!s[6], !s[7]))
    } else {
        None
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AddrPolicy {
    Strict,
    /// Test-only: permits loopback; everything else stays blocked. Not
    /// compiled into release builds.
    #[cfg(test)]
    AllowLoopback,
}

impl AddrPolicy {
    fn permits(self, ip: IpAddr) -> bool {
        match blocked_reason(ip) {
            None => true,
            #[cfg(test)]
            Some(BlockReason::Loopback) => self == AddrPolicy::AllowLoopback,
            Some(_) => false,
        }
    }
}

/// The only strings ever written to `webhook_deliveries.error` by the send
/// path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DeliveryError {
    Timeout,
    Connect,
    Tls,
    BlockedAddress,
    RedirectNotFollowed,
    Other,
}

impl DeliveryError {
    pub(crate) const ALL: [DeliveryError; 6] = [
        DeliveryError::Timeout,
        DeliveryError::Connect,
        DeliveryError::Tls,
        DeliveryError::BlockedAddress,
        DeliveryError::RedirectNotFollowed,
        DeliveryError::Other,
    ];

    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            DeliveryError::Timeout => "timeout",
            DeliveryError::Connect => "connect",
            DeliveryError::Tls => "tls",
            DeliveryError::BlockedAddress => "blocked_address",
            DeliveryError::RedirectNotFollowed => "redirect_not_followed",
            DeliveryError::Other => "other",
        }
    }

    /// Categorise a send failure. The error is never formatted or stored.
    pub(crate) fn from_reqwest(e: &reqwest::Error) -> Self {
        if e.is_timeout() {
            return DeliveryError::Timeout;
        }
        let mut cur: Option<&(dyn StdError + 'static)> = Some(e);
        while let Some(err) = cur {
            if err.is::<rustls::Error>() {
                return DeliveryError::Tls;
            }
            // tokio-rustls wraps rustls::Error inside (possibly nested)
            // io::Errors, and io::Error::source() skips the inner error.
            if err
                .downcast_ref::<std::io::Error>()
                .is_some_and(io_wraps_rustls)
            {
                return DeliveryError::Tls;
            }
            cur = err.source();
        }
        if e.is_connect() {
            DeliveryError::Connect
        } else {
            DeliveryError::Other
        }
    }
}

fn io_wraps_rustls(io: &std::io::Error) -> bool {
    let mut inner = io.get_ref();
    while let Some(e) = inner {
        if e.is::<rustls::Error>() {
            return true;
        }
        inner = e
            .downcast_ref::<std::io::Error>()
            .and_then(std::io::Error::get_ref);
    }
    false
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum UrlRejection {
    Invalid,
    NotHttp,
    NoHost,
    BlockedHost,
}

impl UrlRejection {
    pub(crate) const fn message(self) -> &'static str {
        match self {
            UrlRejection::Invalid | UrlRejection::NotHttp | UrlRejection::NoHost => {
                "Webhook URL must be an http:// or https:// URL with a host."
            }
            UrlRejection::BlockedHost => {
                "Webhook URL must not point to a loopback, link-local, metadata, multicast or unspecified address."
            }
        }
    }
}

fn parse_http(raw: &str) -> Result<Url, UrlRejection> {
    let url = Url::parse(raw).map_err(|_| UrlRejection::Invalid)?;
    if url.scheme() != "http" && url.scheme() != "https" {
        return Err(UrlRejection::NotHttp);
    }
    Ok(url)
}

/// Create/update check. Always strict. No DNS.
pub(crate) fn validate_url(raw: &str) -> Result<(), UrlRejection> {
    let url = parse_http(raw)?;
    match url.host() {
        None => Err(UrlRejection::NoHost),
        Some(Host::Ipv4(v4)) => {
            blocked_reason(IpAddr::V4(v4)).map_or(Ok(()), |_| Err(UrlRejection::BlockedHost))
        }
        Some(Host::Ipv6(v6)) => {
            blocked_reason(IpAddr::V6(v6)).map_or(Ok(()), |_| Err(UrlRejection::BlockedHost))
        }
        Some(Host::Domain(d)) => {
            if is_localhost_name(d) {
                Err(UrlRejection::BlockedHost)
            } else {
                Ok(())
            }
        }
    }
}

/// `localhost`, `*.localhost`, optional trailing dot, ASCII case-insensitive.
fn is_localhost_name(host: &str) -> bool {
    let h = host.strip_suffix('.').unwrap_or(host).to_ascii_lowercase();
    h == "localhost" || h.ends_with(".localhost")
}

/// Pure: `Err(BlockedAddress)` if any address is not permitted,
/// `Err(Connect)` if empty.
fn check_resolved(addrs: &[IpAddr], policy: AddrPolicy) -> Result<(), DeliveryError> {
    if addrs.is_empty() {
        return Err(DeliveryError::Connect);
    }
    if addrs.iter().all(|ip| policy.permits(*ip)) {
        Ok(())
    } else {
        Err(DeliveryError::BlockedAddress)
    }
}

#[derive(Debug)]
pub(crate) enum Destination {
    Literal,
    Pinned {
        host: String,
        addrs: Vec<SocketAddr>,
    },
}

/// Parse, classify, resolve (bounded by `timeout`) and check every address.
pub(crate) async fn vet_destination(
    raw_url: &str,
    policy: AddrPolicy,
    timeout: Duration,
) -> Result<Destination, DeliveryError> {
    vet_with(raw_url, policy, timeout, |host, port| async move {
        let resolved = tokio::net::lookup_host((host.as_str(), port)).await?;
        Ok(resolved.map(|sa| sa.ip()).collect())
    })
    .await
}

/// `vet_destination` with the name lookup injected, so tests can drive the
/// send-time address check without real DNS. Production always passes the
/// tokio lookup (see `vet_destination`).
async fn vet_with<F, Fut>(
    raw_url: &str,
    policy: AddrPolicy,
    timeout: Duration,
    lookup: F,
) -> Result<Destination, DeliveryError>
where
    F: FnOnce(String, u16) -> Fut,
    Fut: std::future::Future<Output = std::io::Result<Vec<IpAddr>>>,
{
    let url = parse_http(raw_url).map_err(|_| DeliveryError::Other)?;
    match url.host() {
        None => Err(DeliveryError::Other),
        Some(Host::Ipv4(v4)) => {
            check_resolved(&[IpAddr::V4(v4)], policy)?;
            Ok(Destination::Literal)
        }
        Some(Host::Ipv6(v6)) => {
            check_resolved(&[IpAddr::V6(v6)], policy)?;
            Ok(Destination::Literal)
        }
        Some(Host::Domain(d)) => {
            #[cfg(test)]
            let name_blocked = is_localhost_name(d) && policy != AddrPolicy::AllowLoopback;
            #[cfg(not(test))]
            let name_blocked = is_localhost_name(d);
            if name_blocked {
                return Err(DeliveryError::BlockedAddress);
            }
            let port = url.port_or_known_default().ok_or(DeliveryError::Other)?;
            let ips = tokio::time::timeout(timeout, lookup(d.to_string(), port))
                .await
                .map_err(|_| DeliveryError::Timeout)?
                .map_err(|_| DeliveryError::Connect)?;
            check_resolved(&ips, policy)?;
            let host = url.host_str().ok_or(DeliveryError::Other)?.to_string();
            let addrs = ips.into_iter().map(|ip| SocketAddr::new(ip, 0)).collect();
            Ok(Destination::Pinned { host, addrs })
        }
    }
}

/// Resolver that always fails: if the pinned override ever fails to match,
/// delivery fails closed instead of falling back to system DNS.
struct DenyAllResolver;

impl reqwest::dns::Resolve for DenyAllResolver {
    fn resolve(&self, _name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        Box::pin(async {
            Err::<reqwest::dns::Addrs, Box<dyn StdError + Send + Sync>>(
                "dns resolution is disabled for webhook delivery".into(),
            )
        })
    }
}

/// Per-delivery client: no redirects, no proxy, no system DNS, connecting
/// only to the addresses that were vetted.
///
/// TLS settings (key-exchange groups, protocol versions) must come only from
/// `crypto::tls::http_client_builder()` and must not be overridden here, so
/// any PQ/hybrid groups enabled there also apply to webhook delivery.
pub(crate) fn delivery_client(
    dest: &Destination,
    timeout: Duration,
) -> reqwest::Result<reqwest::Client> {
    let mut b = crate::crypto::tls::http_client_builder()
        .timeout(timeout)
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .dns_resolver(Arc::new(DenyAllResolver));
    if let Destination::Pinned { host, addrs } = dest {
        b = b.resolve_to_addrs(host, addrs);
    }
    b.build()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v4(s: &str) -> IpAddr {
        IpAddr::V4(s.parse().unwrap())
    }
    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn v4_blocked() {
        for s in [
            "0.0.0.0",
            "0.1.2.3",
            "127.0.0.1",
            "127.255.255.254",
            "169.254.0.1",
            "169.254.169.254",
            "224.0.0.1",
            "239.255.255.255",
            "255.255.255.255",
        ] {
            assert!(blocked_reason(v4(s)).is_some(), "{s}");
        }
    }

    #[test]
    fn v4_allowed() {
        for s in [
            "10.0.0.1",
            "172.16.0.1",
            "172.31.255.255",
            "192.168.1.1",
            "8.8.8.8",
            "1.0.0.1",
            "128.0.0.1",
            "169.253.255.255",
            "169.255.0.1",
            "223.255.255.255",
            "240.0.0.1",
            "100.64.0.1",
        ] {
            assert!(blocked_reason(v4(s)).is_none(), "{s}");
        }
    }

    #[test]
    fn metadata_addresses_are_classified_as_metadata() {
        for s in [
            "169.254.169.254",
            "168.63.129.16",
            "100.100.100.200",
            "fd00:ec2::254",
            "fd20:ce::254",
        ] {
            assert_eq!(blocked_reason(ip(s)), Some(BlockReason::Metadata), "{s}");
        }
        for s in [
            "100.100.100.201",
            "100.64.0.1",
            "168.63.129.17",
            "fd20:ce::253",
        ] {
            assert_eq!(blocked_reason(ip(s)), None, "{s}");
        }
    }

    #[test]
    fn v6_blocked() {
        for s in [
            "::",
            "::1",
            "fe80::1",
            "febf::1",
            "ff02::1",
            "fd00:ec2::254",
        ] {
            assert!(blocked_reason(ip(s)).is_some(), "{s}");
        }
    }

    #[test]
    fn v6_allowed() {
        for s in [
            "fc00::1",
            "fd00::1",
            "fd00:ec2::253",
            "fd00:ec2::255",
            "fec0::1",
            "2001:db8::1",
            "2606:4700::1111",
        ] {
            assert!(blocked_reason(ip(s)).is_none(), "{s}");
        }
    }

    #[test]
    fn embedded_v4_forms() {
        for s in [
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "::ffff:0.0.0.0",
            "::ffff:255.255.255.255",
            "::ffff:224.0.0.1",
            "::127.0.0.1",
            "64:ff9b::7f00:1",
            "64:ff9b::a9fe:a9fe",
            "2002:7f00:1::",
            "2002:a9fe:a9fe::",
            "2001:0:4136:e378:8000:63bf:80ff:fffe", // Teredo client 127.0.0.1
            "::ffff:0:7f00:1",
        ] {
            assert!(blocked_reason(ip(s)).is_some(), "{s}");
        }
        for s in [
            "::ffff:10.0.0.1",
            "::ffff:192.168.1.1",
            "64:ff9b::a00:1",
            "2002:a00:1::",
            "2001:0:4136:e378:8000:63bf:f5ff:fffe", // Teredo client 10.0.0.1
            "::ffff:0:a00:1",
        ] {
            assert!(blocked_reason(ip(s)).is_none(), "{s}");
        }
    }

    #[test]
    fn validate_url_rejects() {
        for u in [
            "ftp://x",
            "not a url",
            "http://",
            "http://localhost",
            "http://LOCALHOST/",
            "http://localhost./",
            "http://a.b.localhost/",
            "http://127.0.0.1/",
            "http://2130706433/",
            "http://0x7f.1/",
            "http://0177.0.0.1/",
            "http://0/",
            "http://[::1]/",
            "http://[::ffff:7f00:1]/",
            "http://[fe80::1]/",
            "http://169.254.169.254/latest/meta-data/",
            "http://[fd00:ec2::254]/",
            "http://255.255.255.255/",
            "http://224.0.0.1/",
        ] {
            assert!(validate_url(u).is_err(), "{u}");
        }
    }

    #[test]
    fn validate_url_accepts() {
        for u in [
            "http://10.1.2.3:8080/h",
            "http://172.16.0.9/h",
            "http://192.168.0.9/h",
            "http://[fd00::1]/h",
            "https://hooks.slack.com/services/x",
            "http://notlocalhost/",
            "http://localhost.example.com/",
            "http://[2606:4700::1111]/",
            "http://[2001:db8::1]/",
        ] {
            assert!(validate_url(u).is_ok(), "{u}");
        }
    }

    #[test]
    fn check_resolved_rules() {
        let s = AddrPolicy::Strict;
        assert_eq!(
            check_resolved(&[ip("10.0.0.1"), ip("127.0.0.1")], s),
            Err(DeliveryError::BlockedAddress)
        );
        assert_eq!(check_resolved(&[], s), Err(DeliveryError::Connect));
        assert_eq!(check_resolved(&[ip("10.0.0.1"), ip("fd00::1")], s), Ok(()));
        let a = AddrPolicy::AllowLoopback;
        assert_eq!(check_resolved(&[ip("127.0.0.1"), ip("::1")], a), Ok(()));
        assert_eq!(
            check_resolved(&[ip("169.254.169.254")], a),
            Err(DeliveryError::BlockedAddress)
        );
    }

    const FAKE_URL: &str = "http://hook.example.test:8080/x";

    async fn vet_fake(
        url: &str,
        answer: Vec<IpAddr>,
    ) -> (Result<Destination, DeliveryError>, Option<(String, u16)>) {
        let seen = std::sync::Arc::new(std::sync::Mutex::new(None));
        let s2 = seen.clone();
        let r = vet_with(
            url,
            AddrPolicy::Strict,
            Duration::from_secs(1),
            move |h, p| async move {
                *s2.lock().unwrap() = Some((h, p));
                Ok(answer)
            },
        )
        .await;
        let got = seen.lock().unwrap().clone();
        (r, got)
    }

    #[tokio::test]
    async fn send_time_check_rejects_a_name_resolving_to_loopback() {
        let (r, _) = vet_fake(FAKE_URL, vec![ip("127.0.0.1")]).await;
        assert!(matches!(r, Err(DeliveryError::BlockedAddress)));
    }

    #[tokio::test]
    async fn send_time_check_rejects_the_whole_mixed_answer() {
        let (r, _) = vet_fake(FAKE_URL, vec![ip("10.0.0.1"), ip("169.254.169.254")]).await;
        assert!(matches!(r, Err(DeliveryError::BlockedAddress)));
    }

    #[tokio::test]
    async fn send_time_check_pins_exactly_the_checked_addresses() {
        let (r, seen) = vet_fake(FAKE_URL, vec![ip("10.0.0.1"), ip("fd00::1")]).await;
        match r {
            Ok(Destination::Pinned { host, addrs }) => {
                assert_eq!(host, "hook.example.test");
                assert_eq!(
                    addrs,
                    [
                        SocketAddr::new(ip("10.0.0.1"), 0),
                        SocketAddr::new(ip("fd00::1"), 0)
                    ]
                );
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(seen, Some(("hook.example.test".to_string(), 8080)));
    }

    #[tokio::test]
    async fn send_time_lookup_uses_the_url_port_or_scheme_default() {
        let (_, seen) = vet_fake("https://hook.example.test/x", vec![ip("10.0.0.1")]).await;
        assert_eq!(seen.map(|s| s.1), Some(443));
        let (_, seen) = vet_fake("http://hook.example.test/x", vec![ip("10.0.0.1")]).await;
        assert_eq!(seen.map(|s| s.1), Some(80));
    }

    #[tokio::test]
    async fn send_time_empty_answer_is_connect() {
        let (r, _) = vet_fake(FAKE_URL, vec![]).await;
        assert!(matches!(r, Err(DeliveryError::Connect)));
    }

    #[test]
    fn category_strings_are_stable() {
        let got: Vec<&str> = DeliveryError::ALL.iter().map(|e| e.as_str()).collect();
        assert_eq!(
            got,
            [
                "timeout",
                "connect",
                "tls",
                "blocked_address",
                "redirect_not_followed",
                "other"
            ]
        );
    }
}
