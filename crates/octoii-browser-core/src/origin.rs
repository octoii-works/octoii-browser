use std::{
    collections::BTreeSet,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    str::FromStr,
};

use url::{Host, Url};

use crate::BrowserError;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum OriginMode {
    #[default]
    AllowlistOnly,
    PublicInternet,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OriginPattern {
    origin: Url,
    subdomains: bool,
}

impl FromStr for OriginPattern {
    type Err = BrowserError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        let (scheme, authority) = raw.split_once("://").ok_or(BrowserError::InvalidUrl)?;
        let subdomains = authority.starts_with("*.");
        let authority = authority.strip_prefix("*.").unwrap_or(authority);
        let origin = Url::parse(&format!("{scheme}://{authority}")).map_err(|_| BrowserError::InvalidUrl)?;
        if !matches!(origin.scheme(), "http" | "https")
            || origin.host().is_none()
            || !origin.username().is_empty()
            || origin.password().is_some()
            || origin.path() != "/"
            || origin.query().is_some()
            || origin.fragment().is_some()
            || (subdomains && !matches!(origin.host(), Some(Host::Domain(_))))
        {
            return Err(BrowserError::InvalidUrl);
        }
        Ok(Self { origin, subdomains })
    }
}

impl OriginPattern {
    fn matches(&self, url: &Url) -> bool {
        if self.origin.scheme() != url.scheme() || self.origin.port_or_known_default() != url.port_or_known_default() {
            return false;
        }
        match (self.subdomains, self.origin.host_str(), url.host_str()) {
            (true, Some(base), Some(host)) => host.strip_suffix(base).is_some_and(|prefix| prefix.ends_with('.')),
            (false, base, host) => base == host,
            _ => false,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct OriginPolicy {
    pub mode: OriginMode,
    pub allowed_origins: Vec<OriginPattern>,
    pub allowed_loopback_ports: BTreeSet<u16>,
    pub allow_private_network: bool,
    pub allow_about_blank: bool,
}

impl OriginPolicy {
    #[must_use]
    pub fn public_internet() -> Self {
        Self {
            mode: OriginMode::PublicInternet,
            ..Self::default()
        }
    }

    /// # Errors
    /// Returns an error if the URL is invalid or directly violates the policy.
    /// Any hostname must also pass `check_resolved_ips` before opening a connection.
    pub fn check_url(&self, raw: &str) -> Result<Url, BrowserError> {
        let url = Url::parse(raw).map_err(|_| BrowserError::InvalidUrl)?;
        if url.as_str() == "about:blank" && self.allow_about_blank {
            return Ok(url);
        }
        if !matches!(url.scheme(), "http" | "https") || !url.username().is_empty() || url.password().is_some() {
            return Err(denied());
        }
        let port = url.port_or_known_default().filter(|port| *port != 0).ok_or_else(denied)?;
        let host = url.host().ok_or_else(denied)?;
        match host {
            Host::Ipv4(address) => self.check_resolved_ip(&url, address.into())?,
            Host::Ipv6(address) => self.check_resolved_ip(&url, address.into())?,
            Host::Domain(_) => {}
        }
        let explicit_loopback = is_loopback_host(&url) && self.allowed_loopback_ports.contains(&port);
        let origin_allowed = if self.allowed_origins.is_empty() {
            self.mode == OriginMode::PublicInternet
        } else {
            self.allowed_origins.iter().any(|pattern| pattern.matches(&url))
        };
        if explicit_loopback || (origin_allowed && !is_loopback_host(&url)) {
            Ok(url)
        } else {
            Err(denied())
        }
    }

    /// # Errors
    /// Returns an error for a forbidden address, including IPv4 carried in IPv6.
    pub fn check_resolved_ip(&self, url: &Url, address: IpAddr) -> Result<(), BrowserError> {
        let address = address.to_canonical();
        if address.is_loopback() {
            return if is_loopback_host(url)
                && url
                    .port_or_known_default()
                    .is_some_and(|port| self.allowed_loopback_ports.contains(&port))
            {
                Ok(())
            } else {
                Err(denied())
            };
        }
        if is_loopback_host(url) {
            return Err(denied());
        }
        let allowed = match address {
            IpAddr::V4(ip) => public_v4(ip) || (self.allow_private_network && ip.is_private()),
            IpAddr::V6(ip) => public_v6(ip) || (self.allow_private_network && ip.is_unique_local()),
        };
        if allowed { Ok(()) } else { Err(denied()) }
    }

    /// # Errors
    /// Empty, mixed public/private, and otherwise forbidden DNS responses are denied.
    pub fn check_resolved_ips(&self, url: &Url, addresses: &[IpAddr]) -> Result<(), BrowserError> {
        if addresses.is_empty() {
            return Err(denied());
        }
        addresses.iter().try_for_each(|address| self.check_resolved_ip(url, *address))
    }
}

fn denied() -> BrowserError {
    BrowserError::PolicyDenied("URL or resolved destination is not allowed".into())
}

fn is_loopback_host(url: &Url) -> bool {
    match url.host() {
        Some(Host::Ipv4(ip)) => ip.is_loopback(),
        Some(Host::Ipv6(ip)) => IpAddr::V6(ip).to_canonical().is_loopback(),
        Some(Host::Domain(host)) => {
            let host = host.trim_end_matches('.');
            host == "localhost" || host.ends_with(".localhost")
        }
        None => false,
    }
}

fn public_v4(address: Ipv4Addr) -> bool {
    !matches!(
        address.octets(),
        [0 | 10 | 127 | 224..=255, ..]
            | [100, 64..=127, ..]
            | [169, 254, ..]
            | [172, 16..=31, ..]
            | [192, 0, 0 | 2, _]
            | [192, 88, 99, _]
            | [192, 168, ..]
            | [198, 18 | 19, ..]
            | [198, 51, 100, _]
            | [203, 0, 113, _]
    )
}

fn public_v6(address: Ipv6Addr) -> bool {
    // Ordinary global unicast, excluding special-purpose, transition and documentation space.
    matches!(address.segments(), [0x2000..=0x3fff, ..])
        && !matches!(address.segments(), [0x2001, 0..=0x01ff | 0x0db8, ..] | [0x2002 | 0x3fff, ..])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn denies_schemes_and_special_addresses() {
        let policy = OriginPolicy::public_internet();
        for url in [
            "file:///etc/hosts",
            "chrome://settings",
            "javascript:alert(1)",
            "about:blank",
            "http://169.254.169.254",
            "http://100.100.100.200",
            "http://192.168.0.2",
            "http://172.16.1.1",
            "http://10.1.0.1",
            "http://0.0.0.0",
            "http://240.0.0.1",
            "http://224.1.0.1",
            "http://[::]",
            "http://[::1]",
            "http://[fe80::1]",
            "http://[fc00::1]",
            "http://[::ffff:169.254.169.254]",
            "http://[::ffff:10.0.0.1]",
            "http://[64:ff9b::a00:1]",
            "http://[2002:a00:1::]",
            "http://0x7f000001",
            "https://user:password@example.com",
            "wss://example.com",
        ] {
            assert!(policy.check_url(url).is_err(), "{url}");
        }
        assert!(policy.check_url("https://8.8.8.8").is_ok());
        assert!(policy.check_url("https://[2606:4700::1111]").is_ok());
    }

    #[test]
    fn default_allowlist_and_dns_are_fail_closed() {
        let mut policy = OriginPolicy::default();
        assert!(policy.check_url("https://example.com").is_err());
        policy.allowed_origins.push("https://*.example.com".parse().unwrap());
        policy.allowed_loopback_ports.insert(8123);
        let allowed = policy.check_url("https://www.example.com").unwrap();
        for denied in [
            "https://example.com",
            "https://otherexample.com",
            "https://example.com.evil",
            "http://www.example.com",
            "https://www.example.com:8123",
            "http://localhost:80",
        ] {
            assert!(policy.check_url(denied).is_err(), "{denied}");
        }
        let loopback = policy.check_url("http://[::ffff:127.0.0.1]:8123").unwrap();
        let public = "1.1.1.1".parse().unwrap();
        let private = "::ffff:192.168.1.1".parse().unwrap();
        assert!(policy.check_resolved_ips(&allowed, &[]).is_err());
        assert!(policy.check_resolved_ips(&allowed, &[public, private]).is_err());
        assert!(policy.check_resolved_ip(&allowed, "127.0.0.1".parse().unwrap()).is_err());
        assert!(policy.check_resolved_ip(&loopback, public).is_err());
        assert!(policy.check_resolved_ips(&allowed, &[public]).is_ok());
    }
}
