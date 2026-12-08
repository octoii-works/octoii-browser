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

#[derive(Debug, Clone, Default, PartialEq, Eq)]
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
        ensure_web_url(&url)?;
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

    /// Check an HTTP CONNECT authority. Origin patterns apply by host and port
    /// because the tunnel does not carry a visible URL scheme.
    ///
    /// # Errors
    /// Returns an error when the authority is invalid or no origin permits it.
    pub fn check_tunnel_target(&self, host: &str, port: u16) -> Result<Url, BrowserError> {
        if port == 0 || host.is_empty() || host.chars().any(|ch| ch.is_whitespace() || "/\\@?#%".contains(ch)) {
            return Err(BrowserError::InvalidUrl);
        }
        let bracketed;
        let host = if host.starts_with('[') || !host.contains(':') {
            host
        } else {
            bracketed = format!("[{host}]");
            &bracketed
        };
        let host = Host::parse(host).map_err(|_| BrowserError::InvalidUrl)?;
        ["https", "http"]
            .into_iter()
            .find_map(|scheme| self.check_url(&format!("{scheme}://{host}:{port}")).ok())
            .ok_or_else(denied)
    }

    /// Validate the URL of a tab that the user explicitly lent. The returned
    /// origin is the only origin the grant covers.
    ///
    /// # Errors
    /// Returns an error for non-web URLs, credential-bearing URLs and forbidden addresses.
    pub fn check_user_lent_url(&self, raw: &str) -> Result<Url, BrowserError> {
        let url = Url::parse(raw).map_err(|_| BrowserError::InvalidUrl)?;
        ensure_web_url(&url)?;
        match url.host().ok_or_else(denied)? {
            Host::Ipv4(address) => self.check_user_lent_ips(&[address.into()])?,
            Host::Ipv6(address) => self.check_user_lent_ips(&[address.into()])?,
            Host::Domain(host) if matches!(host.trim_end_matches('.'), "metadata.google.internal" | "instance-data") => {
                return Err(denied());
            }
            Host::Domain(_) => {}
        }
        Ok(url)
    }

    /// # Errors
    /// Rejects empty resolutions and special-use addresses for a lent tab.
    pub fn check_user_lent_ips(&self, addresses: &[IpAddr]) -> Result<(), BrowserError> {
        if addresses.is_empty() || addresses.iter().any(|ip| !allowed_lent_ip(ip.to_canonical())) {
            return Err(denied());
        }
        Ok(())
    }

    /// # Errors
    /// Returns an error for a forbidden address, including IPv4 carried in IPv6.
    pub fn check_resolved_ip(&self, url: &Url, address: IpAddr) -> Result<(), BrowserError> {
        let address = address.to_canonical();
        if metadata_ip(address) {
            return Err(denied());
        }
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
        let first = addresses.first().ok_or_else(denied)?;
        let is_public = public_ip(first.to_canonical());
        if addresses.iter().any(|address| public_ip(address.to_canonical()) != is_public) {
            return Err(denied());
        }
        addresses.iter().try_for_each(|address| self.check_resolved_ip(url, *address))
    }
}

fn ensure_web_url(url: &Url) -> Result<(), BrowserError> {
    if !matches!(url.scheme(), "http" | "https")
        || url.host().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.port() == Some(0)
    {
        return Err(denied());
    }
    Ok(())
}

fn allowed_lent_ip(address: IpAddr) -> bool {
    if metadata_ip(address) {
        return false;
    }
    public_ip(address)
        || address.is_loopback()
        || match address {
            IpAddr::V4(ip) => ip.is_private(),
            IpAddr::V6(ip) => ip.is_unique_local(),
        }
}

fn metadata_ip(address: IpAddr) -> bool {
    matches!(address, IpAddr::V6(ip) if ip.segments() == [0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254])
}

fn public_ip(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(ip) => public_v4(ip),
        IpAddr::V6(ip) => public_v6(ip),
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
    fn tunnel_authorities_match_exact_policy_host_and_port() {
        let mut policy = OriginPolicy::default();
        policy.allowed_origins.push("https://*.example.com:8443".parse().unwrap());
        policy.allowed_loopback_ports.insert(5173);
        assert!(policy.check_tunnel_target("app.example.com", 8443).is_ok());
        assert!(policy.check_tunnel_target("app.example.com", 443).is_err());
        assert!(policy.check_tunnel_target("app.example.com/path", 8443).is_err());
        assert!(policy.check_tunnel_target("bad@app.example.com", 8443).is_err());
        assert!(policy.check_tunnel_target("::ffff:127.0.0.1", 5173).is_ok());
        assert!(policy.check_tunnel_target("[fe80::1]", 5173).is_err());
    }

    #[test]
    fn lending_authorizes_an_exact_internal_origin_but_never_metadata() {
        let policy = OriginPolicy::default();
        for url in [
            "http://10.0.0.5:8080",
            "https://localhost",
            "http://[::ffff:192.168.0.7]",
            "http://[fd00::1]",
        ] {
            assert!(policy.check_user_lent_url(url).is_ok(), "{url}");
        }
        for url in [
            "file:///etc/hosts",
            "chrome://settings",
            "javascript:alert(1)",
            "http://169.254.169.254",
            "http://[fe80::1]",
            "http://[fd00:ec2::254]",
            "http://[::ffff:169.254.169.254]",
            "http://0.0.0.0",
            "http://[::]",
            "https://user:pass@localhost",
            "http://metadata.google.internal",
        ] {
            assert!(policy.check_user_lent_url(url).is_err(), "{url}");
        }
        assert!(policy.check_user_lent_ips(&["172.16.1.2".parse().unwrap()]).is_ok());
        assert!(policy.check_user_lent_ips(&[]).is_err());
        assert!(policy.check_user_lent_ips(&["fe80::1".parse().unwrap()]).is_err());
    }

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
            "http://[fd00:ec2::254]",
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
