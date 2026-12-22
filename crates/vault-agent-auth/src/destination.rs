use std::fmt;

/// The URL scheme of a [`Destination`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Scheme {
    /// `https`, default port 443.
    Https,
    /// `http`, default port 80. Accepted so that an administrator can name a
    /// plain-HTTP destination deliberately; it is never implied by `https`.
    Http,
}

impl Scheme {
    /// The lowercase scheme string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Https => "https",
            Self::Http => "http",
        }
    }

    /// The port a URL with this scheme uses when it names none.
    #[must_use]
    pub const fn default_port(self) -> u16 {
        match self {
            Self::Https => 443,
            Self::Http => 80,
        }
    }
}

/// Why a destination was rejected. Carries no part of the input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DestinationError {
    /// The scheme is missing or is not exactly `https` or `http`.
    UnsupportedScheme,
    /// The input contains a non-ASCII character. Internationalized names must
    /// already be in their punycode (`xn--`) form.
    NonAscii,
    /// The input contains whitespace or a control character.
    Whitespace,
    /// The authority contains userinfo (`@`).
    Userinfo,
    /// The input contains percent-encoding (`%`).
    PercentEncoded,
    /// The host contains a wildcard (`*`).
    Wildcard,
    /// Something follows the authority: a path (even `/`), query, fragment,
    /// or backslash.
    NotAnOrigin,
    /// The host is not in canonical form: it contains an uppercase letter or
    /// ends with a dot.
    NonCanonical,
    /// The host is an IP address or something a URL parser could read as
    /// one. IP literals are not supported.
    IpLiteral,
    /// The host is not a valid multi-label DNS name.
    InvalidHost,
    /// The port is empty, not decimal digits, has a leading zero, is zero, or
    /// exceeds 65535.
    InvalidPort,
}

impl fmt::Display for DestinationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::UnsupportedScheme => "destination scheme must be https or http",
            Self::NonAscii => "destination must be ASCII; use the punycode form",
            Self::Whitespace => "destination contains whitespace or a control character",
            Self::Userinfo => "destination must not contain userinfo",
            Self::PercentEncoded => "destination must not be percent-encoded",
            Self::Wildcard => "destination must not contain a wildcard",
            Self::NotAnOrigin => "destination must be an origin with no path, query, or fragment",
            Self::NonCanonical => "destination host must be lowercase with no trailing dot",
            Self::IpLiteral => "destination host must not be an IP address",
            Self::InvalidHost => "destination host is not a valid DNS name",
            Self::InvalidPort => "destination port is invalid",
        })
    }
}

impl std::error::Error for DestinationError {}

/// An exact origin: scheme, DNS host, and port.
///
/// Two destinations match only if all three are equal. There are no
/// wildcards, no subdomain matching, and no normalization: the parser rejects
/// any input that is not already canonical, so near-misses such as an
/// uppercase letter, a trailing dot, or percent-encoding are errors rather
/// than silently equal or silently different.
///
/// # Accepted form
///
/// `scheme://host[:port]`, where
///
/// - `scheme` is exactly `https` or `http`;
/// - `host` is a lowercase ASCII DNS name of at least two labels, each 1 to 63
///   characters of `a-z`, `0-9`, and `-`, not starting or ending with `-`,
///   253 characters at most in total, with no trailing dot. A label with
///   `--` in its third and fourth positions must be an `xn--` punycode label;
/// - the final label starts with a letter;
/// - `port`, if present, is 1 to 65535 in decimal with no sign or leading
///   zero. An omitted port means the scheme's default, so
///   `https://a.example` and `https://a.example:443` are the same
///   destination.
///
/// # IP literals
///
/// IP addresses are rejected entirely, including bracketed IPv6 and every
/// host whose final label is all digits or `0x` hexadecimal. URL parsers
/// following the WHATWG standard read hosts such as `127.1`, `0x7f.1`, and
/// `2130706433` as IPv4 addresses, so the same string could name different
/// machines in different components. Supporting IP destinations needs its
/// own design.
///
/// # Debug
///
/// `Debug` does not show the origin, so a destination cannot leak through a
/// decision or request log line. Use [`Destination::to_origin`] where the
/// origin must be shown, such as the administrator surface.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Destination {
    scheme: Scheme,
    host: String,
    port: u16,
}

impl Destination {
    /// Parses an origin string in the accepted form.
    ///
    /// # Errors
    ///
    /// Returns a [`DestinationError`] for the first rule the input breaks.
    pub fn parse(input: &str) -> Result<Self, DestinationError> {
        if !input.is_ascii() {
            return Err(DestinationError::NonAscii);
        }
        if input
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
        {
            return Err(DestinationError::Whitespace);
        }
        let (scheme, rest) = if let Some(rest) = input.strip_prefix("https://") {
            (Scheme::Https, rest)
        } else if let Some(rest) = input.strip_prefix("http://") {
            (Scheme::Http, rest)
        } else {
            return Err(DestinationError::UnsupportedScheme);
        };
        check_authority_characters(rest)?;
        let (host, port) = match rest.split_once(':') {
            Some((host, port)) => (host, parse_port(port)?),
            None => (rest, scheme.default_port()),
        };
        Self::new(scheme, host, port)
    }

    /// Builds a destination from parts the server has already separated, for
    /// example after parsing a full URL. The host and port follow the same
    /// rules as [`Destination::parse`].
    ///
    /// # Errors
    ///
    /// Returns a [`DestinationError`] for the first rule the host or port
    /// breaks.
    pub fn new(scheme: Scheme, host: &str, port: u16) -> Result<Self, DestinationError> {
        if !host.is_ascii() {
            return Err(DestinationError::NonAscii);
        }
        if host
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
        {
            return Err(DestinationError::Whitespace);
        }
        check_authority_characters(host)?;
        if host.contains(':') {
            return Err(DestinationError::InvalidHost);
        }
        validate_host(host)?;
        if port == 0 {
            return Err(DestinationError::InvalidPort);
        }
        Ok(Self {
            scheme,
            host: host.to_owned(),
            port,
        })
    }

    /// The scheme.
    #[must_use]
    pub const fn scheme(&self) -> Scheme {
        self.scheme
    }

    /// The canonical host.
    #[must_use]
    pub fn host(&self) -> &str {
        &self.host
    }

    /// The port, with the scheme default filled in.
    #[must_use]
    pub const fn port(&self) -> u16 {
        self.port
    }

    /// The origin with an explicit port, such as `https://a.example:443`.
    #[must_use]
    pub fn to_origin(&self) -> String {
        format!("{}://{}:{}", self.scheme.as_str(), self.host, self.port)
    }
}

impl fmt::Debug for Destination {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Destination { .. }")
    }
}

/// Rejects the characters that would make an authority ambiguous.
fn check_authority_characters(authority: &str) -> Result<(), DestinationError> {
    if authority.contains('@') {
        return Err(DestinationError::Userinfo);
    }
    if authority.contains('%') {
        return Err(DestinationError::PercentEncoded);
    }
    if authority.contains('*') {
        return Err(DestinationError::Wildcard);
    }
    if authority.contains(['/', '?', '#', '\\']) {
        return Err(DestinationError::NotAnOrigin);
    }
    if authority.contains(['[', ']']) {
        return Err(DestinationError::IpLiteral);
    }
    Ok(())
}

fn parse_port(port: &str) -> Result<u16, DestinationError> {
    // `u16::from_str` accepts a leading `+`, so check the digits first.
    if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) || port.starts_with('0') {
        return Err(DestinationError::InvalidPort);
    }
    match port.parse::<u16>() {
        Ok(0) | Err(_) => Err(DestinationError::InvalidPort),
        Ok(port) => Ok(port),
    }
}

fn validate_host(host: &str) -> Result<(), DestinationError> {
    if host.is_empty() || host.len() > 253 {
        return Err(DestinationError::InvalidHost);
    }
    if host.bytes().any(|b| b.is_ascii_uppercase()) || host.ends_with('.') {
        return Err(DestinationError::NonCanonical);
    }
    let labels: Vec<&str> = host.split('.').collect();
    let Some(last) = labels.last() else {
        return Err(DestinationError::InvalidHost);
    };
    if is_numeric_label(last) {
        return Err(DestinationError::IpLiteral);
    }
    if labels.len() < 2 {
        return Err(DestinationError::InvalidHost);
    }
    for label in &labels {
        validate_label(label)?;
    }
    if !last.starts_with(|c: char| c.is_ascii_lowercase()) {
        return Err(DestinationError::InvalidHost);
    }
    Ok(())
}

/// Whether a URL parser would read this final label as part of an IPv4
/// address: all decimal digits, or `0x` followed by hexadecimal digits.
fn is_numeric_label(label: &str) -> bool {
    if !label.is_empty() && label.bytes().all(|b| b.is_ascii_digit()) {
        return true;
    }
    label
        .strip_prefix("0x")
        .is_some_and(|hex| hex.bytes().all(|b| b.is_ascii_hexdigit()))
}

fn validate_label(label: &str) -> Result<(), DestinationError> {
    if label.is_empty() || label.len() > 63 {
        return Err(DestinationError::InvalidHost);
    }
    if !label
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return Err(DestinationError::InvalidHost);
    }
    if label.starts_with('-') || label.ends_with('-') {
        return Err(DestinationError::InvalidHost);
    }
    if label.get(2..4) == Some("--") {
        // Only punycode labels may have hyphens in positions three and four,
        // and the punycode part must be non-empty.
        let punycode = label.strip_prefix("xn--").unwrap_or_default();
        if punycode.is_empty() {
            return Err(DestinationError::InvalidHost);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_canonical_origins() {
        let d = Destination::parse("https://api.example.com").unwrap();
        assert_eq!(d.scheme(), Scheme::Https);
        assert_eq!(d.host(), "api.example.com");
        assert_eq!(d.port(), 443);
        assert_eq!(
            d,
            Destination::parse("https://api.example.com:443").unwrap()
        );
        assert_eq!(d.to_origin(), "https://api.example.com:443");
        let d = Destination::parse("http://intranet.example:8080").unwrap();
        assert_eq!((d.scheme(), d.port()), (Scheme::Http, 8080));
        assert!(Destination::parse("https://xn--bcher-kva.example").is_ok());
        assert!(Destination::parse("https://a-b.c0.example:65535").is_ok());
    }

    #[test]
    fn rejects_near_misses_with_typed_errors() {
        use DestinationError as E;
        let cases: &[(&str, E)] = &[
            ("", E::UnsupportedScheme),
            ("api.example.com", E::UnsupportedScheme),
            ("HTTPS://api.example.com", E::UnsupportedScheme),
            ("ftp://api.example.com", E::UnsupportedScheme),
            ("https:/api.example.com", E::UnsupportedScheme),
            ("https://API.example.com", E::NonCanonical),
            ("https://api.example.com.", E::NonCanonical),
            ("https://user@api.example.com", E::Userinfo),
            ("https://user:pw@api.example.com", E::Userinfo),
            ("https://api.example.com@evil.example", E::Userinfo),
            ("https://api%2eexample.com", E::PercentEncoded),
            ("https://*.example.com", E::Wildcard),
            ("https://api.example.com/", E::NotAnOrigin),
            ("https://api.example.com/path", E::NotAnOrigin),
            ("https://api.example.com?q", E::NotAnOrigin),
            ("https://api.example.com#f", E::NotAnOrigin),
            ("https://api.example.com\\x", E::NotAnOrigin),
            ("https://bücher.example", E::NonAscii),
            ("https://api.example.com ", E::Whitespace),
            ("https://api.exa mple.com", E::Whitespace),
            ("https://api.example.com:", E::InvalidPort),
            ("https://api.example.com:0", E::InvalidPort),
            ("https://api.example.com:0443", E::InvalidPort),
            ("https://api.example.com:+443", E::InvalidPort),
            ("https://api.example.com:65536", E::InvalidPort),
            ("https://api.example.com:44a", E::InvalidPort),
            ("https://api.example.com:443:1", E::InvalidPort),
            ("https://127.0.0.1", E::IpLiteral),
            ("https://127.1", E::IpLiteral),
            ("https://2130706433", E::IpLiteral),
            ("https://0x7f.0x1", E::IpLiteral),
            ("https://[::1]", E::IpLiteral),
            ("https://[::1]:443", E::IpLiteral),
            ("https://localhost", E::InvalidHost),
            ("https://", E::InvalidHost),
            ("https://.example.com", E::InvalidHost),
            ("https://api..example.com", E::InvalidHost),
            ("https://-api.example.com", E::InvalidHost),
            ("https://api-.example.com", E::InvalidHost),
            ("https://ab--cd.example.com", E::InvalidHost),
            ("https://xn--.example.com", E::InvalidHost),
            ("https://api_x.example.com", E::InvalidHost),
            ("https://api.example.1com", E::InvalidHost),
        ];
        for (input, expected) in cases {
            assert_eq!(Destination::parse(input), Err(*expected), "{input:?}");
        }
        let long_label = format!("https://{}.example", "a".repeat(64));
        assert_eq!(
            Destination::parse(&long_label),
            Err(DestinationError::InvalidHost)
        );
        let long_host = format!("https://{}example", "abcdefghi.".repeat(25));
        assert_eq!(
            Destination::parse(&long_host),
            Err(DestinationError::InvalidHost)
        );
    }

    #[test]
    fn new_validates_parts() {
        assert!(Destination::new(Scheme::Https, "api.example.com", 443).is_ok());
        assert_eq!(
            Destination::new(Scheme::Https, "api.example.com", 0),
            Err(DestinationError::InvalidPort)
        );
        assert_eq!(
            Destination::new(Scheme::Https, "api.example.com:443", 443),
            Err(DestinationError::InvalidHost)
        );
        assert_eq!(
            Destination::new(Scheme::Https, "a@b.example", 443),
            Err(DestinationError::Userinfo)
        );
    }

    #[test]
    fn debug_hides_the_origin() {
        let d = Destination::parse("https://synthetic-host.example").unwrap();
        assert!(!format!("{d:?}").contains("synthetic"));
    }
}
