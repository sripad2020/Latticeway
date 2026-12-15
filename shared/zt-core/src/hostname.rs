//! Host-name validation (gateway names in configuration and certificates).

use crate::error::{Result, ZtError};

/// Accepts RFC 1123 host names: dot-separated labels of letters, digits and
/// hyphens, no leading or trailing hyphen, at most 253 characters.
pub fn validate_hostname(h: &str) -> Result<()> {
    let ok = !h.is_empty()
        && h.len() <= 253
        && h.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        });
    if ok {
        Ok(())
    } else {
        Err(ZtError::Config(format!("invalid host name {h}")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_names() {
        validate_hostname("gw-1.bank.example").unwrap();
        assert!(validate_hostname("").is_err());
        assert!(validate_hostname("-bad.example").is_err());
        assert!(validate_hostname("bad..example").is_err());
        assert!(validate_hostname("under_score.example").is_err());
    }
}
