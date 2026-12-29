//! Strict, allowlist-based identifier validation shared by the durable usage
//! and limits documents.
//!
//! Durable usage and limits documents may only name opaque,
//! application-assigned identifiers. Every field has an exact grammar and
//! anything outside it is refused instead of being written: raw e-mail
//! addresses, URLs, bearer or API tokens, whitespace-bearing strings and
//! credential-shaped opaque blobs can never satisfy a grammar below. A value is
//! never "cleaned"; it is accepted verbatim or rejected.

const MAX_GENERIC_BYTES: usize = 128;
const MAX_WINDOW_LABEL_BYTES: usize = 64;
const MAX_PROVIDER_BYTES: usize = 32;
const INCARNATION_HEX_LEN: usize = 32;
/// Mixed-case alphanumeric runs at least this long look like opaque tokens.
const TOKEN_LIKE_BYTES: usize = 40;

const SECRET_PREFIXES: &[&str] = &[
    "sk-",
    "sk_",
    "ghp_",
    "gho_",
    "ghu_",
    "ghs_",
    "ghr_",
    "github_pat_",
    "xoxb-",
    "xoxp-",
    "xoxa-",
    "xoxs-",
    "ya29.",
    "ya29-",
    "aiza",
    "eyj",
    "bearer",
    "glpat-",
    "akia",
    "npm_",
    "rk_live",
    "pk_live",
    "shpat_",
    "gsk_",
];

/// Whether the string has the shape of a credential rather than an identifier.
fn credential_shaped(value: &str) -> bool {
    let lowered = value.to_ascii_lowercase();
    if SECRET_PREFIXES
        .iter()
        .any(|prefix| lowered.starts_with(prefix))
    {
        return true;
    }
    // JWT-like: three dot separated base64url segments.
    if value.split('.').count() == 3 && value.split('.').all(|segment| segment.len() >= 8) {
        return true;
    }
    // Long mixed-case alphanumeric runs are almost always opaque tokens;
    // application identifiers are slugs, UUID-like hex or lowercase hashes.
    let has_upper = value.bytes().any(|b| b.is_ascii_uppercase());
    let has_lower = value.bytes().any(|b| b.is_ascii_lowercase());
    let has_digit = value.bytes().any(|b| b.is_ascii_digit());
    value.len() >= TOKEN_LIKE_BYTES && has_upper && has_lower && has_digit
}

fn all_bytes(value: &str, allowed: impl Fn(u8) -> bool) -> bool {
    value.bytes().all(allowed)
}

fn slug_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b':' | b'-')
}

/// Generic application identifier: `[A-Za-z0-9][A-Za-z0-9._:-]{0,127}`.
pub fn is_safe_identifier(value: &str) -> bool {
    let Some(first) = value.bytes().next() else {
        return false;
    };
    value.len() <= MAX_GENERIC_BYTES
        && first.is_ascii_alphanumeric()
        && all_bytes(value, slug_byte)
        && !credential_shaped(value)
}

/// Account-manager provider id: `[a-z][a-z0-9-]{0,31}` (for example `codex-cli`).
pub fn is_provider_id(value: &str) -> bool {
    let Some(first) = value.bytes().next() else {
        return false;
    };
    value.len() <= MAX_PROVIDER_BYTES
        && first.is_ascii_lowercase()
        && all_bytes(value, |b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'
        })
        && !credential_shaped(value)
}

/// Registry account id: `[A-Za-z0-9_-]{1,128}`, the registry's own path-safe set.
pub fn is_account_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_GENERIC_BYTES
        && !value.contains("..")
        && all_bytes(value, |b| {
            b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_')
        })
        && !credential_shaped(value)
}

/// Authority-assigned account incarnation: exactly 32 lowercase hex digits.
pub fn is_account_incarnation(value: &str) -> bool {
    value.len() == INCARNATION_HEX_LEN
        && all_bytes(value, |b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Provider window label such as `5h`, `weekly`, `rolling-5h` or `codex:5h`.
pub fn is_window_label(value: &str) -> bool {
    let Some(first) = value.bytes().next() else {
        return false;
    };
    value.len() <= MAX_WINDOW_LABEL_BYTES
        && first.is_ascii_alphanumeric()
        && all_bytes(value, slug_byte)
        && !credential_shaped(value)
}

/// Quota scope (provider model name) such as `gpt-5` or `claude-opus-4.5`.
pub fn is_quota_scope(value: &str) -> bool {
    is_window_label(value)
}

/// Reservation id assigned by the application, same grammar as a generic id.
pub fn is_reservation_id(value: &str) -> bool {
    is_safe_identifier(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_application_identifiers_and_hashes() {
        for ok in [
            "codex-cli",
            "acct-1",
            "5h",
            "weekly",
            &"a".repeat(64),
            "run-7f3a:review",
            "adm-4242-17f3a9c2b1-7",
        ] {
            assert!(is_safe_identifier(ok), "{ok}");
        }
        assert!(is_provider_id("claude-code"));
        assert!(is_account_id("work_account-2"));
        assert!(is_account_incarnation("0123456789abcdef0123456789abcdef"));
        assert!(is_window_label("rolling-5h") && is_window_label("codex:5h"));
    }

    #[test]
    fn refuses_credential_like_values() {
        for bad in [
            "",
            " padded",
            "person@example.com",
            "sk-abcdef0123456789",
            "Bearer abc",
            "ghp_0123456789abcdef",
            "eyJhbGciOiJIUzI1NiJ9",
            "https://host/path",
            "token=abc",
            "has space",
            "unicodé",
            &"x".repeat(129),
            // Opaque mixed-case blobs with no secret prefix at all.
            "Zk3JfQ9aLm2VxT7pRb4NcYd8WsHu6EoGiK1AqXz5",
            "aaaaaaaa.bbbbbbbbbb.cccccccccc",
        ] {
            assert!(!is_safe_identifier(bad), "{bad}");
            assert!(!is_account_id(bad), "{bad}");
            assert!(!is_window_label(bad), "{bad}");
        }
    }

    #[test]
    fn generic_identifiers_start_alphanumeric() {
        assert!(!is_safe_identifier("-leading-dash") && !is_window_label("-leading-dash"));
        assert!(!is_safe_identifier(".hidden") && !is_window_label(":colon"));
    }

    #[test]
    fn typed_grammars_are_exact() {
        assert!(!is_account_incarnation("0123456789ABCDEF0123456789abcdef"));
        assert!(!is_account_incarnation("0123456789abcdef"));
        assert!(!is_account_incarnation("inc-a"));
        assert!(!is_provider_id("Codex"));
        assert!(!is_provider_id("codex_cli"));
        assert!(!is_provider_id("person@example.com"));
        assert!(!is_account_id("a/b") && !is_account_id("a..b") && !is_account_id("a.b"));
        assert!(!is_window_label("two words") && !is_window_label("a=b"));
    }
}
