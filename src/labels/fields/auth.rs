use crate::labels::diagnostic::{Diagnostic, DiagnosticCode};
use crate::model::{AuthConfig, BasicAuthUser};
use std::collections::HashMap;

/// Parse the `auth.basic` label, a comma-separated list of `username:hash`.
/// An entry missing `:` emits `W007` and is skipped. An entry whose hash is
/// neither a lowercase hex SHA-256 nor a salted entry emits `W007` too but is
/// kept: it never authenticates anyone, so the route keeps asking for
/// credentials rather than opening. If every entry is skipped the result is
/// `None` and `W011` is emitted.
pub fn parse_auth(
    labels: &HashMap<String, String>,
    prefix: &str,
    diagnostics: &mut Vec<Diagnostic>,
) -> Option<AuthConfig> {
    let key = format!("{prefix}auth.basic");
    let raw = labels.get(&key)?;
    let mut users = Vec::new();

    for entry in raw.split(',') {
        let trimmed = entry.trim();
        if trimmed.is_empty() {
            continue;
        }
        let w007 = |message: &str, hint: &str| {
            Diagnostic::new(DiagnosticCode::W007MalformedBasicAuthEntry, message)
                .with_label(&key)
                .with_value(trimmed)
                .with_hint(hint)
        };
        let Some((user, hash)) = trimmed.split_once(':') else {
            diagnostics.push(w007(
                "basic auth entry missing ':', skipping",
                "expected `username:password_hash`",
            ));
            continue;
        };
        let user = BasicAuthUser {
            username: user.to_string(),
            password_hash: hash.to_string(),
        };
        if !user.hash_is_recognized() {
            diagnostics.push(w007(
                "basic auth hash is neither a SHA-256 nor a salted entry, it never matches",
                "use the lowercase hex SHA-256 of the password, or an entry from `sozune hash-password`",
            ));
        }
        users.push(user);
    }

    if users.is_empty() {
        diagnostics.push(
            Diagnostic::new(
                DiagnosticCode::W011EmptyBasicAuth,
                "all basic auth entries were malformed, auth disabled",
            )
            .with_label(&key),
        );
        return None;
    }

    Some(AuthConfig { basic: Some(users) })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `sha256("secret")`.
    const LEGACY: &str = "2bb80d537b1da3e38bd30361aa855686bde0eacd7162fef6a25fe97bf527a25b";
    /// A salted entry's hash, for the password `hunter2`.
    const SALTED: &str = "$hmac-sha256$000102030405060708090a0b0c0d0e0f$82982a66117194779530810abe4a7be385cb0f8c2e44eb4f39700f69846d2871";

    fn parse(value: &str) -> (Option<AuthConfig>, Vec<Diagnostic>) {
        let labels = HashMap::from([("sozune.http.web.auth.basic".to_string(), value.to_string())]);
        let mut diags = Vec::new();
        let auth = parse_auth(&labels, "sozune.http.web.", &mut diags);
        (auth, diags)
    }

    fn users(auth: Option<AuthConfig>) -> Vec<BasicAuthUser> {
        auth.and_then(|a| a.basic).unwrap()
    }

    #[test]
    fn absent_returns_none_quietly() {
        let mut diags = Vec::new();
        assert!(parse_auth(&HashMap::new(), "sozune.http.web.", &mut diags).is_none());
        assert!(diags.is_empty());
    }

    #[test]
    fn single_valid_user_parses() {
        let (auth, diags) = parse(&format!("alice:{LEGACY}"));
        let users = users(auth);
        assert_eq!(users.len(), 1);
        assert_eq!(users[0].username, "alice");
        assert_eq!(users[0].password_hash, LEGACY);
        assert!(diags.is_empty());
    }

    #[test]
    fn salted_and_legacy_users_split_on_comma() {
        let (auth, diags) = parse(&format!("alice:{LEGACY},bob:{SALTED},carol:{LEGACY}"));
        let users = users(auth);
        assert_eq!(users.len(), 3);
        assert_eq!(users[1].username, "bob");
        assert_eq!(users[1].password_hash, SALTED);
        assert!(diags.is_empty());
    }

    #[test]
    fn malformed_entry_emits_w007_and_is_skipped() {
        let (auth, diags) = parse(&format!("alice:{LEGACY},bobnohash,carol:{LEGACY}"));
        assert_eq!(users(auth).len(), 2);
        assert_eq!(diags.len(), 1);
        assert_eq!(diags[0].code, DiagnosticCode::W007MalformedBasicAuthEntry);
        assert_eq!(diags[0].value.as_deref(), Some("bobnohash"));
    }

    #[test]
    fn all_malformed_emits_w011_and_returns_none() {
        let (auth, diags) = parse("alicebobcarol");
        assert!(auth.is_none());
        let codes: Vec<_> = diags.iter().map(|d| d.code).collect();
        assert!(codes.contains(&DiagnosticCode::W007MalformedBasicAuthEntry));
        assert!(codes.contains(&DiagnosticCode::W011EmptyBasicAuth));
    }

    /// A hash in neither form is reported, and kept so the route still asks
    /// for credentials: dropping it would leave a route whose only user it
    /// was open to everyone.
    #[test]
    fn unknown_hash_form_emits_w007_and_keeps_the_route_closed() {
        for hash in [
            "$2y$10$abcdefghijklmnopqrstuv",
            &LEGACY.to_uppercase(),
            &SALTED[1..],
            "$hmac-sha256$0001$82982a66117194779530810abe4a7be385cb0f8c2e44eb4f39700f69846d2871",
        ] {
            let (auth, diags) = parse(&format!("alice:{hash}"));
            assert_eq!(users(auth)[0].password_hash, hash);
            assert_eq!(diags.len(), 1, "{hash}");
            assert_eq!(diags[0].code, DiagnosticCode::W007MalformedBasicAuthEntry);
        }
    }
}
