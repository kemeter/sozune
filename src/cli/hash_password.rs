//! `sozune hash-password <username>`: the salted `auth.basic` entry of a
//! password read on standard input.

use std::io::BufRead;

use clap::Args;
use sozu_command_lib::basic_auth::hash_password;

#[derive(Args, Debug)]
pub struct HashPasswordArgs {
    /// User the entry authenticates.
    pub username: String,

    /// Double every `$`, as a Docker Compose file needs to keep it literal.
    #[arg(long)]
    pub compose: bool,
}

pub fn run(args: HashPasswordArgs) -> i32 {
    let mut line = String::new();
    if let Err(e) = std::io::stdin().lock().read_line(&mut line) {
        eprintln!("Could not read the password from standard input: {e}");
        return 1;
    }
    if args.username.contains(',') {
        eprintln!(
            "Note: the `auth.basic` label separates users with `,`, so this entry only fits the API, YAML and HTTP sources."
        );
    }
    match entry(&args.username, &line, args.compose) {
        Ok(entry) => {
            println!("{entry}");
            0
        }
        Err(message) => {
            eprintln!("{message}");
            2
        }
    }
}

/// The salted entry of `username` for the password `line` holds, its line
/// ending left out. A username with `:` cannot be read back from any source,
/// as Sōzu splits an entry on its first `:`.
fn entry(username: &str, line: &str, compose: bool) -> Result<String, String> {
    if username.contains(':') {
        return Err(format!(
            "The username {username:?} cannot hold `:`: an entry is split on its first `:`."
        ));
    }
    let password = line
        .strip_suffix("\r\n")
        .or_else(|| line.strip_suffix('\n'))
        .unwrap_or(line);
    if password.is_empty() {
        return Err(
            "No password on standard input. Pipe it in, e.g. `printf '%s' \"$PASSWORD\" | sozune hash-password alice`."
                .to_string(),
        );
    }
    let entry = hash_password(username, password.as_bytes())
        .map_err(|e| format!("Could not draw a salt from the operating system: {e}"))?;
    Ok(if compose {
        entry.replace('$', "$$")
    } else {
        entry
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use sozu_command_lib::basic_auth::{
        AuthorizedHash, parse_authorized_hash, password_digest, salted_mac,
    };

    /// Assert that `entry` is a salted entry of `username` that
    /// authenticates `password` and nothing else.
    fn assert_authenticates(entry: &str, username: &str, password: &[u8]) {
        let Some(AuthorizedHash::Salted {
            username: user,
            salt,
            mac,
        }) = parse_authorized_hash(entry)
        else {
            panic!("not a salted entry: {entry}");
        };
        assert_eq!(user, username);
        assert_eq!(
            mac,
            salted_mac(&salt, &password_digest(password)),
            "{entry}"
        );
        assert_ne!(mac, salted_mac(&salt, &password_digest(b"wrong")));
    }

    #[test]
    fn entry_authenticates_the_password_without_its_line_ending() {
        for line in ["hunter2", "hunter2\n", "hunter2\r\n"] {
            assert_authenticates(&entry("alice", line, false).unwrap(), "alice", b"hunter2");
        }
    }

    #[test]
    fn each_entry_draws_its_own_salt() {
        let first = entry("alice", "hunter2", false).unwrap();
        let second = entry("alice", "hunter2", false).unwrap();
        assert_ne!(first, second);
    }

    #[test]
    fn compose_doubles_every_dollar() {
        let entry = entry("alice", "hunter2", true).unwrap();
        assert!(entry.starts_with("alice:$$hmac-sha256$$"));
        assert_authenticates(&entry.replace("$$", "$"), "alice", b"hunter2");
    }

    #[test]
    fn username_with_a_colon_is_refused() {
        assert!(entry("al:ice", "hunter2", false).is_err());
        assert!(entry("al,ice", "hunter2", false).is_ok());
    }

    #[test]
    fn empty_password_is_refused() {
        assert!(entry("alice", "", false).is_err());
        assert!(entry("alice", "\n", false).is_err());
    }
}
