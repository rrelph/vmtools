//! What `setup` and `provision` ask stage 0 for (attest/stage0-agent/src/provision.rs,
//! which checks it all again).

use std::fs;
use std::path::{Path, PathBuf};

use snp::codec::unhex;
use snp::sshkey::ed25519_blob_from_line;

/// As given: options, and the config's `image`.
#[derive(Default)]
pub struct Options {
    pub hostname: Option<String>,
    pub user: Option<String>,
    pub login_key: Option<PathBuf>,
    pub image: Option<String>,
    pub password_file: Option<PathBuf>,
}

/// The request's text, up to and including its empty line, and the account's
/// password if it came from a file.
pub struct Request {
    text: String,
    user: String,
    pub password: Option<Vec<u8>>,
}

/// What can be typed on one line (stage 0 takes the same).
pub fn valid_password(s: &[u8]) -> bool {
    (1..=256).contains(&s.len()) && !s.iter().any(u8::is_ascii_control)
}

/// A file with one line, the password.
fn read_password(f: &Path) -> Result<Vec<u8>, String> {
    let mut b = fs::read(f).map_err(|e| format!("{}: {e}", f.display()))?;
    for end in *b"\n\r" {
        b.pop_if(|c| *c == end);
    }
    match valid_password(&b) {
        true => Ok(b),
        false => Err(format!("{}: expected a password on one line, 256 bytes at most", f.display())),
    }
}

pub fn valid_image(s: &str) -> bool {
    let f: Vec<&str> = s.split(':').collect();
    let [blocks, salt, root_hash] = f[..] else { return false };
    let sha256 = |h: &str| unhex(h).is_some_and(|v| v.len() == 32);
    let number = (1..=10).contains(&blocks.len()) && blocks.bytes().all(|b| b.is_ascii_digit());
    number && blocks.bytes().any(|b| b != b'0') && sha256(salt) && sha256(root_hash)
}

pub fn valid_hostname(s: &str) -> bool {
    (1..=63).contains(&s.len())
        && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !s.starts_with('-')
        && !s.ends_with('-')
}

pub fn valid_user(s: &str) -> bool {
    (1..=32).contains(&s.len())
        && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
        && s.starts_with(|c: char| c.is_ascii_lowercase() || c == '_')
}

impl Options {
    pub fn any(&self) -> bool {
        self.hostname.is_some()
            || self.user.is_some()
            || self.login_key.is_some()
            || self.image.is_some()
            || self.password_file.is_some()
    }

    pub fn request(self, identity: Option<&Path>) -> Result<Request, String> {
        let hostname = self.hostname.ok_or("provision needs --hostname, the new VM's name for itself")?;
        if !valid_hostname(&hostname) {
            return Err("--hostname: lowercase letters, digits and hyphens, 63 at most".into());
        }
        let user = self.user.ok_or("provision needs --login-user, your account on the new VM")?;
        if !valid_user(&user) {
            return Err("--login-user: lowercase letters, digits, _ and -, 32 at most, beginning with a \
                        letter"
                .into());
        }
        let image = self.image.ok_or(
            "provision needs the master image's fingerprint: a line `image = ...` in the config, or --image",
        )?;
        if !valid_image(&image) {
            return Err("image: expected <blocks>:<salt>:<root hash>, as it is published".into());
        }
        let file = self
            .login_key
            .or_else(|| identity.map(|i| PathBuf::from(format!("{}.pub", i.display()))))
            .ok_or("provision needs --login-key, the SSH key that logs in to the new VM")?;
        let text = fs::read_to_string(&file).map_err(|e| format!("{}: {e}", file.display()))?;
        let lines: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).collect();
        let key = match lines[..] {
            [l] if ed25519_blob_from_line(l).is_some() => {
                l.split_ascii_whitespace().take(2).collect::<Vec<_>>().join(" ")
            }
            _ => return Err(format!("{}: expected exactly one ssh-ed25519 public key", file.display())),
        };
        let password = self.password_file.map(|f| read_password(&f)).transpose()?;
        let text = format!(
            "stage0-provision 1\nimage {image}\nhostname {hostname}\nuser {user}\nlogin-key {key}\n\n"
        );
        Ok(Request { text, user, password })
    }
}

impl Request {
    pub fn user(&self) -> &str {
        &self.user
    }

    /// The part that is not secret, as it is sent: its lines, for showing.
    pub fn lines(&self) -> impl Iterator<Item = &str> {
        self.text.lines().filter(|l| !l.is_empty())
    }

    pub fn with_secrets(&self, password: &[u8], key: &[u8]) -> Vec<u8> {
        // Sized first, so that no copy of a secret is left by growing.
        let mut v = Vec::with_capacity(self.text.len() + password.len() + 1 + key.len());
        v.extend_from_slice(self.text.as_bytes());
        v.extend_from_slice(password);
        v.push(b'\n');
        v.extend_from_slice(key);
        v
    }
}

/// The reply's third line: the key the new VM's own SSH server will have.
pub fn login_host_key(reply: &str) -> Option<(String, Vec<u8>)> {
    let line = reply.lines().nth(2)?.strip_prefix("login-host-key ")?;
    Some((line.to_string(), ed25519_blob_from_line(line)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The same request as unlock-by-hand.sh sends (tests/by_hand.rs) and as
    /// stage 0 reads (stage0-agent's provision.rs).
    #[test]
    fn the_request_is_the_agreed_one() {
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../../test/fixtures/unlock/");
        let want = fs::read_to_string(format!("{dir}provision-request")).unwrap();
        let o = Options {
            hostname: Some("my-vm".into()),
            user: Some("ana".into()),
            login_key: None,
            password_file: None,
            image: want.lines().nth(1).unwrap().strip_prefix("image ").map(str::to_string),
        };
        let r = o.request(Some(Path::new(&format!("{dir}login-key")))).unwrap();
        assert_eq!(r.with_secrets(b"a b", b"a\n\xff"), [want.as_bytes(), b"a b\na\n\xff"].concat());
        assert_eq!(r.lines().collect::<Vec<_>>().join("\n") + "\n\n", want);
    }

    #[test]
    fn the_reply_must_name_an_ed25519_key() {
        let key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f";
        let reply = format!("stage0-provision 1\nunlocked /dev/vda\nlogin-host-key {key}\n");
        assert_eq!(login_host_key(&reply).unwrap().0, key);
        for bad in
            [reply.replace("ed25519", "rsa"), reply.replace("login-", ""), reply.replacen('\n', " ", 1)]
        {
            assert!(login_host_key(&bad).is_none(), "{bad}");
        }
    }
}
