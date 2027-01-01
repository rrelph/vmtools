//! Per-server configuration: `vmtrust unlock <server>` reads
//! `$XDG_CONFIG_HOME/vmtrust/<server>/config` (`~/.config/…` without it).
//!
//! One `key = value` per line; `#` starts a comment, to the end of the line;
//! blank lines are ignored. The owner pastes these lines from an email, so
//! what a mail client and a terminal paste do to them is taken as it comes:
//! indentation or none, a blank last line (Return before Control-D), CRLF line
//! endings, and non-breaking spaces where the email had spaces. Every key but
//! `measurement` may appear once:
//!
//!   host = 192.0.2.10          the VM's address (required)
//!   port = 2222                stage 0's port (default 2222)
//!   user = root                (default root)
//!   jump = user@bastion        reach it through this host (ssh -J)
//!   identity = ~/.ssh/id_ed25519_cvm    your SSH key (private half)
//!   unlock-key = ~/.ssh/id_ed25519_cvm.pub   the server unlock key (public)
//!   certificate = cert.pub     your certificate from the unlock key; without
//!                              one, and when `identity` IS the unlock key,
//!                              one is signed for this unlock through the SSH
//!                              agent (a solo server)
//!   min-tcb = 4:0:28:222       the oldest AMD firmware accepted (required)
//!   measurement = <96 hex>     an accepted launch measurement; one line each,
//!                              at least one; a rollover adds a line
//!   image = <blocks>:<salt>:<root hash>   the master image's fingerprint;
//!                              only `setup` and `provision` use it
//!
//! Paths may start with `~/` (your home folder); other relative paths are
//! relative to the server's folder. The folder is the server's: its config,
//! and a member's certificate. The unlock key's private half, where anyone
//! keeps one, is never needed here.

use std::fs::{self, DirBuilder};
use std::os::unix::fs::{DirBuilderExt, symlink};
use std::path::{Path, PathBuf};

#[derive(Debug)]
pub struct Server {
    pub name: String,
    pub file: PathBuf,
    pub host: String,
    pub port: Option<u16>,
    pub user: Option<String>,
    pub jump: Option<String>,
    pub identity: Option<PathBuf>,
    pub unlock_key: Option<PathBuf>,
    pub certificate: Option<PathBuf>,
    pub min_tcb: Option<String>,
    pub measurements: Vec<String>,
    pub image: Option<String>,
}

/// The folder all servers' folders live in.
pub fn root() -> Option<PathBuf> {
    match std::env::var_os("XDG_CONFIG_HOME") {
        Some(x) if !x.is_empty() => Some(PathBuf::from(x).join("vmtrust")),
        _ => std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config/vmtrust")),
    }
}

/// What this tool was called, and its folders with it, up to vmtools-0.6.0.
pub const OLD_NAME: &str = "vmt-unlock";

/// Move the servers' folders from under the old name to `root`. Each moves
/// whole, by a rename, and never onto one that is there already, so no key is
/// copied, changed or replaced. What is left is a link, for settings that name
/// the old place.
pub fn take_over(root: &Path) -> Result<(), String> {
    let old = root.with_file_name(OLD_NAME);
    if !fs::symlink_metadata(&old).is_ok_and(|m| m.is_dir()) {
        return Ok(());
    }
    let at = |p: &Path, e: std::io::Error| format!("{}: {e}", p.display());
    DirBuilder::new().recursive(true).mode(0o700).create(root).map_err(|e| at(root, e))?;
    let (mut moved, mut stay) = (vec![], vec![]);
    for e in fs::read_dir(&old).map_err(|e| at(&old, e))? {
        let name = e.map_err(|e| at(&old, e))?.file_name();
        let (from, to) = (old.join(&name), root.join(&name));
        match fs::symlink_metadata(&to) {
            Ok(_) => stay.push(name.to_string_lossy().into_owned()),
            Err(_) => {
                fs::rename(&from, &to).map_err(|e| at(&from, e))?;
                moved.push(name.to_string_lossy().into_owned());
            }
        }
    }
    let (new, old_) = (root.display(), old.display());
    moved.retain(|n| !n.starts_with('.'));
    moved.sort();
    if !moved.is_empty() {
        println!(
            "vmtrust: moved your servers' folders, keys included, from {old_} to {new}: {}",
            moved.join(", ")
        );
    }
    for n in &stay {
        println!("vmtrust: WARNING: left {old_}/{n} where it is, since {new}/{n} exists too");
    }
    if stay.is_empty() {
        fs::remove_dir(&old)
            .and_then(|()| symlink(root.file_name().unwrap_or_default(), &old))
            .map_err(|e| at(&old, e))?;
    }
    Ok(())
}

/// A server name is a folder name: letters, digits, `.`, `_` and `-`, not
/// starting with `.`.
fn valid_name(n: &str) -> bool {
    !n.is_empty()
        && !n.starts_with('.')
        && n.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

/// The config file for `name` in `root`, if there is one.
pub fn find(root: &Path, name: &str) -> Option<PathBuf> {
    if !valid_name(name) {
        return None;
    }
    let f = root.join(name).join("config");
    f.is_file().then_some(f)
}

fn expand(v: &str, dir: &Path) -> PathBuf {
    if let Some(rest) = v.strip_prefix("~/")
        && let Some(h) = std::env::var_os("HOME")
    {
        return PathBuf::from(h).join(rest);
    }
    let p = PathBuf::from(v);
    if p.is_absolute() { p } else { dir.join(p) }
}

pub fn load(name: &str, file: &Path) -> Result<Server, String> {
    let text = fs::read_to_string(file).map_err(|e| format!("{}: {e}", file.display()))?;
    parse(name, file, &text)
}

fn parse(name: &str, file: &Path, text: &str) -> Result<Server, String> {
    let dir = file.parent().unwrap_or(Path::new("."));
    let mut s = Server {
        name: name.to_string(),
        file: file.to_path_buf(),
        host: String::new(),
        port: None,
        user: None,
        jump: None,
        identity: None,
        unlock_key: None,
        certificate: None,
        min_tcb: None,
        measurements: vec![],
        image: None,
    };
    let mut seen: Vec<String> = vec![];
    for (i, raw) in text.lines().enumerate() {
        let at = |m: &str| format!("{}:{}: {m}", file.display(), i + 1);
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let (k, v) = line.split_once('=').ok_or_else(|| at("expected key = value"))?;
        let (k, v) = (k.trim(), v.trim());
        if v.is_empty() {
            return Err(at(&format!("{k} has no value")));
        }
        if k != "measurement" {
            if seen.iter().any(|x| x == k) {
                return Err(at(&format!("{k} appears more than once")));
            }
            seen.push(k.to_string());
        }
        match k {
            "host" => s.host = v.to_string(),
            "port" => s.port = Some(v.parse().map_err(|_| at("port: a number"))?),
            "user" => s.user = Some(v.to_string()),
            "jump" => s.jump = Some(v.to_string()),
            "identity" => s.identity = Some(expand(v, dir)),
            "unlock-key" => s.unlock_key = Some(expand(v, dir)),
            "certificate" => s.certificate = Some(expand(v, dir)),
            "min-tcb" => s.min_tcb = Some(v.to_string()),
            "image" => s.image = Some(v.to_string()),
            "measurement" => s.measurements.push(v.to_string()),
            other => return Err(at(&format!("unknown key {other:?}"))),
        }
    }
    if s.host.is_empty() {
        return Err(format!("{}: no host", file.display()));
    }
    Ok(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    const GOOD: &str = "\
# my VM
host = 192.0.2.10
identity = ~/.ssh/id_ed25519_cvm
unlock-key = ~/.ssh/id_ed25519_cvm.pub   # solo: the same key
certificate = cert.pub
min-tcb = 4:0:28:222
measurement = aa   # the current unlock system
measurement = bb   # the next one, during a rollover
";

    #[test]
    fn parses_a_config() {
        let s = parse("vm", Path::new("/c/vm/config"), GOOD).unwrap();
        assert_eq!(s.host, "192.0.2.10");
        assert_eq!(s.measurements, ["aa", "bb"]);
        assert_eq!(s.certificate.unwrap(), PathBuf::from("/c/vm/cert.pub"));
        assert!(s.identity.unwrap().ends_with(".ssh/id_ed25519_cvm"));
        assert_eq!(s.min_tcb.as_deref(), Some("4:0:28:222"));
    }

    /// As the settings arrive from a paste: the owner drags from the `h` of
    /// `host` to the end of the last line, so the first line has lost its
    /// indentation and the rest keep theirs, then presses Return.
    const PASTED: &str = "host = 192.0.2.10
    identity = ~/.ssh/id_ed25519_cvm
    unlock-key = unlock-key.pub
    certificate = cert.pub
    min-tcb = 4:0:28:222
    measurement = aa   # unlock system 7.0.0-34-20260930-2, 4 vCPUs
";

    fn same(a: &Server, b: &Server) {
        assert_eq!(
            (&a.host, &a.identity, &a.unlock_key, &a.certificate, &a.min_tcb, &a.measurements),
            (&b.host, &b.identity, &b.unlock_key, &b.certificate, &b.min_tcb, &b.measurements)
        );
    }

    #[test]
    fn pasted_settings_are_taken_as_they_come() {
        let f = Path::new("/c/vm/config");
        let want = parse("vm", f, PASTED).unwrap();
        assert_eq!(want.host, "192.0.2.10");
        assert_eq!(want.unlock_key.as_deref(), Some(Path::new("/c/vm/unlock-key.pub")));
        assert_eq!(want.measurements, ["aa"]);
        // Blank lines around and among them, one of spaces only.
        same(&parse("vm", f, &format!("\n{PASTED}\n   \n\n")).unwrap(), &want);
        // Every line indented, as when the selection starts at the margin.
        let indented: String = PASTED.lines().map(|l| format!("    {}\n", l.trim())).collect();
        same(&parse("vm", f, &indented).unwrap(), &want);
        // CRLF line endings, and a last line with no line ending at all.
        same(&parse("vm", f, &PASTED.replace('\n', "\r\n")).unwrap(), &want);
        same(&parse("vm", f, PASTED.trim_end()).unwrap(), &want);
        // Non-breaking spaces (U+00A0) wherever the email had spaces.
        same(&parse("vm", f, &PASTED.replace(' ', "\u{a0}")).unwrap(), &want);
    }

    #[test]
    fn refuses_what_it_does_not_know() {
        let f = Path::new("/c/vm/config");
        assert!(parse("vm", f, "host = a\nhost = b\n").unwrap_err().contains("more than once"));
        assert!(parse("vm", f, "host = a\ncolour = blue\n").unwrap_err().contains("unknown key"));
        assert!(parse("vm", f, "host = a\nport\n").unwrap_err().contains("key = value"));
        assert!(parse("vm", f, "port = 22\n").unwrap_err().contains("no host"));
        assert!(parse("vm", f, "host = a\nmeasurement =\n").unwrap_err().contains("no value"));
    }

    #[test]
    fn names_are_folder_names() {
        assert!(valid_name("my-vm.2"));
        assert!(!valid_name("../etc"));
        assert!(!valid_name(".hidden"));
        assert!(!valid_name("a/b"));
        assert!(!valid_name(""));
    }
}
