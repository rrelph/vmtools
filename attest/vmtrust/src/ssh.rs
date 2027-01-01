//! One SSH connection to stage 0, through OpenSSH (design section 12,
//! question 9: this answers it with the OpenSSH client).
//!
//! The master connection records whatever host key the far end presents into
//! a private known_hosts file: that recorded key, not anything the guest says
//! about itself, is what REPORT_DATA must bind. `attest` and `unlock` then run
//! as sessions multiplexed over that connection. If the multiplexer were ever
//! bypassed, a fresh connection would still have to present the recorded key
//! (StrictHostKeyChecking=yes against the same file), and only the attested
//! stage 0 holds its private half.

use std::fs::{self, DirBuilder};
use std::io::Write;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

use snp::codec::hex;
use snp::sshkey::ed25519_blob_from_line;

#[derive(Clone)]
pub struct Target {
    pub user: String,
    pub host: String,
    pub port: u16,
    pub jump: Option<String>,
    pub identity: Option<PathBuf>,
    /// A certificate for `identity` from the server unlock key.
    pub certificate: Option<PathBuf>,
    /// A solo server: `identity` is the server unlock key, whose public half
    /// this is, and a certificate is signed for each unlock (`solo_cert`).
    pub solo: Option<PathBuf>,
}

/// The single known_hosts entry for host:port, as OpenSSH writes it with
/// HashKnownHosts=no (`[host]:port` unless the port is 22). None, several, or
/// a key that is not Ed25519 are all refused.
fn key_for(known_hosts: &str, host: &str, port: u16) -> Result<(String, Vec<u8>), String> {
    let name = if port == 22 { host.to_string() } else { format!("[{host}]:{port}") };
    let mut found = known_hosts.lines().filter_map(|l| {
        let (hosts, key) = l.split_once(' ')?;
        hosts.split(',').any(|h| h == name).then(|| key.to_string())
    });
    let key = found.next().ok_or("the connection recorded no host key")?;
    if found.next().is_some() {
        return Err("the connection recorded more than one host key".into());
    }
    let blob = ed25519_blob_from_line(&key).ok_or("the recorded host key is not Ed25519")?;
    Ok((key, blob))
}

pub struct Session {
    dir: PathBuf,
    target: Target,
    /// The certificate this session authenticates with, if any.
    cert: Option<PathBuf>,
    /// The host key blob recorded from this connection.
    pub host_key: Vec<u8>,
    pub host_key_line: String,
}

/// Whether the SSH agent holds this key.
pub fn agent_holds(blob: &[u8]) -> bool {
    let listed = Command::new("ssh-add").arg("-L").stderr(Stdio::null()).output();
    listed.is_ok_and(|o| {
        String::from_utf8_lossy(&o.stdout).lines().any(|l| ed25519_blob_from_line(l).as_deref() == Some(blob))
    })
}

fn random_hex(n: usize) -> Result<String, String> {
    let mut b = vec![0; n];
    fs::File::open("/dev/urandom")
        .and_then(|mut f| std::io::Read::read_exact(&mut f, &mut b))
        .map_err(|e| format!("/dev/urandom: {e}"))?;
    Ok(hex(&b))
}

/// How long an unlocked VM gets to let its owner log in.
const LOGIN_WAIT: Duration = Duration::from_secs(120);

/// Whether a try to log in shows that the VM's own sshd answers: it let us in,
/// or turned the key down, or showed a host key that ssh does not know. Not
/// while it says that the system is still starting, nor while nothing is there.
fn login_answers(let_in: bool, said: &str) -> bool {
    let_in || ["Permission denied", "Host key verification failed"].iter().any(|s| said.contains(s))
}

/// Wait until the VM, unlocked and starting its own system, can be logged in
/// to: try, once a second. `as_user` is the account and its key; without them
/// the try only asks, and is turned down. False when LOGIN_WAIT is over.
pub fn wait_for_login(host: &str, jump: Option<&str>, as_user: Option<(&str, &Path)>) -> bool {
    let start = Instant::now();
    while start.elapsed() < LOGIN_WAIT {
        let mut c = Command::new("ssh");
        c.args(["-o", "BatchMode=yes", "-o", "ConnectTimeout=5", "-o", "ControlPath=none"]).args([
            "-o",
            "ForwardAgent=no",
            "-o",
            "ClearAllForwardings=yes",
            "-T",
        ]);
        if let Some(j) = jump {
            c.arg("-J").arg(j);
        }
        match as_user {
            Some((user, key)) => c.arg("-i").arg(key).args(["-o", "IdentitiesOnly=yes", "-l", user]),
            None => c.args(["-o", "PreferredAuthentications=none"]),
        };
        let out = c.arg(host).arg("true").stdin(Stdio::null()).output();
        if out.is_ok_and(|o| login_answers(o.status.success(), &String::from_utf8_lossy(&o.stderr))) {
            return true;
        }
        std::thread::sleep(Duration::from_secs(1));
    }
    false
}

impl Session {
    fn base(&self) -> Command {
        let t = &self.target;
        let mut c = Command::new("ssh");
        c.args(["-o", "BatchMode=yes"])
            .arg("-o")
            .arg(format!("ControlPath={}", self.dir.join("c").display()))
            .arg("-o")
            .arg(format!("UserKnownHostsFile={}", self.dir.join("known_hosts").display()))
            .args(["-o", "GlobalKnownHostsFile=/dev/null"])
            .args(["-o", "HostKeyAlgorithms=ssh-ed25519"])
            .args(["-o", "HashKnownHosts=no", "-o", "UpdateHostKeys=no", "-o", "CheckHostIP=no"])
            .args(["-o", "ConnectTimeout=20", "-o", "ServerAliveInterval=10"])
            .args(["-o", "RequestTTY=no", "-o", "ForwardAgent=no", "-o", "ClearAllForwardings=yes"])
            .arg("-p")
            .arg(t.port.to_string());
        if let Some(id) = &t.identity {
            c.arg("-i").arg(id).args(["-o", "IdentitiesOnly=yes"]);
        }
        if let Some(cert) = &self.cert {
            c.arg("-o").arg(format!("CertificateFile={}", cert.display()));
        }
        if let Some(j) = &t.jump {
            c.arg("-J").arg(j);
        }
        c
    }

    fn dest(&self) -> String {
        format!("{}@{}", self.target.user, self.target.host)
    }

    /// Connect, authenticate, and record the host key.
    pub fn open(target: Target) -> Result<Session, String> {
        let base = std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from).unwrap_or_else(std::env::temp_dir);
        // Short: a ControlPath must fit in a Unix socket address.
        let dir = base.join(format!("vmtu-{}", random_hex(6)?));
        DirBuilder::new().mode(0o700).create(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        let cert = target.certificate.clone();
        let mut s = Session { dir, target, cert, host_key: vec![], host_key_line: String::new() };
        if let Some(unlock_key) = s.target.solo.clone() {
            s.cert = Some(s.solo_cert(&unlock_key)?);
        }

        // -f backgrounds the master once it has authenticated. The background
        // process keeps whatever stdout and stderr it was given, so they go to
        // a file, not a pipe: a pipe would never reach EOF.
        let log_path = s.dir.join("master.log");
        let log = fs::File::create(&log_path).map_err(|e| format!("{}: {e}", log_path.display()))?;
        let status = s
            .base()
            .args(["-o", "ControlMaster=yes", "-o", "StrictHostKeyChecking=accept-new", "-N", "-f"])
            .arg(s.dest())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(log)
            .status()
            .map_err(|e| format!("ssh: {e}"))?;
        if !status.success() {
            let err = fs::read_to_string(&log_path).unwrap_or_default();
            return Err(format!("ssh could not connect: {}", err.trim()));
        }
        (s.host_key_line, s.host_key) = s.recorded_key()?;
        Ok(s)
    }

    /// A solo server's certificate for this unlock. The owner's own key is
    /// the server unlock key, so it signs itself, through the SSH agent: the
    /// private half never leaves the agent, and nothing long-lived is made.
    /// Valid from a minute ago (clock skew) for five minutes, for the one
    /// principal stage 0 accepts, with no extensions; written in this
    /// session's private folder, which goes when the session does.
    fn solo_cert(&self, unlock_key: &Path) -> Result<PathBuf, String> {
        let line = fs::read_to_string(unlock_key).map_err(|e| format!("{}: {e}", unlock_key.display()))?;
        let blob = ed25519_blob_from_line(line.trim()).ok_or("the server unlock key is not ssh-ed25519")?;
        let id = self.target.identity.as_ref().map(|p| p.display().to_string()).unwrap_or_default();
        if !agent_holds(&blob) {
            return Err(format!(
                "your SSH agent does not hold your key {id}, which signs this unlock (a solo server).\n\
                 Add it, then run vmtrust again: on a Mac, ssh-add --apple-use-keychain {id}\n\
                 (elsewhere, ssh-add {id})"
            ));
        }
        let pubf = self.dir.join("solo.pub");
        fs::write(&pubf, format!("{}\n", line.trim())).map_err(|e| format!("{}: {e}", pubf.display()))?;
        let secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let out = Command::new("ssh-keygen")
            .args(["-q", "-U", "-s"])
            .arg(&pubf)
            .args(["-I", &format!("vmtrust solo {secs}"), "-n", "unlock", "-O", "clear", "-V", "-1m:+5m"])
            .arg(&pubf)
            .stdin(Stdio::null())
            .output()
            .map_err(|e| format!("ssh-keygen: {e}"))?;
        let cert = self.dir.join("solo-cert.pub");
        if !out.status.success() || !cert.is_file() {
            return Err(format!(
                "could not sign this unlock's certificate through your SSH agent: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ));
        }
        Ok(cert)
    }

    /// The one known_hosts entry for this destination, written by the master.
    fn recorded_key(&self) -> Result<(String, Vec<u8>), String> {
        let text =
            fs::read_to_string(self.dir.join("known_hosts")).map_err(|e| format!("known_hosts: {e}"))?;
        key_for(&text, &self.target.host, self.target.port)
    }

    /// Run one command as a session on the master connection.
    pub fn run(&self, words: &[&str], stdin: Option<&[u8]>) -> Result<Output, String> {
        let check = self.base().arg("-O").arg("check").arg(self.dest()).output();
        if !check.map(|o| o.status.success()).unwrap_or(false) {
            return Err("the SSH connection has gone away".into());
        }
        let mut child = self
            .base()
            .args(["-o", "ControlMaster=no", "-o", "StrictHostKeyChecking=yes", "-T"])
            .arg(self.dest())
            .args(words)
            .stdin(if stdin.is_some() { Stdio::piped() } else { Stdio::null() })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("ssh: {e}"))?;
        if let Some(input) = stdin {
            // Dropped at the end of the statement: stdin closes, the agent
            // sees EOF.
            child.stdin.take().expect("piped").write_all(input).map_err(|e| format!("ssh stdin: {e}"))?;
        }
        child.wait_with_output().map_err(|e| format!("ssh: {e}"))
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        let _ = self.base().arg("-O").arg("exit").arg(self.dest()).stderr(Stdio::null()).output();
        let _ = fs::remove_dir_all(&self.dir);
    }
}

#[cfg(test)]
mod tests {
    use super::{key_for, login_answers};

    const FIX: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../test/fixtures/snp/");

    #[test]
    fn what_shows_that_the_login_answers() {
        assert!(login_answers(true, ""));
        assert!(login_answers(false, "ana@192.0.2.7: Permission denied (publickey).\n"));
        assert!(login_answers(false, "Host key verification failed.\n"));
        for said in [
            "",
            "ssh: connect to host 192.0.2.7 port 22: Connection refused\n",
            "ssh: connect to host 192.0.2.7 port 22: Operation timed out\n",
            "\"System is booting up. Unprivileged users are not permitted to log in yet.\"\n",
            "Connection closed by 192.0.2.7 port 22\n",
        ] {
            assert!(!login_answers(false, said), "{said}");
        }
    }

    #[test]
    fn known_hosts_entry_for_this_destination_only() {
        let pub_line = std::fs::read_to_string(format!("{FIX}binding-hostkey.pub")).unwrap();
        let key: String = pub_line.split_whitespace().take(2).collect::<Vec<_>>().join(" ");
        let blob = std::fs::read(format!("{FIX}binding-hostkey.blob")).unwrap();

        let one = format!("[192.168.122.115]:2222 {key}\n");
        assert_eq!(key_for(&one, "192.168.122.115", 2222).unwrap().1, blob);
        // The jump host's entry, or the same address on another port, is not it.
        assert!(key_for(&one, "192.168.122.115", 22).is_err());
        let other = format!("192.168.50.136 {key}\n");
        assert!(key_for(&other, "192.168.122.115", 2222).is_err());
        // Two entries for the destination: refuse rather than pick one.
        let two = format!("{one}{one}");
        assert!(key_for(&two, "192.168.122.115", 2222).is_err());
    }
}
