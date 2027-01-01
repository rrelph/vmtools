//! `vmt-unlock new` and `setup` with the real ssh-keygen, in a home folder of
//! their own. ssh-keygen asks a program for the passphrases (SSH_ASKPASS).

use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

struct Home(PathBuf);

impl Home {
    fn new(name: &str) -> Home {
        let d = std::env::temp_dir().join(format!("vmt-quick-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        fs::write(d.join("askpass"), "#!/bin/sh\necho 'a passphrase'\n").unwrap();
        fs::set_permissions(d.join("askpass"), fs::Permissions::from_mode(0o700)).unwrap();
        Home(d)
    }

    fn run(&self, args: &[&str], input: &str) -> Output {
        let mut c = Command::new(env!("CARGO_BIN_EXE_vmt-unlock"))
            .args(args)
            .current_dir(&self.0)
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap())
            .env("HOME", &self.0)
            .env("USER", "ana")
            .env("SSH_ASKPASS", self.0.join("askpass"))
            .env("SSH_ASKPASS_REQUIRE", "force")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        c.stdin.take().unwrap().write_all(input.as_bytes()).unwrap();
        c.wait_with_output().unwrap()
    }

    fn server(&self, f: &str) -> PathBuf {
        self.0.join(".config/vmt-unlock/web").join(f)
    }
}

impl Drop for Home {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn mode(f: &Path) -> u32 {
    fs::metadata(f).unwrap().permissions().mode() & 0o777
}

fn text(o: &Output) -> String {
    format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr))
}

fn reply(more: &str) -> String {
    let (s, m) = ("ab".repeat(32), "cd".repeat(48));
    format!(
        "host = 127.0.0.1\nmin-tcb = 4:0:31:222\nimage = 9:{s}:{s}\nmeasurement = {m}\n{more}\n\
         === End of reply ===\n"
    )
}

#[test]
fn an_organization_server() {
    let h = Home::new("org");
    let o = h.run(&["new", "web"], "");
    assert!(o.status.success(), "{}", text(&o));
    let enrollment = fs::read_to_string(h.server("enrollment")).unwrap();
    assert!(text(&o).contains(&enrollment));
    let login = fs::read_to_string(h.0.join(".ssh/id_ed25519_cvm.pub")).unwrap();
    let unlock = fs::read_to_string(h.server("private/unlock-key.pub")).unwrap();
    assert_eq!(
        enrollment,
        format!("vmt-unlock enrollment 1\nmachine web\nuser ana\nlogin-key {login}unlock-key {unlock}")
    );
    assert_eq!(mode(&h.server("private")), 0o700);
    assert_eq!(mode(&h.server("private/unlock-key")), 0o600);
    // Both private halves need the passphrase: an empty one does not open them.
    for k in [h.0.join(".ssh/id_ed25519_cvm"), h.server("private/unlock-key")] {
        let open = Command::new("ssh-keygen").args(["-y", "-P", "", "-f"]).arg(&k).output().unwrap();
        assert!(!open.status.success(), "{k:?} has no passphrase");
    }
    let cert = Command::new("ssh-keygen").arg("-L").arg("-f").arg(h.server("cert.pub")).output().unwrap();
    let cert = text(&cert);
    assert!(cert.contains("user certificate") && cert.contains("Extensions: (none)"), "{cert}");

    // Again: the keys are the same ones.
    assert!(h.run(&["new", "web"], "").status.success());
    assert_eq!(fs::read_to_string(h.server("enrollment")).unwrap(), enrollment);

    // A reply that is not whole saves nothing; a whole one is saved, and then
    // the unlock tool connects, here to nobody.
    let o = h.run(&["setup", "web"], "host = 127.0.0.1\n");
    assert_eq!(o.status.code(), Some(2), "{}", text(&o));
    assert!(!h.server("config").exists());
    let o = h.run(&["setup", "web", "-p", "1"], &reply("certificate = /tmp/theirs"));
    assert_eq!(o.status.code(), Some(3), "{}", text(&o));
    let config = fs::read_to_string(h.server("config")).unwrap();
    assert!(config.contains("unlock-key = unlock-key.pub\ncertificate = cert.pub\n"), "{config}");
    assert!(!config.contains("theirs"));
    assert!(!h.0.join(".ssh/known_hosts").exists() && !h.0.join(".ssh/config").exists());
    // The settings are kept: the next try needs no reply.
    assert_eq!(h.run(&["setup", "web", "-p", "1"], "").status.code(), Some(3));
    // And the name is taken.
    assert_eq!(h.run(&["new", "web"], "").status.code(), Some(2));
}

#[test]
fn a_solo_server() {
    let h = Home::new("solo");
    let o = h.run(&["new", "web", "--solo", "--login-user", "eve"], "");
    assert!(o.status.success(), "{}", text(&o));
    let enrollment = fs::read_to_string(h.server("enrollment")).unwrap();
    assert!(enrollment.contains("\nuser eve\n") && !enrollment.contains("unlock-key"), "{enrollment}");
    assert!(!h.server("private").exists() && !h.server("cert.pub").exists());
}

#[test]
fn what_cannot_be_a_server_is_refused() {
    let h = Home::new("bad");
    for args in [
        &["new", "Web"][..],
        &["new", "../web"],
        &["new", "web", "--login-user", "root"],
        &["new", "web", "--quick"],
        &["setup", "web"],
    ] {
        let o = h.run(args, "");
        assert_eq!(o.status.code(), Some(2), "{args:?}: {}", text(&o));
    }
    assert!(!h.0.join(".ssh").exists() && !h.0.join(".config").exists());
}
