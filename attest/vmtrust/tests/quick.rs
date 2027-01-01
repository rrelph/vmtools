//! `vmtrust new` and `setup` with the real ssh-keygen, in a home folder of
//! their own. ssh-keygen asks a program for the passphrases (SSH_ASKPASS).

use std::fs;
use std::io::{Error, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::ptr::null_mut;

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

    /// With no terminal to ask on.
    fn run(&self, args: &[&str], input: &str) -> Output {
        self.start(args, input, None)
    }

    /// On a terminal of its own, where `typed` has been typed already. Also
    /// what the terminal showed.
    fn run_typed(&self, args: &[&str], typed: &str, input: &str) -> (Output, String) {
        let (mut ours, mut theirs) = (0, 0);
        // SAFETY: openpty fills in two descriptors, which are then ours alone.
        let (mut ours, theirs) = unsafe {
            assert_eq!(libc::openpty(&mut ours, &mut theirs, null_mut(), null_mut(), null_mut()), 0);
            (fs::File::from_raw_fd(ours), OwnedFd::from_raw_fd(theirs))
        };
        ours.write_all(typed.as_bytes()).unwrap();
        let o = self.start(args, input, Some(&theirs));
        let mut shown = vec![0; 8192];
        let n = ours.read(&mut shown).unwrap();
        (o, String::from_utf8_lossy(&shown[..n]).into_owned())
    }

    fn start(&self, args: &[&str], input: &str, tty: Option<&OwnedFd>) -> Output {
        let tty = tty.map(|t| t.as_raw_fd());
        let mut c = Command::new(env!("CARGO_BIN_EXE_vmtrust"));
        c.args(args)
            .current_dir(&self.0)
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap())
            .env("HOME", &self.0)
            .env("USER", "ana")
            .env("SSH_ASKPASS", self.0.join("askpass"))
            .env("SSH_ASKPASS_REQUIRE", "force")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        // SAFETY: two plain system calls between fork and exec.
        unsafe {
            c.pre_exec(move || {
                libc::setsid();
                match tty {
                    Some(t) if libc::ioctl(t, libc::TIOCSCTTY as _, 0) != 0 => Err(Error::last_os_error()),
                    _ => Ok(()),
                }
            });
        }
        let mut c = c.spawn().unwrap();
        // It may end without reading all of it.
        let _ = c.stdin.take().unwrap().write_all(input.as_bytes());
        c.wait_with_output().unwrap()
    }

    fn server(&self, f: &str) -> PathBuf {
        self.0.join(".config/vmtrust/web").join(f)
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
        format!("vmtrust enrollment 1\nmachine web\nuser ana\nlogin-key {login}unlock-key {unlock}")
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
fn names_are_asked_for() {
    let h = Home::new("ask");
    // A name it refuses, and then one it takes; Return for the username.
    let (o, shown) = h.run_typed(&["new", "--solo"], "\nMy Server\nweb\n\n", "");
    assert!(o.status.success(), "{}", text(&o));
    assert!(
        shown.contains("Name for the server: ") && shown.contains("Your username on it [ana]: "),
        "{shown}"
    );
    assert!(text(&o).contains("vmtrust setup web\n"), "{}", text(&o));
    assert!(fs::read_to_string(h.server("enrollment")).unwrap().contains("machine web\nuser ana\n"));

    // Nothing to unlock yet.
    let o = h.run(&["unlock"], "");
    assert!(o.status.code() == Some(2) && text(&o).contains("web is not made yet"), "{}", text(&o));

    // Two wait: the reply says which. One for neither is refused.
    let (o, _) = h.run_typed(&["new", "--solo"], "mail\nroot\neve\n", "");
    assert!(o.status.success(), "{}", text(&o));
    let other = h.0.join(".config/vmtrust/mail");
    assert!(fs::read_to_string(other.join("enrollment")).unwrap().contains("machine mail\nuser eve\n"));
    for name in ["", "Machine name: shop", "Machine name: ../web"] {
        let o = h.run(&["setup", "-p", "1"], &reply(name));
        assert_eq!(o.status.code(), Some(2), "{name}: {}", text(&o));
    }
    assert!(!h.server("config").exists() && !other.join("config").exists());
    let o = h.run(&["setup", "-p", "1"], &reply("Machine name: web"));
    assert_eq!(o.status.code(), Some(3), "{}", text(&o));
    assert!(h.server("config").exists() && !other.join("config").exists());
    // One has its settings already: which one, then, is asked.
    let (o, shown) = h.run_typed(&["setup", "-p", "1"], "shop\nweb\n", "");
    assert_eq!(o.status.code(), Some(3), "{}", text(&o));
    assert!(shown.contains("Which one? ") && text(&o).contains("using the settings saved"), "{shown}");

    // Made, as `setup` leaves them: the only one needs no name, two do.
    fs::remove_file(h.server("enrollment")).unwrap();
    let o = h.run(&["unlock", "-p", "1"], "");
    assert!(o.status.code() == Some(3) && text(&o).contains("server web\n"), "{}", text(&o));
    fs::copy(h.server("config"), other.join("config")).unwrap();
    fs::remove_file(other.join("enrollment")).unwrap();
    let o = h.run(&["unlock", "-p", "1"], "");
    assert!(o.status.code() == Some(2) && text(&o).contains("mail, web"), "{}", text(&o));
    let (o, _) = h.run_typed(&["unlock", "-p", "1"], "mail\n", "");
    assert!(o.status.code() == Some(3) && text(&o).contains("server mail\n"), "{}", text(&o));
    // A name that is taken is asked for again; Control-D ends it.
    let (o, _) = h.run_typed(&["new"], "web\n\u{4}", "");
    assert!(o.status.code() == Some(2) && text(&o).contains("called web already"), "{}", text(&o));
}

#[test]
fn folders_under_the_old_name_move() {
    let h = Home::new("move");
    let (old, new) = (h.0.join(".config/vmt-unlock"), h.0.join(".config/vmtrust"));
    let put = |f: PathBuf, t: &str| {
        fs::create_dir_all(f.parent().unwrap()).unwrap();
        fs::write(f, t).unwrap();
    };
    let get = |f: PathBuf| fs::read_to_string(f).unwrap();
    let key = old.join("second/private/unlock-key");
    put(key.clone(), "second's key");
    fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();
    put(old.join("first/config"), "host = 127.0.0.1\n");
    put(old.join("web/private/unlock-key"), "the old web's key");
    put(new.join("web/private/unlock-key"), "the new web's key");
    put(h.0.join(".cache/vmt-unlock/vcek/x.der"), "x");

    // Nothing moves for a question about the tool.
    assert!(h.run(&["--help"], "").status.success() && key.exists());

    let o = h.run(&["unlock", "first"], "");
    assert!(text(&o).contains(": first, second\n") && text(&o).contains("WARNING: left"), "{}", text(&o));
    assert_eq!(get(new.join("second/private/unlock-key")), "second's key");
    assert_eq!(mode(&new.join("second/private/unlock-key")), 0o600);
    assert_eq!(get(new.join("web/private/unlock-key")), "the new web's key");
    assert_eq!(get(old.join("web/private/unlock-key")), "the old web's key");
    assert!(h.0.join(".cache/vmtrust/vcek/x.der").exists());

    // The one left gets another name, by hand: then it moves too, and the old
    // place leads to the new one.
    fs::rename(old.join("web"), old.join("web-old")).unwrap();
    let o = h.run(&["unlock", "first"], "");
    assert!(text(&o).contains(": web-old\n") && !text(&o).contains("WARNING"), "{}", text(&o));
    assert_eq!(fs::read_link(&old).unwrap(), Path::new("vmtrust"));
    assert_eq!(get(old.join("web-old/private/unlock-key")), "the old web's key");
    assert!(!text(&h.run(&["unlock", "first"], "")).contains("moved"));
}

#[test]
fn what_cannot_be_a_server_is_refused() {
    let h = Home::new("bad");
    for args in [
        &["new"][..],
        &["new", "Web"],
        &["new", "../web"],
        &["new", "web", "--login-user", "root"],
        &["new", "web", "--quick"],
        &["setup", "web"],
        &["setup"],
        &["unlock"],
        &["web"],
        &["--step", "web"],
        &[],
    ] {
        let o = h.run(args, "");
        assert_eq!(o.status.code(), Some(2), "{args:?}: {}", text(&o));
    }
    assert!(!h.0.join(".ssh").exists() && !h.0.join(".config").exists());
}
