//! `provision`: make a new VM's disk, once, when its owner asks (design
//! section 11). The host supplies an empty disk and the published master
//! image, read-only, and learns nothing: the volume key is made here, the
//! passphrase and the image's fingerprint come from the owner over the
//! attested channel, and every block of the image is checked against that
//! fingerprint before it is used.
//!
//! The request, on stdin: lines of text, an empty line, the account's
//! password on a line of its own, then the disk passphrase, every byte to the
//! end of input.
//!
//!   stage0-provision 1
//!   image <blocks>:<salt>:<root hash>
//!   hostname <name>
//!   user <name>
//!   login-key ssh-ed25519 <base64>
//!
//! What is copied is a file system this VM's owner named. It is mounted only
//! from the encrypted disk, never from anything the host can write.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt, chroot};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use snp::codec::{hex, unhex};
use snp::sshkey::ed25519_blob_from_line;

use crate::{
    CRYPTSETUP, GUEST_ROOT, MAPPER_NAME, MAX_KEY, MOUNT, Mounted, ROOT_NAME, Result, kmsg, open_luks,
    path_str, run, run_output, wipe,
};

const VERITYSETUP: &str = "/usr/sbin/veritysetup";
const E2FSCK: &str = "/usr/sbin/e2fsck";
const RESIZE2FS: &str = "/usr/sbin/resize2fs";
const TUNE2FS: &str = "/usr/sbin/tune2fs";
const SSH_KEYGEN: &str = "/usr/bin/ssh-keygen";
/// The master image, once dm-verity checks every read of it.
const IMAGE_NAME: &str = "stage0_image";
/// The serial number the host gives the master image's disk. It only says
/// which disk to try: the fingerprint decides.
const IMAGE_SERIAL: &str = "vmtrust-master";
const BLOCK: u64 = 4096;
/// How much of the disk must be empty: all of a LUKS2 header, its second copy
/// and its keyslots.
const BLANK: u64 = 16 * 1024 * 1024;
const MAX_HEAD: usize = 4096;
const MAX_PASSWORD: usize = 256;
/// Room for the file system to hold anything besides the image.
const MIN_SPARE: u64 = 1 << 30;

#[derive(Debug, PartialEq)]
struct Image {
    blocks: u64,
    salt: String,
    root_hash: String,
}

#[derive(Debug, PartialEq)]
struct Request {
    image: Image,
    hostname: String,
    user: String,
    login_key: String,
}

fn parse_image(s: &str) -> Option<Image> {
    let f: Vec<&str> = s.split(':').collect();
    let [blocks, salt, root_hash] = f[..] else { return None };
    let sha256 = |h: &str| unhex(h).is_some_and(|v| v.len() == 32);
    let plain = !blocks.is_empty() && blocks.len() <= 10 && blocks.bytes().all(|b| b.is_ascii_digit());
    let blocks = blocks.parse().ok().filter(|&n| plain && n > 0)?;
    (sha256(salt) && sha256(root_hash)).then(|| Image {
        blocks,
        salt: salt.to_string(),
        root_hash: root_hash.to_string(),
    })
}

/// Lowercase letters, digits and hyphens, not beginning or ending with one.
fn valid_hostname(s: &str) -> bool {
    (1..=63).contains(&s.len())
        && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !s.starts_with('-')
        && !s.ends_with('-')
}

/// What useradd takes without being talked into it.
fn valid_user(s: &str) -> bool {
    (1..=32).contains(&s.len())
        && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
        && s.starts_with(|c: char| c.is_ascii_lowercase() || c == '_')
}

/// What can be typed on one line, and chpasswd reads back as one.
fn valid_password(s: &[u8]) -> bool {
    (1..=MAX_PASSWORD).contains(&s.len()) && !s.iter().any(u8::is_ascii_control)
}

/// Each line exactly once, in this order, and nothing else.
fn parse_head(head: &str) -> Result<Request> {
    let lines: Vec<&str> = head.lines().collect();
    let [version, image, hostname, user, login_key] = lines[..] else {
        return Err("the request is not five lines and an empty one".into());
    };
    if version != "stage0-provision 1" {
        return Err("the request is not in a format this stage 0 knows (stage0-provision 1)".into());
    }
    let value = |line: &str, key: &str| {
        line.strip_prefix(key)
            .and_then(|v| v.strip_prefix(' '))
            .map(str::to_string)
            .ok_or_else(|| format!("the request has no {key} where it belongs"))
    };
    let image = parse_image(&value(image, "image")?)
        .ok_or("image: expected <blocks>:<salt>:<root hash>, as its manifest has it")?;
    let hostname = Some(value(hostname, "hostname")?)
        .filter(|h| valid_hostname(h))
        .ok_or("hostname: lowercase letters, digits and hyphens, 63 at most")?;
    let user = Some(value(user, "user")?)
        .filter(|u| valid_user(u))
        .ok_or("user: lowercase letters, digits, _ and -, 32 at most, beginning with a letter")?;
    let login_key = value(login_key, "login-key")?;
    ed25519_blob_from_line(&login_key).ok_or("login-key: not an ssh-ed25519 public key")?;
    let login_key = login_key.split_ascii_whitespace().take(2).collect::<Vec<_>>().join(" ");
    Ok(Request { image, hostname, user, login_key })
}

/// What the request ends with. Wiped when dropped.
struct Secrets {
    password: Vec<u8>,
    key: Vec<u8>,
}

impl Drop for Secrets {
    fn drop(&mut self) {
        wipe(&mut self.password);
        wipe(&mut self.key);
    }
}

/// The request and its secrets, from stdin.
fn read_request(input: impl Read) -> Result<(Request, Secrets)> {
    const MAX: usize = MAX_HEAD + MAX_PASSWORD + MAX_KEY;
    let mut all = Vec::with_capacity(MAX + 1);
    let n = input
        .take((MAX + 1) as u64)
        .read_to_end(&mut all)
        .map_err(|e| format!("reading the request: {e}"))?;
    let parsed = (|| {
        let end = all.windows(2).position(|w| w == b"\n\n").ok_or("the request has no empty line")?;
        let head = std::str::from_utf8(&all[..end]).map_err(|_| "the request is not text")?;
        let rest = &all[end + 2..];
        let eol = rest.iter().position(|&b| b == b'\n').ok_or("the request has no password line")?;
        let (password, key) = (&rest[..eol], &rest[eol + 1..]);
        if end > MAX_HEAD || key.len() > MAX_KEY || n > MAX {
            return Err("the request is too long".to_string());
        }
        if !valid_password(password) {
            return Err(format!("password: 1 to {MAX_PASSWORD} bytes, and no control characters"));
        }
        if key.is_empty() {
            return Err("the request has no disk passphrase".to_string());
        }
        Ok((parse_head(head)?, Secrets { password: password.to_vec(), key: key.to_vec() }))
    })();
    wipe(&mut all);
    parsed
}

struct Disks {
    target: PathBuf,
    image: PathBuf,
}

/// Two disks: the one with the master image's serial number, and the other.
fn find_disks() -> Result<Disks> {
    let (mut images, mut targets) = (Vec::new(), Vec::new());
    for e in fs::read_dir("/sys/block").map_err(|e| format!("/sys/block: {e}"))?.flatten() {
        if !e.path().join("device").exists() {
            continue; // not a disk of the host's: loop, ram, dm
        }
        let dev = Path::new("/dev").join(e.file_name());
        match fs::read_to_string(e.path().join("serial")) {
            Ok(s) if s.trim() == IMAGE_SERIAL => images.push(dev),
            _ => targets.push(dev),
        }
    }
    match (&targets[..], &images[..]) {
        ([t], [i]) => Ok(Disks { target: t.clone(), image: i.clone() }),
        (_, []) => Err("the host has attached no master image to this VM".into()),
        _ => Err(format!("expected one disk and one master image, found {targets:?} and {images:?}")),
    }
}

/// Refuses a disk with anything where a volume's header would be, so that no
/// request can destroy one.
fn must_be_blank(dev: &Path) -> Result<()> {
    let mut f = File::open(dev).map_err(|e| format!("{}: {e}", dev.display()))?;
    let mut buf = vec![0; 1 << 20];
    for _ in 0..BLANK / buf.len() as u64 {
        f.read_exact(&mut buf).map_err(|e| format!("{}: {e}", dev.display()))?;
        if buf.iter().any(|&b| b != 0) {
            return Err(format!(
                "{} is not empty: a VM is provisioned once, on a new disk. Nothing was changed",
                dev.display()
            ));
        }
    }
    Ok(())
}

/// Runs a program with `input` on its stdin.
fn run_with_input(prog: &str, args: &[&str], input: &[u8]) -> Result<()> {
    feed(prog, Command::new(prog).args(args), input)
}

fn feed(prog: &str, c: &mut Command, input: &[u8]) -> Result<()> {
    let mut child = c
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("{prog}: {e}"))?;
    let wrote = child.stdin.take().expect("piped").write_all(input);
    let out = child.wait_with_output().map_err(|e| format!("{prog}: {e}"))?;
    if !out.status.success() {
        return Err(format!("{prog}: {} ({})", String::from_utf8_lossy(&out.stderr).trim(), out.status));
    }
    wrote.map_err(|e| format!("{prog}: {e}"))
}

/// Reads the image's first block, which checks the tree from there up to the
/// root hash: a wrong fingerprint ends here, with the disk untouched.
fn check_first_block() -> Result<()> {
    let from = Path::new("/dev/mapper").join(IMAGE_NAME);
    File::open(&from).and_then(|mut f| f.read_exact(&mut [0; BLOCK as usize])).map_err(|e| {
        format!("the master image does not match the fingerprint you sent. Nothing was changed ({e})")
    })
}

/// Copies exactly the image. Each read is checked by dm-verity; a block that
/// is not the published one is an I/O error here.
fn copy_image(to: &Path, bytes: u64) -> Result<()> {
    let from = Path::new("/dev/mapper").join(IMAGE_NAME);
    let mut src = File::open(&from).map_err(|e| format!("{}: {e}", from.display()))?.take(bytes);
    let mut dst = OpenOptions::new().write(true).open(to).map_err(|e| format!("{}: {e}", to.display()))?;
    let room = dst.seek(SeekFrom::End(0)).map_err(|e| format!("{}: {e}", to.display()))?;
    if room < bytes + MIN_SPARE {
        return Err(format!("the disk is too small: {room} bytes for an image of {bytes}"));
    }
    dst.rewind().map_err(|e| format!("{}: {e}", to.display()))?;
    let mut buf = vec![0; 4 << 20];
    let mut done = 0;
    loop {
        let n = src.read(&mut buf).map_err(|e| {
            format!("the master image does not match the fingerprint you sent, near byte {done} ({e})")
        })?;
        if n == 0 {
            break;
        }
        dst.write_all(&buf[..n]).map_err(|e| format!("writing the disk: {e}"))?;
        done += n as u64;
    }
    if done != bytes {
        return Err(format!("the master image ended after {done} bytes of {bytes}"));
    }
    dst.sync_all().map_err(|e| format!("writing the disk: {e}"))
}

fn random_hex(n: usize) -> Result<String> {
    let mut b = vec![0; n];
    File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut b))
        .map_err(|e| format!("/dev/urandom: {e}"))?;
    Ok(hex(&b))
}

/// Replaces a file in the new system. It is the verified image's own tree, so
/// no link in it leads anywhere the owner did not choose.
fn put(path: &Path, mode: u32, text: &str) -> Result<()> {
    let _ = fs::remove_file(path);
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(path)
        .and_then(|mut f| f.write_all(text.as_bytes()))
        .and_then(|()| fs::set_permissions(path, fs::Permissions::from_mode(mode)))
        .map_err(|e| format!("{}: {e}", path.display()))
}

/// Runs one of the new system's own programs, with that system as its root.
fn run_inside(root: &Path, args: &[&str], input: &[u8]) -> Result<()> {
    let prog = args[0];
    let dir = root.to_path_buf();
    let mut c = Command::new(prog);
    c.args(&args[1..]).env_clear().env("PATH", "/usr/sbin:/usr/bin");
    // SAFETY: between fork and exec, two system calls. `chroot` allocates
    // only for a path too long for its stack buffer, which this is not, and
    // this process has one thread.
    unsafe { c.pre_exec(move || chroot(&dir).and_then(|()| std::env::set_current_dir("/"))) };
    feed(prog, &mut c, input)
}

/// What makes the copy this one VM. Returns its login host key.
fn personalize(root: &Path, r: &Request, password: &[u8], luks_uuid: &str) -> Result<String> {
    put(&root.join("etc/hostname"), 0o644, &format!("{}\n", r.hostname))?;
    put(
        &root.join("etc/hosts"),
        0o644,
        &format!("127.0.0.1 localhost\n127.0.1.1 {}\n::1 localhost ip6-localhost ip6-loopback\n", r.hostname),
    )?;
    put(&root.join("etc/machine-id"), 0o444, &format!("{}\n", random_hex(16)?))?;
    put(&root.join("etc/crypttab"), 0o600, &format!("{ROOT_NAME} UUID={luks_uuid} none luks\n"))?;

    let key = root.join("etc/ssh/ssh_host_ed25519_key");
    run(
        SSH_KEYGEN,
        &["-q", "-t", "ed25519", "-N", "", "-C", &format!("root@{}", r.hostname), "-f", path_str(&key)?],
    )?;
    let host_key =
        fs::read_to_string(key.with_extension("pub")).map_err(|e| format!("the login host key: {e}"))?;
    ed25519_blob_from_line(&host_key).ok_or("ssh-keygen made no Ed25519 host key")?;

    // The account, with the image's own useradd. Its password is what sudo
    // asks for; SSH takes only the owner's key. chpasswd hashes it, here in
    // the VM, and the hash is all that is stored, on the encrypted disk.
    let inside = |args: &[&str]| run_inside(root, args, b"");
    inside(&["/usr/sbin/useradd", "-m", "-U", "-s", "/bin/bash", "-G", "adm,sudo", &r.user])?;
    let mut line = Vec::with_capacity(r.user.len() + password.len() + 2);
    line.extend_from_slice(r.user.as_bytes());
    line.push(b':');
    line.extend_from_slice(password);
    line.push(b'\n');
    let set = run_inside(root, &["/usr/sbin/chpasswd", "-c", "YESCRYPT"], &line);
    wipe(&mut line);
    set?;
    let home = format!("/home/{}", r.user);
    inside(&["/usr/bin/install", "-d", "-m", "700", "-o", &r.user, "-g", &r.user, &format!("{home}/.ssh")])?;
    let keys = format!("{home}/.ssh/authorized_keys");
    put(&root.join(&keys[1..]), 0o600, &format!("{}\n", r.login_key))?;
    inside(&["/usr/bin/chown", &format!("{0}:{0}", r.user), &keys])?;

    Ok(host_key.split_ascii_whitespace().take(2).collect::<Vec<_>>().join(" "))
}

/// Undoes what this request made, however it ends, unless it is `kept`.
struct Undo {
    target: PathBuf,
    formatted: bool,
    kept: bool,
}

impl Drop for Undo {
    fn drop(&mut self) {
        let _ = run(VERITYSETUP, &["close", IMAGE_NAME]);
        if self.kept || !self.formatted {
            return;
        }
        let _ = run(CRYPTSETUP, &["close", MAPPER_NAME]);
        // Blank again, so that the owner can simply try again.
        let blanked = OpenOptions::new().write(true).open(&self.target).and_then(|mut f| {
            io::copy(&mut io::repeat(0).take(BLANK), &mut f)?;
            f.sync_all()
        });
        if let Err(e) = blanked {
            kmsg(&format!("clearing {} after a failed provision: {e}", self.target.display()));
        }
    }
}

/// Makes the disk. Returns the volume's device, its passphrase, which the
/// start that follows needs, and the new system's login host key. The volume
/// is closed again.
pub fn provision() -> Result<(PathBuf, Vec<u8>, String)> {
    let (r, mut s) = read_request(io::stdin())?;
    let (dev, host_key) = make_disk(&r, &s)?;
    Ok((dev, std::mem::take(&mut s.key), host_key))
}

fn make_disk(r: &Request, s: &Secrets) -> Result<(PathBuf, String)> {
    let disks = find_disks()?;
    must_be_blank(&disks.target)?;
    let (target, bytes) = (path_str(&disks.target)?, r.image.blocks * BLOCK);
    let mut undo = Undo { target: disks.target.clone(), formatted: false, kept: false };

    // The image, seen only through dm-verity. Everything about the tree comes
    // from the owner, and nothing from the disk: it has no superblock.
    let image = path_str(&disks.image)?;
    run(
        VERITYSETUP,
        &[
            "open",
            "--no-superblock",
            "--format=1",
            "--hash=sha256",
            "--data-block-size=4096",
            "--hash-block-size=4096",
            &format!("--data-blocks={}", r.image.blocks),
            &format!("--hash-offset={bytes}"),
            &format!("--salt={}", r.image.salt),
            image,
            IMAGE_NAME,
            image,
            &r.image.root_hash,
        ],
    )?;
    check_first_block()?;
    kmsg("provision: making the encrypted disk");
    undo.formatted = true;
    run_with_input(
        CRYPTSETUP,
        &["luksFormat", "--batch-mode", "--type", "luks2", "--sector-size", "4096", "--key-file=-", target],
        &s.key,
    )?;
    open_luks(&disks.target, &s.key)?;
    let volume = format!("/dev/mapper/{MAPPER_NAME}");
    kmsg("provision: copying the master image");
    copy_image(Path::new(&volume), bytes)?;

    // Its own file system ID, and the whole disk. e2fsck exits 1 when it has
    // corrected something, which on a fresh copy of the image it must not.
    run(E2FSCK, &["-f", "-p", &volume])?;
    run(TUNE2FS, &["-U", "random", &volume])?;
    run(E2FSCK, &["-f", "-p", &volume])?;
    run(RESIZE2FS, &[&volume])?;

    let uuid = run_output(CRYPTSETUP, &["luksUUID", target])?.trim().to_string();
    fs::create_dir(GUEST_ROOT).map_err(|e| format!("{GUEST_ROOT}: {e}"))?;
    run(MOUNT, &["-t", "ext4", &volume, GUEST_ROOT]).inspect_err(|_| {
        let _ = fs::remove_dir(GUEST_ROOT);
    })?;
    let mounted = Mounted(GUEST_ROOT);
    let host_key = personalize(Path::new(GUEST_ROOT), r, &s.password, &uuid)?;
    drop(mounted);
    run(CRYPTSETUP, &["close", MAPPER_NAME])?;
    undo.kept = true;
    kmsg(&format!("provision: {target} holds {}", r.hostname));
    Ok((disks.target.clone(), host_key))
}

#[cfg(test)]
mod tests {
    use super::*;

    const HASH: &str = "94623b09d53e6baa6afb10e72a4354e4a3a5175a3e9b0e668f33c6a565e3eee1";
    const KEY: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f";

    fn head() -> String {
        format!(
            "stage0-provision 1\nimage 10:{HASH}:{HASH}\nhostname my-vm\nuser ana\nlogin-key {KEY} a comment\n"
        )
    }

    #[test]
    fn a_request_is_read_whole() {
        let mut text = head().into_bytes();
        text.extend_from_slice(b"\npass: w\xc3\xb6rd \na pass\n\nphrase\xff\n");
        let (r, s) = read_request(&text[..]).unwrap();
        assert_eq!(s.password, b"pass: w\xc3\xb6rd ");
        assert_eq!(s.key, b"a pass\n\nphrase\xff\n");
        assert_eq!(r.image, Image { blocks: 10, salt: HASH.into(), root_hash: HASH.into() });
        assert_eq!((r.hostname.as_str(), r.user.as_str(), r.login_key.as_str()), ("my-vm", "ana", KEY));
    }

    /// What the owner's tool and unlock-by-hand.sh send.
    #[test]
    fn the_agreed_request_is_read() {
        let mut text = include_bytes!("../../../test/fixtures/unlock/provision-request").to_vec();
        text.extend_from_slice(b"a password\na passphrase");
        let (r, s) = read_request(&text[..]).unwrap();
        assert_eq!((r.image.blocks, r.hostname.as_str(), r.user.as_str()), (786432, "my-vm", "ana"));
        assert_eq!(r.login_key, KEY);
        assert_eq!((&s.password[..], &s.key[..]), (&b"a password"[..], &b"a passphrase"[..]));
    }

    #[test]
    fn a_request_with_anything_else_is_refused() {
        let good = head();
        for (from, to) in [
            ("provision 1", "provision 2"),
            ("image 10:", "image 0:"),
            ("image 10:", "image +10:"),
            ("image 10:", "image :"),
            ("image 10:", "image 10:10:"),
            (&HASH[1..], ""),
            ("hostname my-vm\n", ""),
            ("hostname my-vm", "hostname -vm"),
            ("hostname my-vm", "hostname my vm"),
            ("hostname my-vm", "hostname my-vm\nhostname my-vm"),
            ("hostname my-vm", "user my-vm"),
            ("user ana", "user -rf"),
            ("user ana", "user ana:x"),
            ("user ana", "user ../ana"),
            ("user ana", "user "),
            ("ssh-ed25519", "ssh-rsa"),
            ("login-key ", "login-key command=\"x\" "),
        ] {
            let bad = good.replacen(from, to, 1);
            assert_ne!(bad, good, "{from}");
            assert!(parse_head(&bad).is_err(), "{bad}");
        }
        assert!(read_request(good.as_bytes()).is_err(), "no empty line");
        let ends = |rest: &[u8]| read_request(&[good.as_bytes(), b"\n", rest].concat()[..]).is_ok();
        let x = |n: usize| vec![b'x'; n];
        assert!(ends(b"p\nx"));
        assert!(ends(&[&x(MAX_PASSWORD)[..], b"\n", &x(MAX_KEY)].concat()));
        for (bad, why) in [
            (&b""[..], "no password"),
            (b"p", "no password line"),
            (b"p\n", "no passphrase"),
            (b"\nx", "an empty password"),
            (b"p\tq\nx", "a tab in the password"),
            (b"p\r\nx", "a carriage return in the password"),
            (b"p\0\nx", "a zero byte in the password"),
            (&[&x(MAX_PASSWORD + 1)[..], b"\nx"].concat(), "a password too long"),
            (&[b"p\n", &x(MAX_KEY + 1)[..]].concat(), "a passphrase too long"),
        ] {
            assert!(!ends(bad), "{why}");
        }
    }
}
