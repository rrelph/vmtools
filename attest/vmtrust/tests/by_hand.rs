//! The exchange around the checks, vmtrust and docs/unlock-by-hand.sh side
//! by side, each run whole against a stand-in for `ssh` that gives the same
//! answers to both. They must end with the same exit status, and neither may
//! ever send the passphrase, because no answer here is good: the nonce is new
//! each time, and a saved report cannot be for it. src/by_hand.rs compares
//! the checks themselves.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;

const REPO: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../");

fn fixture(name: &str) -> Vec<u8> {
    fs::read(format!("{REPO}test/fixtures/snp/{name}")).unwrap_or_else(|e| panic!("{name}: {e}"))
}

/// Answers from the files beside it, and notes that `unlock` was asked for.
const SSH: &str = r#"#!/bin/sh
here="$(dirname "$0")"
for a in "$@"; do
    case "$a" in
        UserKnownHostsFile=*) known="${a#*=}" ;;
        ControlMaster=yes) master=1 ;;
        -O) exit 0 ;;
        attest) cat "$here/reply"; exit "$(cat "$here/attest-status")" ;;
        unlock|provision)
            cat > "$here/passphrase"
            printf 'stage0-%s 1\nunlocked x\n' "$a"
            [ "$a" = unlock ] || echo "login-host-key $(cut -d' ' -f2- "$here/known_hosts")"
            exit 0 ;;
    esac
done
[ -n "$master" ] || exit 99
[ -f "$here/known_hosts" ] || exit 255
cat "$here/known_hosts" > "$known"
"#;

struct Answers {
    name: &'static str,
    known_hosts: Option<String>,
    reply: String,
    attest_status: i32,
    /// The exit status both must end with.
    want: i32,
}

fn run(a: &Answers) {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("by-hand-{}", a.name));
    let _ = fs::remove_dir_all(&dir);
    let server = dir.join("vmtrust/vm");
    let bin = dir.join("bin");
    let cache = dir.join("cache");
    for d in [&server, &bin, &cache] {
        fs::create_dir_all(d).unwrap();
    }
    fs::write(bin.join("ssh"), SSH).unwrap();
    fs::set_permissions(bin.join("ssh"), fs::Permissions::from_mode(0o755)).unwrap();
    fs::write(bin.join("reply"), &a.reply).unwrap();
    fs::write(bin.join("attest-status"), a.attest_status.to_string()).unwrap();
    if let Some(k) = &a.known_hosts {
        fs::write(bin.join("known_hosts"), k).unwrap();
    }
    fs::write(server.join("unlock.pub"), fixture("test-org-ca.pub")).unwrap();
    fs::write(
        server.join("config"),
        "host = 192.0.2.10\nunlock-key = unlock.pub\nmin-tcb = 4:0:28:222\nmeasurement = \
         2cef0b36c9a6d7b19912ce2131c938c6b0fac0a422bc778e435a1a0b1c59847680a3e6506370debf875416f9a4b119c5\n",
    )
    .unwrap();
    fs::write(dir.join("key"), "a passphrase").unwrap();
    // The VCEK, from the tool's cache and from a file: never from AMD.
    let r = fixture("report-binding-vmpl0.bin");
    let chip: String = r[0x1a0..0x1e0].iter().map(|b| format!("{b:02x}")).collect();
    let vcek = cache.join(format!("milan-{chip}-04-00-28-222.der"));
    let pem = fixture("certs/vcek.pem");
    fs::write(&vcek, snp::codec::pem_certificate(std::str::from_utf8(&pem).unwrap()).unwrap()).unwrap();

    let path = format!("{}:{}", bin.display(), std::env::var("PATH").unwrap());
    let mut tool = Command::new(env!("CARGO_BIN_EXE_vmtrust"));
    tool.args(["unlock", "--offline", "--vcek-cache"]).arg(&cache).arg("vm").env("XDG_CONFIG_HOME", &dir);
    let mut script = Command::new(format!("{REPO}docs/unlock-by-hand.sh"));
    script.arg(server.join("config")).env("UNLOCK_BY_HAND_VCEK", &vcek);
    for (who, c) in [("vmtrust", &mut tool), ("unlock-by-hand.sh", &mut script)] {
        let out =
            c.arg("--key-file").arg(dir.join("key")).env("PATH", &path).current_dir(&dir).output().unwrap();
        let text =
            format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
        assert_eq!(out.status.code(), Some(a.want), "{}: {who}\n{text}", a.name);
        assert!(!bin.join("passphrase").exists(), "{}: {who} SENT THE PASSPHRASE\n{text}", a.name);
        if a.want == 1 {
            let kept = fs::read_dir(&dir).unwrap().flatten().any(|e| {
                e.file_name()
                    .to_string_lossy()
                    .starts_with(&format!("{}-evidence-", who.trim_end_matches(".sh")))
                    && fs::read(e.path().join("report.bin")).is_ok()
            });
            assert!(kept, "{}: {who} kept no evidence\n{text}", a.name);
        }
    }
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn both_end_alike_and_send_nothing() {
    let key = String::from_utf8(fixture("binding-hostkey.pub")).unwrap();
    let key = key.split_whitespace().take(2).collect::<Vec<_>>().join(" ");
    let host = format!("[192.0.2.10]:2222 {key}\n");
    let hex: String = fixture("report-binding-vmpl0.bin").iter().map(|b| format!("{b:02x}")).collect();
    let good = format!("stage0-attest 1\nhost-key {key}\nreport {hex}\n");
    let case = |name, want, reply: &str| Answers {
        name,
        known_hosts: Some(host.clone()),
        reply: reply.to_string(),
        attest_status: 0,
        want,
    };
    let all = [
        // A genuine report, for another nonce.
        case("replayed", 1, &good),
        case("replayed-crlf", 1, &good.replace('\n', "\r\n")),
        case("replayed-no-last-newline", 1, good.trim_end()),
        case("another-key-claimed", 1, &good.replace(&key, "ssh-rsa AAAA")),
        case("report-short", 1, &good.replace(&hex, &hex[2..])),
        case("report-empty", 1, &good.replace(&hex, "")),
        case("report-version-9", 1, &good.replace(&hex, &format!("09{}", &hex[2..]))),
        case("reply-empty", 3, ""),
        case("reply-version-2", 3, &good.replace("attest 1", "attest 2")),
        case("reply-extra-line", 3, &format!("{good}\n")),
        case("reply-line-before", 3, &format!("hello\n{good}")),
        case("reply-two-lines", 3, &good.replace(&format!("host-key {key}\n"), "")),
        case("report-half-a-byte", 3, &good.replace(&hex, &hex[1..])),
        case("report-not-hex", 3, &good.replace(&hex, &format!("zz{hex}"))),
        Answers { attest_status: 1, ..case("attest-refused", 3, &good) },
        Answers { known_hosts: None, ..case("no-connection", 3, &good) },
        Answers { known_hosts: Some(String::new()), ..case("no-host-key", 3, &good) },
        Answers { known_hosts: Some(format!("{host}{host}")), ..case("two-host-keys", 3, &good) },
        Answers { known_hosts: Some(host.replace("2222", "22")), ..case("another-port", 3, &good) },
        Answers {
            known_hosts: Some(host.replace("ssh-ed25519", "ssh-rsa")),
            ..case("another-key-type", 3, &good)
        },
    ];
    std::thread::scope(|s| all.iter().for_each(|a| drop(s.spawn(|| run(a)))));
}

/// The script alone, on a whole real unlock replayed to it: a stand-in for
/// `openssl rand` gives it the nonce that was used. It must send exactly the
/// key file's bytes, and only when the evidence is good. (vmtrust makes
/// its own nonce, so nothing can be replayed to it.)
#[test]
fn the_script_sends_the_passphrase_only_when_all_is_well() {
    let f = |n: &str| fs::read(format!("{REPO}test/fixtures/unlock/{n}")).unwrap();
    let text = |n: &str| String::from_utf8(f(n)).unwrap();
    let report: String = f("report.bin").iter().map(|b| format!("{b:02x}")).collect();
    let passphrase = b"with a newline\nand \xff\x00 bytes\n";
    let login_key = format!("{REPO}test/fixtures/unlock/login-key.pub");
    let request = text("provision-request");
    let image = request.lines().nth(1).unwrap().replace("image ", "image = ");
    let new_vm = [
        "--provision",
        "--hostname",
        "my-vm",
        "--login-user",
        "ana",
        "--login-key",
        &login_key,
        "--password-file",
        "password",
    ];
    let before = [request.as_bytes(), b"a $pass' \\n: w\xc3\xb6rd \n"].concat();
    let bad = text("config").replace("measurement = 46", "measurement = 47");
    for (name, config, args, before, want) in [
        ("good", text("config"), &[][..], &b""[..], 0),
        ("bad", bad.clone(), &[], b"", 1),
        ("new", format!("{}{image}\n", text("config")), &new_vm, &before, 0),
        ("new-bad", format!("{bad}{image}\n"), &new_vm, &before, 1),
    ] {
        let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("by-hand-replay-{name}"));
        let _ = fs::remove_dir_all(&dir);
        let bin = dir.join("bin");
        fs::create_dir_all(&bin).unwrap();
        let openssl = "#!/bin/sh\n[ \"$1\" != rand ] || exec cat \"$(dirname \"$0\")/nonce\"\n\
                       PATH=\"${PATH#*:}\" exec openssl \"$@\"\n";
        for (file, text) in [("ssh", SSH), ("openssl", openssl)] {
            fs::write(bin.join(file), text).unwrap();
            fs::set_permissions(bin.join(file), fs::Permissions::from_mode(0o755)).unwrap();
        }
        let key = text("session-hostkey.pub").trim().to_string();
        fs::write(bin.join("nonce"), f("nonce.bin")).unwrap();
        fs::write(bin.join("attest-status"), "0").unwrap();
        fs::write(bin.join("known_hosts"), format!("[192.0.2.10]:2222 {key}\n")).unwrap();
        fs::write(bin.join("reply"), format!("stage0-attest 1\nhost-key {key}\nreport {report}\n")).unwrap();
        fs::write(dir.join("unlock-key.pub"), f("unlock-key.pub")).unwrap();
        fs::write(dir.join("config"), config).unwrap();
        fs::write(dir.join("key"), passphrase).unwrap();
        fs::write(dir.join("password"), before.strip_prefix(request.as_bytes()).unwrap_or(b"")).unwrap();
        let out = Command::new(format!("{REPO}docs/unlock-by-hand.sh"))
            .arg("--key-file")
            .arg(dir.join("key"))
            .args(args)
            .arg(dir.join("config"))
            .env("UNLOCK_BY_HAND_VCEK", format!("{REPO}test/fixtures/unlock/vcek.der"))
            .env("PATH", format!("{}:{}", bin.display(), std::env::var("PATH").unwrap()))
            .current_dir(&dir)
            .output()
            .unwrap();
        let said =
            format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
        assert_eq!(out.status.code(), Some(want), "{name}\n{said}");
        let sent = fs::read(bin.join("passphrase")).ok();
        let whole = [before, passphrase].concat();
        assert_eq!(sent.as_deref(), (want == 0).then_some(&whole[..]), "{name}\n{said}");
        let _ = fs::remove_dir_all(&dir);
    }
}

/// What a new VM is asked for with is refused by both, or by neither, before
/// anything connects: with no server there, what is accepted ends in 3.
#[test]
fn both_refuse_the_same_new_vms() {
    let hash = "94623b09d53e6baa6afb10e72a4354e4a3a5175a3e9b0e668f33c6a565e3eee1";
    let image = format!("786432:{hash}:{hash}");
    let long = "a".repeat(64);
    let good = ["my-vm", "ana", &image, "login-key.pub"];
    // Which of the four is replaced, with what, and the exit status.
    let cases: Vec<(usize, &str, i32)> = vec![
        (0, "my-vm", 3),
        (0, "9", 3),
        (0, &long[..63], 3),
        (0, &long, 2),
        (0, "-vm", 2),
        (0, "vm-", 2),
        (0, "My-vm", 2),
        (0, "my.vm", 2),
        (0, "my vm", 2),
        (0, "my-vm\nuser eve", 2),
        (1, "_ana-1", 3),
        (1, &long[..32], 3),
        (1, &long[..33], 2),
        (1, "1ana", 2),
        (1, "-ana", 2),
        (1, "an:a", 2),
        (1, "\u{e9}ve", 2),
        (2, &image[1..], 3),
        (2, &image[7..], 2),
        (2, &image[..image.len() - 1], 2),
        (2, "0:0:0", 2),
        (3, "nothing.pub", 2),
        (3, "config", 2),
    ];
    let all_zero = format!("000:{hash}:{hash}");
    let signed = format!("+1:{hash}:{hash}");
    let more = format!("{image}:");
    let eleven = format!("12345678901:{hash}:{hash}");
    let images = [&all_zero, &signed, &more, &eleven].map(|i| (2, i.as_str(), 2));

    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("by-hand-new");
    let _ = fs::remove_dir_all(&dir);
    let server = dir.join("vmtrust/vm");
    fs::create_dir_all(&server).unwrap();
    fs::create_dir_all(dir.join("bin")).unwrap();
    fs::write(dir.join("bin/ssh"), "#!/bin/sh\nexit 255\n").unwrap();
    fs::set_permissions(dir.join("bin/ssh"), fs::Permissions::from_mode(0o755)).unwrap();
    for f in ["config", "unlock-key.pub", "login-key.pub"] {
        fs::copy(format!("{REPO}test/fixtures/unlock/{f}"), server.join(f)).unwrap();
    }
    let path = format!("{}:{}", dir.join("bin").display(), std::env::var("PATH").unwrap());
    let ends = |args: &[&str], want: i32| {
        let mut tool = Command::new(env!("CARGO_BIN_EXE_vmtrust"));
        let mut script = Command::new(format!("{REPO}docs/unlock-by-hand.sh"));
        for (who, c, server_arg) in [("vmtrust", &mut tool, "vm"), ("script", &mut script, "config")] {
            // The script's option is the tool's command.
            let (command, args) = match args {
                ["--provision", rest @ ..] if who == "vmtrust" => (vec!["provision"], rest),
                _ if who == "vmtrust" => (vec!["unlock"], args),
                _ => (vec![], args),
            };
            let out = c
                .args(command)
                .args(args)
                .arg(server_arg)
                .env("XDG_CONFIG_HOME", &dir)
                .env("PATH", &path)
                .current_dir(&server)
                .output()
                .unwrap();
            let said = String::from_utf8_lossy(&out.stderr);
            assert_eq!(out.status.code(), Some(want), "{who} {args:?}\n{said}");
        }
    };
    for (i, value, want) in cases.into_iter().chain(images) {
        let mut v = good;
        v[i] = value;
        ends(
            &["--provision", "--hostname", v[0], "--login-user", v[1], "--image", v[2], "--login-key", v[3]],
            want,
        );
    }
    let [hostname, user, image_, key] = good;
    let all = ["--provision", "--hostname", hostname, "--login-user", user, "--image", image_];
    let all = [&all[..], &["--login-key", key, "--password-file", "password"]].concat();
    for (password, want) in [
        (&b"a $pass' \\n: w\xc3\xb6rd \xff \n"[..], 3),
        (b"no newline", 3),
        (b"crlf\r\n", 3),
        (&[b'x'; 256], 3),
        (&[b'x'; 257], 2),
        (b"", 2),
        (b"\n", 2),
        (b"two\nlines\n", 2),
        (b"two newlines\n\n", 2),
        (b"a\ttab\n", 2),
        (b"a \x7f delete\n", 2),
        (b"a \0 zero\n", 2),
    ] {
        fs::write(server.join("password"), password).unwrap();
        ends(&all, want);
    }
    fs::remove_file(server.join("password")).unwrap();
    ends(&all, 2);
    ends(&["--hostname", "my-vm"], 2); // without --provision
    ends(&["--password-file", "config"], 2);
    ends(&["--provision", "--login-user", "ana", "--image", &image, "--login-key", "login-key.pub"], 2);
    ends(&["--provision", "--hostname", "my-vm", "--login-user", "ana", "--login-key", "login-key.pub"], 2);
    ends(&["--provision", "--hostname", "my-vm", "--login-user", "ana", "--image", &image], 2);
    let _ = fs::remove_dir_all(&dir);
}
