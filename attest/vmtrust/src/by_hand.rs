//! `docs/unlock-by-hand.sh` does with ordinary commands what this program
//! does, and is published so that nobody has to take this program's word for
//! its verdict. That is only worth something while the two agree, so this
//! runs both on the same evidence, good and bad, and fails on any check
//! where one says yes and the other no. It is part of `cargo test`, which a
//! release must pass.
//!
//! Each case is a folder of saved evidence and a config. The script gets it
//! through `--verify`; the tool's own argument and config parser and its own
//! checks get it here. The exchange around the checks is in tests/by_hand.rs.
//!
//! BY_HAND_KEEP=<dir> keeps the cases there, each with what the tool said in
//! `expected`, to run the script on them somewhere with no Rust (a Mac):
//! `test/by-hand-cases.sh <dir>`.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

use snp::certs::AmdChain;
use snp::codec::{hex, pem_certificate, unhex};
use snp::report::Report;
use snp::sshkey::ed25519_blob_from_line;
use snp::verify::{Outcome, verify};

use crate::{Fail, parse_args};

const REPO: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../");

const OVMF_ONLY: &str =
    "2cef0b36c9a6d7b19912ce2131c938c6b0fac0a422bc778e435a1a0b1c59847680a3e6506370debf875416f9a4b119c5";
const DIRECT_BOOT: &str =
    "9f2af610c3117241388d18af9c98356566ea1d2a5d555df44ceb07c6fe75021a8c29b4a6a370e530f2827a01972b1cf5";

fn fixture(name: &str) -> Vec<u8> {
    fs::read(format!("{REPO}test/fixtures/snp/{name}")).unwrap_or_else(|e| panic!("{name}: {e}"))
}

#[derive(Clone)]
struct Case {
    name: String,
    report: Vec<u8>,
    vcek: Vec<u8>,
    nonce: Vec<u8>,
    host_key: Vec<u8>,
    unlock_key: Vec<u8>,
    config: Vec<u8>,
    args: Vec<String>,
}

/// What one of the two made of a case: 0 every check passed, 1 not, 2 the
/// options or config were refused; and each check by number, with how many
/// things it found wrong. Most tampering breaks the signature too, so a
/// forgotten part of check 2, say, would not show in its pass or fail alone.
#[derive(Debug, PartialEq, Eq)]
struct Said {
    status: i32,
    checks: Vec<(u8, usize)>,
}

impl Said {
    fn text(&self) -> String {
        let mut s = format!("status {}\n", self.status);
        for (n, wrong) in &self.checks {
            s.push_str(&format!("check {n}: {wrong} wrong\n"));
        }
        s
    }
}

fn config(min_tcb: &str, measurements: &[&str]) -> Vec<u8> {
    let mut s = format!("host = 192.0.2.10\nunlock-key = unlock.pub\nmin-tcb = {min_tcb}\n");
    for m in measurements {
        s.push_str(&format!("measurement = {m}\n"));
    }
    s.into_bytes()
}

impl Case {
    /// The binding report: genuine, and right in everything but host_data,
    /// which its guest was launched without.
    fn binding(name: &str) -> Case {
        Case {
            name: name.to_string(),
            report: fixture("report-binding-vmpl0.bin"),
            vcek: pem_certificate(&String::from_utf8(fixture("certs/vcek.pem")).unwrap()).unwrap(),
            nonce: fixture("binding-nonce.bin"),
            host_key: fixture("binding-hostkey.pub"),
            unlock_key: fixture("test-org-ca.pub"),
            config: config("4:0:28:222", &[OVMF_ONLY]),
            args: vec![],
        }
    }
    fn report(mut self, r: Vec<u8>) -> Case {
        self.report = r;
        self
    }
    fn set(mut self, off: usize, bytes: &[u8]) -> Case {
        self.report[off..off + bytes.len()].copy_from_slice(bytes);
        self
    }
    fn vcek(mut self, v: Vec<u8>) -> Case {
        self.vcek = v;
        self
    }
    fn config(mut self, c: impl AsRef<[u8]>) -> Case {
        self.config = c.as_ref().to_vec();
        self
    }
    fn args(mut self, a: &[&str]) -> Case {
        self.args = a.iter().map(|s| s.to_string()).collect();
        self
    }

    fn write(&self, server: &Path) {
        fs::create_dir_all(server).unwrap();
        for (f, b) in [
            ("report.bin", &self.report),
            ("vcek.der", &self.vcek),
            ("nonce.bin", &self.nonce),
            ("session-hostkey.pub", &self.host_key),
            ("unlock.pub", &self.unlock_key),
            ("config", &self.config),
            ("args", &self.args.join(" ").into_bytes()),
        ] {
            fs::write(server.join(f), b).unwrap();
        }
    }

    fn tool(&self, root: &Path) -> Said {
        let refused = |status| Said { status, checks: vec![] };
        let mut args = self.args.clone();
        args.push(self.name.clone());
        let opts = match parse_args(args, Some(root.to_path_buf()), false) {
            Ok(o) => o,
            Err(Fail::Usage(_)) => return refused(2),
            Err(_) => panic!("{}: reading the config can only be a usage error", self.name),
        };
        let Ok(report) = Report::parse(&self.report) else { return refused(1) };
        let key = ed25519_blob_from_line(std::str::from_utf8(&self.host_key).unwrap()).unwrap();
        let exp = opts.expectations(self.nonce.clone(), key);
        let v = verify(&report, &self.vcek, &AmdChain::milan().unwrap(), &exp);
        let checks = v.checks.iter().filter(|c| !matches!(c.outcome, Outcome::Skip(_)));
        Said {
            status: if v.passed() { 0 } else { 1 },
            checks: checks
                .map(|c| match &c.outcome {
                    Outcome::Fail(why) => (c.number, why.split("; ").count()),
                    _ => (c.number, 0),
                })
                .collect(),
        }
    }

    fn script(&self, server: &Path) -> (Said, String) {
        let out = Command::new(format!("{REPO}docs/unlock-by-hand.sh"))
            .args(&self.args)
            .arg("--verify")
            .arg(server)
            .arg(server.join("config"))
            .output()
            .expect("docs/unlock-by-hand.sh runs");
        let text = String::from_utf8_lossy(&out.stdout).into_owned();
        let checks = text.lines().filter_map(|l| {
            let (number, rest) = l.get(8..)?.split_once('.')?;
            let wrong = match l.get(..8)? {
                "  [PASS]" => 0,
                "  [FAIL]" => rest.split("; ").count(),
                _ => return None,
            };
            Some((number.trim().parse().ok()?, wrong))
        });
        let said = Said { status: out.status.code().unwrap_or(-1), checks: checks.collect() };
        (said, text + &String::from_utf8_lossy(&out.stderr))
    }
}

/// Run every case through both, and return what they said, in order.
fn agree(group: &str, cases: Vec<Case>) -> Vec<Said> {
    let keep = std::env::var_os("BY_HAND_KEEP").map(PathBuf::from);
    let root = keep.clone().unwrap_or_else(std::env::temp_dir);
    let root = root.join(format!("by-hand-{group}-{}", std::process::id()));
    let next = AtomicUsize::new(0);
    let threads = std::thread::available_parallelism().map_or(2, |n| n.get()).min(cases.len());
    let work = || {
        let mut done = vec![];
        loop {
            let i = next.fetch_add(1, Ordering::Relaxed);
            let Some(c) = cases.get(i) else { return done };
            let server = root.join(&c.name);
            assert!(!server.exists(), "two cases are called {}", c.name);
            c.write(&server);
            let tool = c.tool(&root);
            fs::write(server.join("expected"), tool.text()).unwrap();
            let (script, text) = c.script(&server);
            done.push((i, tool, script, text));
        }
    };
    let mut all: Vec<_> = std::thread::scope(|s| {
        let hands: Vec<_> = (0..threads).map(|_| s.spawn(work)).collect();
        hands.into_iter().flat_map(|h| h.join().unwrap()).collect()
    });
    if keep.is_none() {
        let _ = fs::remove_dir_all(&root);
    }
    all.sort_by_key(|(i, ..)| *i);
    assert_eq!(all.len(), cases.len());
    let mut wrong = String::new();
    for (i, tool, script, text) in &all {
        if tool != script {
            wrong.push_str(&format!(
                "\n{}: vmtrust says {tool:?}\n  unlock-by-hand.sh says {script:?}\n{text}",
                cases[*i].name
            ));
        }
    }
    assert!(wrong.is_empty(), "the script and the tool disagree:{wrong}");
    all.into_iter().map(|(_, tool, ..)| tool).collect()
}

fn failed(s: &Said) -> Vec<u8> {
    s.checks.iter().filter(|(_, wrong)| *wrong > 0).map(|(n, _)| *n).collect()
}

/// A whole real unlock: nothing in it is wrong.
fn whole(name: &str) -> Case {
    let f = |n: &str| fs::read(format!("{REPO}test/fixtures/unlock/{n}")).unwrap();
    Case {
        name: name.to_string(),
        report: f("report.bin"),
        vcek: f("vcek.der"),
        nonce: f("nonce.bin"),
        host_key: f("session-hostkey.pub"),
        unlock_key: f("unlock-key.pub"),
        config: String::from_utf8(f("config")).unwrap().replace("unlock-key.pub", "unlock.pub").into_bytes(),
        args: vec![],
    }
}

/// The evidence of a real unlock passes, and each one thing changed in what
/// the owner expects fails the one check that is about it.
#[test]
fn on_a_whole_unlock() {
    let with = |name: &str, from: &str, to: &str| {
        let c = whole(name);
        let text = String::from_utf8(c.config.clone()).unwrap();
        assert!(text.contains(from));
        c.config(text.replace(from, to))
    };
    let mut nonce = whole("nonce");
    nonce.nonce[31] ^= 0x80;
    let mut host_key = whole("host-key");
    host_key.host_key = fixture("binding-hostkey.pub");
    let mut unlock_key = whole("unlock-key");
    unlock_key.unlock_key = fixture("test-org-ca.pub");
    let wants: Vec<(Case, Vec<u8>)> = vec![
        (whole("good"), vec![]),
        (nonce, vec![4]),
        (host_key, vec![4]),
        (with("measurement", "measurement = 46", "measurement = 47"), vec![5]),
        (whole("smt").args(&["--no-smt"]), vec![6]),
        (unlock_key, vec![8]),
        (with("tcb", "4:0:31:222", "4:0:32:222"), vec![9]),
        (whole("chip").args(&["--chip-id", &"07".repeat(64)]), vec![10]),
    ];
    let (cases, wants): (Vec<_>, Vec<_>) = wants.into_iter().unzip();
    for (said, want) in agree("whole", cases).iter().zip(wants) {
        assert_eq!(failed(said), want);
        assert_eq!(said.status, i32::from(!want.is_empty()));
    }
}

#[test]
fn on_genuine_reports() {
    let both = config("4:0:28:222", &[OVMF_ONLY, DIRECT_BOOT]);
    let mut cases = vec![Case::binding("binding")];
    for r in [
        "zero-vmpl0",
        "ff-vmpl0",
        "counting-vmpl0",
        "counting-vmpl1",
        "binding-tsm",
        "zero-vmpl0-directboot",
        "hostdata-vmpl0",
    ] {
        cases.push(Case::binding(r).report(fixture(&format!("report-{r}.bin"))).config(&both));
    }
    let said = agree("genuine", cases);
    // So that agreeing cannot mean both failing everything.
    assert_eq!(failed(&said[0]), vec![8]);
    assert_eq!(failed(&said[7]), vec![4, 5]);
}

#[test]
fn on_tampered_reports() {
    let mut cases = vec![];
    // Every bit of the policy, and of the version's and KEY_INFO's low byte.
    for bit in 0..64 {
        let mut c = Case::binding(&format!("policy-bit-{bit}"));
        c.report[0x08 + bit / 8] ^= 1 << (bit % 8);
        cases.push(c);
    }
    for v in 0..8 {
        cases.push(Case::binding(&format!("version-{v}")).set(0, &[v]));
        cases.push(Case::binding(&format!("key-info-bit-{v}")).set(0x48, &[1 << v]));
    }
    cases.push(Case::binding("version-high-byte").set(3, &[1]));
    cases.push(Case::binding("key-info-high-byte").set(0x4b, &[0xff]));
    for (name, algo) in [("0", [0, 0, 0, 0]), ("2", [2, 0, 0, 0]), ("65537", [1, 0, 1, 0])] {
        cases.push(Case::binding(&format!("algorithm-{name}")).set(0x34, &algo));
    }
    for (name, vmpl) in [("1", [1, 0, 0, 0]), ("3", [3, 0, 0, 0]), ("high", [0, 0, 0, 0x80])] {
        cases.push(Case::binding(&format!("vmpl-{name}")).set(0x30, &vmpl));
    }
    // One bit in each other field the checks read, in reserved bytes, and at
    // both ends of the signed area.
    for off in [0x04, 0x4c, 0x50, 0x8f, 0x90, 0xbf, 0xc0, 0xdf, 0x180, 0x181, 0x182, 0x186, 0x187] {
        cases.push(
            Case::binding(&format!("flip-{off:x}")).set(off, &[fixture("report-binding-vmpl0.bin")[off] ^ 1]),
        );
    }
    for off in [0x38, 0x1a0, 0x1df, 0x1e0, 0x1f0, 0x29f] {
        cases.push(
            Case::binding(&format!("flip-{off:x}")).set(off, &[fixture("report-binding-vmpl0.bin")[off] ^ 1]),
        );
    }
    cases.push(Case::binding("chip-id-zero").set(0x1a0, &[0; 64]));
    let n = fixture("report-binding-vmpl0.bin");
    for (name, r) in [
        ("empty", vec![]),
        ("short", n[..1183].to_vec()),
        ("long", [&n[..], &[0]].concat()),
        ("zeros", vec![0; 1184]),
        ("ones", vec![0xff; 1184]),
    ] {
        cases.push(Case::binding(&format!("report-{name}")).report(r));
    }
    for s in agree("tampered", cases) {
        assert_eq!(s.status, 1, "a tampered report passed: {s:?}");
    }
}

/// n - s for P-384's order n, both little-endian: the other s that goes with
/// the same r.
fn other_s(s: &[u8]) -> Vec<u8> {
    let n =
        "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973";
    let mut n = unhex(n).unwrap();
    n.reverse();
    let mut borrow = 0;
    n.iter()
        .zip(s)
        .map(|(&a, &b)| {
            let d = i32::from(a) - i32::from(b) - borrow;
            borrow = i32::from(d < 0);
            (d & 0xff) as u8
        })
        .collect()
}

#[test]
fn on_signatures() {
    let (r, s) = (0x2a0, 0x2e8);
    let good = fixture("report-binding-vmpl0.bin");
    let mut cases = vec![
        Case::binding("other-s").set(s, &other_s(&good[s..s + 48])),
        Case::binding("r-zero").set(r, &[0; 48]),
        Case::binding("s-zero").set(s, &[0; 48]),
        Case::binding("r-ones").set(r, &[0xff; 48]),
        Case::binding("s-ones").set(s, &[0xff; 48]),
        Case::binding("r-one").set(r, &[1]).set(r + 1, &[0; 47]),
        Case::binding("swapped").set(r, &good[s..s + 48]).set(s, &good[r..r + 48]),
        Case::binding("none").set(r, &[0; 512]),
    ];
    for off in [r, r + 47, r + 48, r + 71, s, s + 47, s + 48, s + 71, s + 72, 0x49f] {
        cases.push(Case::binding(&format!("flip-{off:x}")).set(off, &[good[off] ^ 1]));
    }
    let said = agree("signatures", cases);
    // ECDSA allows both values of s, and neither program forbids one.
    assert_eq!(failed(&said[0]), vec![8]);
    for s in &said[1..] {
        assert!(failed(s).contains(&2), "{s:?}");
    }
}

#[test]
fn on_certificates() {
    let good = Case::binding("").vcek;
    let pin = |f: &str| fs::read(format!("{REPO}attest/snp/pins/{f}")).unwrap();
    let mut cases = vec![
        Case::binding("another-tcb").vcek(fixture("certs/vcek-snp27.der")),
        Case::binding("another-tcb-claimed").vcek(fixture("certs/vcek-snp27.der")).set(0x186, &[27]),
        Case::binding("ask").vcek(pin("ask-milan.der")),
        Case::binding("ark").vcek(pin("ark-milan.der")),
        Case::binding("garbage").vcek(b"not a certificate".to_vec()),
        Case::binding("empty").vcek(vec![]),
        Case::binding("pem").vcek(fixture("certs/vcek.pem")),
        Case::binding("cut-short").vcek(good[..good.len() - 1].to_vec()),
        Case::binding("one-more-byte").vcek([&good[..], &[0]].concat()),
        Case::binding("twice").vcek([&good[..], &good[..]].concat()),
    ];
    // The byte that says how many bits of the signature are unused.
    let mut v = good.clone();
    v[good.len() - 513] = 1;
    cases.push(Case::binding("unused-bit").vcek(v));
    // A bit here and there through the whole certificate (BY_HAND_STEP=1: in
    // every byte of it, which takes minutes).
    for off in (0..good.len()).step_by(std::env::var("BY_HAND_STEP").map_or(29, |s| s.parse().unwrap())) {
        let mut v = good.clone();
        v[off] ^= 1;
        cases.push(Case::binding(&format!("flip-{off}")).vcek(v));
    }
    let said = agree("certificates", cases);
    // A genuine VCEK, and the report altered to match it: caught by check 2.
    assert_eq!(failed(&said[1]), vec![2, 8, 9]);
    for (_, s) in said.iter().enumerate().filter(|(i, _)| *i != 1) {
        assert!(failed(s).contains(&1), "{s:?}");
    }
}

#[test]
fn on_what_the_owner_accepts() {
    let r = Report::parse(&fixture("report-binding-vmpl0.bin")).unwrap();
    let (chip, other) = (hex(&r.chip_id), "07".repeat(64));
    let tcb = |t: &str| config(t, &[OVMF_ONLY]);
    let mut cases = vec![
        Case::binding("no-smt").args(&["--no-smt"]),
        Case::binding("abi-0.1").args(&["--min-abi", "0.1"]),
        Case::binding("abi-1.0").args(&["--min-abi", "1.0"]),
        Case::binding("abi-1.0-claimed").args(&["--min-abi", "1.0"]).set(0x08, &[0, 1]),
        Case::binding("abi-1.5-claimed").args(&["--min-abi", "1.10"]).set(0x08, &[5, 1]),
        Case::binding("abi-255.255-claimed").args(&["--min-abi", "255.255"]).set(0x08, &[255, 255]),
        Case::binding("abi-bad").args(&["--min-abi", "1"]),
        Case::binding("abi-too-big").args(&["--min-abi", "256.0"]),
        Case::binding("chip-this").args(&["--chip-id", &chip]),
        Case::binding("chip-this-upper").args(&["--chip-id", &chip.to_uppercase()]),
        Case::binding("chip-other").args(&["--chip-id", &other]),
        Case::binding("chip-either").args(&["--chip-id", &other, "--chip-id", &chip]),
        Case::binding("chip-short").args(&["--chip-id", &chip[2..]]),
        Case::binding("measurement-other").config(config("4:0:28:222", &[DIRECT_BOOT])),
        Case::binding("measurement-second").config(config("4:0:28:222", &[DIRECT_BOOT, OVMF_ONLY])),
        Case::binding("measurement-upper").config(config("4:0:28:222", &[&OVMF_ONLY.to_uppercase()])),
        Case::binding("measurement-prefix").config(config("4:0:28:222", &[&OVMF_ONLY[..94]])),
        Case::binding("measurement-not-hex").config(config("4:0:28:222", &[&OVMF_ONLY.replace('a', "g")])),
        Case::binding("measurement-none").config(config("4:0:28:222", &[])),
    ];
    for (i, t) in [
        "0:0:0:0",
        "4:0:27:222",
        "5:0:28:222",
        "4:1:28:222",
        "4:0:29:222",
        "4:0:28:223",
        "04:00:028:0222",
        "4:0:28:256",
        "4:0:28",
        "4:0:28:222:",
        "4:0:28:222:1",
        "4:0:28:",
        ":0:28:222",
        "4:0:28:-1",
        "4:0:28:x",
        "4.0.28.222",
        "4:0:0x1c:222",
        "4: 0:28:222",
        "4:0:28:99999999999999999999",
    ]
    .iter()
    .enumerate()
    {
        cases.push(Case::binding(&format!("tcb-{i}")).config(tcb(t)));
    }
    let mut c = Case::binding("another-nonce");
    c.nonce[0] ^= 1;
    cases.push(c);
    let mut c = Case::binding("another-host-key");
    c.host_key = fixture("test-org-ca.pub");
    cases.push(c);
    agree("accepts", cases);
}

#[test]
fn on_configs_and_keys() {
    let good = String::from_utf8(Case::binding("").config).unwrap();
    let with = |extra: &str| format!("{good}{extra}");
    let line = String::from_utf8(fixture("test-org-ca.pub")).unwrap();
    let mut cases: Vec<Case> = [
        ("crlf", good.replace('\n', "\r\n")),
        ("no-last-newline", good.trim_end().to_string()),
        ("comments", format!("# mine\n\n  {}", good.replace('\n', "   # why\n"))),
        ("tight", good.replace(" = ", "=")),
        ("tabs", good.replace(" = ", "\t=\t")),
        ("pasted-spaces", good.replace(" = ", "\u{a0}=\u{a0}").replace('\n', "\u{a0}\n")),
        ("every-key", with("port = 2222\nuser = root\njump = a@b\n")),
        ("empty", String::new()),
        ("unknown-key", with("min_tcb = 1\n")),
        ("key-case", good.replace("min-tcb", "Min-TCB")),
        ("twice", with("min-tcb = 0:0:0:0\n")),
        ("host-twice", with("host = other\n")),
        ("no-value", with("user =\n")),
        ("value-commented-out", with("user = # root\n")),
        ("no-equals", with("user root\n")),
        ("no-host", good.replace("host = 192.0.2.10\n", "")),
        ("no-min-tcb", good.replace("min-tcb = 4:0:28:222\n", "")),
        ("no-unlock-key", good.replace("unlock-key = unlock.pub\n", "")),
        ("unlock-key-missing", good.replace("unlock.pub", "other.pub")),
        ("port-not-a-number", with("port = ssh\n")),
        ("port-too-big", with("port = 65536\n")),
        ("one-bad-measurement", with("measurement = 00\n")),
    ]
    .into_iter()
    .map(|(name, c)| Case::binding(&format!("config-{name}")).config(c))
    .collect();
    let blob = line.split_whitespace().nth(1).unwrap();
    for (name, key) in [
        ("two-lines", format!("{line}{line}")),
        ("blank-lines", format!("\n{line}\n\n")),
        ("no-comment", format!("ssh-ed25519 {blob}")),
        ("indented", format!("  ssh-ed25519\t{blob}\n")),
        ("crlf", format!("ssh-ed25519 {blob}\r\n")),
        ("empty", String::new()),
        ("other-type", format!("ssh-rsa {blob}\n")),
        ("cut-short", format!("ssh-ed25519 {}\n", &blob[..64])),
        ("not-base64", format!("ssh-ed25519 {}*\n", &blob[..67])),
        ("longer", format!("ssh-ed25519 {blob}AAAA\n")),
        ("other-inside", format!("ssh-ed25519 {}\n", blob.replacen("AAAAC3", "AAAAC4", 1))),
        ("only-type", "ssh-ed25519\n".to_string()),
    ] {
        let mut c = Case::binding(&format!("key-{name}")).report(fixture("report-hostdata-vmpl0.bin"));
        c.unlock_key = key.into_bytes();
        cases.push(c);
    }
    agree("configs", cases);
}
