//! `vmtrust new` and `vmtrust setup`: a new server in two commands.
//!
//! They add no way around anything: `new` runs ssh-keygen and ssh-add, and
//! prints each command it runs, so that all of it can be done by hand;
//! `setup` saves the server's settings and then does what `provision` does,
//! with the same checks. What the operator replies is data: four settings are
//! taken from it, each checked, and nothing else in it has any effect. Which
//! keys to use was settled by `new`.

use std::fs::{self, DirBuilder, OpenOptions};
use std::io::{self, BufRead, IsTerminal, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use snp::codec::unhex;
use snp::report::Tcb;
use snp::sshkey::ed25519_blob_from_line;

use crate::{provision, ssh, ui};

const KEY: &str = ".ssh/id_ed25519_cvm";
const ENROLLMENT: &str = "enrollment";
const FIRST_LINE: &str = "vmtrust enrollment 1";
/// The last line of the operator's reply.
const END: &str = "=== End of reply ===";

fn say(m: &str) {
    println!("vmtrust: {m}");
}

fn home() -> Result<PathBuf, String> {
    std::env::var_os("HOME").map(PathBuf::from).ok_or("HOME is not set".into())
}

/// A path as the owner would type it.
fn short(p: &Path) -> String {
    match home().ok().and_then(|h| p.strip_prefix(h).ok().map(|r| r.display().to_string())) {
        Some(r) => format!("~/{r}"),
        None => p.display().to_string(),
    }
}

/// The server's name is also its hostname and its folder's name.
fn valid_server(s: &str) -> bool {
    s.len() <= 31 && provision::valid_hostname(s)
}

fn valid_login(s: &str) -> bool {
    s.len() <= 31 && provision::valid_user(s) && s != "root"
}

/// The servers whose folder has this file, by name.
fn having(root: &Path, file: &str) -> Vec<String> {
    let entries = fs::read_dir(root).into_iter().flatten().flatten();
    let mut names: Vec<String> = entries
        .filter(|e| e.path().join(file).is_file())
        .filter_map(|e| e.file_name().into_string().ok())
        .collect();
    names.sort();
    names
}

/// The only one of these servers, or the one the owner says.
fn pick(mut names: Vec<String>) -> Result<String, String> {
    if names.len() == 1 {
        return Ok(names.remove(0));
    }
    let all = names.join(", ");
    say(&format!("your servers: {all}"));
    loop {
        let s = ui::ask("Which one? ").ok_or(format!("say which server: {all}"))?;
        if names.contains(&s) {
            return Ok(s);
        }
        println!("Type one of these names: {all}");
    }
}

/// The server to unlock when none was named. One that `setup` has not made
/// yet has nothing to unlock.
pub fn which(root: &Path) -> Result<String, String> {
    let waiting = having(root, ENROLLMENT);
    let mut made = having(root, "config");
    made.retain(|n| !waiting.contains(n));
    match (made.is_empty(), waiting.first()) {
        (false, _) => pick(made),
        (true, Some(w)) => Err(format!("{w} is not made yet. When our reply comes: vmtrust setup {w}")),
        (true, None) => Err("no server or destination given".into()),
    }
}

/// What `new` settled, and the operator's form is given.
#[derive(Debug, PartialEq, Eq)]
struct Enrollment {
    server: String,
    user: String,
    login_key: String,
    /// None for a solo server: the login key is its unlock key.
    unlock_key: Option<String>,
}

impl Enrollment {
    fn text(&self) -> String {
        let Enrollment { server, user, login_key, unlock_key } = self;
        let mut t = format!("{FIRST_LINE}\nmachine {server}\nuser {user}\nlogin-key {login_key}\n");
        if let Some(k) = unlock_key {
            t += &format!("unlock-key {k}\n");
        }
        t
    }

    fn parse(t: &str) -> Option<Enrollment> {
        let mut l = t.lines();
        if l.next()? != FIRST_LINE {
            return None;
        }
        let mut next = |k: &str| l.next().map(|x| x.strip_prefix(k).map(str::to_string));
        Some(Enrollment {
            server: next("machine ")??,
            user: next("user ")??,
            login_key: next("login-key ")??,
            unlock_key: match next("unlock-key ") {
                None => None,
                Some(k) => Some(k?),
            },
        })
    }
}

/// Run a command on the owner's terminal, showing it first.
fn run(program: &str, args: &[&str], dir: &Path) -> Result<(), String> {
    let quoted = |a: &&str| match a.is_empty() || a.contains(' ') {
        true => format!("\"{a}\""),
        false => short(Path::new(a)),
    };
    let words: Vec<String> = args.iter().map(quoted).collect();
    println!("  $ {program} {}", words.join(" "));
    let ok = Command::new(program).args(args).current_dir(dir).status();
    match ok.map_err(|e| format!("{program}: {e}"))?.success() {
        true => Ok(()),
        false => Err(format!("{program} did not finish. Run the same vmtrust command again to go on.")),
    }
}

/// The one public key in a file, and its wire blob.
fn public_key(f: &Path) -> Result<(String, Vec<u8>), String> {
    let t = fs::read_to_string(f).map_err(|e| format!("{}: {e}", short(f)))?;
    let line = t.trim().to_string();
    let blob = (line.lines().count() == 1).then(|| ed25519_blob_from_line(&line)).flatten();
    Ok((line, blob.ok_or_else(|| format!("{}: expected one ssh-ed25519 public key", short(f)))?))
}

fn private_dir(d: &Path) -> Result<(), String> {
    DirBuilder::new().recursive(true).mode(0o700).create(d).map_err(|e| format!("{}: {e}", short(d)))
}

/// `vmtrust new [<server>] [--solo] [--login-user NAME]`: asks for the
/// names, unless the server's is given.
pub fn new(args: &[String], servers: Option<PathBuf>) -> Result<(), String> {
    let (mut server, mut solo, mut user) = (None, false, None);
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--solo" => solo = true,
            "--login-user" => user = Some(it.next().ok_or("--login-user needs a value")?.clone()),
            s if s.starts_with('-') => return Err(format!("new: unknown option {s}")),
            _ if server.is_none() => server = Some(a.clone()),
            _ => return Err("new: one server at a time".into()),
        }
    }
    let home = home()?;
    let root = servers.ok_or("HOME is not set")?;
    let free = |s: &str| {
        if !valid_server(s) {
            return Err("a server's name: lowercase letters, digits and hyphens, 31 at most".to_string());
        }
        match root.join(s).join("config").exists() {
            true => Err(format!("you have a server called {s} already ({})", short(&root.join(s)))),
            false => Ok(()),
        }
    };
    let asking = server.is_none();
    let server = match server {
        Some(s) => free(&s).map(|()| s)?,
        None => {
            say("a new server. Its name may have lowercase letters, digits and hyphens.");
            loop {
                let s = ui::ask("Name for the server: ")
                    .ok_or("new: no name was typed; it can also be given: vmtrust new <server>")?;
                match free(&s) {
                    Ok(()) => break s,
                    Err(e) => println!("{e}"),
                }
            }
        }
    };
    let rule = "your username on the server: lowercase letters, digits, _ and -, beginning with a letter";
    let mine = std::env::var("USER").ok().filter(|u| valid_login(u));
    let user = match (user, mine) {
        (Some(u), _) if valid_login(&u) => u,
        (None, Some(u)) if !asking => u,
        (None, mine) if asking => loop {
            let default = mine.as_ref().map(|u| format!(" [{u}]")).unwrap_or_default();
            let u =
                ui::ask(&format!("Your username on it{default}: ")).ok_or("new: no username was typed")?;
            match mine.as_ref().filter(|_| u.is_empty()).cloned().unwrap_or(u) {
                u if valid_login(&u) => break u,
                _ => println!("{rule}"),
            }
        },
        _ => return Err(format!("{rule}: give one with --login-user")),
    };
    let dir = root.join(&server);
    private_dir(&home.join(".ssh"))?;
    private_dir(&dir)?;

    let key = home.join(KEY);
    let key_arg = key.display().to_string();
    let key_pub = home.join(format!("{KEY}.pub"));
    println!();
    if key.exists() {
        say(&format!("your SSH key: you have one, {}", short(&key)));
    } else {
        say("your SSH key, which logs you in. Choose a passphrase for it; it is asked for twice:");
        run("ssh-keygen", &["-q", "-t", "ed25519", "-a", "100", "-f", &key_arg, "-C", "cvm-key"], &dir)?;
    }
    let (login_key, blob) = public_key(&key_pub)?;
    if !ssh::agent_holds(&blob) {
        say("handing it to your SSH agent, which asks for its passphrase:");
        let added = match cfg!(target_os = "macos") {
            // Apple's own, whichever other OpenSSH is installed.
            true => run("/usr/bin/ssh-add", &["--apple-use-keychain", &key_arg], &dir),
            false => run("ssh-add", &[&key_arg], &dir),
        };
        if added.is_err() {
            say(&format!(
                "WARNING: your SSH agent did not take it. Before `vmtrust setup {server}`, \
                          run: ssh-add {}",
                short(&key)
            ));
        }
    }

    let unlock_key = if solo {
        None
    } else {
        let private = dir.join("private");
        private_dir(&private)?;
        let ca = private.join("unlock-key");
        println!();
        if !ca.exists() {
            say("your server's unlock key, which decides who may unlock it. Choose another passphrase,");
            say("and keep it in your password manager; it is asked for twice:");
            let comment = format!("{server} unlock key");
            let f = ca.display().to_string();
            run("ssh-keygen", &["-q", "-t", "ed25519", "-a", "100", "-f", &f, "-C", &comment], &dir)?;
        }
        let copy = |from: &Path, to: &str| {
            fs::copy(from, dir.join(to)).map_err(|e| format!("{}: {e}", short(from))).map(|_| ())
        };
        copy(&private.join("unlock-key.pub"), "unlock-key.pub")?;
        if !dir.join("cert.pub").exists() {
            copy(&key_pub, "owner.pub")?;
            say("your certificate, signed with it: with this you may unlock the server for a year.");
            say("It asks for the unlock key's passphrase, the one you just chose:");
            let (ca, owner) = (ca.display().to_string(), dir.join("owner.pub").display().to_string());
            let sign = ["-q", "-s", &ca, "-I", &user, "-n", "unlock", "-O", "clear"];
            run("ssh-keygen", &[&sign[..], &["-V", "+52w", &owner]].concat(), &dir)?;
            fs::rename(dir.join("owner-cert.pub"), dir.join("cert.pub"))
                .map_err(|e| format!("owner-cert.pub: {e}"))?;
        }
        Some(public_key(&dir.join("unlock-key.pub"))?.0)
    };

    let e = Enrollment { server: server.clone(), user, login_key, unlock_key };
    let text = e.text();
    fs::write(dir.join(ENROLLMENT), &text).map_err(|e| format!("{ENROLLMENT}: {e}"))?;
    println!("\n{text}");
    say("Paste the lines above into the enrollment form. Nothing in them is secret.");
    if copied(&text) {
        say("They are on your clipboard.");
    }
    if !solo {
        say(&format!("Keep a copy of {} somewhere other than this computer.", short(&dir.join("private"))));
    }
    say(&format!("When the reply comes: vmtrust setup {server}"));
    Ok(())
}

/// Put it on the clipboard, where there is a standard way to.
fn copied(text: &str) -> bool {
    if !cfg!(target_os = "macos") {
        return false;
    }
    let child = Command::new("/usr/bin/pbcopy").stdin(Stdio::piped()).spawn();
    child.is_ok_and(|mut c| {
        let wrote = c.stdin.take().is_some_and(|mut i| i.write_all(text.as_bytes()).is_ok());
        c.wait().is_ok_and(|s| s.success()) && wrote
    })
}

/// What `setup` takes from the operator's reply.
#[derive(Debug, PartialEq, Eq)]
struct Reply {
    host: String,
    min_tcb: String,
    image: String,
    measurements: Vec<String>,
}

/// An address or a name: it goes into ssh's arguments and settings.
fn valid_host(s: &str) -> bool {
    (1..=253).contains(&s.len())
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b':' | b'-'))
        && s.starts_with(|c: char| c.is_ascii_alphanumeric())
}

/// A line of the reply as it may come out of a mail client: indented, or quoted.
fn bare(line: &str) -> &str {
    line.trim_start_matches(|c: char| c == '>' || c.is_whitespace()).trim_end()
}

/// Which server a reply says it is for.
fn reply_server(text: &str) -> Result<String, String> {
    let name = text.lines().find_map(|l| bare(l).strip_prefix("Machine name:")).map(str::trim);
    match name {
        Some(n) if valid_server(n) => Ok(n.to_string()),
        _ => Err("the reply does not say which server it is for (`Machine name:`): copy all of it".into()),
    }
}

fn parse_reply(text: &str, e: &Enrollment) -> Result<Reply, String> {
    let (mut host, mut min_tcb, mut image, mut measurements) = (None, None, None, vec![]);
    for raw in text.lines() {
        let line = bare(raw);
        for (label, want) in [("Machine name:", &e.server), ("Username:", &e.user)] {
            if let Some(v) = line.strip_prefix(label).map(str::trim)
                && v != want
            {
                return Err(format!("this reply is for another server: {label} {v}, not {want}"));
            }
        }
        let Some((k, v)) = line.split('#').next().and_then(|l| l.split_once('=')) else { continue };
        let (k, v) = (k.trim(), v.trim().to_string());
        let (slot, ok) = match k {
            "host" => (&mut host, valid_host(&v)),
            "min-tcb" => (&mut min_tcb, Tcb::parse(&v).is_some()),
            "image" => (&mut image, provision::valid_image(&v)),
            "measurement" if unhex(&v).is_some_and(|m| m.len() == 48) => {
                measurements.push(v);
                continue;
            }
            "measurement" => return Err(bad(k, &v)),
            _ => continue,
        };
        if !ok {
            return Err(bad(k, &v));
        }
        if slot.replace(v).is_some() {
            return Err(format!("the reply has two lines beginning `{k} =`"));
        }
    }
    let need = |v: Option<String>, k: &str| v.ok_or(format!("the reply has no line beginning `{k} =`"));
    if measurements.is_empty() {
        return Err("the reply has no line beginning `measurement =`".into());
    }
    let (host, min_tcb) = (need(host, "host")?, need(min_tcb, "min-tcb")?);
    Ok(Reply { host, min_tcb, image: need(image, "image")?, measurements })
}

fn bad(k: &str, v: &str) -> String {
    format!("the reply's line `{k} = {v}` is not whole: copy the reply again, all of it")
}

fn config_text(r: &Reply, e: &Enrollment) -> String {
    let unlock = match e.unlock_key {
        Some(_) => "unlock-key = unlock-key.pub\ncertificate = cert.pub\n".to_string(),
        None => format!("unlock-key = ~/{KEY}.pub\n"),
    };
    let Reply { host, min_tcb, image, measurements } = r;
    let mut t = format!("host = {host}\nidentity = ~/{KEY}\n{unlock}min-tcb = {min_tcb}\nimage = {image}\n");
    for m in measurements {
        t += &format!("measurement = {m}\n");
    }
    t
}

/// The pasted reply: to its last line, or the end of input.
fn read_reply() -> Result<String, String> {
    let stdin = io::stdin();
    if stdin.is_terminal() {
        say("Paste our whole reply here, then press Return:");
    }
    let mut text = String::new();
    for l in stdin.lock().split(b'\n') {
        let l = l.map_err(|e| format!("reading the reply: {e}"))?;
        text += &String::from_utf8_lossy(&l);
        text.push('\n');
        if text.trim_end().ends_with(END) {
            break;
        }
    }
    if stdin.is_terminal() {
        // Whatever was pasted after the last line must not be taken for an
        // answer to the prompts that follow.
        std::thread::sleep(std::time::Duration::from_millis(300));
        // SAFETY: a plain call on a descriptor that stays open.
        unsafe { libc::tcflush(stdin.as_raw_fd(), libc::TCIFLUSH) };
    }
    Ok(text)
}

/// A server `setup` is about to make: the arguments that make it, and what to
/// do once it is made.
pub struct Setup {
    dir: PathBuf,
    server: String,
    user: String,
}

/// `vmtrust setup [<server>] [options]`: save the settings; then the
/// arguments for `provision`, the owner's own options last.
pub fn setup(args: &[String], servers: Option<PathBuf>) -> Result<(Setup, Vec<String>), String> {
    let root = servers.ok_or("HOME is not set")?;
    let (named, options) = match args {
        [s, rest @ ..] if !s.starts_with('-') => (Some(s.clone()), rest),
        _ => (None, args),
    };
    // Not named: the only one waiting; or the one whose settings an earlier
    // try saved, if the owner says so; or the one the reply names.
    let waiting = having(&root, ENROLLMENT);
    let (server, pasted) = match named {
        Some(s) if valid_server(&s) => (s, None),
        Some(_) => return Err("setup: give the server's name first, then any options".into()),
        None if waiting.is_empty() => {
            return Err("no server is waiting for a reply: start with vmtrust new".into());
        }
        None if waiting.len() == 1 || waiting.iter().any(|w| root.join(w).join("config").exists()) => {
            (pick(waiting)?, None)
        }
        None => {
            let text = read_reply()?;
            (reply_server(&text)?, Some(text))
        }
    };
    let dir = root.join(&server);
    let e = fs::read_to_string(dir.join(ENROLLMENT))
        .ok()
        .and_then(|t| Enrollment::parse(&t))
        .filter(|e| e.server == server)
        .ok_or_else(|| format!("no server called {server} is waiting: start with vmtrust new"))?;
    let config = dir.join("config");
    if config.exists() {
        say(&format!(
            "using the settings saved in {}; to paste a reply again, delete it first",
            short(&config)
        ));
    } else {
        let r = parse_reply(&pasted.map_or_else(read_reply, Ok)?, &e)?;
        fs::write(&config, config_text(&r, &e)).map_err(|e| format!("{}: {e}", short(&config)))?;
        say(&format!("settings saved in {}", short(&config)));
        say("its `image` and `measurement` are the reply's word for what your VM should be: the");
        say("operator's guides say how to work both out yourself");
    }
    let mut a = vec!["--hostname".to_string(), server.clone()];
    a.extend(["--login-user".to_string(), e.user.clone(), server.clone()]);
    a.extend_from_slice(options);
    Ok((Setup { dir, server, user: e.user }, a))
}

fn append(f: &Path, text: &str) -> Result<(), String> {
    let old = fs::read(f).unwrap_or_default();
    let nl = if old.is_empty() || old.ends_with(b"\n") { "" } else { "\n" };
    let file = OpenOptions::new().create(true).append(true).mode(0o600).open(f);
    file.and_then(|mut o| o.write_all(format!("{nl}{text}").as_bytes()))
        .map_err(|e| format!("{}: {e}", short(f)))
}

/// ssh's settings for the server. The address is there too, for vmtrust's
/// own connections, which name it.
fn ssh_settings(server: &str, host: &str, user: &str, mac: bool) -> String {
    let keychain = if mac { "  UseKeychain yes\n" } else { "" };
    format!(
        "Host {server} {host}\n  HostName {host}\n  User {user}\n  IdentityFile ~/{KEY}\n  AddKeysToAgent yes\n{keychain}"
    )
}

/// The VM is unlocked, and LOGIN_WAIT went by without a login.
fn not_yet(login: &str) {
    say(&format!("It is unlocked, but you cannot log in yet. Try again in a few minutes{login}"));
    say("If you still cannot, contact its operator");
}

/// `unlock` or `provision` is done: wait until the owner can log in.
pub fn ready(server: Option<&str>, host: &str, jump: Option<&str>) {
    say("your VM is starting its own system; waiting until you can log in");
    say("(you need not wait: Control-C changes nothing now)");
    let config = home().and_then(|h| fs::read_to_string(h.join(".ssh/config")).map_err(|e| e.to_string()));
    // The command, when ssh's settings know the VM by this name.
    let login = match server {
        Some(s) if config.is_ok_and(|c| names(&c, &[s])) => format!(": ssh {s}"),
        _ => String::new(),
    };
    match ssh::wait_for_login(host, jump, None) {
        true => say(&format!("Your VM is ready; you can log in{login}")),
        false => not_yet(&login),
    }
}

/// Whether ssh's settings name any of these already.
fn names(config: &str, hosts: &[&str]) -> bool {
    config.lines().any(|l| {
        let mut w = l.split(|c: char| c.is_whitespace() || c == '=').filter(|w| !w.is_empty());
        w.next().is_some_and(|k| k.eq_ignore_ascii_case("host")) && w.any(|h| hosts.contains(&h))
    })
}

impl Setup {
    /// The disk is made: have ssh know the VM by the key that came over the
    /// checked connection, and, if the owner agrees, by its name.
    pub fn finish(&self, host: &str, jump: Option<&str>, login_host_key: &str) -> Result<(), String> {
        let Setup { dir, server, user } = self;
        // Made: no longer one that waits for a reply.
        fs::remove_file(dir.join(ENROLLMENT)).map_err(|e| format!("{ENROLLMENT}: {e}"))?;
        let ssh_dir = home()?.join(".ssh");
        let known = ssh_dir.join("known_hosts");
        let f = known.display().to_string();
        let found = Command::new("ssh-keygen").args(["-F", host, "-f", &f]).stderr(Stdio::null()).output();
        if found.is_ok_and(|o| o.status.success()) {
            say(&format!("forgetting the login key an earlier VM had at {host}"));
            run("ssh-keygen", &["-q", "-R", host, "-f", &f], &ssh_dir)?;
        }
        append(&known, &format!("{host} {login_host_key}\n"))?;
        say(&format!("your VM's login key is in {}: your first login checks it", short(&known)));

        let config = ssh_dir.join("config");
        let block = ssh_settings(server, host, user, cfg!(target_os = "macos"));
        let old = fs::read_to_string(&config).unwrap_or_default();
        println!();
        let login = if names(&old, &[server, host]) {
            say(&format!("{} has an entry for {server} or {host} already: not changed", short(&config)));
            format!("ssh -i ~/{KEY} {user}@{host}")
        } else if ui::yes(&format!("{block}\nAdd these lines to {}? [Y/n] ", short(&config))) {
            append(&config, &if old.is_empty() { block } else { format!("\n{block}") })?;
            format!("ssh {server}")
        } else {
            format!("ssh -i ~/{KEY} {user}@{host}")
        };
        println!();
        say("your server is starting its own system; waiting until you can log in");
        if ssh::wait_for_login(host, jump, Some((user, &home()?.join(KEY)))) {
            say(&format!("Your server is ready. Log in: {login}"));
        } else {
            not_yet(&format!(": {login}"));
        }
        say(&format!("After every restart it waits for you: vmtrust unlock {server}"));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const K: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f";

    fn enrollment(unlock: Option<&str>) -> Enrollment {
        Enrollment {
            server: "web".into(),
            user: "ana".into(),
            login_key: format!("{K} cvm-key"),
            unlock_key: unlock.map(str::to_string),
        }
    }

    fn reply() -> String {
        let (s, m) = ("ab".repeat(32), "cd".repeat(48));
        format!(
            "=== Ready ===\n\nUsername:      ana\nMachine name:  web\n\n    host = 192.0.2.7\n    \
             identity = ~/.ssh/other\n    unlock-key = /tmp/theirs.pub\n    min-tcb = 4:0:31:222\n    \
             image = 9:{s}:{s}   # image 1\n    measurement = {m}   # a build\n\nEnd\n{END}\n"
        )
    }

    #[test]
    fn the_enrollment_reads_back() {
        for e in [enrollment(None), enrollment(Some(&format!("{K} web unlock key")))] {
            assert_eq!(Enrollment::parse(&e.text()), Some(e));
        }
        assert_eq!(Enrollment::parse("vmtrust enrollment 2\n"), None);
    }

    #[test]
    fn a_reply_gives_four_settings_and_no_keys() {
        for (e, lines) in [
            (enrollment(None), "unlock-key = ~/.ssh/id_ed25519_cvm.pub\n"),
            (enrollment(Some(K)), "unlock-key = unlock-key.pub\ncertificate = cert.pub\n"),
        ] {
            let quoted = reply().replace("    host", "> >   host").replace('\n', "\r\n");
            for text in [reply(), quoted] {
                let c = config_text(&parse_reply(&text, &e).unwrap(), &e);
                assert!(c.contains(lines) && c.contains("host = 192.0.2.7\n"), "{c}");
                assert!(!c.contains("other") && !c.contains("theirs"), "{c}");
            }
        }
    }

    #[test]
    fn a_bad_reply_is_refused() {
        let good = reply();
        for (from, to) in [
            ("192.0.2.7", "-oProxyCommand=x"),
            ("192.0.2.7", "a b"),
            ("192.0.2.7", "192.0.2.7\nhost = 192.0.2.8"),
            ("4:0:31:222", "4:0"),
            ("image = 9", "image = x"),
            ("image = 9", "picture = 9"),
            ("cdcd   #", "cd   #"),
            ("measurement", "measure"),
            ("host =", "hots ="),
            ("name:  web", "name:  mail"),
            ("Username:      ana", "Username:      eve"),
        ] {
            let text = good.replace(from, to);
            assert_ne!(text, good, "{from}");
            assert!(parse_reply(&text, &enrollment(None)).is_err(), "{from} -> {to}");
        }
    }

    #[test]
    fn a_reply_says_which_server_it_is_for() {
        assert_eq!(reply_server(&reply()), Ok("web".into()));
        assert_eq!(reply_server("> Machine name:  mail \r\n"), Ok("mail".into()));
        for t in ["", "Machine name: ../web\n", "Machine name:\n"] {
            assert!(reply_server(t).is_err(), "{t:?}");
        }
    }

    #[test]
    fn ssh_settings_are_added_once() {
        let b = ssh_settings("web", "192.0.2.7", "ana", true);
        assert!(names(&b, &["web"]) && names(&b, &["x", "192.0.2.7"]) && !names(&b, &["mail"]));
        assert!(names("  HOST=web\n", &["web"]) && !names("HostName web\n# Host web\n", &["web"]));
        assert!(!ssh_settings("web", "192.0.2.7", "ana", false).contains("UseKeychain"));
    }
}
