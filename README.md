# vmtools

The open-source tools behind attested disk unlock for AMD SEV-SNP
confidential VMs:

| Path | What it is |
|---|---|
| `attest/vmtrust` | **The unlock tool a VM's owner runs.** It asks the VM's AMD processor for a signed report, checks it (the certificate chain to AMD, the launch measurement, the policy, the server unlock key the VM was started for, and more), and only then sends the disk passphrase. |
| `attest/stage0-agent` | The program inside stage 0, the small measured system a VM boots first: it answers the unlock tool's `attest`, `unlock` and `provision` requests. It is built into stage 0's initrd by `stage0/build.sh`, never installed by anyone. |
| `attest/snp` | The library both share: report parsing, the checks, the certificates. |
| `attest/sev-snp-measure` | A Rust port of [virtee/sev-snp-measure](https://github.com/virtee/sev-snp-measure) 0.0.13, which computes a VM's expected launch measurement from its firmware, kernel, initrd and command line. Owners can use it to reproduce the measurement the unlock tool checks; same command line as the original. Apache-2.0, like the original (its `README.md`). |
| `attest/vmt-unzstd` | Decompresses a zstd file, checking every frame's checksum. Ubuntu compresses the contents of its `.deb` packages with zstd, which macOS's `tar` cannot read; this unpacks the kernel and firmware packages for the measurement. |
| `attest/fuzz` | Fuzz targets for the report and codec parsers (its own lock; development only). |
| `docs/unlock-exchange.md` | The unlock exchange between a VM's stage 0 and its owner's unlock tool, in full: what the launch fixes, how stage 0 starts, the one SSH connection, both requests and their replies byte for byte, every check, teardown, and why it holds; and how to do it all with standard commands. |
| `docs/unlock-by-hand.sh` | **The unlock without our program:** a shell script that does what `vmtrust` does with `ssh`, `openssl` and `curl`, makes the same checks and reaches the same verdict. Less convenient, and there to be read. |
| `stage0/` | Builds stage 0 (`build.sh`, from Ubuntu's archive alone: kernel, initrd, command line and a manifest with the expected measurements; `image.sh` does the building inside its root) and points a libvirt domain at a build (`install.sh`). |
| `release/` | Builds the prebuilt `vmtrust` of a release (`build.sh`), the same bytes whoever builds it. |
| `master/` | Builds the master image, the system a new VM starts as (`build.sh`): Ubuntu's packages (`packages`) and our settings (`setup.sh`), the same bytes whoever builds it. |

## Installing the unlock tool

Owners install `vmtrust` from a release tag, with the versions of every
library pinned by `Cargo.lock`:

```sh
cargo install --locked --git https://github.com/rrelph/vmtools --tag vmtools-0.7.0 vmtrust
```

(Not released yet. Up to `vmtools-0.6.0` the tool was called `vmt-unlock`, and
that is the name to install from those tags.) Naming `vmtrust` matters: the workspace builds several programs, and
`stage0-agent` is not for owners.

### Prebuilt

Releases after 0.6.0 also carry `vmtrust` ready-made: one file for Macs with
either processor, and a static one for x86_64 Linux, with their `SHA256SUMS`.
Whoever runs one trusts whoever built it, so anyone can check them:
`release/build.sh` gives the same bytes on any x86_64 Linux machine with
`rustup`. It fixes the compiler, the libraries, the linker and the folder names,
and needs nothing of Apple's: `release/macos/` lists the system functions the
Mac file calls. The release is made as a draft and published by hand, after a
build on a machine that is not GitHub's has matched it.

### Its commands

- `vmtrust new` makes the keys for a new server.
- `vmtrust setup` checks the new VM and makes its disk.
- `vmtrust unlock` checks a VM and unlocks it, after every restart.
- `vmtrust provision` is the part of `setup` that checks the VM and makes its
  disk, for an owner who made the keys and the settings by hand.

On first use it moves the settings that `vmt-unlock` kept in
`~/.config/vmt-unlock` to `~/.config/vmtrust`. It replaces nothing there, and
leaves a link in the old place.

### A new server in two commands

`vmtrust new` asks for the server's name, makes the keys its owner lacks and
prints what to enroll with; `vmtrust setup` takes the operator's reply, makes every
check, has the VM make its disk, and tells `ssh` about it. They
run only `ssh-keygen`, `ssh-add` and, on a Mac, `pbcopy`, and show the commands
that make or change a key. From the reply they take an address, a minimum
firmware version, and the accepted image and measurements, and nothing else.

## Reproducing the measurement (optional)

The unlock tool checks the VM's launch measurement against the value its
owner was sent. To compute that value themselves, owners build the
calculator and the unpacker (in every release from 0.5.0):

```sh
cargo install --locked --no-default-features --git https://github.com/rrelph/vmtools --tag vmtools-0.6.0 --root ~/vmt-measure sev-snp-measure vmt-unzstd
```

`--no-default-features` leaves out `snp-create-id-block`, the port's ID-block
tool, and the elliptic-curve code only it needs: the calculator then builds
on `sha2` alone, and `vmt-unzstd` on `ruzstd` and `twox-hash`. `--root`
keeps both in one folder, outside `~/.cargo/bin`.

The port is ours, so the original stays the independent check: it runs from
its own repository, at the v0.0.13 commit, on the Python a Mac already has
(its measurement calculator needs only Python's standard library). The
hosting operator's measurement guide walks through both. `stage0/build.sh`
computes the published measurement with the port too, built from its own
checkout: nothing in the chain installs Python or anything from PyPI.

### What a build of the workspace produces

- **`vmtrust`**, the unlock tool: the one program every owner installs.
- **`sev-snp-measure`** and **`vmt-unzstd`**, for owners who reproduce the
  measurement; and **`snp-create-id-block`**, the port's ID-block tool, which
  no guide uses (left out by `--no-default-features`).
- **`stage0-agent`**, stage 0's side of the unlock: built into stage 0's initrd
  by `stage0/build.sh`. It runs as root inside a VM's first boot and has no
  use on anyone's computer. `cargo install … vmtrust` does not build it.
- **`libder_derive-*.so`** (`.dylib` on a Mac), in `target/*/deps/`: not a
  program anyone runs, but a procedural macro, a compiled plugin that the
  Rust compiler loads while building, to write the DER-decoding code the
  X.509 certificate parser (`x509-cert`) uses. It is code from a dependency
  that runs at build time, with the build scripts listed below.
- Test binaries, with `cargo test`: `snp`, `fixtures`, `snpguest`, `guest`
  (the port's launch-digest vectors, from the original's test suite), and
  the programs' own.

## Versions

The workspace has one version, in `attest/Cargo.toml`, and every program
reports it (`--version`): a number names a release, meaning this source and
this `Cargo.lock`, not one program's changes. Releases are tagged
`vmtools-X.Y.Z`; CI fails a member that sets its own version and a tag that
does not match (`.github/scripts/check-versions.sh`). Tag only a commit whose
CI run passed: that run includes the comparison of `vmtrust` with
`docs/unlock-by-hand.sh`, without which there is no release. Tags up to
`vmt-unlock-0.5.0` predate the scheme: in those, the tool, then `vmt-unlock`,
kept its own version (0.4.0 at both `vmt-unlock-0.4.0` and `vmt-unlock-0.5.0`).

**A new version changes stage 0's measurement.** Cargo mixes each package's
version into the hashes compiled into the binary, so the stage 0 agent built
from a new release differs even where its source does not. Moving to a new
release does not by itself call for a stage 0 rebuild: the next rebuild (for
a kernel update, say) picks it up, with its new measurements.

## Building and testing

```sh
cd attest && cargo test --locked && cargo fmt --check
```

Every dependency is pinned exactly (`=` versions in `attest/Cargo.toml`, with
checksums in `Cargo.lock`). `cargo test` also runs
`docs/unlock-by-hand.sh` beside `vmtrust`, on the same good and bad
reports, and fails if they ever disagree, so it needs `bash` and `openssl`.
The port also has a differential test against
the Python original (`attest/sev-snp-measure/tests/differential.sh`; it needs
the original installed, so CI does not run it). Building compiles and runs code from some of them
at build time: build scripts (`libc`, `libm`, `num-traits`, `num-bigint-dig`,
`generic-array`, `zerocopy`, `proc-macro2`, `quote`) and one procedural macro
(`der_derive`, through `x509-cert`).

**Formatting changes measurements.** The stage 0 agent's binary, and so every
guest's launch measurement, changes with its source layout (line numbers are
compiled in), so a reformat of `attest/stage0-agent` or `attest/snp` belongs
with the stage 0 rebuild it causes. CI runs `cargo fmt --check`.

## Stage 0

`stage0/build.sh` builds stage 0 from Ubuntu's archive alone. It makes a
throwaway Ubuntu 26.04 root from the archive as it was at one moment
(`snapshot.ubuntu.com`, `--snapshot`, default now) with mmdebstrap, and runs
`stage0/image.sh` there as an unprivileged user: every file in the image,
every tool that assembles and compresses it, and the compiler that builds
the agent come from that root, never from the machine running the build. It
needs root (for mmdebstrap and the chroot) and writes a manifest that names
this repository's commit (`source.commit`), the snapshot
(`build.snapshot`), the kernel and firmware packages and where they sit in
Ubuntu's archive, every package that put a file in the image, the build
tools' versions, and the expected launch measurement per vCPU count. The
firmware is the snapshot's own `ovmf-amdsev`, and the build carries a copy
(`OVMF.amdsev.fd`), so its firmware is always one Ubuntu's archive can
supply. The same commit, snapshot and kernel give the same bytes on any
machine.
`stage0/install.sh` sets a domain's firmware (`<loader>`), kernel, initrd,
command line, `host_data` and the server unlock key in fw_cfg from a build,
so a guest boots exactly what its build's measurement was computed from. The hosting operator's
runbook (not in this repository) says when to rebuild and how to publish.

Stage 0 does not stay: once the owner has unlocked the disk, it starts the
VM's own kernel and initrd from that disk by kexec, handing the passphrase
to the VM's initramfs (`docs/unlock-exchange.md`, *After the unlock*). kexec
in an SNP guest needs the SEV feature DebugSwap, which the measurement
covers (`guest.features 0x21` in the manifest) and QEMU sets. No QEMU release
can set it yet, so `install.sh` runs such a build's guests on a QEMU built
to set it (`--debug-swap-qemu`) and tells that QEMU to.

## The master image

A new VM makes its own encrypted disk and copies the master image onto it,
checking every block against a fingerprint its owner sent
(`docs/unlock-exchange.md`, *A new VM*). The image holds no secret and
nothing that belongs to one VM, so anyone may have it, and anyone can build
it again and compare:

```sh
sudo apt install mmdebstrap ubuntu-keyring
sudo master/build.sh --out ~/master-image
```

It prints the fingerprint, `image <blocks>:<salt>:<root hash>`, which is the
same for everyone with the same copy of `master/`. It needs a 64-bit Intel or
AMD Linux machine with root, about 8 GB of disk and a few minutes; `master/build.sh`
says how the result is kept identical.

## Licence

MIT OR Apache-2.0, at your option (`LICENSE-MIT`, `LICENSE-APACHE`), except
`attest/sev-snp-measure`: a translation of IBM's Apache-2.0 Python, it is
Apache-2.0 only (`attest/sev-snp-measure/LICENSE`).
