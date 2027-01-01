#!/bin/sh
# master/setup.sh — the settings every new VM starts with. Run by build.sh
# inside the image's own root, as its last step. Everything here is the same
# for every VM: what is one VM's own (host keys, machine ID, hostname, the
# owner's account and key, the disk's line in crypttab) is made inside that
# VM, by stage 0, after the image has been copied to its encrypted disk.
set -eu

# Updates come from Ubuntu's ordinary archive, not the dated snapshot the
# image was built from.
rm -f /etc/apt/sources.list /etc/apt/sources.list.d/*
cat > /etc/apt/sources.list.d/ubuntu.sources <<'EOF'
Types: deb
URIs: http://archive.ubuntu.com/ubuntu/
Suites: resolute resolute-updates
Components: main restricted universe multiverse
Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg

Types: deb
URIs: http://security.ubuntu.com/ubuntu/
Suites: resolute-security
Components: main restricted universe multiverse
Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg
EOF

# The root file system, by the name stage 0 has the VM open it under.
echo '/dev/mapper/vmroot / ext4 defaults,errors=remount-ro 0 1' > /etc/fstab
echo '# stage 0 writes the disk here when it makes this VM' > /etc/crypttab

cat > /etc/netplan/50-dhcp.yaml <<'EOF'
network:
  version: 2
  ethernets:
    any:
      match: {name: "e*"}
      dhcp4: true
      dhcp-identifier: mac
EOF
chmod 600 /etc/netplan/50-dhcp.yaml

sed -i 's/^# *\(en_US.UTF-8 UTF-8\)/\1/' /etc/locale.gen
locale-gen >/dev/null
echo 'LANG=en_US.UTF-8' > /etc/default/locale
ln -sf /usr/share/zoneinfo/Etc/UTC /etc/localtime
echo Etc/UTC > /etc/timezone

# Login by SSH key only.
printf 'PasswordAuthentication no\nKbdInteractiveAuthentication no\nPermitRootLogin no\n' \
    > /etc/ssh/sshd_config.d/90-hardening.conf

# The host controls the console for the VM's whole life, so nothing in the VM
# takes input from it: no login prompt, no SysRq keys, and no shell when a
# start fails, which powers the VM off instead, after telling the host to
# leave it off.
systemctl mask getty@.service serial-getty@.service autovt@.service \
    console-getty.service container-getty@.service debug-shell.service 2>/dev/null
echo 'kernel.sysrq = 0' > /etc/sysctl.d/90-vmtrust-no-sysrq.conf
for u in emergency rescue; do
    mkdir -p "/etc/systemd/system/$u.service.d"
    cat > "/etc/systemd/system/$u.service.d/90-vmtrust-no-console-shell.conf" <<'EOF'
[Service]
ExecStartPre=-/bin/sh -c "echo staydown > /dev/virtio-ports/org.vmtrust.staydown"
ExecStart=
ExecStart=/usr/bin/systemctl --force poweroff
ExecStopPost=
EOF
done

# A plain poweroff or reboot starts the VM again. These two ask the host for
# something else first, over a channel only root can write.
cat > /usr/local/sbin/cvm-poweroff <<'EOF'
#!/bin/sh
# Stop this VM and STAY stopped. (Plain poweroff/reboot auto-relaunch.)
echo staydown > /dev/virtio-ports/org.vmtrust.staydown || {
    echo "cvm-poweroff: cannot write the stay-down channel - run as root: sudo cvm-poweroff. NOT powering off." >&2
    exit 1
}
exec systemctl poweroff
EOF
cat > /usr/local/sbin/cvm-restage <<'EOF'
#!/bin/sh
# Move this VM to another unlock system (stage 0) build, and reboot into it.
# usage: sudo cvm-restage <build>, a build named in the site's stage0/measurements.txt.
# Add that build's measurement to your unlock tool's config first.
b="$1"
case "$b" in ""|*[!0-9A-Za-z.-]*) echo "usage: sudo cvm-restage <build>, a build named in measurements.txt" >&2; exit 1 ;; esac
echo "stage0 $b" > /dev/virtio-ports/org.vmtrust.staydown || {
    echo "cvm-restage: cannot write the host channel - run as root: sudo cvm-restage $b. NOT rebooting." >&2
    exit 1
}
echo "cvm-restage: rebooting into $b. Unlock as usual; your unlock tool checks the new measurement."
exec systemctl reboot
EOF
chmod 755 /usr/local/sbin/cvm-poweroff /usr/local/sbin/cvm-restage

# Stage 0 starts the VM's own kernel, so there is no bootloader, and kernel
# packages, which recommend one, must not bring one.
cat > /etc/apt/preferences.d/90vmtrust-no-bootloader <<'EOF'
Package: grub* shim* lilo
Pin: release *
Pin-Priority: -1
EOF
# An update never stops at a full-screen question about the kernel.
mkdir -p /etc/needrestart/conf.d
echo '$nrconf{kernelhints} = 0;' > /etc/needrestart/conf.d/vmtrust.conf

# The start-up image must be able to open the disk, though there is no disk
# here for its hooks to notice, and to check the file system on it.
echo 'CRYPTSETUP=y' >> /etc/cryptsetup-initramfs/conf-hook
echo 'FSTYPE=ext4' > /etc/initramfs-tools/conf.d/vmtrust-root
update-initramfs -u -k all

# Nothing that differs from one build, or one VM, to the next.
rm -rf /etc/ssh/ssh_host_* /var/lib/dbus/machine-id /var/cache/ldconfig/aux-cache \
    /var/lib/systemd/random-seed /var/lib/systemd/credential.secret \
    /var/lib/apt/lists/* /var/cache/apt/*.bin /var/cache/debconf/*-old /var/lib/dpkg/*-old \
    /etc/passwd- /etc/group- /etc/shadow- /etc/gshadow- /etc/subuid- /etc/subgid-
find /var/log -type f -delete
find /var/cache/man -type f -delete    # a search index; a daily job makes it again
: > /etc/machine-id
: > /etc/hostname
ln -sf ../run/systemd/resolve/stub-resolv.conf /etc/resolv.conf
