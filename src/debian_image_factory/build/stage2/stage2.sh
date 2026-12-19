#!/bin/sh
# Find stage 2 of this installer, check it and mount it. Stage 1 (the RAM disk that is running) carries this
# script and runs it at boot through factory-stage2.service; run by hand it does the same.
#
# Stage 1 is what boots, reaches the network and answers logins. Everything else is stage 2, one squashfs whose
# paths are relative to / and lie under top-level directories that stage 1 has too (usr, maybe var).
#
# The build writes /etc/factory/stage2.env into stage 1:
#   STAGE2_SHA256   the digest of the one stage 2 this stage 1 takes
#   STAGE2_TOP      the top-level directories stage 2 adds files to, "usr var"
#   STAGE2_SOURCES  where to look for it, in order, "esp remote push"
#   STAGE2_REMOTE   <driver>:<argument>, "github:example/images" (absent when the definition names none)
# /etc/factory/stage2.sources (one line), when present, replaces STAGE2_SOURCES: whoever boots stage 1 can add it
# to the RAM disk to restrict or reorder the sources.
#
# Each source in turn puts a file at /run/factory/stage2.squashfs, in RAM (the installer may erase every disk, so
# nothing stays mounted from one), and its sha256 is checked before anything is mounted. A file that does not
# match is deleted and the next source is tried; when all fail the script exits 1.
#   esp     factory/stage2-<first 16 hex digits of the digest>.squashfs on an EFI system partition, read-only
#   remote  the driver STAGE2_REMOTE names: a function remote_<driver> below. github:<owner>/<repository> is the
#           asset stage2.squashfs of the repository's release stage2-<first 16 hex digits of the digest>
#   push    waits, without a limit, until someone puts the file there (write stage2.squashfs.part, then rename).
#           /run/factory/stage2.waiting says the wait has begun: it holds the digest, or "refused <digest>" after
#           a file that did not match
#
# The file that matches is mounted at /run/factory/stage2 and an overlay goes on each top-level directory: stage 1
# first, so its own files win, stage 2 below it, writes in RAM. Then systemd and udev read what stage 2 added.
# /run/factory/stage2.done holds the digest once all of it is in place.
#
# It needs POSIX sh, coreutils, util-linux, kmod, udev and systemd, and curl with CA certificates for the remote.
# Run again with the same digest it does nothing. A run that fails unmounts what it mounted. Disks are only read.
#
# For tests: FACTORY_ROOT (empty in an installer) prefixes every path, and FACTORY_PUSH_WAIT bounds the wait of
# the push source in seconds.
set -eu

R=${FACTORY_ROOT:-}
run=$R/run/factory
lower=$run/stage2
over=$run/overlay
marker=$run/stage2.done
esp=$run/esp
waiting=$run/stage2.waiting
img=$run/stage2.squashfs
esp_type=c12a7328-f81f-11d2-ba4b-00a0c93ec93b
ok=1
why=
got=

say() {
    echo "stage2: $*"
}

oops() {
    echo "stage2: $*" >&2
}

# Whether a filesystem of type $1 is mounted at $2.
mounted() {
    [ -r "$R/proc/mounts" ] || return 1
    while read -r _ where type _; do
        if [ "$where" = "$2" ] && [ "$type" = "$1" ]; then
            return 0
        fi
    done <"$R/proc/mounts"
    return 1
}

# Unmount what an earlier run left: the overlays, then the squashfs. One that is busy is detached lazily.
unmount_all() {
    rm -f "$marker"
    for top in $tops; do
        tries=0
        while mounted overlay "$R/$top" && [ "$tries" -lt 8 ]; do
            umount "$R/$top" 2>/dev/null || umount -l "$R/$top" || true
            tries=$((tries + 1))
        done
    done
    if mounted squashfs "$lower"; then
        umount "$lower" 2>/dev/null || umount -l "$lower" || true
    fi
}

finish() {
    if [ "$ok" != 1 ]; then
        oops "failed, unmounting what was mounted"
        unmount_all
    fi
}

# The push source's state, written whole or not at all.
set_waiting() {
    printf '%s\n' "$1" >"$waiting.new"
    mv "$waiting.new" "$waiting"
}

# Check the file a source gave. One that does not match is deleted, its digest left in $got.
check_img() {
    got=$(sha256sum "$img")
    got=${got%% *}
    if [ "$got" = "$want" ]; then
        return 0
    fi
    oops "$1 gave $got, not $want: refused"
    rm -f "$img"
    return 1
}

# The sources. Each puts the file at $img and returns 0, or says why it cannot in $why and returns 1.

get_esp() {
    for mod in vfat fat nls_cp437 nls_ascii; do
        modprobe -q "$mod" || true
    done
    # a disk shows up only once udev has gone through the devices found at boot
    udevadm settle --timeout=60 2>/dev/null || true
    devs=$(lsblk -rno PATH,PARTTYPE 2>/dev/null | while read -r dev type; do
        if [ "${type:-}" = "$esp_type" ]; then
            echo "$dev"
        fi
    done) || devs=
    if [ -z "$devs" ]; then
        why="no EFI system partition"
        return 1
    fi
    name=factory/stage2-$short.squashfs
    mkdir -p "$esp"
    copied=0
    for dev in $devs; do
        if ! mount -t vfat -o ro "$dev" "$esp" 2>/dev/null; then
            continue
        fi
        if [ -f "$esp/$name" ] && cp "$esp/$name" "$img"; then
            copied=1
        fi
        umount "$esp" || umount -l "$esp" || true
        if [ "$copied" = 1 ]; then
            return 0
        fi
    done
    rm -f "$img"
    why="no $name on an EFI system partition"
    return 1
}

# A system that has its address by DHCP may have no resolv.conf: write one from the leases networkd holds.
write_resolv() {
    if [ -s "$R/etc/resolv.conf" ]; then
        return 0
    fi
    text=
    for lease in "$R"/run/systemd/netif/leases/*; do
        [ -r "$lease" ] || continue
        while read -r line; do
            case $line in
            DNS=*)
                for server in ${line#DNS=}; do
                    text="${text}nameserver $server
"
                done
                ;;
            esac
        done <"$lease"
    done
    if [ -n "$text" ]; then
        rm -f "$R/etc/resolv.conf"
        printf '%s' "$text" >"$R/etc/resolv.conf"
        say "remote: resolv.conf written from the DHCP lease"
    fi
}

# One function per remote driver, called as remote_<driver> <argument>.
remote_github() {
    url=https://github.com/$1/releases/download/stage2-$short/stage2.squashfs
    say "remote: $url"
    # Bounded, so a network that drops packets hands over to the next source in about ten minutes.
    if ! curl -fsSL --connect-timeout 20 --max-time 300 --retry 2 --retry-max-time 300 -o "$img" "$url"; then
        rm -f "$img"
        why="curl could not get $url"
        return 1
    fi
}

get_remote() {
    if [ -z "${STAGE2_REMOTE:-}" ]; then
        why="no remote is configured"
        return 1
    fi
    driver=${STAGE2_REMOTE%%:*}
    case $driver in
    github) ;;
    *)
        why="no driver $driver"
        return 1
        ;;
    esac
    online=$(command -v systemd-networkd-wait-online || echo /usr/lib/systemd/systemd-networkd-wait-online)
    if [ -x "$online" ]; then
        "$online" --any --timeout=60 || true
    fi
    write_resolv
    "remote_$driver" "${STAGE2_REMOTE#*:}"
}

get_push() {
    set_waiting "$state"
    say "push: waiting for $img ($state)"
    waited=0
    while [ ! -e "$img" ]; do
        if [ -n "${FACTORY_PUSH_WAIT:-}" ] && [ "$waited" -ge "$FACTORY_PUSH_WAIT" ]; then
            why="nothing pushed in $waited s"
            return 1
        fi
        sleep 1
        waited=$((waited + 1))
    done
}

if [ "$#" -ne 0 ]; then
    echo "usage: sh stage2.sh" >&2
    exit 2
fi
if [ ! -r "$R/etc/factory/stage2.env" ]; then
    oops "/etc/factory/stage2.env is missing"
    exit 1
fi
# shellcheck disable=SC1091  # the build writes it
. "$R/etc/factory/stage2.env"
if [ -r "$R/etc/factory/stage2.sources" ]; then
    read -r STAGE2_SOURCES <"$R/etc/factory/stage2.sources" || :
fi
want=${STAGE2_SHA256:?}
tops=${STAGE2_TOP:?}
short=$(echo "$want" | cut -c1-16)

mkdir -p "$run"
if [ -r "$marker" ] && [ "$(cat "$marker")" = "$want" ]; then
    say "mounted already ($want)"
    exit 0
fi

# What an earlier run mounted goes first: the file is its backing store, and a source may write it again.
unmount_all
trap finish EXIT
ok=0

state=$want
found=
for src in ${STAGE2_SOURCES:-}; do
    case $src in
    esp | remote | push) ;;
    *)
        say "$src: no such source, next"
        continue
        ;;
    esac
    while :; do
        why=
        if "get_$src"; then
            if check_img "$src"; then
                found=$src
                break 2
            fi
            if [ "$src" = push ]; then
                state="refused $got" # whoever pushes reads this and sends it again
                continue
            fi
        else
            say "$src: $why, next"
        fi
        break
    done
done
if [ -z "$found" ]; then
    oops "no source gave a stage 2 with digest $want"
    exit 1
fi
say "using the $found source"

# A module built into the kernel is no error here: the mount tells.
for mod in loop squashfs overlay; do
    modprobe -q "$mod" || true
done

mkdir -p "$lower" "$over"
mount -t squashfs -o ro,loop "$img" "$lower"
for top in $tops; do
    if [ ! -d "$R/$top" ] || [ ! -d "$lower/$top" ]; then
        oops "/$top is not a directory of both stages"
        exit 1
    fi
    mkdir -p "$over/$top/upper" "$over/$top/work"
    mount -t overlay overlay \
        -o "lowerdir=$R/$top:$lower/$top,upperdir=$over/$top/upper,workdir=$over/$top/work" "$R/$top"
done

# What stage 2 added is read now: units, udev rules, and the modules and firmware of devices stage 1 could not drive.
systemctl daemon-reload
udevadm control --reload
udevadm trigger --action=add
udevadm settle --timeout=120 || oops "udev still has events queued after 120 s"

echo "$want" >"$marker.new"
mv "$marker.new" "$marker"
rm -f "$waiting"
ok=1
say "mounted ($want): $tops"
