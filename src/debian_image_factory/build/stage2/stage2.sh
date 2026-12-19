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
# Each source in turn puts a file in /run/factory, in RAM (the installer may erase every disk, so nothing stays
# mounted from one), and its sha256 is checked before anything is mounted. A file that does not match is deleted and
# the next source is tried; when all fail the script exits 1. A file is never written over: each run downloads to a
# name of its own and a file that matches is renamed to another, which is what is mounted, so a loop mount that was
# detached lazily and still reads an earlier file never sees it change.
#   esp     factory/stage2-<first 16 hex digits of the digest>.squashfs on an EFI system partition, read-only
#   remote  the driver STAGE2_REMOTE names: a function remote_<driver> below. github:<owner>/<repository> is the
#           asset stage2.squashfs of the repository's release stage2-<first 16 hex digits of the digest>
#   push    waits, without a limit, until someone puts the file there (write stage2.squashfs.part, then rename).
#           /run/factory/stage2.waiting says the wait has begun: it holds the digest, or "refused <digest>" after
#           a file that did not match
#
# Only one run works at a time: /run/factory/stage2.lock (flock) is taken before anything is mounted or unmounted,
# and a run that cannot get it within FACTORY_LOCK_WAIT seconds (20) says who holds it and leaves everything as it is.
# The file that matches is mounted at /run/factory/stage2 and an overlay goes on each top-level directory: stage 1
# first, so its own files win, stage 2 below it, writes in RAM. Then systemd and udev read what stage 2 added.
# /run/factory/stage2.done holds the digest once all of it is in place.
#
# It needs POSIX sh, coreutils, util-linux (flock, lsblk, mount), kmod, udev and systemd, and curl with CA certificates for the remote.
# Run again with the same digest it does nothing. A run that fails unmounts what it mounted. Disks are only read.
#
# For tests: FACTORY_ROOT (empty in an installer) prefixes every path, FACTORY_PUSH_WAIT bounds the wait of the push
# source in seconds and FACTORY_LOCK_WAIT the wait for the lock.
set -eu

R=${FACTORY_ROOT:-}
run=$R/run/factory
lower=$run/stage2
over=$run/overlay
marker=$run/stage2.done
esp=$run/esp
waiting=$run/stage2.waiting
img=$run/stage2.squashfs
lock=$run/stage2.lock
dl=$run/stage2.$$.download
final=$run/stage2-$$.squashfs
cand=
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
    rm -f "$dl"
    if [ "$ok" != 1 ]; then
        oops "failed, unmounting what was mounted"
        unmount_all
        rm -f "$final"
    fi
}

# The push source's state, written whole or not at all.
set_waiting() {
    printf '%s\n' "$1" >"$waiting.new"
    mv "$waiting.new" "$waiting"
}

# Check the file a source gave, at $cand. One that does not match is deleted, its digest left in $got.
check_img() {
    got=$(sha256sum "$cand")
    got=${got%% *}
    if [ "$got" = "$want" ]; then
        return 0
    fi
    oops "$1 gave $got, not $want: refused"
    rm -f "$cand"
    return 1
}

# The sources. Each puts the file at $cand and returns 0, or says why it cannot in $why and returns 1. esp and remote
# write to $dl, a name only this run has; push waits for the file at $img.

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
        if [ -f "$esp/$name" ] && cp "$esp/$name" "$dl"; then
            copied=1
        fi
        umount "$esp" || umount -l "$esp" || true
        if [ "$copied" = 1 ]; then
            return 0
        fi
    done
    rm -f "$dl"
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
    if ! curl -fsSL --connect-timeout 20 --max-time 300 --retry 2 --retry-max-time 300 -o "$dl" "$url"; then
        rm -f "$dl"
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

# One run at a time, before anything is mounted or unmounted: the unit that waits for a pushed file and a run by hand
# would otherwise mount twice, and the one that fails would unmount what the other mounted. A run that does not get
# the lock has done nothing and cleans up nothing (the trap is set below it). The lock is the open file on fd 9, which
# goes when the script ends.
if ! command -v flock >/dev/null 2>&1; then
    oops "flock (util-linux) is needed and was not found"
    exit 1
fi
mkdir -p "$run"
exec 9>"$lock"
if ! flock -w "${FACTORY_LOCK_WAIT:-20}" 9; then
    held=
    if [ -r "$waiting" ]; then
        read -r held <"$waiting" || :
    fi
    oops "another run of stage2.sh holds $lock${held:+ (waiting: $held)}: not starting a second, nothing was changed"
    exit 1
fi
trap 'exit 1' HUP INT TERM # so that the cleanup below runs when the unit is stopped

if [ -r "$marker" ] && [ "$(cat "$marker")" = "$want" ]; then
    say "mounted already ($want)"
    exit 0
fi

trap finish EXIT
ok=0
# What an earlier run mounted goes first, and the files it left. A file that a lazily detached mount still reads
# is unlinked, never written over: the mount keeps what it has open.
unmount_all
rm -f "$run"/stage2-*.squashfs "$run"/stage2.*.download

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
        rm -f "$dl"
        if "get_$src"; then
            cand=$dl
            if [ "$src" = push ]; then
                cand=$img
            fi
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
mv "$cand" "$final" # a name of its own for this run: what is mounted is never written again

# A module built into the kernel is no error here: the mount tells.
for mod in loop squashfs overlay; do
    modprobe -q "$mod" || true
done

mkdir -p "$lower" "$over"
mount -t squashfs -o ro,loop "$final" "$lower"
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
