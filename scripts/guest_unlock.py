"""Emit /init for two disposable, networkless guest boots. Never a host setup script."""


def unlock_init(phase):
    if phase not in ("unlock-enroll", "unlock-cold"):
        raise ValueError("unexpected guest phase")
    common = r"""#!/bin/sh
set -eu
[ "$$" = 1 ] && [ "$0" = /init ] && [ ! -e /proc/cmdline ] && [ ! -e /sys/block ] || exit 99
umask 077
export PATH=/bin:/sbin:/tools
ulimit -c 0
fail() {
    trap - 0
    echo OUTPOST_GUEST_ERROR
    /bin/busybox poweroff -f
    exit 97
}
/bin/busybox mount -t proc proc /proc
IFS= read -r boot < /proc/cmdline
set -f
for option in $boot; do
    case "$option" in
      outpost_vm_fixture=1|outpost_vm_mode=unlock|outpost_vm_stage=@STAGE@) ;;
      outpost_vm_*) exit 99 ;;
    esac
done
set +f
/bin/busybox grep -qw 'outpost_vm_fixture=1' /proc/cmdline
/bin/busybox grep -qw 'outpost_vm_mode=unlock' /proc/cmdline
/bin/busybox grep -qw 'outpost_vm_stage=@STAGE@' /proc/cmdline
trap fail 0
trap 'exit 1' HUP INT TERM
/bin/busybox mount -t sysfs sysfs /sys
/bin/busybox mount -t devtmpfs devtmpfs /dev
@MODULES@
echo "OUTPOST_GUEST_BOOT @STAGE@ $(/bin/busybox cat /proc/sys/kernel/random/boot_id)"
# Both disks must be the new files attached by this specific harness.
for i in 1 2 3 4 5 6 7 8 9 10; do
    if [ -b /dev/vda ] && [ -b /dev/vdb ]; then break; fi
    /bin/busybox sleep 1
done
[ -b /dev/vda ] && [ -b /dev/vdb ] || fail
for disk in vda vdb; do
    [ "$(/bin/busybox readlink -f /sys/block/$disk/device/driver)" = /sys/bus/virtio/drivers/virtio_blk ]
    [ "$(/bin/busybox cat /sys/block/$disk/ro)" = 0 ]
    for entry in /sys/block/$disk/holders/* /sys/block/$disk/$disk*; do
        [ ! -e "$entry" ]
    done
done
[ ! -e /dev/vdc ]
[ ! -e /sys/block/vda/vda1 ] && [ ! -e /sys/block/vdb/vdb1 ] || fail
[ "$(/bin/busybox cat /sys/block/vda/size)" = 4194304 ]
[ "$(/bin/busybox cat /sys/block/vdb/size)" = 131072 ]
[ "$(/bin/busybox cat /sys/block/vda/serial)" = outpost-data-1 ]
[ "$(/bin/busybox cat /sys/block/vdb/serial)" = outpost-identity-1 ]
[ ! -e /dev/dm-0 ]
/bin/busybox mkdir -p /run/cryptsetup /dev/mapper /private
export OUTPOST_VM_GUEST=1 GOMAXPROCS=1 GOMEMLIMIT=96MiB
check() {
    export OUTPOST_VM_PHASE="$1"
    /tools/worker.test -test.run '^TestVMUnlockFixture$' -test.v -test.count=1 -test.timeout=2m
}
open_volume() {
    /tools/cryptsetup open --type luks2 --key-file "$1" /dev/vda outpost-test
    for i in 1 2 3 4 5 6 7 8 9 10; do
        if [ -b /dev/dm-0 ] && [ -r /sys/block/dm-0/dm/name ]; then break; fi
        /bin/busybox sleep 1
    done
    [ -b /dev/dm-0 ]
    [ "$(/bin/busybox cat /sys/block/dm-0/dm/name)" = outpost-test ]
    /tools/cryptsetup status outpost-test >/dev/null
}
mount_volume() {
    /bin/busybox mount -t ext4 -o rw,nodev,nosuid /dev/dm-0 /mnt/data
    /bin/busybox grep -q ' /mnt/data ext4 rw,' /proc/mounts
    echo OUTPOST_GUEST_VOLUME mounted
}
"""
    enroll = r"""
# Generate the disposable key in the first guest. It never enters arguments or logs.
/tools/mke2fs -q -t ext4 -b 4096 -E lazy_itable_init=0,lazy_journal_init=0 /dev/vdb
/bin/busybox mount -t ext4 -o rw,nodev,nosuid,noexec /dev/vdb /private
/bin/busybox chmod 700 /private
[ ! -e /private/volume.key ]
/bin/busybox dd if=/dev/urandom of=/run/key bs=64 count=1 2>/dev/null
[ "$(/bin/busybox stat -c %s /run/key)" = 64 ]
/tools/cryptsetup luksFormat --type luks2 --batch-mode --key-file /run/key --pbkdf argon2id --pbkdf-memory 65536 --pbkdf-parallel 1 /dev/vda
open_volume /run/key
/tools/mke2fs -q -t ext4 -b 4096 -E lazy_itable_init=0,lazy_journal_init=0 /dev/dm-0
mount_volume
check unlock-enroll
/bin/busybox cp /run/key /private/volume.key
/bin/busybox chmod 600 /private/volume.key
"""
    cold = r"""
/bin/busybox mount -t ext4 -o ro,noload,nodev,nosuid,noexec /dev/vdb /private
/tools/cryptsetup isLuks --type luks2 /dev/vda
[ ! -e /dev/dm-0 ]
/bin/busybox mkdir -m 700 /mnt/data/volume
echo OUTPOST_GUEST_VOLUME locked
check unlock-locked
open_volume /private/volume.key
echo OUTPOST_GUEST_VOLUME unmounted
check unlock-unmounted
mount_volume
check unlock-status
"""
    finish = r"""
/bin/busybox sync
/bin/busybox umount /mnt/data
/tools/cryptsetup close outpost-test
for i in 1 2 3 4 5 6 7 8 9 10; do
    if [ ! -e /dev/dm-0 ] && [ ! -e /sys/block/dm-0 ]; then break; fi
    /bin/busybox sleep 1
done
[ ! -e /sys/block/dm-0 ]
[ ! -e /dev/dm-0 ]
/bin/busybox umount /private
/bin/busybox sync
echo OUTPOST_GUEST_DONE @STAGE@
trap - 0
/bin/busybox poweroff -f
"""
    return (common + (enroll if phase == "unlock-enroll" else cold) + finish).replace("@STAGE@", phase)
