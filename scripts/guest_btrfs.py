"""Generate the initramfs entry point for the disposable Btrfs guest."""


def btrfs_init() -> str:
    """Return guest-only /init. The image builder supplies the pinned modules."""
    return r"""#!/bin/sh
# Never mount, format or power off from a regular shell or a running system.
if [ "$$" != 1 ] || [ "$0" != /init ] || [ -e /proc/cmdline ] || [ -e /sys/block ]; then
    echo OUTPOST_GUEST_ERROR
    exit 1
fi

mounted=0
failed() {
    trap - 0
    set +e
    echo OUTPOST_GUEST_ERROR
    if [ "$mounted" = 1 ]; then
        /bin/busybox sync
        /bin/busybox umount /mnt/data
    fi
    /bin/busybox poweroff -f
    exit 1
}
set -eu
umask 077
ulimit -c 0
export PATH=/bin:/sbin LC_ALL=C
/bin/busybox mount -t proc proc /proc
IFS= read -r boot < /proc/cmdline
fixture=0
mode=0
set -f
for option in $boot; do
    case "$option" in
        outpost_vm_fixture=1) [ "$fixture" = 0 ]; fixture=1 ;;
        outpost_vm_mode=btrfs) [ "$mode" = 0 ]; mode=1 ;;
        outpost_vm_fixture|outpost_vm_fixture=*|outpost_vm_mode|outpost_vm_mode=*) exit 1 ;;
    esac
done
set +f
[ "$fixture" = 1 ]
[ "$mode" = 1 ]
trap failed 0
trap 'exit 1' HUP INT TERM
/bin/busybox mount -t sysfs sysfs /sys
/bin/busybox mount -t devtmpfs devtmpfs /dev
[ -r /proc/sys/kernel/random/boot_id ]
@MODULES@
echo "OUTPOST_GUEST_BOOT btrfs $(/bin/busybox cat /proc/sys/kernel/random/boot_id)"

# Virtio probe can finish asynchronously. Only the dedicated, whole 2 GiB
# device from the image builder is eligible. Ignore unbacked kernel devices.
for wait in 1 2 3 4 5 6 7 8 9 10; do
    if [ -b /dev/vda ] && [ -r /sys/block/vda/serial ] && [ -L /sys/block/vda/device/driver ]; then
        break
    fi
    /bin/busybox sleep 1
done
[ -b /dev/vda ]
[ ! -L /dev/vda ]
for node in /sys/block/*; do
    case "$node" in
        /sys/block/vda|/sys/block/ram[0-9]*|/sys/block/loop[0-9]*) ;;
        *) exit 1 ;;
    esac
done
for node in /sys/block/vda/vda* /sys/block/vda/holders/* /sys/block/loop*/loop/backing_file; do
    [ ! -e "$node" ]
done
driver=$(/bin/busybox readlink -f /sys/block/vda/device/driver)
serial=$(/bin/busybox cat /sys/block/vda/serial)
IFS= read -r sectors < /sys/block/vda/size
IFS= read -r readonly < /sys/block/vda/ro
[ "$driver" = /sys/bus/virtio/drivers/virtio_blk ]
[ "$serial" = outpost-data-1 ]
[ "$sectors" = 4194304 ]
[ "$readonly" = 0 ]

# The caller creates a new sparse raw image. Keep the existing-signature
# checks in mkfs enabled and do not discard any ranges before formatting.
/tools/mkfs.btrfs -q -K /dev/vda
/bin/busybox mount -t btrfs -o rw,noatime /dev/vda /mnt/data
mounted=1
/bin/busybox mkdir -m 700 /mnt/data/tmp /mnt/data/staging
/tools/btrfs subvolume create /mnt/data/source
/bin/busybox chmod 700 /mnt/data/source
printf '%s\n' outpost-btrfs-measured-v1 > /mnt/data/source/sample
/tools/btrfs filesystem sync /mnt/data
/tools/btrfs quota enable /mnt/data
/tools/btrfs quota rescan -W /mnt/data
/tools/btrfs qgroup limit 67108864 /mnt/data/source
/tools/btrfs filesystem sync /mnt/data
/bin/busybox sync

export GOMAXPROCS=1 GOMEMLIMIT=96MiB TMPDIR=/mnt/data/tmp OUTPOST_TEST_ROOT=/mnt/data
export OUTPOST_BTRFS_MEASURED=1 OUTPOST_BTRFS_MEASURED_ROOT=/mnt/data
export OUTPOST_BTRFS_MEASURED_LIMIT_BYTES=67108864
echo OUTPOST_GUEST_BTRFS_READY

# A skipped or unmatched test can exit successfully. Release only the three
# expected verbose lines from the private initramfs after checking them.
/tools/capture.test -test.run='^TestNativeBtrfsMeasuredBudgetAndReplay$' -test.v -test.count=1 -test.timeout=2m > /private/capture.out 2>&1 || {
    /bin/busybox tail -c 8192 /private/capture.out
    exit 1
}
{
    IFS= read -r run
    IFS= read -r passed
    IFS= read -r result
    extra=''
    if IFS= read -r extra || [ -n "$extra" ]; then
        exit 1
    fi
} < /private/capture.out
[ "$run" = '=== RUN   TestNativeBtrfsMeasuredBudgetAndReplay' ]
[ "$result" = PASS ]
/bin/busybox grep -Eq '^--- PASS: TestNativeBtrfsMeasuredBudgetAndReplay [(][0-9]+[.][0-9][0-9]s[)]$' /private/capture.out
printf '%s\n' "$run" "$passed" "$result"
/bin/busybox sync
/bin/busybox umount /mnt/data
mounted=0
echo 'OUTPOST_GUEST_DONE btrfs'
/bin/busybox poweroff -f
trap - 0
"""
