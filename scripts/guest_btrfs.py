"""Generate the initramfs entry point for the disposable Btrfs guest."""


def btrfs_init(phase="btrfs") -> str:
    """Return guest-only /init. The image builder supplies the pinned modules."""
    if phase == "btrfs":
        stage, network, checks = "", "", _MEASURED
    elif phase == "btrfs-lifecycle":
        stage, network, checks = _STAGE, _LOOPBACK, _LIFECYCLE
    elif phase == "btrfs-pressure":
        stage, network, checks = _STAGE, _LOOPBACK, _PRESSURE
    else:
        raise ValueError("unexpected Btrfs guest phase")
    return (_PREFIX.replace("@STAGE@", stage).replace("@PHASE@", phase)
            .replace("@NETWORK@", network) + checks)


_PREFIX = r"""#!/bin/sh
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
        outpost_vm_mode=@PHASE@) [ "$mode" = 0 ]; mode=1 ;;
        outpost_vm_fixture|outpost_vm_fixture=*|outpost_vm_mode|outpost_vm_mode=*) exit 1 ;;
    esac
done
@STAGE@set +f
[ "$fixture" = 1 ]
[ "$mode" = 1 ]
trap failed 0
trap 'exit 1' HUP INT TERM
/bin/busybox mount -t sysfs sysfs /sys
/bin/busybox mount -t devtmpfs devtmpfs /dev
[ -r /proc/sys/kernel/random/boot_id ]
@MODULES@
echo "OUTPOST_GUEST_BOOT @PHASE@ $(/bin/busybox cat /proc/sys/kernel/random/boot_id)"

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

@NETWORK@# The caller creates a new sparse raw image. Keep the existing-signature
# checks in mkfs enabled and do not discard any ranges before formatting.
/tools/mkfs.btrfs -q -K /dev/vda
/bin/busybox mount -t btrfs -o rw,noatime /dev/vda /mnt/data
mounted=1
"""

_MEASURED = r"""/bin/busybox mkdir -m 700 /mnt/data/tmp /mnt/data/staging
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

_STAGE = r"""markers=''
for option in $boot; do
    case "$option" in
        outpost_vm_*) markers="$markers $option" ;;
    esac
done
[ "$markers" = ' outpost_vm_fixture=1 outpost_vm_mode=@PHASE@ outpost_vm_stage=@PHASE@' ]
"""

_LOOPBACK = r"""# The source fixture opens local mTLS listeners in a guest with -nic none.
set -- /sys/class/net/*
[ "$#" = 1 ]
[ "$1" = /sys/class/net/lo ]
/bin/busybox ifconfig lo 127.0.0.1 netmask 255.0.0.0 up

"""

_LIFECYCLE = r"""# All raw test output stays inside the private guest, even on failure.
# Each exact test emits one known completion log. Check every byte, including
# trailing data, before forwarding just RUN, the individual PASS and PASS.
check_output() {
    size=$(/bin/busybox stat -c %s /private/check.out)
    [ "$size" -le 2048 ]
    {
        IFS= read -r run
        IFS= read -r message
        IFS= read -r passed
        IFS= read -r result
    } < /private/check.out
    [ "$size" -eq "$((4 + ${#run} + ${#message} + ${#passed} + ${#result}))" ]
    [ "$run" = "=== RUN   $1" ]
    [ "$result" = PASS ]
    printf '%s\n' "$message" | /bin/busybox grep -Eq "^    $2[.]go:[1-9][0-9]*: $3$"
    printf '%s\n' "$passed" | /bin/busybox grep -Eq "^--- PASS: $1 [(][0-9]+[.][0-9][0-9]s[)]$"
    printf '%s\n' "$run" "$passed" "$result"
}

bt() {
    /tools/btrfs "$@" > /dev/null 2>&1
}

origin() {
    /tools/btrfs subvolume show "$1" > /private/live.info 2>/dev/null || return 1
    uuid=$(/bin/busybox awk '$1 == "UUID:" { print $2 }' /private/live.info) || return 1
    [ "${#uuid}" = 36 ] || return 1
    printf '%s\n' "$uuid" | /bin/busybox grep -Eq '^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$' || return 1
    printf '%s' "$uuid" | /bin/busybox tr -d '-'
}

# localfs opens each ancestor for reading. Only the fixture owner can
# traverse the leaf directories; the producer runs separately as root.
/bin/busybox chmod 755 /mnt /mnt/data
/bin/busybox mkdir -m 700 /mnt/data/producer /mnt/data/root-tmp
export GOMAXPROCS=1 GOMEMLIMIT=96MiB TMPDIR=/mnt/data/root-tmp OUTPOST_TEST_ROOT=/mnt/data/root-tmp
export OUTPOST_BTRFS_CLI=/tools/outpost OUTPOST_BTRFS_TEST_RELEASE=1 OUTPOST_BTRFS_ROOT=/mnt/data/producer
echo OUTPOST_GUEST_BTRFS_PRODUCER
/tools/capture.test -test.run='^TestNativeBtrfsProducerReusesExactKernelSnapshot$' -test.v -test.count=1 -test.timeout=2m > /private/check.out 2>&1
check_output TestNativeBtrfsProducerReusesExactKernelSnapshot btrfs_producer_linux_test \
    'real kernel removal fenced the exact snapshot; interruption recorded only observed absence on restart'
unset OUTPOST_BTRFS_CLI OUTPOST_BTRFS_TEST_RELEASE OUTPOST_BTRFS_ROOT TMPDIR OUTPOST_TEST_ROOT

prep=/mnt/data/prepared
rel=/mnt/data/release
other=/mnt/data/foreign-source
/bin/busybox mkdir -m 700 /mnt/data/user-tmp "$prep" "$rel" "$rel/staging"
bt subvolume create "$prep/live"
bt subvolume create "$rel/live"
bt subvolume create "$other"
for dir in /mnt/data/user-tmp "$prep" "$rel" "$rel/staging" "$prep/live" "$rel/live" "$other"; do
    /bin/busybox chown 65534:65534 "$dir"
    /bin/busybox chmod 700 "$dir"
done
for file in "$prep/live/private.bin" "$other/private.bin"; do
    printf '%s\n' first-version > "$file"
    /bin/busybox chown 65534:65534 "$file"
    /bin/busybox chmod 640 "$file"
done
bt subvolume snapshot -r "$prep/live" "$prep/frozen-1"
printf '%s\n' second-version > "$prep/live/private.bin"
bt subvolume snapshot -r "$prep/live" "$prep/frozen-2"
bt subvolume snapshot -r "$other" "$prep/foreign"
bt subvolume snapshot "$prep/live" "$prep/writable"
bt subvolume snapshot "$prep/live" "$prep/mutated"
# The mutation must land in a later transaction than snapshot creation.
bt filesystem sync /mnt/data
printf '%s\n' modified-after-snapshot > "$prep/mutated/private.bin"
bt filesystem sync /mnt/data
bt property set -ts "$prep/mutated" ro true
bt filesystem sync /mnt/data

OUTPOST_BTRFS_TEST_ORIGIN=$(origin "$prep/live")
export OUTPOST_BTRFS_TEST_ORIGIN
echo OUTPOST_GUEST_BTRFS_PREPARED
/tools/guest-user prepared > /private/check.out 2>&1
check_output TestPreparedBtrfsSnapshotRestoresIndependentVersions btrfs_snapshot_linux_test \
    'native readonly snapshots, parent identity and original creation time verified; two offline versions restored'
unset OUTPOST_BTRFS_TEST_ORIGIN

OUTPOST_BTRFS_RELEASE_ORIGIN=$(origin "$rel/live")
export OUTPOST_BTRFS_RELEASE_ORIGIN
echo OUTPOST_GUEST_BTRFS_RELEASE
/tools/guest-user release > /private/check.out 2>&1
check_output TestNativeReleaseTicketFollowsDurableCheckpointWithoutExecutionLease native_release_linux_test \
    'rootless source issued a replay-stable release ticket for an independently complete generation while holding its execution lease'

/bin/busybox sync
/bin/busybox umount /mnt/data
mounted=0
echo 'OUTPOST_GUEST_DONE btrfs-lifecycle'
/bin/busybox poweroff -f
trap - 0
"""

_COUNT = "(0|[1-9][0-9]{0,19})"
_QUINTET = _COUNT + "(," + _COUNT + "){4}"

_PRESSURE = r"""# Leave the source subvolume empty for the test's first measurement.
bt() {
    /tools/btrfs "$@" > /dev/null 2>&1
}

/bin/busybox mkdir -m 700 /mnt/data/tmp /mnt/data/staging
bt subvolume create /mnt/data/source
for dir in /mnt/data /mnt/data/source /mnt/data/staging /mnt/data/tmp; do
    /bin/busybox chmod 700 "$dir"
    [ "$(/bin/busybox stat -c '%u:%g:%a' "$dir")" = 0:0:700 ]
done
bt filesystem sync /mnt/data
bt quota enable /mnt/data
bt quota rescan -W /mnt/data
bt qgroup limit 67108864 /mnt/data/source
bt filesystem sync /mnt/data
/bin/busybox sync

export GOMAXPROCS=1 GOMEMLIMIT=112MiB TMPDIR=/mnt/data/tmp OUTPOST_TEST_ROOT=/mnt/data
export OUTPOST_BTRFS_PRESSURE=1
echo OUTPOST_GUEST_BTRFS_PRESSURE
/tools/sourceagent.test -test.v -test.timeout=200s -test.run='^TestBtrfsReceiverOutageRetainsMeasuredSnapshot$' > /private/check.out 2>&1

# Reject extra lines, missing final LF and bytes discarded by shell read.
size=$(/bin/busybox stat -c %s /private/check.out)
[ "$size" -le 2048 ]
{
    IFS= read -r run
    IFS= read -r message
    IFS= read -r passed
    IFS= read -r result
} < /private/check.out
[ "$size" -eq "$((4 + ${#run} + ${#message} + ${#passed} + ${#result}))" ]
[ "$run" = '=== RUN   TestBtrfsReceiverOutageRetainsMeasuredSnapshot' ]
[ "$result" = PASS ]
printf '%s\n' "$message" | /bin/busybox grep -Eq '^    btrfs_pressure_linux_test[.]go:[1-9][0-9]*: OUTPOST_GUEST_BTRFS_USAGE before=@FIVE@ held=@FIVE@ changed=@FIVE@ released=@FIVE@$'
printf '%s\n' "$passed" | /bin/busybox grep -Eq '^--- PASS: TestBtrfsReceiverOutageRetainsMeasuredSnapshot [(](0|[1-9][0-9]*)[.][0-9][0-9]s[)]$'
printf '%s\n' "$run" "${message#*: }" "$passed" "$result"
/bin/busybox sync
/bin/busybox umount /mnt/data
mounted=0
echo 'OUTPOST_GUEST_DONE btrfs-pressure'
/bin/busybox poweroff -f
trap - 0
""".replace("@FIVE@", _QUINTET)
