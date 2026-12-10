#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

typedef void (^CNDPhysicalBluetoothIOUserEthernetSelectorProbeCompletion)(
    NSDictionary<NSString *, id> *report);

BOOL CNDPhysicalBluetoothIOUserEthernetSelectorProbeIsSupported(
    NSString * _Nullable * _Nullable reasonOut);
BOOL CNDPhysicalBluetoothIOUserEthernetSelectorProbeIsRunning(void);

/// Exact physical iPhone17,2 / 23A341 experiment. Reuses the established
/// one-thread bluetoothd identity RemoteCall session and its post-arm
/// CoreBluetooth state handshake, opens IOUserEthernetResource inside the
/// genuine entitlement-bearing target, then invokes only external-method
/// selector 0 through the shared bounded stack-argument RemoteCall ABI.
/// Success requires a nonzero controller cookie, exactly one newly observed
/// IOUserEthernetInterface with the unique probe name prefix whose registry ID
/// equals that cookie, and verified disappearance of that exact interface
/// after IOServiceClose. If IOMACAddress is exposed, it must match the per-run
/// address; absence of that optional registry property is recorded, not fatal.
/// For exactly that selector call, the probe snapshots an aligned 32-byte
/// callback-source GOT region, verifies the pinned load/PACIA/store producer,
/// changes only the first qword to an existing BTI return-ENOEXEC entry, and
/// requires exact armed readback. It restores and verifies all 32 original
/// bytes immediately after the call, before cookie readback, registry polling,
/// callback observation, or triggering, then verifies the region again as the
/// first cleanup action. Checked KRW reads require the new PAC-encoded +0x2a8
/// if_check_multi field to strip to that chosen entry. Inside the already-bound
/// bluetoothd thread, exact-ifindex MCAST_JOIN_GROUP requests must produce a
/// one-bit EINVAL/ENOEXEC differential while the PF_INET protocol bucket is
/// empty. The callback field is never written. This is bounded fixed-ABI
/// chosen-PC evidence only, not chosen registers, general kcall, a PAC oracle,
/// task control, or executable-memory admission.
void CNDPhysicalBluetoothIOUserEthernetSelectorProbeRun(
    CNDPhysicalBluetoothIOUserEthernetSelectorProbeCompletion completion);

NS_ASSUME_NONNULL_END
