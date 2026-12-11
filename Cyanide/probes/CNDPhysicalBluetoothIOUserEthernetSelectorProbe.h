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
/// Checked KRW reads first require the selector-created interface's PAC-encoded
/// +0x2a8 if_check_multi field to strip to the pinned stock callback. The probe
/// then verifies dlil_resolve_multi's IA/0xe4fe/no-address-diversity consumer,
/// an existing kmod_info.start pointer signed under that exact context, its
/// BTI-compatible two-argument wrapper, and the wrapper's live private dispatch
/// slot remaining zero. One identical valid AF_INET MCAST_JOIN_GROUP request on
/// the exact interface index must fail with EAFNOSUPPORT before mutation,
/// succeed while only the mutable +0x2a8 heap qword contains the signed donor,
/// and fail with EAFNOSUPPORT again after exact checked restoration. Membership
/// is removed while armed; absence is verified before and after restoration.
/// The donor and dispatch slots are read-only guards, no protected static page
/// is written, and restoration is the first cleanup action even if RemoteCall
/// becomes unhealthy. This is bounded fixed-ABI chosen-existing-PC evidence
/// only, not chosen registers, general kcall, a PAC oracle, task control, or
/// executable-memory admission.
void CNDPhysicalBluetoothIOUserEthernetSelectorProbeRun(
    CNDPhysicalBluetoothIOUserEthernetSelectorProbeCompletion completion);

NS_ASSUME_NONNULL_END
