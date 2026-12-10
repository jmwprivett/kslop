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
/// While the exact interface is alive, checked KRW reads resolve its backing
/// ifnet and require the PAC-encoded +0x2a8 if_check_multi field to strip to
/// the pinned stock 23A341 ether_check_multi BTI entry. Inside the already
/// bound bluetoothd thread, a bounded ENXIO-only SIOCGIFFLAGS readiness poll
/// first proves the exact BSD interface is attached. A paired AF_UNSPEC
/// SIOCADDMULTI stimulus then
/// requires a one-bit unicast/multicast differential: EADDRNOTAVAIL versus
/// success, followed by exact removal and ENOENT. The ifnet and callback must
/// remain unchanged afterward. Services and the target socket are released
/// before close. No kernel or callback-field write, connection export, kernel
/// call, GOT mutation, task-control route, or executable-memory operation is
/// attempted.
void CNDPhysicalBluetoothIOUserEthernetSelectorProbeRun(
    CNDPhysicalBluetoothIOUserEthernetSelectorProbeCompletion completion);

NS_ASSUME_NONNULL_END
