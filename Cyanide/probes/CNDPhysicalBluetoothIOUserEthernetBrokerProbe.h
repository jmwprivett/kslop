#import <Foundation/Foundation.h>

NS_ASSUME_NONNULL_BEGIN

typedef void (^CNDPhysicalBluetoothIOUserEthernetBrokerProbeCompletion)(
    NSDictionary<NSString *, id> *report);

BOOL CNDPhysicalBluetoothIOUserEthernetBrokerProbeIsSupported(
    NSString * _Nullable * _Nullable reasonOut);
BOOL CNDPhysicalBluetoothIOUserEthernetBrokerProbeIsRunning(void);

/// Proves only a bounded target-resident broker boundary on physical
/// iPhone17,2 / 23A341. The established identity RemoteCall transport asks
/// an idle bluetoothd to cross the bootstrap boundary with one permission-
/// gated, post-arm CoreBluetooth state handshake. It requests no scan,
/// peripheral connection, pairing, or radio toggle. The probe then asks
/// bluetoothd to open one IOUserEthernetResource under its genuine entitlement,
/// keeps the connection inside bluetoothd, and validates its service class and
/// registry ID there with existing signed IOKit calls. It does not require a
/// task-control right or export the connection to Cyanide. No external-method
/// selector or kernel call runs. A first run that establishes Bluetooth
/// permission stops before RemoteCall and requires an explicit rerun.
void CNDPhysicalBluetoothIOUserEthernetBrokerProbeRun(
    CNDPhysicalBluetoothIOUserEthernetBrokerProbeCompletion completion);

NS_ASSUME_NONNULL_END
