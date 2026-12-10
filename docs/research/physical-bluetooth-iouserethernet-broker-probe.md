# Physical bluetoothd IOUserEthernet broker probe

Status: **schema-5 target-resident broker physical-proved**. The retained
physical iPhone17,2 / 23A341 report completed the permission-gated
CoreBluetooth wake, exact identity bootstrap, scratch prefault, entitlement-
backed `IOServiceOpen`, target-side connection service/class/registry
validation, and every cleanup gate. Its result is
`physical-bluetooth-iouserethernet-target-resident-broker-proved`. The earlier
`KERN_INVALID_TASK` connection-export result remains valid and separate:
schema 5 succeeds by keeping the connection wholly inside `bluetoothd`, not by
gaining task-control authority or exporting the right.

Target: physical `iPhone17,2`, iOS 26.0 `23A341`. The vPhone path is refused.

## Question

Can Cyanide avoid the physically refused MAC-label borrow by asking the genuine
entitlement-bearing `bluetoothd` task to open `IOUserEthernetResource`, keep the
connection in that task, and perform bounded service/class/registry validation
without requiring a task-control right or exporting the connection to Cyanide?

The retained entitlement audit already proves that `bluetoothd` contains
`com.apple.networking.ethernet.user-access`. The older physical signer and
`kcall1` experiments attempted to copy policy objects into Cyanide's protected
MAC label; the checked write returned `EFAULT` before `IOServiceOpen`. This
probe does not repeat that write and does not treat the unfinished
`CNDPhysicalKCall1Probe` as a capability or dependency.

## Bounded operation

Settings first prepares KRW through `settings_ensure_krw_for_probe()` and
records the `shared-tweak-lifecycle` policy. The probe then:

1. requires the exact physical product/build and current offset metadata;
2. checks CoreBluetooth authorization before arming RemoteCall; a
   `not-determined` state creates one manager to present the system permission
   prompt, persists a `not-run` report, tears down, and requires a rerun;
3. opens the shared
   `init_remote_call_identity_bootstrap_original_thread_only_with_provoker`
   session to `bluetoothd`; after the one identity thread is armed, the
   provoker asynchronously constructs one `CBCentralManager` on a private queue
   and waits only for `centralManagerDidUpdateState:`, while RemoteCall
   immediately enters the first exception receive;
4. records manager creation, authorization, state callback, timeout, and
   teardown separately from the exception result, and verifies `getpid` plus
   the kernel-minted identity rights only after both bootstrap and the callback
   succeed;
5. allocates one remote scratch page, faults that exact page in with a checked
   target-side `memset`, and only then uses the established physical
   `remote_write` mapping path;
6. calls existing signed userspace IOKit functions inside `bluetoothd` to
   resolve and open one `IOUserEthernetResource` user client with
   `bluetoothd`'s real task-self port;
7. keeps that connection name inside `bluetoothd` and calls the existing signed
   `IOConnectGetService` there, using bounded output slots in the already
   prefaulted scratch page;
8. validates the returned target-owned service with target-side
   `IOObjectConformsTo` and `IORegistryEntryGetRegistryEntryID`, requiring the
   exact class and a nonzero registry ID plus a still-valid identity snapshot;
   and
9. releases the target-owned connection service, closes the target-owned
   connection, releases the original matching service, unmaps remote scratch,
   and destroys the RemoteCall session in that order.

The CoreBluetooth manager uses `CBCentralManagerOptionShowPowerAlertKey: NO`
and requests no scan, peripheral connection, pairing, radio toggle, or
persistent operation. Manager construction and its required state callback use
a private queue after RemoteCall invokes the post-arm callback; the setup thread
is therefore free to receive any resulting exception without deadlocking. A
positive broker run requires the state callback as independent evidence that
the framework path was serviced. If that callback arrives while the selected
RemoteCall thread still times out with `AST_GUARD` set, the result is a selected-
thread bootstrap-liveness failure, not a broker result.

The ordinary initialize/call/destroy lifecycle used by `location_sim.m` is the
reference for session ownership. Schema 5 uses only the established
`do_remote_call_stable`, remote scratch read/write, debug-snapshot, and destroy
APIs; it does not alter RemoteCall or introduce a probe-specific transport. The
user-authorized shared RemoteCall change adds a generic C provoker overload
while preserving the old no-provoker initializer as a wrapper. It does not add
a bluetoothd-specific PAC path or exception mode.

## Physical results and corrections

The first physical iPhone17,2 / 23A341 run used the old no-provoker identity
initializer. It armed exactly one live thread and injected `EXC_GUARD`, but the
receive returned `0x10004003` (`MACH_RCV_TIMED_OUT`) after 15 seconds. At the
timeout the target thread was still live and `AST_GUARD` remained set
(`ast=0x1000`). The device report path was
`Documents/CNDPhysicalBluetoothIOUserEthernetBrokerProbe.json`; no host-retained
copy is available in this checkout.

That run is a **physical-negative bootstrap-liveness result**, not a broker
result. It establishes that arming succeeded but the idle daemon did not cross
the exception boundary. Target `getpid`, `IOServiceOpen`, connection export,
and local validation were all not reached. The source persists the identity
receive result plus armed, live, and guard-set timeout counts.

The second physical run is retained on the device as
`Documents/CNDPhysicalBluetoothIOUserEthernetBrokerProbe.json`, with its
session in `Documents/chain-20261209-050154.log`. It received a valid identity
exception, bound the exact `bluetoothd` task/thread rights for PID 27399, and
matched a target-side `getpid`. The post-arm request was queued, but its XPC
event and reply were both `Connection invalid`; the exception arrived about
6.94 seconds later. The run therefore proves that bootstrap completed after
submission, but does not independently prove that this XPC request caused the
selected thread to trap.

That run then allocated remote scratch at `0x77a5f8000` and failed before its
first host write because the fresh anonymous mapping had no faulted backing VM
object (`vme_object_or_delta == 0`). `IOServiceOpen`, send-right transfer, and
local validation remained not reached, and cleanup completed. This is a
**physical-negative remote-scratch-write result**, not a broker result. The
source now follows the working IconServices transport: it calls target-side
`memset` over exactly one page, requires the returned address to equal the
scratch address, records the prefault length/result/verdict, and fails at
`remote-scratch-prefault` before any host write if that gate is absent. The
prefault fix was installed for the third run but remained unreachable.

The third physical run is retained in
`Documents/chain-20261209-051254.log` and the corresponding device report. The
post-arm raw XPC connection again returned `Connection invalid`; no exception
arrived within 15 seconds, and the one armed target thread remained live with
the guard set (`ast=0x1020`). This is a second **physical-negative bootstrap-
liveness result**. Together with the rejected XPC reply, it shows that the
second run's later exception cannot be attributed to that prompt and was most
likely incidental daemon activity. The raw XPC provoker is therefore retired.
The replacement CoreBluetooth authorization/state-handshake path was only
**implemented** at this point in the history; the next retained run exercised
it successfully.

The fourth physical attempt used two retained sessions. The permission run is
`Documents/chain-20261209-062556.log`; it established Bluetooth authorization,
released the manager, persisted
`refused-bluetooth-authorization-established-rerun`, and stopped before
RemoteCall as designed. The authorized run is
`Documents/chain-20261209-062604.log` with the corresponding schema-4
`CNDPhysicalBluetoothIOUserEthernetBrokerProbe.json`. On exact `iPhone17,2` /
`23A341`, it:

- observed the post-arm CoreBluetooth powered-on state callback and completed
  manager teardown;
- received and validated the first identity exception for `bluetoothd` PID
  27399, matched target-side `getpid`, and retained the existing PAC-context
  fallback after the public converter was rejected;
- allocated and prefaulted scratch at `0x77a5f8000`;
- returned `KERN_SUCCESS` from target-side `IOServiceOpen` and read target
  connection name 33043; and
- failed at `mailbox-to-target` because the shared transfer helper's first
  `mach_port_allocate` against the identity-delivered task port returned 16
  (`KERN_INVALID_TASK`). All reached cleanup gates passed.

The task port's kernel object matched the exact `bluetoothd` task, but that is
not evidence that the delivered right has task-control flavor. XNU's
`mach_port_allocate` path requires task-control conversion for the target IPC
space, and the runtime rejection proves this port cannot be used for that
operation. The report's `taskRightAvailable: true` meant only that an exact,
valid send name was present; it did not validate task-control authority. The
exception policy may deliver a more restricted task flavor, but this run does
not independently identify which flavor, so the record must not overclaim it.

Schema 5 responds by deleting the local mailbox, target right-transfer,
complex-message, and local IOKit validation stages from this probe. The opened
connection remains in `bluetoothd`; its connection service, class, and registry
ID are inspected there through existing signed calls. This correction is
now **physical-proved** by the fifth retained run.

The fifth run is retained on the host at
`/tmp/cyanide-bt-schema5.JqXrGY/CNDPhysicalBluetoothIOUserEthernetBrokerProbe.json`
with log `/tmp/cyanide-bt-schema5.JqXrGY/chain-20261209-074157.log`. On exact
`iPhone17,2` / `23A341`, it observed the powered-on CoreBluetooth callback,
bound exact `bluetoothd` PID 27399, matched target-side `getpid`, prefaulted the
scratch page, returned `KERN_SUCCESS` from `IOServiceOpen` and
`IOConnectGetService`, confirmed class conformance, obtained registry ID
`0x00000001000002cd`, and completed service release, connection close, scratch
unmap, and RemoteCall destruction. The report has
`targetConnectionValidated: true`, `cleanupComplete: true`, and
`bluetoothIOUserEthernetTargetResidentBrokerProved: true`.

## Claim boundary

A complete pass may establish only:

> On the named physical product/build and current boot, the genuine
> `bluetoothd` task opened one `IOUserEthernetResource` connection and used that
> target-owned connection for bounded service/class/registry introspection
> before complete cleanup.

It does **not** establish connection-right export, local use from Cyanide,
selector acceptance, interface creation, a PAC signer, chosen-PC execution,
`kcall1`, general kcall, PAC/SPTM bypass, code-signing allowance, or executable-
memory admission. The probe deliberately does not call `IOConnectCallMethod`.

## Acceptance and evidence

The retained report is
`Documents/CNDPhysicalBluetoothIOUserEthernetBrokerProbe.json`. A positive
`physical-proved` verdict requires all of the following in the same run:

- exact physical product/build, kernel base/slide relationship, `t1sz`, kernel
  UUID, boot UUID, caller PID, and target PID/proc/task identity;
- an identity-valid RemoteCall session and exact `getpid` marker;
- `IOServiceOpen == KERN_SUCCESS` inside `bluetoothd`;
- target-side `IOConnectGetService == KERN_SUCCESS` with a valid target-owned
  service right;
- target-side class conformance to `IOUserEthernetResource`, a successful
  registry-ID query with nonzero output, a still-valid identity snapshot, and
  a healthy RemoteCall session; and
- verified release of the target connection service, close of the target
  connection, release of the matching service, scratch unmap, and RemoteCall
  teardown without caller-process replacement.

Any missing effect or cleanup gate is a negative result at that exact stage.
Source/tests alone remain **implemented**.

## Next decision

The next experiment is the separately scoped selector-0 create/close lifecycle
probe in
[`physical-bluetooth-iouserethernet-selector-probe.md`](physical-bluetooth-iouserethernet-selector-probe.md).
It must retain its own deterministic interface-creation and exact teardown
evidence. The broker result does not itself prove selector acceptance,
callback reachability, a signer oracle, `kcall1`, kcall, or RX admission, and
the refused task-control export path should not be revived without a genuinely
new right flavor or capability.
