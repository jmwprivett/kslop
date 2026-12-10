# Physical bluetoothd IOUserEthernet selector-0 lifecycle probe

Status: **the schema-5 selector lifecycle and checked read-only stock
`if_check_multi` observation are physical-proved; schemas 6–8 are
physical-negative before callback consumption because all bounded
`SIOCGIFFLAGS` lookups returned `ENXIO`; schema 8 physically proved that the
exact backing ifnet remained `IFRF_ATTACHED | IFRF_READY` throughout that
failure and observed no inactive/detaching transition; Schema 9 implements
the exact request-byte/name and ifnet-name/unit/head-membership join needed to
resolve that contradiction; its signed arm64/arm64e build passes, but it is not
physically proved**.

Target: exact physical `iPhone17,2`, iOS 26.0 `23A341`. The vPhone path is
refused. The prerequisite schema-5 broker result is physical-proved in the
retained host artifact
`/tmp/cyanide-bt-schema5.JqXrGY/CNDPhysicalBluetoothIOUserEthernetBrokerProbe.json`:
the CoreBluetooth callback, exact `bluetoothd` identity bootstrap and PID,
scratch prefault, target-side `IOServiceOpen`, connection-service class and
registry ID, and complete cleanup all passed.

## Question

Can that proved target-resident connection invoke IOUserEthernet external
method selector 0 through existing signed `IOConnectCallMethod`, create one
observable `IOUserEthernetInterface`, expose the expected stock PAC-encoded
`if_check_multi` pointer at the corrected backing-`ifnet + 0x2a8` field,
consume that stock callback through an input-dependent one-bit differential,
and remove that exact interface when the target-owned connection closes?

This is a bounded stock-callback consumption and lookup-path probe, not a callback mutation,
chosen-PC, code-execution, or kernel-call probe. It tests the documented
user-client operation implemented by selector 0, performs checked KRW reads of
the created object's existing callback field, and uses only stock signed
socket/ioctl code inside the already-bound target.

## Shared RemoteCall prerequisite

`IOConnectCallMethod` has ten AAPCS64 arguments. Arguments 1–8 occupy `x0–x7`;
the final `outputStruct` and `outputStructCnt` pointers occupy the first two
64-bit slots at the entry stack pointer. For this selector both are null, but
they still must be represented explicitly. The old RemoteCall API populated
only `x0–x7`.

The user-authorized shared change adds
`do_remote_call_stable_with_stack_args` and its address variant. The common
engine:

- bounds calls to eight stack words;
- requires a normal returning call and 16-byte-aligned target SP;
- snapshots the complete aligned outgoing frame while the target thread is
  stopped;
- writes and reads back the argument frame before dispatch;
- restores and verifies the original bytes at the expected completion trap;
- leaves the target's opaque SP field unchanged and requires the canonical SP
  at completion to equal the pre-call value; and
- fails closed for one-way calls, invalid arrays/counts, unexpected completion,
  restore failure, and the unchanged eight-register-only vPhone protocol.

The first physical selector run exposed an arm64e-specific bug in that shared
engine before selector dispatch. `arm_thread_state64_t` stores SP as an opaque
process-independent-data PAC-signed field. The implementation copied the raw
mirror field directly and tried to read stack memory at the resulting
`0x5a82016f291c50`; VM lookup for `0x5a82016f290000` failed. Schema 2 attempted
to authenticate that cross-task opaque field with the SDK
`arm_thread_state64_get_sp` accessor. Two physical attempts proved that was
also invalid: Cyanide raised `EXC_ARM_PAC_FAIL` in the accessor, and the active
exception handler's death left bluetoothd stopped at the deliberate RemoteCall
trap, producing a paired bluetoothd `SIGTRAP` report.

Schema 3 no longer authenticates, re-signs, or changes SP. AAPCS64 already
places argument 9 at the current entry SP, so the engine non-authentically
strips PAC only to derive the canonical KRW address, snapshots and replaces the
bounded argument slots in place, preserves the opaque state field byte for
byte, restores the original stack bytes at completion, and verifies that the
completion SP strips to the same canonical value. The harmless two-stack-word
target `getpid` preflight remains before scratch allocation or
`IOServiceOpen`, so a failed ABI still stops before creating an IOKit resource.

The retained schema-3 physical run passed that preflight and the selector call:
two stack-argument calls staged four words with no staging or restoration
failure, selector 0 returned `KERN_SUCCESS`, scalar output count 1, and
controller cookie `0x000000010006ff7f`. The post-selector inventory contained
exactly one new `c260` object whose registry ID was the same
`0x000000010006ff7f`, and the post-close inventory was empty. The report still
returned physical-negative because the registry snapshot did not expose the
optional `IOMACAddress` property and schema 3 filtered the object out before
testing the cookie identity. That is an observation-gate false negative, not a
selector or cleanup failure.

Existing eight-register entry points remain wrappers over a zero-stack-word
call and retain their prior behavior. This is argument marshalling for existing
signed userspace code; it does not create executable memory, add a PAC oracle,
or supply task control.

## Bounded operation

Settings prepares KRW through `settings_ensure_krw_for_probe()` under the
`shared-tweak-lifecycle` policy. The separate selector probe then:

1. requires the exact physical product/build and current kernel base, slide,
   `t1sz`, kernel UUID, boot UUID, and stable caller identity;
2. inventories existing `IOUserEthernetInterface` registry IDs;
3. uses the proved permission-gated post-arm CoreBluetooth state handshake and
   `init_remote_call_identity_bootstrap_original_thread_only_with_provoker`;
4. validates exact target identity with the kernel-minted rights and target-side
   `getpid`;
5. proves one two-word stack-argument call and exact stack restoration with a
   second target-side `getpid`, before opening any IOKit resource;
6. opens and validates `IOUserEthernetResource` wholly inside `bluetoothd`;
7. serializes one bounded interface dictionary with a per-run locally
   administered MAC address and the `c26` name prefix, then copies it into the
   already-prefaulted target scratch page;
8. invokes only selector 0 with one scalar cookie output and two explicit null
   stack arguments;
9. requires `KERN_SUCCESS`, a nonzero cookie, output count 1, one successful
   two-word stack frame with no staging/restore failure, and exactly one new
   `c26*` interface whose nonzero registry ID exactly equals the returned
   controller cookie. If the registry exposes `IOMACAddress`, it must equal the
   per-run random MAC; absence is recorded but does not discard an otherwise
   exact cookie-identified object;
10. obtains one local registry service for that exact cookie/BSD identity,
   validates the current process/task and pinned fileset header through
   `kexploit_krw_read_checked`, resolves only that service port through the
   current task's checked IPC-table path, and reads its backing `ifnet`. It
   requires the raw `+0x2a8` value to look PAC-encoded, strip exactly to the
   pinned 23A341 `ether_check_multi` address, and that address to begin with
   the expected `bti c`. It records the obsolete `+0x238` and adjacent
   proto-hash fields only as layout witnesses, writes nothing, and releases
   the local service before the trigger;
11. resolves the target connection port through the exact RemoteCall-bound
   `bluetoothd` task, requires the pinned 23A341 vtables for `IOMachPort`,
   `IOUserEthernetResourceUserClient`, `IOUserEthernetController`, and
   `IOUserEthernetInterface`, and follows only the validated
   user-client `+0xe0` → controller `+0x120` → interface `+0x90` → ifnet
   chain. It samples each object's `IOService` state at `+0x48`, the
   interface network-stack state at `+0xd8`, and exact `if_refflags` at
   ifnet `+0x78` immediately after selector return, after exact interface
   observation, after every readiness ioctl, after callback consumption, and
   immediately before connection close. Every sample is checked-read-only;
12. reads the backing ifnet's pinned `if_name` pointer at `+0x18`, `if_xname`
   pointer at `+0x20`, index at `+0xb8`, and unit at `+0xba`; requires both
   `if_xname` and the reconstructed `if_name + if_unit` to equal the exact
   registry BSD name; and traverses the pinned `ifnet_head` first pointer at
   static `0xfffffff00b288800` through `if_link.tqe_next` at `+0x38`. The
   traversal is read-only, cycle-checked, capped at 256 entries, and records
   whether the exact backing ifnet occurs once and the walk terminates at
   null. It does not hold `dlil_ifnet_lock`, so each completed walk proves the
   checked read sequence rather than an atomic list snapshot. Pre/post joins
   plus the independent lifecycle samples bound that ambiguity. It samples
   this lookup join immediately before and after the BSD readiness window;
13. creates one datagram socket inside the already-bound `bluetoothd` thread,
   resolves that thread's TLS `errno`, then polls `SIOCGIFFLAGS` at 50 ms for
   at most 40 attempts while and only while the exact BSD name returns
   `ENXIO`. Before every ioctl—not only readiness—it rewrites the complete
   pristine `ifreq`, remotely reads the whole structure back, requires exact
   byte equality, a terminated name, and exact name equality, and only then
   dispatches the call. It stops on any other error, failed request validation,
   or unhealthy RemoteCall transport, records every result, and requires
   `IFF_MULTICAST` once the BSD interface is attached. It then
   submits two otherwise identical `AF_UNSPEC`
   `SIOCADDMULTI` requests: the unique unicast-form address must fail with
   `EADDRNOTAVAIL`, while changing only the Ethernet multicast bit must make
   the request succeed. It removes the accepted membership, requires a second
   removal to fail with `ENOENT`, confirms the unicast request left no
   membership, rechecks unchanged interface flags, ifnet, raw authenticated
   callback, and stripped target, then closes the socket; and
14. releases the connection service, closes the connection, polls until the
   exact created registry ID and every new `c26*` candidate disappear, releases
   the matching service, unmaps scratch, and destroys RemoteCall.

It performs no kernel write, connection export, callback-field or GOT mutation,
label borrow, `kcall1`, kernel call, provider operation, forged task right,
dylib injection, or executable-memory operation. Its only callback trigger is
the paired stock network ioctl above. It does not call or depend on
`CNDPhysicalKCall1Probe`; that unfinished probe remains unsuccessful and
unusable.

## Acceptance and claim boundary

The runtime report is
`Documents/CNDPhysicalBluetoothIOUserEthernetSelectorProbe.json`. A positive
result must be
`physical-bluetooth-iouserethernet-selector-zero-stock-callback-consumption-lifecycle-proved`
and requires exact creation identity, the read-only stock callback observation,
the paired one-bit `EADDRNOTAVAIL`/success differential, exact membership
cleanup with `ENOENT`, unchanged post-trigger ifnet/callback identity, target
socket and local-service release, exact interface removal, and every cleanup
gate in the same run.

A complete pass may establish only:

> On physical iPhone17,2 / 23A341 for the recorded boot and bluetoothd PID,
> existing signed target-side selector 0 accepted the serialized properties,
> returned a controller cookie, created one IOUserEthernetInterface identified
> by a new registry ID equal to that cookie and the unique BSD prefix, accepted
> the per-run MAC when the property was observable, exposed a PAC-encoded
> `if_check_multi` field whose stripped target was the pinned stock
> `ether_check_multi` BTI entry, exhibited that stock function's exact
> input-dependent unicast rejection and multicast acceptance through the
> already-bound target, retained the same callback afterward, cleaned the
> added membership, and removed the interface after its owning connection
> closed.

A complete schema-9 pass additionally requires the exact pre/post lookup joins
and a pristine remote request readback before every ioctl. It may establish
only the observed chronological lifecycle and lookup states and, if the paired
trigger is reached, input-dependent consumption of the already observed stock
callback. It does not establish a signer oracle,
callback mutation, chosen-PC or chosen-register execution, `kcall1`, general
kcall, RX admission, code-signing bypass, PAC bypass, SPTM control,
persistence, or an automated theming repair mechanism. The schema-4 lifecycle
and schema-5 stock-callback observation remain physical-proved independently;
schema 8 is a retained physical-negative lifecycle result, while schema 9
remains implemented/built until a complete fresh device report passes.

## Retained physical runs

The schema-1 report and log are retained at
`/tmp/cyanide-selector-log.HEqCK5/CNDPhysicalBluetoothIOUserEthernetSelectorProbe.json`
and `/tmp/cyanide-selector-log.HEqCK5/chain-20261209-195243.log`. On exact
`iPhone17,2` / `23A341`, the run bound `bluetoothd` PID 27399, matched its
target-side PID, returned `KERN_SUCCESS` from `IOServiceOpen` and
`IOConnectGetService`, confirmed service-class conformance, and read registry
ID `0x00000001000002cd`. The first stack-argument call then recorded one call,
zero staged words, and one staging failure at the raw PAC-decorated SP. There
was no completion trap, cookie, scalar output, or interface observation, so the
selector was not dispatched. The schema-1 `selectorInvoked: true` field meant
only “call attempted” and must not be read as dispatch evidence. Sticky
RemoteCall failure prevented the opened target resources from being closed by
that run, and the report correctly recorded incomplete cleanup. Schema 2 moves
the repaired ABI preflight ahead of resource creation and splits
`selectorCallAttempted` from `selectorDispatched` so neither ambiguity recurs.

The two schema-2 session logs and crash pairs are retained in
`/tmp/cyanide-crash.gFw3wk/` as `chain-20261209-201227.log`,
`chain-20261209-201236.log`,
`Cyanide-2026-12-09-201228.000.ips`,
`bluetoothd-2026-12-09-201228.ips`,
`Cyanide-2026-12-09-201237.000.ips`, and
`bluetoothd-2026-12-09-201237.ips`. Both Cyanide reports are
`EXC_ARM_PAC_FAIL` at `remote_call_thread_state_get_stack_pointer`; both target
reports are the corresponding unhandled RemoteCall `SIGTRAP`. Because the
stack preflight ran before scratch and open, neither attempt reached
`IOServiceOpen` or selector 0. These are transport-crash results, not selector
rejections. Schema 3 removes the faulting accessor path and still makes no
selector-success claim until a complete report passes.

The schema-3 report and log are retained at
`/tmp/cyanide-schema3.BxcfCT/CNDPhysicalBluetoothIOUserEthernetSelectorProbe.json`
and `/tmp/cyanide-schema3.BxcfCT/chain-20261209-202225.log`. On exact
`iPhone17,2` / `23A341`, it bound `bluetoothd` PID 75056, passed the target PID
and two-word stack preflight, opened and validated the target-side resource,
and dispatched selector 0 successfully. The call returned scalar count 1 and
cookie `0x000000010006ff7f`; the only new registry object was `c260` with that
exact registry ID. After closing the target connection, the interface inventory
was empty and all release, close, unmap, and RemoteCall cleanup gates passed.
Because the registry dictionary omitted `IOMACAddress`, the schema-3 candidate
filter returned no candidate and the report stopped at
`interface-creation-observation`. Schema 4 instead identifies the sole new
prefixed object by exact cookie/registry-ID equality, records whether the MAC
property was observable, and rejects it only if an observed MAC conflicts.
This implementation change did not by itself upgrade the evidence class.

The complete schema-4 report and log are retained at
`/tmp/cyanide-schema4.a9h8Wo/CNDPhysicalBluetoothIOUserEthernetSelectorProbe.json`
and `/tmp/cyanide-schema4.a9h8Wo/chain-20261209-203129.log` (SHA-256
`b12feb680b7322232bb0d0fe326730f24130fb9f3b04e90c0ba8c357501f9b8c`
and `b2a257b683705a46e5608c23d3a11ed5b440c1de29d6a2bb9147b0f27a196e4a`).
On the same exact device/build and `bluetoothd` PID 75056, schema 4 passed the
stack preflight, dispatched selector 0 with `KERN_SUCCESS`, returned scalar
count 1 and cookie `0x0000000100070096`, and observed exactly one new `c261`
whose registry ID equaled that cookie. Its optional MAC property was absent,
as expected. The exact interface disappeared after close, every cleanup gate
passed, and the crash inventory contained no report newer than the earlier
20:12:37 schema-2 pair. The result is
`physical-bluetooth-iouserethernet-selector-zero-lifecycle-proved`; that is a
physical-proved bounded create/close lifecycle, not callback reachability or
code execution.

The complete schema-5 report and log are retained at
`/tmp/cyanide-schema5.lf6UYA/CNDPhysicalBluetoothIOUserEthernetSelectorProbe.json`
and `/tmp/cyanide-schema5.lf6UYA/chain-20261209-204648.log` (SHA-256
`b322bdd0c2856ec59aa6718add1d28b1d777655b8417f8bdba72b1c7cfceda2a`
and `f9758790d2ffc6bd4edbfa0dfe24f9f7e1ad0d3baafe62774574ce6f82014822`).
On the same exact device/build and `bluetoothd` PID 75056, selector 0 returned
scalar count 1 and cookie `0x000000010007020a`; the sole new `c262` object had
that exact registry ID. Fifteen of fifteen checked reads resolved the current
proc/task, exact IPC object, IOMachPort wrapper, backing ifnet
`0xffffffe3601c6000`, and field `0xffffffe3601c62a8`. The raw value
`0xaab282f050a4844c` was PAC-looking and stripped exactly to the pinned stock
target `0xfffffff050a4844c`, whose first instruction was `0xd503245f` (`BTI c`).
The local service release, exact post-close removal, and every cleanup gate
passed. No crash report was newer than the earlier 20:12:37 schema-2 pair.
The result is
`physical-bluetooth-iouserethernet-selector-zero-stock-callback-lifecycle-proved`;
it proves the bounded field observation and lifecycle, not invocation.

The schema-6 physical-negative report and log are retained at
`/tmp/cyanide-schema6-error.vUUA3z/CNDPhysicalBluetoothIOUserEthernetSelectorProbe.json`
and `/tmp/cyanide-schema6-error.vUUA3z/chain-20261209-210429.log` (SHA-256
`11276694105175d2006ef4b10701196aedf03397e0384af55e4391a5f3b26c3f`
and `e748626add6e4a4fdc72091aa457ec0e460469866341ab6b49822a5ee6b11539`).
On exact `iPhone17,2` / `23A341` and `bluetoothd` PID 75056, selector 0
returned cookie `0x0000000100070424`, and the exact `c265` interface and stock
callback observation passed. The target-side datagram socket opened as fd 3,
but the first `SIOCGIFFLAGS` for `c265` returned `-1` / `ENXIO`. No
`SIOCADDMULTI` ran: both `callbackTriggerAttempted` and
`callbackInvocationAttempted` remained false. The socket closed, the local
service and exact interface were removed, RemoteCall was destroyed, every
cleanup gate passed, and the crash inventory was unchanged. XNU's
`ifioctl_ifreq` returns `ENXIO` when `ifunit` cannot yet find the name and
documents its lookup under `dlil_ifnet_lock` as the fully-attached boundary.
This localizes the run before BSD name lookup and callback invocation, but the
single attempt did not establish that a short attachment delay was the cause.

The schema-7 physical-negative report and log are retained at
`/tmp/cyanide-schema7.ZSabLF/CNDPhysicalBluetoothIOUserEthernetSelectorProbe.json`
and `/tmp/cyanide-schema7.ZSabLF/chain-20261209-212201.log` (SHA-256
`23d8a1f84948fc5404855fc0adaf41beecc49f0725bd0e73eb68080ccfaf9be6`
and `083cf28b0d0d5059865347b9ce509a5cc124d08cacef77752fd15551373e9825`).
On the same exact device/build and `bluetoothd` PID 75056, selector 0 returned
cookie `0x00000001000705a7` and published exact registry object `c266`. The
stock callback observation passed on backing ifnet `0xffffffe3601c3000`; its
protocol-hash count was 4, raw `if_check_multi` remained
`0xaab282f050a4844c`, and the stripped target remained the pinned stock
`0xfffffff050a4844c`. All 40 `SIOCGIFFLAGS` attempts over approximately 2.18
seconds completed through healthy RemoteCall, rewrote the pristine request,
and returned exactly `-1/ENXIO`; only those 39 retryable results scheduled a
retry. The readiness gate timed out, so no `SIOCADDMULTI` or callback trigger
ran. The socket closed, the post-observation matched, the exact object was
removed, all cleanup passed, and no Cyanide, bluetoothd, or panic report was
newer than the old schema-2 crash pair.

The schema-8 physical-negative report and log are retained at
`/tmp/cyanide-schema8-log.0TkKDm/CNDPhysicalBluetoothIOUserEthernetSelectorProbe.json`
and `/tmp/cyanide-schema8-log.0TkKDm/chain-20261209-230710.log` (SHA-256
`d1043bea36a09f2d3c6c1d999ca5b0c8daf701dc504bc711e470cb010ef942a8`
and `5130c1c9dbc24143a08ede00700312ef9ad40496063e47db2181987f442faa36`).
On the same exact device/build, caller PID 76529 and `bluetoothd` PID 75056,
selector 0 returned `KERN_SUCCESS`, cookie `0x000000010007159e`, and exact
registry interface `c267` backed by ifnet `0xffffffe3601c1000`. The raw
callback still stripped exactly to stock `ether_check_multi` at
`0xfffffff050a4844c`. All 40 pristine-request rewrites and target-side
`SIOCGIFFLAGS` calls completed through healthy RemoteCall and returned
`-1/ENXIO`; readiness timed out and no callback-consumption ioctl ran.

The decisive new evidence is the lifecycle timeline: 43 of 44 samples had the
complete exact object chain, with only the immediate post-selector sample
preceding publication of the backing ifnet. From the first exact interface
observation through all 40 readiness attempts, post-consumption observation,
and pre-close sample, the user client, controller, interface, and interface
network state remained active. Every exact ifnet sample read
`if_refflags == 0xA` (`IFRF_ATTACHED | IFRF_READY`), with neither
`IFRF_DETACHING` nor a cleared attached bit. The summary therefore reported
`no-transition-observed`. Cleanup was complete.

That run disproves the earlier schema-7 interpretation that the ifnet had been
removed from `ifnet_head` before the ioctl window. It does not by itself prove
list membership: schema 8 read the reference flags, not the list. Under XNU's
`ifioctl_ifreq`, `SIOCGIFFLAGS` reaches `ENXIO` here when `ifunit(ifr_name)`
returns null. The remaining live alternatives are therefore concrete and
small: the target's actual pre-call `ifreq.ifr_name` bytes differ, the backing
ifnet's live `if_xname`/prefix/unit differ from the registry identity, or the
assumed list/layout interpretation is wrong. Schema 9 measures all three
directly.

Static analysis of the pinned 23A341 IOUserEthernet image (SHA-256
`02d418dbbe12c2fb066408f13de31a3f5d40947b117e90f523aa687d622addcd`)
and IONetworkingFamily image (SHA-256
`d5494d144e8562c46a691182f5a01c595d1ca4c4bbe5d7ead9c4a352e25d3f2a`)
removes the earlier internal-name ambiguity. In Zword's inferred pseudocode,
the exact IONetworkStack path at `0xfffffff00a6ee214` formats `BSD Name` as
`%s%u` from the interface's virtual name-prefix and unit accessors immediately
before calling that same interface's `attachToDataLinkLayer` slot.
`IOUserEthernetInterface::getNamePrefix` at `0xfffffff00ac7dd38` returns the
controller's validated `NamePrefix`. The base unit assignment at
`0xfffffff00a6e8dd4` stores `IOInterfaceUnit` into the same expansion field
read by `getUnitNumber` at `0xfffffff00a6e8d98`, and base `initIfnetParams` at
`0xfffffff00a6e6a6c` passes that exact prefix and unit to
`ifnet_allocate_extended`. Static control flow therefore predicts the registry
and backing-ifnet names are the same; schema 9 reads the live fields instead
of promoting that prediction to runtime proof.

Base `IONetworkInterface::attachToDataLinkLayer` at `0xfffffff00a6e9f04`
retains the allocated ifnet at interface `+0x90`, calls `ifnet_attach`, and
clears/releases that field on attach failure. XNU's `ifioctl_ifreq` takes
`dlil_ifnet_lock` before `ifunit(ifr_name)` and returns `ENXIO` when that lookup
returns null. XNU insertion places `if_link` in `ifnet_head` before publishing
`IFRF_ATTACHED | IFRF_READY`; detach clears attached/sets detaching before list
removal. Zword's observed 23A341 `_ifnet_detach` bytes at
`0xfffffff008484dc0..0xfffffff008484e1c` independently pin `if_link` to
`+0x38/+0x40` and the head address to `0xfffffff00b288800`; the same function
reads `if_index` at `+0xb8` at `0xfffffff008484e58`. Combined with schema 8's
exact `0xA` samples, the old removal conclusion is internally inconsistent and
is withdrawn rather than treated as a lifecycle fact.

The follow-up static ownership trace also rules out a speculative data-client
fix. `IOUserEthernetResourceUserClient::stateEventCallback` at
`0xfffffff00ac7935c` returns without side effects when no notification port is
registered. `IOUserEthernetController::handleBSDDetach` at
`0xfffffff00ac7c8ac` returns when no `com.apple.userspace_ethernet` client is
present. Neither missing setup directly terminates the interface. Within the
IOUserEthernet image, controller `stop` at `0xfffffff00ac7b1e8` is the only
controller path that invokes the inherited interface detach/terminate
operation; user-client `stop` at `0xfffffff00ac78a88` reaches it through
controller termination. The unresolved cause is therefore a live
user-client/controller/provider lifecycle transition or an external IOKit
inactive/termination event, not a static identity question.

## Schema-8 result, schema-9 lookup join, and next boundary

Schema 7 tests stock callback consumption while leaving every callback and
global field unchanged. It keeps the exact schema-5 identity and checked field
gates, adds the bounded `SIOCGIFFLAGS` readiness poll described above, then
executes a paired privileged `AF_UNSPEC` `SIOCADDMULTI`
stimulus inside the already-bound `bluetoothd` context. A unique unicast-form
address must produce stock `ether_check_multi`'s `EADDRNOTAVAIL` result; the
same address with only the Ethernet multicast bit set must be accepted and
then removed. Callback and ifnet identity must remain exact before and after,
and the added multicast membership must be independently cleaned up. The
paired one-bit input differential is the discriminator; a lone ioctl result is
insufficient. A pass may establish only input-dependent consumption of the
observed stock callback and must not be promoted to chosen-PC or register
control. The source and host contracts are implemented; the physical schema-7
result stopped at persistent BSD-name absence before either stimulus.

Schema 8 implemented and physically ran that lifecycle discriminator. Static
verification pins `IOService::getState()` to object `+0x48` from the exact
23A341 implementation at `0xfffffff00892239c`, and pins `if_refflags` to
ifnet `+0x78` from `_ifnet_detach` at `0xfffffff008484b68`. The probe pins the
exact address-point vtables for the IOMachPort wrapper, resource user client,
controller, and interface before reading any class-specific field. Its
physical report observed attached+ready without any inactive/detaching
transition, so lifecycle teardown is no longer the active explanation for the
40 `ENXIO` results.

Schema 9 is the smallest remaining discriminator. It does not scan for names
or guess a kernel object. It starts from the already exact backing ifnet,
reads its pinned name/xname/index/unit fields, performs a bounded read-only
walk from the exact `ifnet_head`, and records one lookup join immediately
before and after readiness. Separately, the common target-side ioctl helper
rewrites and reads back the complete pristine request and gates every ioctl on
exact bytes and exact terminated name. These checks distinguish request
corruption, live ifnet identity divergence, exact list absence, malformed or
truncated traversal, and the residual case where all measured `ifunit`
prerequisites are present despite `ENXIO`. Focused contracts and the signed
arm64/arm64e device build pass; this remains implementation evidence.

The next evidence-bearing step is one physical schema-9 run and retention of
its report/log. Do not lengthen the poll or add a speculative
`com.apple.userspace_ethernet` connection. If both lookup joins and every
request readback are exact while `ENXIO` persists, the next step is a narrower
static/live discriminator inside the exact 23A341 `ifunit` path—not a broad
name scan, signer-oracle claim, callback mutation, kcall, or RX experiment.
