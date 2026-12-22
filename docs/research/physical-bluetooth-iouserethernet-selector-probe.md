# Physical bluetoothd IOUserEthernet selector-0 lifecycle probe

Status: **schema 10 is physical-proved on exact iPhone17,2 / 23A341: the
exact-ifindex `MCAST_JOIN_GROUP` route consumed the observed stock
`if_check_multi` callback and passed every identity, alternative-path, and
cleanup gate. Schema 11 is physically closed: its attempted `__DATA_CONST`
producer-source write panicked before selector dispatch. Schema 12 ran on the
physical device but failed its restored control: stock join returned
`-1/EAFNOSUPPORT`, armed join returned `0`, and the same join after exact
restoration also returned `0`. Schema 13 is implemented and physical-proved
on iPhone17,2 / 23A341 for one fixed-ABI chosen-existing-PC callback canary.
Its fresh control multicast group returned `EAFNOSUPPORT` after exact field
restoration; all cleanup gates passed.**

Target: exact physical `iPhone17,2`, iOS 26.0 `23A341`. The vPhone path is
refused. The prerequisite schema-5 broker result is physical-proved in the
retained host artifact
`/tmp/cyanide-bt-schema5.JqXrGY/CNDPhysicalBluetoothIOUserEthernetBrokerProbe.json`:
the CoreBluetooth callback, exact `bluetoothd` identity bootstrap and PID,
scratch prefault, target-side `IOServiceOpen`, connection-service class and
registry ID, and complete cleanup all passed.

## Question

Can the already-proved selector-0 callback route consume a chosen existing
BTI-compatible kernel entry when an existing pointer signed under the exact
callback PAC context is transplanted into the mutable `if_check_multi` field
and the original field is restored immediately afterward?

Schema 13 is a bounded chosen-PC canary with fixed callback ABI inputs: `x0`
is the backing ifnet and `x1` is the multicast sockaddr. It is not chosen-register
execution, a general kcall, a PAC oracle, or executable-memory admission.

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

## Schema-10 bounded operation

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
   pointer at `+0x20`, index at `+0xb8`, unit at `+0xba`, flags at `+0xbe`,
   protocol-hash count at `+0x238`, and protocol-hash pointer at `+0x240`.
   It requires exact name/xname/unit reconstruction, one exact occurrence in a
   bounded cycle-checked traversal from pinned `ifnet_head`, a nonzero stable
   ifindex, `IFF_MULTICAST`, and an empty PF_INET protocol bucket before and
   after the trigger. It also mirrors XNU's trailing-decimal `ifunit_extract()`
   parser and requires the physically observed ambiguity: the registry/xname
   cannot address the exact live stem/unit through a name-based `ifreq`;
13. creates one AF_INET datagram socket inside the already-bound `bluetoothd`
   thread and resolves that thread's TLS `errno`. It prepares two complete
   `group_req` structures with the exact ifindex and addresses differing by
   only the IPv4 multicast-class high bit. Before every `setsockopt`, it writes
   the pristine complete request into target scratch, remotely reads it back,
   and requires exact byte equality. The non-multicast
   `MCAST_JOIN_GROUP` control must return `-1/EINVAL`; only then may the valid
   multicast request run, and it must return `-1/EAFNOSUPPORT`. With the PF_INET
   protocol bucket proved empty, that result is attributed to the still-exact
   stock `ether_check_multi` path rather than a protocol resolver. A bounded
   `MCAST_LEAVE_GROUP` check must end at `-1/EADDRNOTAVAIL`, proving no
   membership remains. The probe then rechecks exact ifindex, list membership,
   flags, empty PF_INET bucket, ifnet, raw authenticated callback, and stripped
   target before closing the socket; and
14. releases the connection service, closes the connection, polls until the
   exact created registry ID and every new `c26*` candidate disappear, releases
   the matching service, unmaps scratch, and destroys RemoteCall.

Schema 10 performed no kernel write, connection export, callback-field or GOT mutation,
label borrow, `kcall1`, kernel call, provider operation, forged task right,
dylib injection, or executable-memory operation. Its only callback trigger is
the paired stock index-native socket operation above. It does not call or depend on
`CNDPhysicalKCall1Probe`; that unfinished probe remains unsuccessful and
unusable.

## Schema-12 signed-donor operation

Schema 11 established a hard safety boundary: the pinned producer source at
static `0xfffffff0080b4020` is protected `__DATA_CONST`. Its physical mutation
attempt panicked in the checked write before selector dispatch, so schema 12
does not write that slot or any other protected/static location.

The exact 23A341 kernelcache instead supplies a persistent compatible donor:

- the consumer at static `0xfffffff0084811d8` loads `ifnet+0x2a8`, restores
  the ifnet/sockaddr callback ABI in `x0`/`x1`, loads discriminator `0xe4fe`,
  and executes `blraa x9, x17` using IA with no field-address diversity;
- AppleIDAMInterface's packed `kmod_info.start` slot at static
  `0xfffffff00b44accc` contains a chained-fixup pointer to static
  `0xfffffff009551224`, signed IA/`0xe4fe` with no address diversity; and
- that target is an exact `bti c` two-argument-compatible wrapper. It reads its
  private dispatch slot at static `0xfffffff00b44ace0`; when the live slot is
  zero it returns zero without dereferencing the callback arguments.

Schema 12 checked-reads and byte-validates those instructions, the signed donor
and stripped target, and the live-zero dispatch slot. It creates the interface
with the stock callback, proves the exact interface/ifindex/list/parser/empty
PF_INET identity gates, and prepares one valid AF_INET multicast `group_req`.
The complete identical request is rewritten and read back before every target
call. The required sequence is:

1. stock `MCAST_JOIN_GROUP` returns `-1/EAFNOSUPPORT`, followed by
   `MCAST_LEAVE_GROUP` returning `-1/EADDRNOTAVAIL`;
2. one checked qword write copies the existing signed donor into only the
   mutable `ifnet+0x2a8` field, with exact readback and unchanged donor/dispatch
   guards;
3. the identical join succeeds, its membership is removed successfully while
   the donor remains armed, and a second leave proves `EADDRNOTAVAIL`;
4. checked KRW restores the exact original callback immediately, independently
   of RemoteCall health and before any later target action;
5. the identical join again returns `-1/EAFNOSUPPORT`, leave again proves
   `EADDRNOTAVAIL`, and the stock raw/stripped callback plus donor guards remain
   exact; and
6. the first outer cleanup action independently re-verifies/restores the field
   before connection, socket, interface, scratch, or RemoteCall teardown.

The donor slot, dispatch slot, GOT, code, and all protected/static pages remain
read-only. The sole direct probe write is the mutable callback qword, through
`kexploit_early_kwrite64_checked`, with at most one arm write and three bounded
restore attempts per phase.

The retained schema-12 physical report from 2026-12-19 is negative for callback
consumption. Baseline join was `-1/47` (`EAFNOSUPPORT`), armed join was `0/0`,
and post-restoration join was also `0/0`. The original raw callback was restored
exactly and cleanup completed. `MCAST_LEAVE_GROUP` returning
`EADDRNOTAVAIL` proved socket membership absence, but did not prove removal of
the interface's multicast record. XNU's `in_getmulti` can return an existing
record without reaching `if_addmulti` or `if_check_multi`. Schema 13 uses a
separate previously rejected, interface-snapshot-absent group for the restored
control and records both groups' interface multicast state after the armed
leave. No schema-12 callback-consumption or kcall claim is retained.

The schema-13 physical run at 2026-12-21 23:59:51 EST is retained as
[report.json](evidence/20261221-bluetooth-selector-schema13/report.json) and
[chain.log](evidence/20261221-bluetooth-selector-schema13/chain.log), with
SHA-256 digests `b0679a6f98fa3468c2bafbb1866659c733e9477021a5bbddc822f9ee1bed4bdb`
and `a67a23252752f2b4e9a45869016cf224f57f3d6a151982660ba4a8d3f52ca022`.
The exact device reported iPhone17,2 / 23A341, kernel base
`0xfffffff03628c000`, caller PID 79958, and bluetoothd PID 100. Both groups
were absent from the read-only interface multicast snapshot and both stock
joins returned `-1/EAFNOSUPPORT` (47). The armed group join returned `0`, its
leave returned `0`, and a second leave returned `-1/EADDRNOTAVAIL` (49). The
interface still held that group's multicast record after leave (refcount 1),
which explains why schema 12's same-group restored control was ambiguous. The
untouched control group remained absent, returned `-1/EAFNOSUPPORT` after the
original callback pointer was restored, and remained absent afterward. The
callback field's armed and restored qwords matched exactly; donor guards,
ifnet identity, target socket close, interface removal, RemoteCall destruction,
and outer cleanup all passed. The report's narrow physical-proved result is
`physical-bluetooth-iouserethernet-selector-zero-signed-donor-chosen-pc-callback-consumption-lifecycle-proved`.
It does not establish chosen registers, general kcall, a PAC oracle, or a new
executable mapping.

## Acceptance and claim boundary

The runtime report is
`Documents/CNDPhysicalBluetoothIOUserEthernetSelectorProbe.json`. A positive
result must be
`physical-bluetooth-iouserethernet-selector-zero-signed-donor-chosen-pc-callback-consumption-lifecycle-proved`.
Schema 13 requires all of the following in one run:

- exact runtime instruction witnesses for the IA/`0xe4fe` consumer and the
  BTI-compatible donor wrapper;
- a donor raw pointer that strips to the pinned `kmod_start` target, with the
  live private dispatch slot zero before arm and unchanged afterward;
- exact stock callback observation and a stable exact ifnet/ifindex identity
  with `IFF_MULTICAST` and no PF_INET protocol resolver;
- two distinct valid AF_INET groups, both absent from the interface multicast
  snapshot and both rejected by the stock callback before arm; the first
  group succeeds while armed, and the untouched second group returns
  `EAFNOSUPPORT` after exact restoration. Each group's request is byte-identical
  across its own calls;
- successful armed membership deletion and explicit membership absence before
  restore; read-only interface multicast snapshots after leave and before the
  restored control; and explicit cleanup of any unexpectedly successful
  restored join before closing the socket;
- one checked callback-field qword arm write with exact readback, immediate
  exact restoration before the post-restore call, and independent final exact
  restoration as the first outer cleanup action; and
- stable raw/stripped stock callback, donor guards, target socket close, local
  service release, exact interface removal, and complete RemoteCall cleanup.

A complete pass may establish only:

> On physical iPhone17,2 / 23A341 for the recorded boot and bluetoothd PID,
> one existing IA/`0xe4fe`/non-address-diverse signed pointer was transplanted
> into one mutable ifnet callback field and consumed through the pinned
> fixed-ABI callback site. Two fresh exact-ifindex multicast requests were
> rejected by the stock callback. One succeeded while armed; the other was
> rejected after exact restoration, with no PF_INET protocol resolver
> available and complete membership/object/transport cleanup.

This is one bounded chosen-PC result with fixed producer-selected callback ABI
inputs. It does not establish chosen registers, arbitrary arguments, general
kcall, RX admission, executable-memory creation, a PAC signing service,
code-signing bypass, persistence, or an automated theming repair mechanism.
It does not call or depend on `CNDPhysicalKCall1Probe`; that unfinished probe
remains unsuccessful and is not treated as a prerequisite or capability.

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

That run disproved the earlier schema-7 interpretation that the ifnet had been
removed before the ioctl window. Schema 9 then measured every remaining
name-lookup prerequisite directly.

The schema-9 physical-negative report and log are retained at
`/tmp/cyanide-schema9-error.qVuC8r/CNDPhysicalBluetoothIOUserEthernetSelectorProbe.json`
and `/tmp/cyanide-schema9-error.qVuC8r/chain-20261209-234005.log` (SHA-256
`3a8a039ea9bd8473f8b9255bdd85da7a1febbab2a99b7ea8b390b40da113ff2f`
and `9f36a699aec8ac1469e2f9f7f63e911553c2c1450f627454553cfde8d9ae7c73`).
On exact `iPhone17,2` / `23A341` and `bluetoothd` PID 75056, selector 0
returned cookie `0x0000000100071866` and published exact registry interface
`c268` backed by ifnet `0xffffffe35f1a0000`. Both bounded joins were exact:
the target occurred once in `ifnet_head`, each traversal ended at null, and
the live fields were `if_name = "c26"`, `if_unit = 8`, `if_xname = "c268"`,
and `if_index = 45`. All 40 full `ifreq` rewrites and target readbacks were
byte-exact; every call completed through healthy RemoteCall and returned
`-1/ENXIO`. The callback was stable, 43 of 44 lifecycle samples had the exact
active attached+ready chain, and cleanup completed.

The matching XNU 12377.1.9 source explains the result. `ifioctl_ifreq()` calls
`ifunit(ifr_name)` and returns `ENXIO` when the lookup is null.
`ifunit_extract()` scans backward across every trailing decimal digit before
comparing the remaining stem and parsed unit. The string `c268` therefore
parses as stem `c`, unit 268, not the actual stem `c26`, unit 8. The registry
name, `if_xname`, reconstructed prefix+unit, request bytes, list membership,
and lifecycle were all exact; their delimiter-free encoding is ambiguous to
the name parser. No wake, delay, poll extension, request rewrite, or speculative
data-client connection can make the name-based `ifreq` route address this
object. That route is withdrawn.

## Schema-10 physical result and schema-12 next boundary

The complete schema-10 report is retained at
`/tmp/cyanide-schema10-log.YTGvQh/CNDPhysicalBluetoothIOUserEthernetSelectorProbe.json`
with log
`/tmp/cyanide-schema10-log.YTGvQh/chain-20261210-000230.log`. Their SHA-256
digests are respectively
`46eb13e16fff87a1dd35be97c3b80bc1aa2bf4e172596990e213a5f91840fd7c`
and
`eeaa07bb54a9ede1509a0d6885d6a89803635990da390c3115e87b13bf59a115`.
On exact `iPhone17,2` / `23A341` and `bluetoothd` PID 75056, selector 0
created `c269` with registry ID `0x100071aef`, backed by ifnet
`0xffffffe3601c2000` at ifindex 46. The live parser join proved why the name
was unusable (`c`/269 versus actual `c26`/9), while the index-native route was
exact. `IFF_MULTICAST` was set and the PF_INET protocol bucket was empty before
and after. Every 132-byte request readback was exact. The non-multicast control
returned `-1/EINVAL`; the multicast request returned `-1/EAFNOSUPPORT`; leave
returned `-1/EADDRNOTAVAIL`, proving membership absence. The raw callback
`0xaab282f050a4844c` stripped to stock `0xfffffff050a4844c` before and after,
the ifindex/list/ifnet identity stayed exact, the interface was removed, and
all cleanup gates passed. The result was
`physical-bluetooth-iouserethernet-selector-zero-stock-callback-consumption-lifecycle-proved`.

Schema 11's static analysis pinned the producer source at static
`0xfffffff0080b4020`, but the physical checked-write attempt panicked because
that address is protected `__DATA_CONST`. The selector was not dispatched and
no callback was triggered. That route is closed and must not be retried.

Schema 12's physical run reached an armed success but failed the restored
control, as recorded above. Schema 13 passed its physical acceptance gates in
the retained run above. Its next research boundary is whether this one
fixed-ABI chosen-existing-PC callback canary can support a separately designed
and proved useful operation; no broader call or executable-memory capability
follows from this result.
