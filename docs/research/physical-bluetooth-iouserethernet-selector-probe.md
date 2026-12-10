# Physical bluetoothd IOUserEthernet selector-0 lifecycle probe

Status: **physical-negative at the interface-identity observation gate; schema
3 physically passed the repaired stack ABI and selector dispatch, and schema 4
corrects the report's overly strict MAC-property requirement but is not yet
physically run**.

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
observable `IOUserEthernetInterface`, and remove that exact interface when the
target-owned connection closes?

This is not a code-execution or kernel-call probe. It tests only the documented
user-client operation implemented by selector 0.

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
   exact cookie-identified object; and
10. releases the connection service, closes the connection, polls until the
   exact created registry ID and every new `c26*` candidate disappear, releases
   the matching service, unmaps scratch, and destroys RemoteCall.

It performs no connection export, callback trigger, ioctl, GOT or kernel-field
mutation, label borrow, `kcall1`, kernel call, provider operation, forged task
right, dylib injection, or executable-memory operation.

## Acceptance and claim boundary

The runtime report is
`Documents/CNDPhysicalBluetoothIOUserEthernetSelectorProbe.json`. A positive
result must be
`physical-bluetooth-iouserethernet-selector-zero-lifecycle-proved` and requires
the creation observation and every cleanup gate in the same run.

A complete pass may establish only:

> On physical iPhone17,2 / 23A341 for the recorded boot and bluetoothd PID,
> existing signed target-side selector 0 accepted the serialized properties,
> returned a controller cookie, created one IOUserEthernetInterface identified
> by a new registry ID equal to that cookie and the unique BSD prefix, accepted
> the per-run MAC when the property was observable, and removed that interface
> after its owning connection closed.

It does not establish a signer oracle, callback reachability, chosen-PC or
chosen-register execution, `kcall1`, general kcall, RX admission, code-signing
bypass, PAC bypass, SPTM control, persistence, or an automated theming repair
mechanism. Until a complete device report passes, the evidence class remains
**physical-negative**, not physical-proved.

## Retained physical-negative runs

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
This implementation change does not upgrade the evidence class; a fresh
complete schema-4 device report is still required.

## If it passes

The next separately scoped experiment may inspect the stock interface's signed
`if_check_multi` callback at the corrected `ifnet + 0x2a8` offset and test only
whether selector-created objects expose the expected stock callback. It must
not reuse the obsolete `+0x238` offset or treat the unfinished
`CNDPhysicalKCall1Probe` as a capability. Any callback-consumption canary needs
its own deterministic trigger, controlled PC/register claim, return behavior,
and complete restoration evidence.
