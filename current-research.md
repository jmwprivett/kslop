# Current research summary

Last consolidated: 2026-12-10

This is an evidence-based summary of the research currently present in this SPTMLab checkout, together with directly related read-only research and physical-test evidence from the companion research checkout. It includes the uncommitted static-analysis and design continuation after the last SPTMLab commit. It is a research status document, not a claim of a working exploit.

## Bottom line

- The original iOS 27.2 beta comparison still supports the conclusion that Apple hardened a concurrent UAT/GMMU TLB-invalidation race. The beta 3 shape adds a gate, stronger ordering, a peer handshake, and synchronous flush/TLBI verification around a path that lacked those elements in beta 1.
- The vulnerable *shape*—especially the missing gate—also appears in shipping iOS 26 and iOS 27.0.1 material examined here. That establishes applicability of the code pattern, not exploitability.
- Physical work proved several important lifecycle facts: Metal activity changes a retained SPTM TTBAT entry; task exit clears the exact entry; a retired UAT root frame can later be reacquired as ordinary user memory; and an application-visible terminal marker can precede the corresponding TTBAT clear.
- The most direct stale-root hypothesis was then tested and closed for the measured route: reopening the same context used fresh roots, and GPU work was not redirected through a reconstructed retired root.
- No end-to-end SPTM bypass, protected-boundary kernel read/write primitive, arbitrary physical GPU mapping, or unsigned-code execution has been demonstrated.
- The separate physical SpringBoard executable-admission investigation also exhausted the routes composable from Cyanide's current KRW and RemoteCall capabilities. App-owned and launchd-owned `PT_ATTACHEXC`, SpringBoard in-process `PT_TRACE_ME`, AMFI-label borrowing, an executable sandbox grant, direct signed-vnode RX mapping, and shared-cache page wiring were all exercised or reached their independent gate. None admitted new executable code. This is a closed current-primitive route, not an untried next step.
- The newest work moved into two additional tracks: an iOS AGX firmware-port feasibility study and cross-version kernel/KEXT fix enumeration. Both have produced concrete static and physical boundary results, but neither has produced a bypass.
- The additional SPTMLab working-tree continuation rebased the firmware-port design on the iOS PoC, added reproducible 23A341 static audits, identified one shorter but untested handoff-alias candidate, and bounded two proposed shortcuts as non-capabilities. It performed no device action and did not advance any physical gate.

The original overview is [README.md](README.md), its corrections are in [VERIFICATION.md](VERIFICATION.md), the version applicability discussion is in [APPLICABILITY.md](APPLICABILITY.md), and the earlier consolidated status through 2026-11-07 is [CURRENT-STATUS.md](CURRENT-STATUS.md).

## 1. Original iOS 27.2 SPTM/UAT finding

The project began as a beta-to-beta analysis of a substantial change in the SPTM-controlled GPU address-translation invalidation path on T8150/iPhone18,4.

The retained conclusion is:

1. The pre-fix path could perform overlapping UAT/GMMU invalidation work without the later serialization protocol.
2. The later build introduces a gate and an explicit cross-participant handshake.
3. It also adds stronger barriers and synchronous flush/TLBI completion checks.
4. That combination is strongly characteristic of a race fix intended to prevent stale GPU translations or unsafe invalidation overlap.

This is a code-shape attribution, not proof that the earlier path can be turned into an exploitable stale translation under attacker control.

Several inherited claims were independently checked and corrected in [VERIFICATION.md](VERIFICATION.md):

- iOS 27.0.1 and iOS 27.2 beta 1 are not byte-identical.
- The relevant barrier count is for `dmb sy`, not `dmb ish`.
- No `hint #62` instruction was present in the checked path.
- `S3_3_C4_C2_1` is DAIF, not a private status register.
- The observed timeout is 200 microseconds, not 8.33 milliseconds.
- The counter used is `CNTVCTSS_EL0`.
- A Dekker-style lock already existed. The meaningful addition is the new gate/handshake protocol around it.

The DART flush functions checked across the fix did not materially change, keeping the focus on the SPTM/UAT synchronization path rather than a broad DART rewrite.

## 2. Applicability and test-environment boundary

[APPLICABILITY.md](APPLICABILITY.md) extends the static comparison to shipping material. The missing-gate shape is present in the examined iOS 26 and iOS 27.0.1 paths and absent after the beta 3 hardening. This means the necessary structural precondition spans more than the original beta pair. It does not establish that every affected build has a user-reachable trigger, a controllable stale leaf, or a useful ownership transition.

The virtual-machine testbed was also conclusively bounded: it reports `gpu-iouat=0`, exposes no Metal device, and uses paravirtualized page tables. It cannot validate the physical GPU/UAT race. Subsequent runtime conclusions therefore rely on a paired physical device, archived device logs, and read-only observation through an already available research environment.

## 3. Early runtime reachability work: IOGPU, ANE, and JPEG

The October 21–22 work searched for an ordinary application path capable of driving a useful DMA/UAT lifetime transition.

### IOGPU/AGX

- A 56-selector `AGXAcceleratorG17P` type-1 surface was mapped.
- Selector 6 raw queue creation became application-reachable after correcting the exact input size.
- Selector 45's inline record layout was recovered, but the application-reachable queue families could not satisfy its binding/table requirements. Raw submission through that route was closed.
- Selector 8 resource creation and validation were studied deeply; later attempts reached `NoResources`, demonstrating progress beyond the earlier transport wall without yielding a usable primitive.
- Selector 12 lookup/mapping behavior was investigated. Earlier statements that certain descriptor transports were inherently unavailable were retracted after correcting the MIG interpretation: out-of-line arguments are virtual addresses, and `0xffffffff` denotes variable size rather than a literal impossible buffer.
- Queue churn and purge/window widening were physically exercised. They did not fix the essential ownership problem.

The original Metal/purge stale-leaf route is closed as specified. Metal retained the allocation, so there was no transition from the original owner to attacker-controlled reused memory. More churn cannot substitute for the missing ownership transition.

### ANE

- The ANE user client class, vtables, and dispatch were recovered.
- A prior “unsupported” result was corrected: `0xe00002c2` is `kIOReturnBadArgument`.
- Nine selector-3 layouts were tested and rejected with the same validation behavior.
- No ANE-backed mapping primitive was established.

### AppleJPEGDriver

- AppleJPEGDriver was confirmed as an ordinary app-visible DMA-mapping surface.
- Its user client, vtable, external-method thunks, and selector 9 were identified.
- Runtime descriptor/table transport remained the blocking issue.
- The route is preserved as useful reachability research but is not the current main line.

These results are reflected in the committed October history and the route documents under `work/ios26/`, including [IOGPU-VIA-AGX.md](work/ios26/IOGPU-VIA-AGX.md), [IOGPU-SUBMIT.md](work/ios26/IOGPU-SUBMIT.md), and [REACHABILITY-SWEEP.md](work/ios26/REACHABILITY-SWEEP.md).

## 4. Static SPTM/UAT policy and lifecycle programme

From October 23 through November 3 the research shifted from broad driver reachability to SPTM policy, page type, root ownership, and retirement sequencing. [DATA-DRIVEN.md](DATA-DRIVEN.md) records this pivot.

The main results were:

- An ordinary kernel `.data` mapping was accepted in the D0 VM-only experiment, but this added no capability beyond the already available kernel read/write environment and did not cross an EL0, device, or S-PTM boundary. It was archived.
- The map path rejects page-table targets by page type.
- Batched page-operation arrays are copied in and recomputed rather than blindly trusted.
- IOMMU scratch state is copied in.
- A proposed IOFilter gadget had no reachable caller in the examined graph.
- Deferred-accounting state was mapped in detail, but the exact intended state was not successfully driven. That specific area should not be described as globally closed.
- Resource detach was shown to be balanced and not itself a free. Resource destruction releases the backing descriptor, but the client-page path did not supply the required physical release-and-reuse transition.
- Context/root lifetime became the primary route. Dispatch, PPL/UAT operations, root tables, page allocation/free, role changes, live associations, completion arrays, and retype hooks were separately audited.
- Driver-decoupling, TXM residual paths, drain behavior, and credential/RO-zone seams produced useful closure evidence but no protected-boundary primitive.

An important model correction emerged from this work and is now embodied in `tools/uat_root_table_audit.py`: AGX GPTBAT and SPTM TTBAT encodings are related but distinct. Their masks and identifier widths differ, and `gIOUAT + 0x28` is an adopted IOUAT object, not a root-table pointer. Findings that depended on equating those objects should not be reused.

## 5. Physical E-series lifecycle experiments

The E-series converted static hypotheses into bounded physical tests. These tests were read-only with respect to protected state unless a document explicitly says otherwise.

### E1: live Metal association and TTBAT observation

[C28](work/ios26/C28-E1-METAL-TASK-CONTEXT-ASSOCIATION-PHYSICAL-20261105.md) showed that one Metal blit changed a retained SPTM TTBAT entry from 17 to 18. Context 13 joined to the Metal task's GART with roots `0x10139090000` and `0x100dcc8c000`. Releasing the immediate object did not clear the entry at once.

This established that the observed table and the Metal task association were real. It did not establish a stale translation.

The direct AGX GPTBAT route was separately exhausted on G17P/23A341: observed producers supplied flag-0 forms while the target route required flag 1. A direct write probe was therefore not justified, and the SPTM TTBAT remained the applicable read-only observer. See [C29](work/ios26/C29-E1-DIRECT-GPTBAT-STATIC-EXHAUSTION-20261105.md) and [C29A](work/ios26/C29A-E1-AGXUAT-PRODUCER-EXHAUSTION-20261105.md).

### E2: retirement and root-frame reuse

[C31](work/ios26/C31-E2-EXTERNAL-RETIREMENT-PASS-20261105.md) used an external helper. Helper PID 6581 acquired context 18 with roots `0x100dc384000` and `0x100dc380000`; task exit cleared that exact TTBAT entry.

[C32](work/ios26/C32-E2-BOUNDED-ALLOCATOR-REUSE-NEGATIVE-20261105.md) sampled 64 allocations without reacquiring either root frame.

[C34](work/ios26/C34-E2-GUIDED-ROOT-FRAME-REUSE-PHYSICAL-20261105.md) then used the observed free mask to guide pressure. It reacquired retired root 1 at physical address `0x101668cc000` as ordinary user-owned memory at candidate page 3572 after the expected mask transition. This proves that a retired UAT root frame can return to ordinary user ownership. It does not prove a remaining hardware reference, a kernel write, or a root dereference after reuse.

### E3: same-context stale-root hypothesis

[C36](work/ios26/C36-E3-STALE-ROOT-LATCH-PHYSICAL-20261106.md) reacquired and reconstructed the retired catalogue/table/root pages, then reopened the same context ID 7. A controlled GPU fill changed buffer A and did not redirect to buffer B through the reconstructed old root. The reopened context used fresh roots.

That closes the named same-context close/reopen stale-root route under the measured conditions. It is a meaningful negative result, not proof that every possible invalidation race is impossible.

### E4: in-flight terminal-before-clear chronology

The first cross-process IOSurface-ID design failed. The App Group design was initially provisioning-gated, then correctly provisioned.

[C39](work/ios26/C39-E4-APP-GROUP-INFLIGHT-TEARDOWN-PHYSICAL-20261106.md) measured helper context 7 with roots `0x10023df0000` and `0x10108dec000`. The terminal marker became CPU-visible before the exact TTBAT entry cleared, within a bounded 30-read observation window.

This proves a CPU-visible terminal-before-clear chronology for that teardown. It does not provide a GPU completion timestamp, prove that a command remained executable in the interval, or demonstrate a stale leaf. No protected write or panic was involved.

### E5: owner/device teardown attempts

E5 explored whether an in-flight workload could outlive release of the userland owner, private device, connection, raw queue, or cleanup source. It included source audits, queue-binding work, submit-record tracing, and multiple bounded physical variants.

The strongest archived device-release run reached live control for context 3 with roots `0x1010e128000` and `0x10058024000`; the workload completed, cleanup was cancelled, and the global array was checked. The final owner/device gate still failed because the private and system device objects remained alive (`releasedMask=0x7f`, required `0xff`). The result was `fail-clean`, with no TTBAT diff. See [the r34b run](work/evidence/20261106T111947.024623Z-e5-array-check-physical-r34b-90075/run.log).

Other variants either failed the exact open transition, failed live control, or reached the same owner-drain boundary. E5 therefore did not demonstrate stale execution after teardown. Its concrete contribution is a narrower lifecycle boundary: releasing visible owners is insufficient while the final device/global references remain.

## 6. AGX firmware and self-map work

The November 7–8 work assessed whether a public macOS AGX firmware read/write technique could be ported to iOS and combined with the SPTM/UAT observations.

### Self-map and root access boundaries

- The public AGX-RW technique provides firmware GFX virtual read/write, not an SPTM bypass. Arbitrary physical access is rejected by SAPT.
- The self-map object model was corrected through `AGXInternalResource`, `AGXSecureMemoryMap`, and GART layers. Drop-map GART context fields were all `0xffffffff`, so that object did not expose the hoped-for live context.
- [C45](work/ios26/C45-AGX-BOOTSTRAP-ROOT-PHYSICAL-PASS-20261107.md) located the bootstrap GART at accelerator `+0xd0`; context 0 roots were `0x100265a8000` and `0x100265a4000`.
- [C46](work/ios26/C46-AGX-BOOTSTRAP-ROOT-EL1-MAPPING-BOUNDARY-20261107.md) established that those pages are allocated and retyped from role `0x0b` to `0x17`, but yielded only physical addresses and no safe EL1 alias. A proposed `GET_PT_ENTRY` route was quarantined.
- [C47/C48](work/ios26/C47-C48-RTBUDDY-CPU-ALIAS-KRW-EXHAUSTION-20261107.md) found that RTBuddy's paired `OSArray` backing pointers are PACDA-signed. No physical kcall/PAC oracle was available. The later C49 command was refused because the pre-existing KRW environment was unavailable; it did not run the proposed read ([C49 result](work/ios26/C49-AGX-RTBUDDY-LIVE-RESULT-20261107.json)).

### Firmware command 0x20 port

[C50](work/ios26/C50-AGX-FIRMWARE-GFX-RW-IOS-PORT-20261108.md) recovered a stable command-0x20 contract across five firmware variants:

- dispatch at `0xfffffc0000004cf8`;
- source at record `+0x14`, adjusted by `-0x10`;
- output index at `+0x30`;
- output table at `0xfffffc0000056f08`;
- entry stride `0xe8`;
- result at entry `+0x14`.

iOS selector 25 accepts inline input, but its transport buffer is not itself a source GPU virtual address. C50's direct output-retrieval route was blocked by the firmware's fixed table and PACDA-protected RTBuddy array pointers. The later iOS-reference rebase supplied a bounded firmware-task map-delta candidate that avoids those pointers, but it has not been verified on 23A341. The host-ring producer at firmware `+0xa70`, kick/endpoint behavior, completion state, exclusive producer ownership, and active firmware address domain have not been joined into an authorized end-to-end path.

No host-ring write, firmware kick, output-table read, or `DropMDSID` action was performed by C50.

### Static alias candidate

The companion SPTMLab research identified a static candidate EL1 alias at `0xfffffff00b2fe430` for `/chosen:gfx-handoff-base`. It appears to cover the same physical region SPTM uses at `uat + 0xb0`, including the 65-by-`0x18` context-record table, active-context field at `+0x18`, and gate at `+0x638`. The kernel publishes the alias and has no observed reader in the examined path.

This is only a candidate. Its live value, physical correspondence, frame type, and writability have not been verified. No write is authorized or implied. The details and explicit boundary are in [/Users/josh/dev/SPTMLab/docs/AGX_STATIC_BOUNDARY_RESEARCH.md](/Users/josh/dev/SPTMLab/docs/AGX_STATIC_BOUNDARY_RESEARCH.md).

## 7. SPTMLab Phase 0–2 and AGX gates

This SPTMLab checkout was used to build a smaller, request-bound physical harness.

### Phase 0

The foundation request completed physically after fixing an unsigned split debug-dylib issue. It validated the request path and logging only—no target buffer, GPU command, kernel read/write, or firmware operation. The local summary is [C50 Phase 0](work/ios26/C50-SPTMLAB-PHASE0-FOUNDATION-20261107.md).

### Phase 1

[C51](work/ios26/C51-SPTMLAB-PHASE1-GPUVA-CONTROL-20261107.md) completed one physical same-context cross-object access between two owned shared Metal buffers:

- anchor GPUVA `0x10000080000`;
- target GPUVA `0x10000098000`;
- index 24640;
- marker `0x57524954`;
- marker restored after verification;
- 39 validations passed.

This proves controlled addressing between currently owned, mapped objects in one context. It is not stale, unmapped, physical, or kernel access.

### Phase 2

[C52](work/ios26/C52-SPTMLAB-PHASE2-MAPPING-LIFETIME-20261107.md) ran nine clean launches: three release trials, three recreate trials, and three 64-object churn trials.

- Release: no reclaim of the old GPUVA in 3/3 trials.
- Recreate: the old public GPUVA was reused in 3/3 trials, but it still read the old canary.
- Churn: reuse occurred at index 0 in 3/3 trials; the returned contents were zero once and the old canary twice.
- The reclaim canary was never observed.

The measured behavior is ordinary public GPUVA reassignment and post-release contents, not a demonstrated stale UAT leaf. The evidence did not justify Phase 3 on that route.

### AGX G1/G2 status

- G1 physically passed on a retained 64 KiB shared buffer at GPUVA `0x10000080000`, effective offset `+0x100`. Nonce `0xc587a66c49913aac` matched one CPU and two GPU reads. All firmware, KRW, and drop flags remained false. See [/Users/josh/dev/SPTMLab/docs/2026-11-08-AGX-G1-PHYSICAL.md](/Users/josh/dev/SPTMLab/docs/2026-11-08-AGX-G1-PHYSICAL.md).
- G2A physically passed retained-object identity: the wrapper, reference, and GPUVA stayed stable; resource ID was 21; the C reference contained ID 21 at `+0x30`, type 0 at `+0x34`, and the exact GPUVA at `+0x38`; held connection/service names were `0x4a23`/`0x721b`; one read-only selector-28 liveness call was made; 40 validations passed. This did not prove firmware client-set membership or firmware-domain visibility. See [/Users/josh/dev/SPTMLab/docs/2026-11-08-AGX-G2A-RESOURCE-IDENTITY-PHYSICAL.md](/Users/josh/dev/SPTMLab/docs/2026-11-08-AGX-G2A-RESOURCE-IDENTITY-PHYSICAL.md).
- G2B's exact one-call selector-11 `KeepCurrent` membership request was implemented, audited, committed, built, and installed. Its only physical attempt was blocked because the device was locked, so there is no G2B pass report. See [/Users/josh/dev/SPTMLab/docs/AGX_G2B_RESOURCE_MEMBERSHIP_DESIGN.md](/Users/josh/dev/SPTMLab/docs/AGX_G2B_RESOURCE_MEMBERSHIP_DESIGN.md).
- G2C now has a substantially more specific design and static checklist, but still no physical result.

Two additional static routes were rejected: the resource-to-backing route never returns the kernel `IOGPUResource` pointer to userland, and substituting GART context fields would corrupt fields consumed by registration/removal and firmware setup rather than change execution-time translation.

### Additional SPTMLab continuation found in the working tree

The uncommitted continuation in this checkout adds two related bodies of work: a rebase of the port design onto the public iOS implementation, and a target-pinned static boundary audit. The consolidated sources are [AGX firmware GFX port design](docs/AGX_FIRMWARE_GFX_PORT_DESIGN.md) and [AGX/IOUAT static boundary research](docs/AGX_STATIC_BOUNDARY_RESEARCH.md).

#### iOS-reference rebase and corrected port design

- The primary reference is now `0xjohnnydev/AGX-RW-iOS-PoC` at commit `ee749e3f57e5196267354941d84f00788435bec7`, demonstrated on iPhone17,1–4 / 22G100. The macOS PoC remains provenance only.
- The reference resolves objects through predicate-checked kernel reads rather than content scanning. It obtains a CPU-visible copyout window by diffing the live firmware task's map list around ordinary selector-7/13/15/25 allocations and benign warmup submissions, requiring exactly two new 16 KiB maps with a full set of identity and size predicates.
- The read path snapshots a ring slot and output entry, inserts one firmware copyout record, advances the producer, drives the ASC with an ordinary owned Metal submission, requires both consumer advancement and sentinel replacement, then restores and verifies the touched state. The write path uses target-specific `DropMDSID` controls and remains ineligible until a 23A341 implementation and serialization proof exist.
- The build comparison confirms that constants cannot be transplanted: the iOS reference uses command word `0x1e`, table `0xfffffc000004daa0`, and stride `0xe0` on 22G100, while the pinned 23A341 artifact uses command word `0x20`, table `0xfffffc0000056f08`, and stride `0xe8`. The 23A341 ring layout and Drop controls remain unpinned.
- G3's preferred source was corrected. Neither public reference demonstrates reading an app-owned `MTLBuffer`; the best current candidate is the map-delta shared page itself because it is installed in the firmware task's map list and has a legitimate CPU alias. The G1 Metal buffer remains a same-context control and only a secondary, unproven source candidate.
- The privileged dependency is now explicit: Cyanide remains the sole owner of KRW acquisition, parking, recovery, and cleanup. SPTMLab contains no KRW lifecycle code. Before G2C–G8 implementation, design review must select either observation around SPTMLab phases by a separately parked owner or an observation-only consumer of that parked transport.

#### Reproducible 23A341 static audits

Four new host-only audit/test scripts and a shared scanner library were added under `scripts/`; the pre-existing G2B membership audit was re-run alongside them. They validate the pinned kernelcache and SPTM artifacts and fail closed. Their current-run results are:

| Audit | Current-run result | Evidence bounded by the audit |
|---|---:|---|
| `test_agx_static_lib.py` | all 11 checks passed | Correct ADRP/reference decoding and a reproduced defect in the older `field_xref.py` displacement logic |
| `audit_agx_region_aliases_static.py` | 114 passed, 0 failed | Four retained IOUAT region aliases, their SPTM-side fields, context-table geometry, and TTBAT-only transition exception |
| `audit_agx_submission_context_static.py` | 43 passed, 0 failed | Context IDs flow through registration, PPL `0xbee0`/`0xbee1`, TTBAT programming, and firmware setup rather than being re-read at execution |
| `audit_agx_resource_association_static.py` | 28 passed, 0 failed | Selector 8 returns ID/GPUVA metadata but never the kernel resource pointer or its `+0x28` backing field |
| `audit_agx_resource_membership_static.py` | exit 0 / PASS | Selector 8 insertion and selector 11 lookup use the same primary resource set |

The alias audit found four boot-retained EL1 mappings published only after a ready byte reaches 2: ASC, shared L2, TTBAT, and handoff. Within the examined kernel text, each published alias has only its initializer store and no reader. The handoff alias at `0xfffffff00b2fe430` derives from the same `/chosen:gfx-handoff-base` region SPTM maps at `uat+0xb0`, whose layout includes a header, active-context field, 65 records of stride `0x18`, and the `+0x638` gate byte. The shared-L2 region is exactly one 16 KiB page; the ASC length comes from the device-tree size property rather than a fixed 16 KiB assumption.

This promotes one cheap falsifier, not a capability: after its own design review, a bounded read could test whether the handoff alias is live and corresponds to SPTM's region. Its live value, physical identity, frame class, same-context GPU mapping, and effective writability remain unmeasured. No such read was executed.

The same work bounded two shortcuts:

- User space cannot continue from selector 8/11 metadata to `IOGPUResource+0x28`; the resource pointer stays in kernel registers.
- GART context-ID field substitution is not an execution-time retargeting mechanism. The fields are registration cache values consumed by context registration/removal, PPL TTBAT setup, and firmware context-base submission.

The older `field_xref.py` negatives are not valid evidence. Its immediate displacement calculation and register-lifetime tracking produce both false negatives and false positives; the replacement scanner is ground-truthed against the initializer's known references.

No device action, KRW call, firmware submission, ring mutation, output-table read, or `DropMDSID` action was performed by this continuation. G2B remains the first unfinished physical gate; G2C–G5 remain open, and G6–G9 remain ineligible.

## 8. Cross-version fix enumeration

On November 20–21, the repository gained broader kernel/KEXT corpora and function-diff tooling (`tools/kc_funcdiff.py` and `tools/kc_match.py`). The corpus now includes builds from 23A341 through 23G90, 26.7.3, 24B156, and 27.3 beta 2, with both same-device and explicitly marked cross-device comparisons.

### Large-scale census

- 26.0 to 26.7.3: 20,422 versus 21,057 functions; 8,551 changed pairs, 5,655 additions, and 5,020 removals.
- 27.2.1 to 27.3 beta 2: 21,742 versus 22,013 functions; 1,473 changed pairs, 442 additions, and 171 removals.
- 26.3 to 26.4: 20,491 versus 21,017 functions; 10,684 changed pairs and 3,257 additions.

These rankings are static triage. Proposed CVE mappings remain hypotheses unless separately proven.

The 27.3 beta 2 candidate cross-check found that, among the leading examined items, only `ml_set_interrupts...` retained the pre-fix form in 23A341. The candidate IOMemoryDescriptor underflow and `kern_control` guards were already present there, and some searched strings were absent. See [27.3 candidates](corpus/analysis/27.3b2-candidates-vs-23A341.md).

The 26.3-to-26.4 review found clusters around IPC kobject validation, Tightbeam, interrupt atomics, IPC policy, mbufs, bounds checks, pmap/TXM, `cs_blob`, vnode, and networking. The IPC kobject change is currently the strongest static lead; most unpaired indexed-store additions were internal or had unresolved user influence. See [26.4 vs 26.3 fixes](corpus/analysis/26.4-vs-26.3-fixes.md) and [unpaired write hunt](corpus/analysis/26.4-unpaired-write-hunt.md).

### IPC kobject validation

The original claim that a panic helper was new in 26.7.3 was corrected: the helper exists in 23A341. The genuinely new item is an additional validation site/path.

The checked 23A341 path uses a raw stored pointer at object `+0x448` without the later PAC/type/back-pointer validation. The later path authenticates the list pointer and checks type `0x10` plus a back-pointer relationship.

Timeline bisecting shows the extra check absent in 26.0 and 26.3 and present in 26.4, 26.5, 26.6.2, and 26.7.3. The associated MIG subsystem appears to have base 3600 with routine ID 3632 (`0xe30`), a simple header-only request, and a reply port descriptor. The subsystem/object identity is not resolved; a reworked `thread_act`/thread object remains only a hypothesis. User reachability is unknown and currently leans negative. No dynamic probe was run. See [IPC validation](corpus/analysis/ipc-kobject-validation.md), [reachability](corpus/analysis/ipc-kobject-reachability.md), and [object identity](corpus/analysis/kobject-object-identity.md).

Two nearby candidates were downgraded:

- The vsock release path did gain a bound before a two-entry CAS table; 23A341 allowed an unbounded `base + index*8` calculation for indexes above 1, but user control of that index is unresolved.
- The alleged new OSObject “retain freed” guard was disproved as a delta because the same guard is present in 18.4, 26.0, 26.3, and 26.4.

### IOSurface foreign-pool authorization

The IOSurface change first appears in the available corpus at 26.6.2. The 26.4 and 26.5 IOSurface binaries are byte-identical; 26.0 has the pre-fix form. Because the 26.6.2 sample is from iPhone16,2, that endpoint comparison is cross-device and must be treated accordingly.

The later implementation adds three relevant behaviors:

- a `taskCanUsePool` check on lookup/use;
- clearing of stale `surface + 0x330` state when no association exists;
- widening the cached pool-ID load from 32 to 64 bits.

The earlier “registry UAF/raw pointer after unlock” interpretation was corrected. The lookup retains the node while holding the same lock, so the examined path is not a free-during-use UAF. Field `+0x330` is a stale 32-bit pool ID, not a pointer.

The stronger current static hypothesis is a width/authentication mismatch:

1. Pre-fix creation checks a supplied full 64-bit pool ID only if that exact ID resolves.
2. It then caches only the low 32 bits.
3. The later consumer looks up that truncated ID and discards or omits the task authorization check.
4. A value shaped as `foreign_id | (1 << 32)` can therefore miss the full-width creation check, truncate to `foreign_id`, and associate with the foreign pool.

In the 26.0 static chain, the foreign descriptor is constructed over the foreign pool's own kernel-owned page/range descriptor objects and stored at `surface + 0x30`; legacy selectors 2/3 reach consumers. The inferred capability class is map/read/write, but the end-to-end user mapping crosses unresolved base-kernel calls. This remains **static-inferred only**: there is no device or VM proof, no demonstrated cross-task mapping, and no exploitability result.

A selector-model correction also matters: IOSurface exposes both a newer 13-entry table and a legacy 60-entry table. Selectors 17 and 18 belong to the legacy path; the earlier 13-entry-only conclusion was wrong.

The current IOSurface analysis is consolidated in [foreign-pool capability](corpus/analysis/iosurface-foreign-pool-capability.md), with supporting chronology in [pool authorization](corpus/analysis/iosurface-pool-auth.md) and [26.0 path](corpus/analysis/iosurface-pool-auth-26.0.md).

## 9. Tooling and evidence discipline

The repository now contains dedicated tooling for binary extraction/diffing, selector and vtable recovery, UAT root/role/lifetime audits, physical-session verification, firmware disassembly joins, and cross-version kernel matching.

The evidence workflow was tightened during the project:

- `tools/run_logged.py` records argv, combined output, exit status, hashes, and repository state for each run.
- Physical `.ips` reports and complete logs are preserved; important commands should not be piped through `tail` before capture.
- Panics are recoverable through CoreDevice and should be archived rather than summarized from memory.
- The first claimed physical stale-UAT canary did not preserve its raw transcript and never showed page reuse. It remains only a reported lead, not proof of cross-owner access.
- Reading arbitrary physical-map candidates is unsafe. A single kernel-read copyout from an unmapped physmap hole can panic; the observed `gVirtBase + 1 MiB` address was in a 32 MiB L2 hole. Future reads must be symbol-anchored and predicate-validated.
- `field_xref.py` was found to mishandle displacement and stale register state. Its negative results must not be cited. SPTMLab contains the replacement static-scanning work.

At the broader research snapshot summarized here, the companion research checkout contained 21 top-level corpus directories, 33 Markdown analysis files under `corpus/analysis`, 295 Markdown notes under `work/ios26`, more than 7,200 top-level evidence-run directories, and 142 top-level Python tools. Those counts do not describe the smaller SPTMLab checkout.

## 10. Physical SpringBoard executable-admission boundary

The retained physical probe history confirms that the project traversed the complete executable-admission chain available from the capabilities currently proved in Cyanide. The decisive run was on exact iPhone17,2 / 23A341. Its retained report is [CNDPhysicalCSAllowInvalidProbe.json](build/device-logs-20261019/CNDPhysicalCSAllowInvalidProbe.json), with the terminal line in [chain-20261014-205340.log](build/device-logs-20261019/chain-20261014-205340.log). The immediately preceding AMFI-borrow attempt is retained in [chain-20261014-205101.log](build/device-logs-20261019/chain-20261014-205101.log).

The physical outcomes were:

1. Cyanide's direct `PT_ATTACHEXC` against the exact SpringBoard identity returned `-1` / `EPERM`.
2. The same attach requested from an identity-bound launchd RemoteCall session also returned `-1` / `EPERM`. Moving the tracer to PID 1 did not cross the authorization gate.
3. The AMFI-label-borrow route resolved and read the exact label objects, but the checked physical socket writer returned `EFAULT` while writing the protected MAC-label object. The bytes remained unchanged. The route was safely refused as `refused-amfi-entitlement-borrow`; it did not reach a borrowed attach.
4. The existing identity/KRW RemoteCall transport successfully executed ordinary Apple-signed calls inside SpringBoard. SpringBoard then invoked `PT_TRACE_ME` on itself with parent PID 1, but the call returned `-1` / `EPERM`; `CS_DEBUGGED` was never observed. Cleanup and SpringBoard replacement verified.
5. The executable sandbox extension was independently issued and consumed, and SpringBoard successfully opened the embedded signed dylib (`fd 37`). File access was therefore not the blocking boundary.
6. A direct file-backed signed-vnode `mmap(PROT_READ|PROT_EXEC)` was attempted even without `CS_DEBUGGED`. It returned `MAP_FAILED` / `EPERM`; no marker executed.
7. `dlopen` and the anonymous W-to-RX nonce were correctly kept behind the missing code-sign allowance. They were not validly attempted and must not be reported as post-allowance failures. The measured failure is earlier: no current route produced the required allowance.
8. A separate attempt to avoid reapplication by wiring the Hail Mary `.34` data page also closed negatively. SpringBoard `mlock` returned success and set the wired attribute, but the same virtual address later resolved through a different leaf table to a different physical frame. The wire did not retain the proven redirected frame; see [hail-mary-page-wire-probe.md](docs/research/hail-mary-page-wire-probe.md).

The exact retained conclusion is narrower than "RX was tried and failed": **all tested ways to obtain or bypass executable admission using present physical KRW plus existing signed RemoteCall composition failed before new code could be admitted.** The anonymous RX execution beat was unreachable because no code-sign allowance was established.

A direct physical invocation of `cs_allow_invalid(SpringBoardProc)` or a lower pmap/code-sign-monitor transition was not performed. That is not a forgotten continuation of the probe: it requires a PAC-correct physical kernel-call or equivalent protected control-flow primitive, and Cyanide has no such capability. Physical `kcall1` remains unfinished and unsuccessful; a task right, raw csflag write, sandbox grant, signed code cave, or ordinary KRW does not substitute for the missing transition. These boundaries are canonical in [probe-capability-contract.md](docs/research/probe-capability-contract.md).

Do not propose another `PT_ATTACHEXC`, launchd attach, SpringBoard self-trace, AMFI-label borrow, executable-grant, signed-vnode mapping, anonymous RX, or `.34` page-wire pass as a next step unless an independently proved new capability changes the failed prerequisite. "Obtain one SpringBoard RX page" names the unsolved exploit boundary; it is not itself an evidence-bearing experiment under the current capability set.

### 10.1 bluetoothd IOUserEthernet broker boundary

A bounded probe now has a retained **physical-proved schema-5 target-resident broker result**. The physical entitlement audit proved that the genuine `bluetoothd` task carries `com.apple.networking.ethernet.user-access`; the old signer and `kcall1` probes instead tried to copy that policy into Cyanide's protected MAC label and stopped at the refused `EFAULT` write before `IOServiceOpen`.

`CNDPhysicalBluetoothIOUserEthernetBrokerProbe` reuses the shared Settings KRW lifecycle and established one-thread identity RemoteCall transport. The first run used the no-provoker initializer: it armed one live thread, injected `EXC_GUARD`, then returned `0x10004003` (`MACH_RCV_TIMED_OUT`) after 15 seconds while the thread was still live and `AST_GUARD` remained set at `0x1000`. That is a bootstrap-liveness failure. It did **not** test target `getpid`, `IOServiceOpen`, send-right transfer, or local connection validation; the logged zero-valued later fields represented absent report keys, not attempted operations.

The first correction added a user-authorized generic shared RemoteCall overload that accepts a post-arm provoker while retaining the old initializer as a no-provoker wrapper. The second physical run (`Documents/chain-20261209-050154.log` and the then-current `CNDPhysicalBluetoothIOUserEthernetBrokerProbe.json`) received a valid identity exception, bound exact `bluetoothd` rights for PID 27399, and matched target-side `getpid`. The provoker's event/reply was `Connection invalid`, and the exception arrived about 6.94 seconds after submission, so the run proved only that bootstrap completed after submission, not that the XPC request caused the trap.

The second run then allocated scratch at `0x77a5f8000` and failed at `remote-scratch-write`: the anonymous mapping had not been touched inside `bluetoothd`, so its map entry still exposed no backing VM object and physical `remote_write` could not map it. The broker operation was still not reached, and cleanup completed. The source now applies the established IconServices pattern by issuing a checked target-side `memset` over exactly the one-page scratch mapping before any host write, persisting the prefault length/result/verdict, and failing at `remote-scratch-prefault` if the gate does not pass.

The third physical run (`Documents/chain-20261209-051254.log` and the corresponding device report) used the prefault-fixed build but never reached scratch. Its raw XPC event and reply were again `Connection invalid`; the identity receive timed out after 15 seconds with the one selected thread still live and the guard still set (`ast=0x1020`). That is another **physical-negative bootstrap-liveness result**. Combined with the rejected request, it makes the second run's exception incidental rather than evidence for the raw XPC wake. The raw XPC provoker is retired.

The replacement is a permission-gated CoreBluetooth state handshake. If authorization is initially undetermined, the probe creates one manager solely to present the system permission prompt, records a `not-run` result, tears down, and requires an explicit rerun before arming RemoteCall. On an authorized run, the post-arm callback asynchronously creates one `CBCentralManager` on a private queue and waits only for `centralManagerDidUpdateState:`. It requests no scan, peripheral connection, pairing, radio toggle, or persistent mutation. Manager creation, authorization, state callback, timeout, teardown, and first-exception receipt are recorded independently.

The fourth attempt physically exercised that replacement. The permission session (`Documents/chain-20261209-062556.log`) established authorization and stopped before RemoteCall as designed. The authorized session (`Documents/chain-20261209-062604.log` plus the corresponding schema-4 JSON) observed the powered-on state callback, received and validated the identity exception for `bluetoothd` PID 27399, matched target-side `getpid`, prefaulted scratch at `0x77a5f8000`, and returned `KERN_SUCCESS` from `IOServiceOpen`. The target connection name was 33043. Cleanup completed.

The same run then failed at `mailbox-to-target`. The shared right-transfer helper found an exact valid target task send name, but `mach_port_allocate` against it returned 16 (`KERN_INVALID_TASK`). Exact task kobject identity therefore did **not** imply task-control authority over `bluetoothd`'s IPC space. The report's `taskRightAvailable: true` checked exact kobject/name availability only; it did not validate task-control flavor. XNU requires task-control conversion for this operation. The runtime result does not independently identify which restricted task flavor was delivered, so no stronger flavor claim is recorded.

Schema 5 removes the local mailbox, task-space right transfer, complex Mach message, and local connection validation. After the proven target-side open, the connection remains inside `bluetoothd`; existing signed target-side calls perform `IOConnectGetService`, exact class conformance, and a nonzero registry-ID check through the already prefaulted scratch page. Cleanup releases the returned target service, closes the connection, releases the matching service, unmaps scratch, and destroys RemoteCall. It invokes no external-method selector and makes no connection-export, `kcall1`, kcall, PAC-bypass, SPTM, or RX claim. The design, history, and acceptance contract are in [physical-bluetooth-iouserethernet-broker-probe.md](docs/research/physical-bluetooth-iouserethernet-broker-probe.md).

The fifth run is retained at `/tmp/cyanide-bt-schema5.JqXrGY/CNDPhysicalBluetoothIOUserEthernetBrokerProbe.json` with `/tmp/cyanide-bt-schema5.JqXrGY/chain-20261209-074157.log`. On exact `iPhone17,2` / `23A341`, it observed the powered-on CoreBluetooth callback, bound exact `bluetoothd` PID 27399, matched target-side `getpid`, prefaulted scratch, returned `KERN_SUCCESS` from `IOServiceOpen` and `IOConnectGetService`, confirmed service-class conformance, read nonzero registry ID `0x00000001000002cd`, and completed every release, close, unmap, and RemoteCall teardown gate. The report result is `physical-bluetooth-iouserethernet-target-resident-broker-proved`. This proves only the target-resident broker boundary; it does not prove connection export, selector acceptance, a callback carrier, kcall, or RX admission.

### 10.2 bluetoothd selector-0 create/close lifecycle

The separate selector probe now has a retained **physical-proved schema-4 create/close lifecycle result**. Static analysis of the exact iPhone17,2 / 23A341 IOUserEthernet component located `createControllerGated` at `0xfffffff00ac78f80`; the successful path unconditionally writes the controller cookie through `IOExternalMethodArguments.scalarOutput` at `+0x48`. Therefore the six-argument `IOConnectCallStructMethod` shortcut is invalid: selector 0 requires the full ten-argument `IOConnectCallMethod` contract.

The user-authorized shared RemoteCall extension adds bounded AAPCS64 stack arguments while preserving the old eight-register API. Its first physical use exposed that arm64e's `arm_thread_state64_t` SP is an opaque PAC-signed field: the implementation consumed the raw mirror value as a VM address. The retained log shows stack snapshot failure at `0x5a82016f291c50` after VM lookup for `0x5a82016f290000` failed. Schema 2 then tried the SDK `arm_thread_state64_get_sp` / `set_sp` accessors. Two physical attempts proved that cross-task authentication is invalid: Cyanide raised `EXC_ARM_PAC_FAIL` inside the getter, and its death as active exception handler left bluetoothd at the deliberate RemoteCall completion trap, yielding paired bluetoothd `SIGTRAP` reports. Schema 3 instead uses non-authenticating PAC strip only to derive the canonical address, stages argument 9 onward in place at the unchanged entry SP, never changes the opaque SP field, restores the original stack bytes, and requires the completion SP to strip to the same canonical value. The harmless two-word `getpid` stack-ABI preflight remains before scratch allocation or `IOServiceOpen`. The engine rejects one-way use and leaves the vPhone protocol explicitly eight-register-only. This is userspace argument marshalling for existing signed code, not RX, kcall, task control, or a PAC oracle.

`CNDPhysicalBluetoothIOUserEthernetSelectorProbe` reuses the proved CoreBluetooth wake and exact one-thread identity initializer. It opens and validates the resource inside `bluetoothd`, invokes only selector 0 with serialized per-run properties, then requires `KERN_SUCCESS`, a nonzero cookie, scalar output count 1, one verified two-word stack frame, and exactly one new `c26*` interface whose registry ID exactly equals the controller cookie. `IOMACAddress` is optional registry telemetry: if exposed it must match the per-run MAC, but its absence is not an identity failure. Schema 5 added the physical-proved observation-only gate while that exact interface is alive: checked KRW reads validate the current process/task and pinned fileset, resolve only its exact registry service through the current task IPC table, and require the PAC-encoded `if_check_multi` field at corrected `ifnet + 0x2a8` to strip to the pinned stock `ether_check_multi` BTI entry. Schemas 6–8 localized the next failure to BSD name lookup. Schema 9 then physically proved that the full remote `ifreq` was exact and the exact attached+ready backing ifnet was a unique member of `ifnet_head`, yet all 40 name-based calls still returned `ENXIO`. Its live fields exposed the cause: registry/xname `c268` represents stem `c26`, unit 8, but XNU's `ifunit_extract()` consumes every trailing digit and therefore parses `c268` as stem `c`, unit 268. The name-based route is structurally unaddressable, not asleep or insufficiently polled, and is withdrawn. Schema 10 bypasses only that parser by using target-side `setsockopt(IPPROTO_IP, MCAST_JOIN_GROUP)` with `group_req.gr_interface` set to the exact live ifindex. Its paired requests differ by one IPv4 multicast-class bit: the non-multicast control must stop with `EINVAL`, while the multicast request must return `EAFNOSUPPORT` from the still-exact stock callback. The latter is accepted only when `IFF_MULTICAST` is set and the exact PF_INET protocol bucket is empty before and after, closing the alternate protocol-resolver path. Membership absence, stable ifindex/ifnet/callback, target socket close, local service release, exact interface removal, and every cleanup gate remain mandatory. Schema 10 performs no kernel/callback-field write, connection export, GOT/kernel mutation, label borrow, kcall/kcall1, provider, task-control, or executable-memory operation. The full acceptance boundary, including schema 11's separately bounded source mutation, is in [physical-bluetooth-iouserethernet-selector-probe.md](docs/research/physical-bluetooth-iouserethernet-selector-probe.md).

The schema-1 run is retained at `/tmp/cyanide-selector-log.HEqCK5/CNDPhysicalBluetoothIOUserEthernetSelectorProbe.json` with `/tmp/cyanide-selector-log.HEqCK5/chain-20261209-195243.log`. On exact `iPhone17,2` / `23A341`, it bound `bluetoothd` PID 27399, matched target-side `getpid`, returned `KERN_SUCCESS` from `IOServiceOpen` and `IOConnectGetService`, confirmed class conformance, and read registry ID `0x00000001000002cd`. The selector call then recorded one stack call, zero staged words, and one failure while snapshotting the raw PAC-decorated SP. No selector completion, cookie, scalar output, or interface creation was observed. The old `selectorInvoked: true` field meant call attempted, not selector dispatched. Because RemoteCall failure is sticky, that run could not issue its target-side releases/close/unmap and cleanup was incomplete. This is not a selector-0 rejection and not a capability result. Schema 2 separates `selectorCallAttempted` from `selectorDispatched` and performs the repaired stack ABI preflight before creating any target resource.

The two schema-2 attempts at 20:12:28 and 20:12:37 are retained under `/tmp/cyanide-crash.gFw3wk/`, including `chain-20261209-201227.log` and `chain-20261209-201236.log`. The Cyanide reports (`Cyanide-2026-12-09-201228.000.ips` and `Cyanide-2026-12-09-201237.000.ips`) both show `EXC_ARM_PAC_FAIL` in `remote_call_thread_state_get_stack_pointer` during the pre-resource `getpid` stack preflight. Their paired bluetoothd reports show the unhandled deliberate trap after the exception handler died. Neither run opened the service or dispatched selector 0. This narrows the failure to local cross-task SP authentication; it is not a bluetoothd or selector result. Schema 3 removes all SP authentication and mutation as described above.

The schema-3 run is retained at `/tmp/cyanide-schema3.BxcfCT/CNDPhysicalBluetoothIOUserEthernetSelectorProbe.json` with `/tmp/cyanide-schema3.BxcfCT/chain-20261209-202225.log`. On exact `iPhone17,2` / `23A341`, it bound `bluetoothd` PID 75056, matched target-side `getpid`, passed the two-word stack preflight, and completed two stack-argument calls with four staged words and zero staging or restoration failures. Selector 0 returned `KERN_SUCCESS`, scalar output count 1, and controller cookie `0x000000010006ff7f`. The post-selector inventory contained exactly one new `c260` object with registry ID `0x000000010006ff7f`; after the target connection closed, the inventory was empty and cleanup completed. The report nevertheless remained physical-negative at `interface-creation-observation` because schema 3 required an `IOMACAddress` registry property that the snapshot did not expose, discarded the otherwise exact candidate, and therefore could not assign the created registry ID for its exact-removal field. Schema 4 corrected only that verdict: the sole new prefixed registry object must equal the returned cookie, and an exposed MAC must match; an absent MAC is recorded rather than treated as rejection.

The schema-4 run is retained at `/tmp/cyanide-schema4.a9h8Wo/CNDPhysicalBluetoothIOUserEthernetSelectorProbe.json` with `/tmp/cyanide-schema4.a9h8Wo/chain-20261209-203129.log` (SHA-256 `b12feb680b7322232bb0d0fe326730f24130fb9f3b04e90c0ba8c357501f9b8c` and `b2a257b683705a46e5608c23d3a11ed5b440c1de29d6a2bb9147b0f27a196e4a`). It passed on exact `iPhone17,2` / `23A341` with `bluetoothd` PID 75056: selector 0 returned success, scalar count 1, and cookie `0x0000000100070096`; exactly one new `c261` had that registry ID; the exact object disappeared after close; and every cleanup gate passed. No Cyanide or bluetoothd crash report was newer than the earlier schema-2 crash pair. The result `physical-bluetooth-iouserethernet-selector-zero-lifecycle-proved` establishes only the bounded target-resident selector create/close lifecycle. It does not prove a callback was present or consumed, kcall, or RX.

The schema-5 run is retained at `/tmp/cyanide-schema5.lf6UYA/CNDPhysicalBluetoothIOUserEthernetSelectorProbe.json` with `/tmp/cyanide-schema5.lf6UYA/chain-20261209-204648.log` (SHA-256 `b322bdd0c2856ec59aa6718add1d28b1d777655b8417f8bdba72b1c7cfceda2a` and `f9758790d2ffc6bd4edbfa0dfe24f9f7e1ad0d3baafe62774574ce6f82014822`). It passed on the same exact device/build and `bluetoothd` PID 75056. Selector 0 returned scalar count 1 and cookie `0x000000010007020a`; exactly one new `c262` had that registry ID. Fifteen of fifteen checked reads succeeded while resolving the exact current proc/task, current IPC entry, IOMachPort wrapper, backing ifnet `0xffffffe3601c6000`, and callback field `0xffffffe3601c62a8`. The raw field `0xaab282f050a4844c` was PAC-looking and stripped exactly to the pinned stock target `0xfffffff050a4844c`; its first instruction was `0xd503245f` (`BTI c`). The local service was released, the exact interface disappeared after connection close, every cleanup gate passed, and the crash inventory remained unchanged from the earlier 20:12:37 schema-2 pair. The result `physical-bluetooth-iouserethernet-selector-zero-stock-callback-lifecycle-proved` establishes the bounded stock-callback observation and lifecycle only. It does not establish callback invocation, signer-oracle behavior, chosen PC/registers, kcall, or RX.

The first schema-6 run is retained at `/tmp/cyanide-schema6-error.vUUA3z/CNDPhysicalBluetoothIOUserEthernetSelectorProbe.json` with `/tmp/cyanide-schema6-error.vUUA3z/chain-20261209-210429.log` (SHA-256 `11276694105175d2006ef4b10701196aedf03397e0384af55e4391a5f3b26c3f` and `e748626add6e4a4fdc72091aa457ec0e460469866341ab6b49822a5ee6b11539`). On exact `iPhone17,2` / `23A341` and `bluetoothd` PID 75056, selector 0 returned cookie `0x0000000100070424`; the exact `c265` identity and stock callback observation passed, and the target datagram socket opened as fd 3. The first `SIOCGIFFLAGS` returned `-1/ENXIO`, so `callbackTriggerAttempted` and `callbackInvocationAttempted` correctly remained false and neither paired `SIOCADDMULTI` branch ran. The socket closed, local service and exact interface were removed, RemoteCall was destroyed, every cleanup gate passed, and the crash inventory remained unchanged. XNU's `ifioctl_ifreq` returns `ENXIO` when `ifunit` cannot find the requested name. This localizes the failure before callback invocation but did not by itself prove a short attachment delay. Schema 7's bounded `ENXIO`-only poll was then implemented, its 91 focused host contracts passed, and the shared RemoteCall transport remained unchanged. Fresh signed artifact `/Users/josh/dev/cyanide/build/DirectDeviceUpdate-20261209-211743/Cyanide.app` was installed in place on paired `iPinky Max` without launching it.

The schema-7 physical-negative run is retained at `/tmp/cyanide-schema7.ZSabLF/CNDPhysicalBluetoothIOUserEthernetSelectorProbe.json` with `/tmp/cyanide-schema7.ZSabLF/chain-20261209-212201.log` (SHA-256 `23d8a1f84948fc5404855fc0adaf41beecc49f0725bd0e73eb68080ccfaf9be6` and `083cf28b0d0d5059865347b9ce509a5cc124d08cacef77752fd15551373e9825`). It bound the same exact target PID, returned cookie `0x00000001000705a7`, published exact `c266`, and retained the pinned stock callback on backing ifnet `0xffffffe3601c3000`. All 40 target-side `SIOCGIFFLAGS` calls over about 2.18 seconds were transport-healthy, rewrote the pristine request, and returned `-1/ENXIO`; only the first 39 scheduled retries. Readiness timed out, no callback trigger or invocation was attempted, the post-observation matched, socket and exact interface cleanup passed, and no crash or panic was new.

The schema-8 physical-negative run is retained at `/tmp/cyanide-schema8-log.0TkKDm/CNDPhysicalBluetoothIOUserEthernetSelectorProbe.json` with `/tmp/cyanide-schema8-log.0TkKDm/chain-20261209-230710.log` (SHA-256 `d1043bea36a09f2d3c6c1d999ca5b0c8daf701dc504bc711e470cb010ef942a8` and `5130c1c9dbc24143a08ede00700312ef9ad40496063e47db2181987f442faa36`). On exact `iPhone17,2` / `23A341`, caller PID 76529 and `bluetoothd` PID 75056, selector 0 returned cookie `0x000000010007159e`, published exact `c267`, and retained the pinned callback on backing ifnet `0xffffffe3601c1000`. All 40 target-side `SIOCGIFFLAGS` calls were healthy and again returned `-1/ENXIO`. The lifecycle timeline contained 44 samples, 43 with the complete exact chain; only the immediate post-selector sample preceded publication of the backing ifnet. Every exact sample from interface observation through all readiness attempts and pre-close read `if_refflags == 0xA` (`IFRF_ATTACHED | IFRF_READY`), with no user-client/controller/interface inactive bit, network inactive bit, `IFRF_DETACHING`, or cleared attached state. The summary reported `no-transition-observed`, and cleanup passed. This directly disproves the earlier inference that post-attach removal or teardown caused schema 7's `ENXIO` results.

The schema-9 physical-negative run is retained at `/tmp/cyanide-schema9-error.qVuC8r/CNDPhysicalBluetoothIOUserEthernetSelectorProbe.json` with `/tmp/cyanide-schema9-error.qVuC8r/chain-20261209-234005.log` (SHA-256 `3a8a039ea9bd8473f8b9255bdd85da7a1febbab2a99b7ea8b390b40da113ff2f` and `9f36a699aec8ac1469e2f9f7f63e911553c2c1450f627454553cfde8d9ae7c73`). On exact `iPhone17,2` / `23A341` and `bluetoothd` PID 75056, selector 0 returned cookie `0x0000000100071866` and published exact `c268` backed by ifnet `0xffffffe35f1a0000`. Both bounded lookup joins were exact: the ifnet occurred once in `ifnet_head`, the walk terminated at null, and live fields read `if_name = "c26"`, `if_unit = 8`, `if_xname = "c268"`, and index 45. Every one of 40 complete `ifreq` rewrites/readbacks was byte-exact and every RemoteCall completed healthy, but every `SIOCGIFFLAGS` returned `-1/ENXIO`. The callback remained exact, 43 of 44 lifecycle samples had the exact active attached+ready chain, and cleanup completed.

The matching XNU 12377.1.9 source resolves the apparent contradiction. `ifioctl_ifreq()` calls `ifunit(ifr_name)` and returns `ENXIO` when it gets null. `ifunit_extract()` scans backward across every decimal suffix byte before comparing the remaining stem and parsed unit against each ifnet. It therefore parses the string `c268` as stem `c`, unit 268, not the actual stem `c26`, unit 8. The registry name, `if_xname`, reconstructed prefix+unit, list membership, and request bytes were all correct; their delimiter-free decimal encoding is ambiguous to the lookup parser. No wait, wake, request rewrite, or longer poll can make a name-based `ifreq` address this object. This exact failure is now a retained probe-design constraint.

The follow-up ownership trace still rules out another tempting but unsupported fix. `IOUserEthernetResourceUserClient::stateEventCallback` at `0xfffffff00ac7935c` simply returns when no notification port is registered; it does not terminate the controller. `IOUserEthernetController::handleBSDDetach` at `0xfffffff00ac7c8ac` simply returns when no `com.apple.userspace_ethernet` data client is present; absence of that kernel-control client is not itself the detach trigger. Within the IOUserEthernet image, controller `stop` at `0xfffffff00ac7b1e8` is the controller path that calls the inherited interface-detach/terminate operation; the user-client `stop` path at `0xfffffff00ac78a88` reaches it by terminating the controller. Schema 8 observed none of those lifecycle effects during readiness, so a speculative data-client connection remains unsupported and is not the next experiment.

Schema 10 keeps the exact identity, lifecycle, list, callback, and cleanup gates while replacing only the impossible name lookup. Matching XNU source shows `inp_join_group()` selects `ifindex2ifnet[gr_interface]` directly, then reaches `in_getmulti()` → `if_addmulti()` → `dlil_resolve_multi()`. When the exact PF_INET protocol bucket is empty, `dlil_resolve_multi()` has no protocol resolver and calls the existing `if_check_multi`; stock `ether_check_multi` rejects the AF_INET sockaddr with `EAFNOSUPPORT`. The probe therefore requires an `EINVAL` non-multicast control followed by an otherwise identical one-bit multicast request returning `EAFNOSUPPORT`, exact full `group_req` remote rewrites/readbacks, `IFF_MULTICAST`, empty PF_INET bucket before and after, membership absence via `MCAST_LEAVE_GROUP`/`EADDRNOTAVAIL`, and stable ifindex/ifnet/callback. The old name-based helper is compiled out and no shared RemoteCall code changed.

Schema 10 is now **physical-proved**. Its retained report is `/tmp/cyanide-schema10-log.YTGvQh/CNDPhysicalBluetoothIOUserEthernetSelectorProbe.json` (SHA-256 `46eb13e16fff87a1dd35be97c3b80bc1aa2bf4e172596990e213a5f91840fd7c`) with log `/tmp/cyanide-schema10-log.YTGvQh/chain-20261210-000230.log` (SHA-256 `eeaa07bb54a9ede1509a0d6885d6a89803635990da390c3115e87b13bf59a115`). On exact `iPhone17,2` / `23A341` and `bluetoothd` PID 75056, selector 0 created `c269` with registry ID `0x100071aef`, backing ifnet `0xffffffe3601c2000`, and ifindex 46. The live parser ambiguity was `c`/269 versus actual `c26`/9. `IFF_MULTICAST` was set, the PF_INET protocol bucket was empty before and after, and all 132-byte request readbacks were exact. The control returned `-1/EINVAL`, the multicast request returned `-1/EAFNOSUPPORT`, and leave returned `-1/EADDRNOTAVAIL`. The raw callback `0xaab282f050a4844c` stripped to pinned stock `0xfffffff050a4844c` and stayed stable with the ifindex/list/ifnet identity. The exact interface was removed and every cleanup gate passed. The result is `physical-bluetooth-iouserethernet-selector-zero-stock-callback-consumption-lifecycle-proved`. This proves one bounded existing callback consumption, not chosen PC/registers, kcall, or RX.

Schema 11's protected-source mutation is now **physically closed**. Zword pinned the producer at static `0xfffffff00a6da6f4`: exact `adrp; ldr [#0x20]; mov x17,#0xe4fe; pacia x16,x17; str [x19,#0x48]`, resolving the source slot at static `0xfffffff0080b4020` in `__DATA_CONST`. The physical run panicked while `kexploit_early_kwrite32bytes_checked` tried to arm that source region; the selector and callback trigger were never reached, so the run produced no schema-11 report. The retained panic is `/tmp/cyanide-schema11-crash.Zh5wE4/panic-full-2026-12-10-003227.0002.ips` (SHA-256 `51ea08e21539bfbd90e70482233b77b6e92c6d5a48b6db3df146a98d2a81eade`). Its stack reaches `kexploit_early_kwrite32bytes_checked` from the chosen-callback arm path, and the faulting runtime target maps exactly to static `0xfffffff0080b4020`. This closes the GOT/source-mutation method on the current physical aperture; it is not evidence against the producer or callback PAC context.

Static tracing of the exact iPhone17,2 / 23A341 collection (`76BB58BF-911D-07E4-D681-DCE7F2DDA3CE`, SHA-256 `7e66ddbb70b626c4502c3036620b59829b744c54712a74ca50f4a0c004c89f8c`) found a replacement that does not write `__DATA_CONST` and does not require an RX transition. The shipped callback consumer at static `0xfffffff0084811d8` loads `ifnet + 0x2a8`, selects the sockaddr in `x1`, restores the ifnet in `x0`, loads discriminator `0xe4fe`, and executes `blraa x9, x17`. It uses IA with no field-address diversity. This means an already-signed pointer with the same context can be transplanted byte-for-byte between mutable heap fields.

One stable donor is AppleIDAMInterface's packed `kmod_info.start` field at static `0xfffffff00b44accc`. Zword's chained-fixup decoder identifies it as target `0xfffffff009551224` (`kmod_start`), key IA, diversity `0xe4fe`, and `address_diversity: false`. The target is exact `bti c; adrp/add 0xfffffff00b44ace0; ldr x16; cbz; mov x17,#0xe4fe; braa x16,x17; mov w0,#0; ret`. Its private dispatch slot is writable `__DATA.__common`, not `__DATA_CONST`; when a live read confirms the slot is zero, the wrapper ignores the fixed callback arguments and returns zero safely. The function ABIs are compatible: both take two pointer arguments in `x0`/`x1` and return a 32-bit status in `w0`.

The bounded replacement canary is implemented as selector schema 12: establish the exact schema-10 path; require a live-zero AppleIDAM dispatch slot; read the already-signed `kmod_info.start` value; send one valid AF_INET exact-ifindex `MCAST_JOIN_GROUP` request and require stock `ether_check_multi` to return `EAFNOSUPPORT`; replace only the mutable `ifnet + 0x2a8` field with the donor; repeat the byte-identical request and require success from the zero-return wrapper; delete the temporary membership while still armed and prove `EADDRNOTAVAIL` on a second leave; restore the original callback immediately; and require the identical post-restore join to return `EAFNOSUPPORT` plus exact callback/slot/lifecycle cleanup. No GOT, kmod slot, code page, or protected static region is written. The implementation uses one checked qword write with bounded immediate/final restoration and still proves, at most, one chosen existing PC with fixed ABI inputs—not arbitrary code, chosen registers, kcall, RX, or a PAC oracle.

The same trace found that APFS target `0xfffffff00ae749d8` is explicitly materialized and IA/`0xe4fe`-signed at eight call sites, but its receiver keeps the signed value only in `x28` and a stack slot before authenticating and calling it. No persistent heap/global donor was established for that target. The existing read-only signer inventory, which searches live ifnet callback fields for APFS and other gadget targets, is therefore not the right first discriminator for this replacement canary; the stable `kmod_info.start` donor above is directly evidenced.

## 11. Route status

| Route | Current state | Strongest evidence | Missing proof |
|---|---|---|---|
| iOS 27.2 invalidation-race attribution | Strong static finding | Gate/handshake/barrier/TLBI delta | Attacker-controlled trigger and stale translation |
| Metal purge/churn stale leaf | Closed as specified | Allocation remains retained | Cross-owner physical reuse |
| Same-context retired-root reuse | Closed for measured route | Reconstructed old root not used after reopen | A different live stale-reference mechanism |
| Retired UAT root-frame reuse | Physically proven | Guided reacquisition of `0x101668cc000` | Remaining hardware reference/dereference |
| E4 terminal-before-clear window | Physically proven chronology | Terminal marker precedes exact TTBAT clear | GPU-executable work inside window |
| E5 owner/device teardown | Boundary/negative | Final device refs survive; clean gate failure | Complete device/global owner drain |
| AGX bootstrap roots | Physically identified | Context-0 root pair | Safe EL1 alias or authorized access |
| Firmware copyout port | Static contract and iOS reference mechanism recovered | Target command/table/stride plus bounded map-delta design | 23A341 ring, map-delta/output join, active translation regime, kick/completion, exclusivity |
| SPTMLab Phase 1 | Physical owned-buffer control | 39 checks, restored marker | Any stale/unowned/protected access |
| SPTMLab Phase 2 | Negative for stale-leaf route | Nine clean launches | Reclaim canary or stale UAT evidence |
| AGX G2B membership | Implemented, not physically completed | Built and installed | Unlocked-device physical result |
| Handoff-region EL1 alias | Static candidate, untested | Kernel/SPTM derive mappings from the same property; 114-check audit | Live alias value, physical identity, frame class, bounded read |
| Resource-to-backing shortcut | Bounded rejection | Resource pointer never enters selector reply | No user-space continuation to `resource+0x28` |
| GART context substitution | Bounded rejection | Registration/PPL/firmware consumer chain | No execution-time field consumer |
| IPC kobject change | Static lead, user reachability unresolved | 26.4 introduction and new validation site | Subsystem identity and reachable trigger |
| IOSurface foreign-pool route | Static-inferred hypothesis | Width truncation plus missing authorization | End-to-end dynamic cross-task map/read/write |
| SpringBoard executable admission from current KRW/RemoteCall | Closed for all tested current-primitive routes | App and launchd attach `EPERM`; self-trace `EPERM`; protected label write `EFAULT`; signed-vnode RX `EPERM`; no `CS_DEBUGGED` | A genuinely new protected control-flow/kcall/SPTM-level capability, not another composition of present KRW |
| bluetoothd IOUserEthernet target-resident broker | Schema-5 physical-proved | CoreBluetooth callback, exact identity bootstrap/getpid, prefault, target-side open/service/class/registry validation, and complete cleanup | No connection-export, selector, callback, kcall, or RX implication |
| bluetoothd IOUserEthernet selector 0 | Schema-10 stock callback consumption physical-proved; schema-11 protected GOT mutation panic-closed; schema-12 signed-donor discriminator physically negative; schema-13 fixed-ABI chosen-existing-PC callback canary physical-proved on iPhone17,2 / 23A341 | Retained [schema-13 report](docs/research/evidence/20261221-bluetooth-selector-schema13/report.json) and [log](docs/research/evidence/20261221-bluetooth-selector-schema13/chain.log): both fresh groups rejected by stock `-1/EAFNOSUPPORT`; armed group joined with `0`; its interface multicast record remained after leave, explaining schema 12's ambiguity; untouched control group stayed absent and rejected again after exact callback restoration. Donor guards, interface removal, RemoteCall teardown, and all cleanup gates passed. | The proved scope is one fixed-ABI chosen existing PC, with no chosen registers, general kcall, RX admission, or PAC oracle. Any useful operation needs its own independent design and proof. |
| iOS 26 BGTask scheduling from current KRW | Exact-build static trace; no physical wake probe | [23A341 scheduling trace](docs/research/ios26-background-scheduling-krw-feasibility.md): `dasd` checks daemon-owned BAR preferences, app-use history, background modes, and permitted task identifiers; unused-app cleanup uses a 14-day usage set, and eligible launches pass to FrontBoard. RunningBoard has an existing-PID CPU-access resume path, but a Cyanide grant is unproved. | No kernel-resident daily scheduler policy or KRW-only future wakeup was identified. The possible SpringBoard-owned CPU assertion needs its own acceptance/lifetime proof and would end at SpringBoard replacement. |
| Hail Mary `.34` page-wire cement | Physically closed for measured route | `mlock` landed, but SpringBoard moved/re-faulted to a different physical frame while wired | A different persistence mechanism; repeating the same wire does not retain the redirect |

The [schema-13 theme-repair composition check](docs/research/schema13-theme-repair-feasibility.md)
resolves the direct-use question: the proved one-shot, fixed-argument kernel
callback supplies neither Cyanide's IconServices transaction owner nor an
independent future wakeup for Automatic Repair or Fixer Upper. The unattended
theme goal therefore remains open at those separate owner and lifetime gates;
the callback canary alone does not remove the audio keepalive dependency.

The [23A341 BGTask/RunningBoard static trace](docs/research/ios26-background-scheduling-krw-feasibility.md)
also narrows the scheduling question. A BGTask request reaches `dasd`'s
user-space app-policy and usage gates before any FrontBoard launch; kernel
thread priority is not a substitute for launch. RunningBoard does have an
existing-PID resume path for CPU-access assertions, but SpringBoard's signed
wake example obtains FrontBoard activation first. Neither a daily BGTask
deadline nor a Cyanide CPU-grant acceptance or post-respring wake has been
physically proved.

## 12. Current limits and next evidence-bearing steps

The project should continue to use narrow, falsifiable gates rather than treating a terminal signal as proof of a specific path.

The clearest unfinished steps are:

1. Treat schema 13's chosen-existing-PC callback canary as physical-proved and schema 12's discriminator as physically negative; do not repeat schema 12 as an unrun next step. For unattended repair, independently prove a future owner/wakeup and access to the exact IconServices and Hail Mary repair state. The 23A341 static BGTask/RunningBoard trace identifies a possible existing-PID CPU-access assertion to test separately, but no daily deadline or post-respring trigger.
2. Run the already built G2B one-call membership test on an unlocked device and archive an independent verifier result. Do not advance to firmware producer/kick work unless membership is actually demonstrated.
3. Before implementing G2C–G8, choose and review the admissible observation-only interface to Cyanide-owned parked KRW. Do not copy KRW lifecycle code into SPTMLab.
4. For G2C–G5, pin the 23A341 ring/index layout, reproduce the exact-two-map delta with all predicates, verify that the fixed copyout table lies inside the matched output map, and prove the active translation regime, kick/completion discriminators, and exclusive producer ownership.
5. Treat the map-delta shared page—not the app-owned G1 buffer—as the primary first firmware source unless a separate G3 join proves the latter. Re-verify command `0x20`, table `0xfffffc0000056f08`, and stride `0xe8` against the running firmware before submission.
6. If the separately reviewed shorter-route discriminator is pursued, verify the `gfx-handoff-base` alias with bounded, predicate-checked reads and independent physical/frame-class evidence before making any correspondence claim. Writability remains a distinct later question.
7. If revisiting E4/E5, obtain a GPU-side completion/continuation observation in the terminal-before-clear interval and independently prove the final owner/device drain. CPU chronology alone is insufficient.
8. Resolve the IPC MIG subsystem/object identity and the IOSurface descriptor-to-user mapping calls before any dynamic requests on those routes.
9. Treat the current-primitive SpringBoard RX chain and `.34` page-wire cement as closed. Reopen either only after a separately proved capability changes its failed prerequisite; implemented probe branches or a desired RX outcome are not evidence that such a capability exists.
10. Preserve corrections alongside new findings. In particular, do not reuse the GPTBAT/TTBAT conflation, the registry-UAF interpretation, the 13-selector-only model, macOS/22G100 constants, or `field_xref.py` negatives.

## Repository snapshot note

The last commit in this SPTMLab checkout is `a6305c5d446b05e73b23243689317c9d49b14f62` (`Add bounded AGX G2B resource membership probe`, 2026-11-08). There is no configured Git remote. The iOS-reference design rebase is currently an uncommitted modification to `AGENTS.md`, `README.md`, and `docs/AGX_FIRMWARE_GFX_PORT_DESIGN.md`; the static boundary report, scanner library, and four new scanner/audit scripts are untracked. `current-research.md` itself is also untracked. This summary preserves that state and does not clean, revert, commit, build, install, or dispatch anything.
