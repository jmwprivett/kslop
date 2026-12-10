---
name: cyanide-probe-evidence
description: Keep a new or behavior-changing Cyanide kernel, physical-device, or VM probe within its actual capabilities and evidence, while reusing established KRW and RemoteCall mechanisms instead of creating probe-specific transports. Use only when creating a probe or modifying how an existing probe works, including probes involving KRW, kcall or kcall1, PAC, task ports, RemoteCall, executable memory, or lab providers. Do not use for ordinary implementation, installs, review, testing, documentation, or status reporting merely because those topics are mentioned.
---

# Cyanide probe evidence

Apply this skill only when the task creates a probe or changes an existing
probe's behavior. Do not apply it to ordinary KRW or kernel implementation,
installation, review, test execution, documentation, or reporting that does
not make or modify a probe.

Before designing or implementing an in-scope probe, read
[`docs/research/probe-capability-contract.md`](../../../docs/research/probe-capability-contract.md).
Treat it as the repository's claim and acceptance contract. Inspect the current
source and retained result artifacts as well; a status sentence in an older
research note may be stale.

## Use the shared KRW lifecycle; do not fork it inside a probe

When a probe is meant to use KRW the same way Cyanide's working tweak actions
do, route preparation through the existing shared lifecycle owner before
entering the probe. Do not recreate reuse, parked recovery, validation, or
acquisition policy inside the probe itself.

- By default, the command/action layer calls `settings_ensure_krw_for_probe()`
  and records `shared-tweak-lifecycle` as its policy. That shared owner may
  reuse an active generation, recover the launchd-held generation, or run the
  normal acquisition fallback exactly as it does for other KRW-backed actions.
- If the user explicitly requires an existing or parked generation only, the
  command/action layer instead calls
  `settings_ensure_existing_krw_for_probe()` and records
  `shared-tweak-lifecycle-existing-only`. This is the same shared reuse and
  recovery owner with fresh acquisition disabled. A missing, stale, or failed
  recovery must refuse the probe; never fall through to `kexploit_opa334()`.
- Probe source must not call or resolve `kexploit_krw_ready()`,
  `krw_persistence_recover*`, `krw_persistence_has_saved_recovery()`, or
  `kexploit_opa334()` directly. It must not introduce a probe-specific parked
  recovery adapter or a second lifecycle state machine.
- After the shared owner returns success, the probe still proves only the
  exact operation it needs with the primitive's boolean checked API at a
  bounded, symbol-anchored, exact-image witness. Abort on transfer or witness
  mismatch; never turn a zero-filled compatibility read into success.
- Report the shared lifecycle owner and policy. Do not claim that recovery or
  acquisition was skipped unless the shared owner supplies that exact outcome
  for the current run.
- Initialize non-mutating offset metadata before consuming it. Record the
  current PID and the exact process-local base, slide, and `t1sz` used by the
  checked witness.
- Preserve process identity during command delivery. Do not install,
  terminate, or intentionally relaunch the app while a live generation is in
  scope unless the user separately asks for it. Record the result PID and
  reject a process-identity mismatch.

This shared-lifecycle rule does not weaken the provenance, exact-image,
bounded-read, or fail-closed requirements below.

## Reuse RemoteCall; do not fork transport inside a probe

A probe that needs to call existing signed userspace code in another process
must use Cyanide's established RemoteCall lifecycle. A new target process does
not by itself justify a new transport, PAC path, or exception-delivery mode.

Before editing a RemoteCall-backed probe:

- Inspect the public entry points in `Cyanide/TaskRop/RemoteCall.h` and one
  working non-probe consumer with the same lifecycle shape. Name the selected
  API and reference consumer in the working notes or final report.
- Default to the ordinary `init_remote_call(process, false)`, existing
  `do_remote_call_*` helpers, and `destroy_remote_call()` path used by working
  tweak consumers. Use an existing specialized initializer only when the
  probe's acceptance criteria require that initializer's already-implemented
  semantics.
- Keep KRW preparation in the shared action-layer owner described above.
  RemoteCall's existing physical PAC-context mechanism is part of that shared
  transport; the probe must not replace or preflight it with a probe-specific
  signer or converter.

### For an idle daemon, prove the first-exception trigger

Apply this subsection only when the RemoteCall target is a daemon that can
remain idle or blocked throughout the bootstrap window. It does not require a
provoker for ordinary foreground or already-active targets whose established
working lifecycle supplies post-arm activity.

For an idle-daemon target, treat RemoteCall bootstrap preparation and
first-exception delivery as independent gates. Finding a live target thread,
installing its exception port, injecting `EXC_GUARD`, and observing
`AST_GUARD` set do not establish that the thread will return through the
kernel/user boundary during the wait.

Before selecting an initializer or writing a probe for such a daemon:

- State what exact post-arm event will make the selected target thread run and
  cross the exception boundary. Do not rely on process residency, a live
  thread, ordinary background activity, or a longer timeout as that event.
- Inspect the selected public initializer through to
  `init_remote_call_configured` and verify whether it actually forwards a
  `bootstrapProvoker`. Do not infer provoker support from another initializer
  or from RemoteCall's internal ability to accept one.
- When the target can be idle, require a bounded, minimally mutating or
  read-only daemon request issued only after every selected thread is armed.
  If the request can synchronously wait on the target, queue it
  asynchronously so the setup thread can enter the exception receive before
  the daemon replies. Record provoker submission, completion or timeout, and
  first-exception receipt separately.
- For identity bootstrap, preserve the one-thread/right-identity invariant.
  A provoker must be compatible with the exact selected thread and identity
  message; arming more threads merely to improve wake probability is not an
  acceptable shortcut.
- If the required identity/target semantics need a provoker but the existing
  public initializer hardcodes `nil` or cannot express the ordering, stop and
  request an explicitly scoped shared-RemoteCall change. Do not add a
  probe-local wake path, transport variant, or exception workaround.

Classify `MACH_RCV_TIMED_OUT` with a still-live target thread and
`AST_GUARD` still set as a **bootstrap-liveness failure**. It proves that
arming occurred but consumption did not; it does not test the first remote
call, entitlement, user-client open, selector, right transfer, or later probe
effect. Preserve that layer in the report. Increasing the receive timeout is
not a fix unless independent evidence shows the named post-arm event can occur
within the new bound.

When this idle-daemon subsection applies, tests and review must cover the
chosen initializer's actual provoker plumbing, post-arm ordering,
asynchronous receive/no-deadlock behavior when applicable, and the negative
classification above. A source assertion that merely names a RemoteCall
initializer is insufficient for that target.

A probe task does **not** authorize additions or behavior changes in
`RemoteCall.h`, `RemoteCall.m`, PAC helpers, or exception helpers. In
particular, do not add a process-specific initializer, transport flag,
exception-handler transition, task/thread-right handoff, PAC conversion or
signing route, synthetic-thread variant, restoration state machine, or
fallback. Do not change global RemoteCall recovery or logging to accommodate a
single probe.

If no existing public entry point satisfies the required semantics, or the
established path fails at runtime, stop at that boundary. Preserve the narrow
failure evidence, identify the exact missing capability or failing layer, and
ask for an explicitly scoped shared-RemoteCall task. Do not invent a bypass
inside the probe. A shared transport change must be requested and validated as
shared infrastructure across existing consumers; it is not an incidental
step in implementing a probe.

Before handoff, compare `RemoteCall.h`, `RemoteCall.m`, and their shared helpers
against the starting worktree. They should have no probe-caused diff unless
the user explicitly requested shared transport work. Tests should demonstrate
that the probe selects an existing API and retains its own bounded identity,
effect, and cleanup gates; they should not encode duplicated transport
internals.

## Apply the contract

1. Name the environment and identity boundary: physical device or VM, product,
   OS build, kernel identity/boot when relevant, process identity, and active
   primitive generation.
2. List each required capability independently. Never infer kernel call, task
   control, executable mapping, code-signing allowance, or PAC correctness from
   KRW or from one another.
3. State the smallest claim the proposed operation or retained artifact can
   prove. A bounded callback carrier or chosen-PC/chosen-X0 canary is not an
   arbitrary kcall. Existing signed code execution is not a new RX mapping.
   `CNDPhysicalKCall1Probe` is unfinished and unsuccessful; treat it only as
   diagnostic experiment code, never as a capability, primitive candidate,
   fallback, dependency, or potential production tool. Partial subprobe
   observations do not change that status.
4. Keep physical and VM routing visibly separate and fail closed when a named
   capability, exact identity gate, expected-before value, cleanup step, or
   restoration readback is absent.
5. Preserve the evidence classes exactly: implemented, VM-proved, and
   physical-proved are different. Static derivation, host tests, or an old boot
   may support a claim but do not promote its class.
6. For a mutation probe, require bounded targets, before-state capture,
   write/readback, deterministic trigger and verdict, cleanup on every path,
   and verified restoration. Record partial cleanup or ambiguous identity as a
   failure, not a partial proof.

When reporting results, include what was established, what remains unavailable,
the evidence class and artifact, and the exact scope. Do not generalize a VM
result to a physical device, a single build to another build, a one-argument
carrier to a general ABI, or one process's W-to-RX result to arbitrary process
injection.

A request to implement or review a probe does not by itself authorize running
it on a physical device or live VM. Run only the environment the user actually
asked to exercise.
