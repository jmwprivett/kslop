# Physical Cyanide CPU assertion probe

Date: 2026-12-26

Status: **Implemented and host build tested; physical result pending.** The
probe has not established that RunningBoard accepts a CPU grant for Cyanide or
that Cyanide remains runnable without silent audio.

The first physical control attempt was refused before background observation:
the phone reports empty `kern.uuid` and `kern.bootsessionuuid` strings. These
optional diagnostics are retained in the report but no longer act as identity
gates. The exact product/build, boot time, PID, and per-process nonce remain
required. This refusal is not a result about background suspension or the CPU
grant.

## Question and scope

Can a bounded, SpringBoard-owned `RBSCPUAccessGrant` keep the existing Cyanide
process runnable after it enters the background, with its silent-audio
keepalive off? This tests a possible lifetime mechanism for hourly Fixer Upper
repairs. It does not test an hourly wakeup, a launch after process death, a
respring, or any actual SnowBoard or Hail Mary repair.

The probe refuses a VM, another product, or another OS build. Its only target
is the **physical iPhone17,2 on iOS 26.0 build 23A341**. The action layer uses
the shared KRW lifecycle; the probe uses the existing physical SpringBoard
RemoteCall path (`init_remote_call("SpringBoard", false)`, remote calls, then
`destroy_remote_call()`). It performs no kernel call, new executable mapping,
or kernel mutation.

## Run and evidence

In SnowBoard settings, disable Automatic Repair, Fixer Upper, and any other
silent-audio feature. Run **1. CPU Grant Control**, go Home for at least 70
seconds, and return to Cyanide. Without a grant, the control records a
five-second main-queue heartbeat. It qualifies only when the same Cyanide PID,
per-process nonce, and boot have spent at least 65 seconds in the background,
audio stayed off, and there are no two spaced heartbeats beyond the 45-second
grace point.

Then, in that same Cyanide process and boot, run **2. CPU Grant Test**, go Home
for at least 70 seconds, and return. The probe pins SpringBoard's kernel
process and PID, verifies RemoteCall's target and bundle identity, checks the
exact RunningBoard method ABI, and requests an assertion targeting the current
Cyanide PID with `RBSCPUAccessGrant grant` and a 150-second
`RBSDurationAttribute invalidateAfterInterval:`. It reads the assertion's
attributes back, then verifies acquisition, active state, and SpringBoard
retention before the background window. On return it
invalidates the assertion, clears the associated object, and checks the
readback. The 150-second duration bounds a stranded assertion if Cyanide does
not return.

Cleanup is a separate acceptance gate. If SpringBoard changes identity or the
assertion cannot be invalidated and removed, the run is a failure even when
background heartbeats were observed. The report retains that narrower result.

Reports are written in Cyanide's Documents directory:

- `CNDPhysicalCPUAssertionControl.json`
- `CNDPhysicalCPUAssertionGrant.json`

A positive result requires the same product/build, PID, boot time, and process
nonce in both runs, a recorded KRW generation for the armed run, audio off
throughout, a control with no pair of post-grace beats, at least one pair of
post-grace beats in the armed window, a valid retained grant, stable
SpringBoard identity, successful RemoteCall teardown, and explicit assertion
invalidation and association clearance. Keep both JSON files and the current
device log as the physical evidence. A built app or a grant acquisition alone
is only **Implemented** evidence, not **physical-proved** runtime behavior.

The comparison observes whether Cyanide continues to execute during this
bounded background interval. It does not prove that the grant caused every
observed callback, that iOS will preserve it indefinitely, or that future
timers fire after the grant expires. A successful result would justify a
separate longer-duration and repair-transaction experiment before replacing
the audio lifetime.
