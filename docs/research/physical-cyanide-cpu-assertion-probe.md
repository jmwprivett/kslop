# Physical Cyanide CPU assertion probe

Date: 2026-12-26

Status: **Physical-proved for one bounded background interval on iPhone17,2,
iOS 26.0 build 23A341.** The paired control and grant runs retained the same
Cyanide PID, boot time, and process nonce, with silent audio off. This proves
that the SpringBoard-owned CPU grant kept this existing Cyanide process
runnable during the observed interval. It does not prove indefinite residency
or a future hourly repair.

The two interactive probe controls and their source were removed after this
result was retained. Automatic Repair, Fixer Upper, and Cylinder now use the
shared production owner in `CNDBackgroundCPUGrant.m`; the old 150-second test
does not prove that the production grant, which has no duration attribute,
persists for hours. That requires a separate device run. The instructions
below describe the historical experiment that produced these reports.

The first physical control attempt was refused before background observation:
the phone reports empty `kern.uuid` and `kern.bootsessionuuid` strings. These
optional diagnostics are retained in the report but no longer act as identity
gates. The exact product/build, boot time, PID, and per-process nonce remain
required. This refusal is not a result about background suspension or the CPU
grant.

## Physical result on 2026-12-26

The successful paired run was on physical iPhone17,2 / 23A341, boot time
`1797112821`, Cyanide PID `9645`, process nonce
`349D943D-D15A-47E6-B161-4973966D87FF`, and KRW generation
`aed6cfb2-ca7c-41e0-ad81-4b82bfa1ede7`. Both audio-enabled and
audio-running checks were false throughout the observed windows.

| Phase | Background interval | Heartbeats | Post-grace pairs | Verdict |
| --- | ---: | ---: | ---: | --- |
| No-grant control | 166.8 s | 1, at return | 0 | `physical-cyanide-background-control-no-late-heartbeat` |
| CPU grant | 77.8 s | 16 | 6 | `physical-cyanide-cpu-grant-background-runtime-proved` |

The grant run verified the exact RunningBoard ABI, both assertion attributes,
successful acquisition, active state 1, and retention by SpringBoard PID
`1001`. Its cleanup re-entered the same SpringBoard process, invalidated the
assertion synchronously, read back invalid state, cleared the associated
object, and tore down RemoteCall. All grant, control, and cleanup gates in the
final report are true. A prior armed attempt ended before a background window
and produced only `inconclusive-short-background-window`; the later complete
run is the positive artifact.

Retained device reports: [control](evidence/20261226-physical-cpu-assertion/control.json)
and [grant](evidence/20261226-physical-cpu-assertion/grant.json). The
corresponding device session logs are [control](evidence/20261226-physical-cpu-assertion/control.log)
and [grant](evidence/20261226-physical-cpu-assertion/grant.log).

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
invalidation and association clearance. The linked JSON files and device logs
are the physical evidence. A built app or a grant acquisition alone is only
**Implemented** evidence, not **physical-proved** runtime behavior.

The comparison shows that Cyanide continued to execute during this bounded
background interval while the no-grant control did not produce recurring late
heartbeats. It does not prove indefinite residency, an hourly timer after the
150-second grant expires, or a successful repair transaction. The next test
should extend the grant duration and execute one harmless repair scheduler
cycle before replacing the audio lifetime.
