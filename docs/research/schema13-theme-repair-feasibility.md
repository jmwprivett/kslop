# Schema 13 and unattended theme repair

Status: static composition check against the physical schema-13 result on
`iPhone17,2` / `23A341`. This note does not add a runtime capability.

## Proven input

The [schema-13 device report](evidence/20261221-bluetooth-selector-schema13/report.json)
proves one bounded callback invocation through the IOUserEthernet multicast
path in `bluetoothd`. The consumer supplies the backing `ifnet` in `x0` and the
multicast `sockaddr` in `x1`; the observed donor is an existing signed,
BTI-compatible zero-return wrapper. The result is tied to that target process,
kernel image, callback field, and one synchronous socket request. It proves no
choice of arguments beyond the callback ABI, recurring execution, userspace
entry, general kernel call, task control, or new executable mapping.

## What the current repairs require

| Operation | Required owner and state | Required trigger | Schema-13 evidence |
| --- | --- | --- | --- |
| SnowBoard Update Repair | Cyanide loads the selected theme and recovery journals, opens a pinned IconServices batch, catalogs apps, and selectively republishes persistent records (`snowboardlite.m`, `CNDSnowBoardRemix.m`). | A user or Cyanide background event after an app update, with Cyanide scheduled and validated KRW available. | The kernel callback supplies neither the user-space transaction context nor a later wakeup. |
| Fixer Upper | Cyanide owns the action lock and SnowBoard mutation gate, reads exact Hail Mary/Clock/Calendar/Switcher/App Library guards, and repairs only independently proven stock components (`SettingsViewController.m`). | A one-minute timer while Cyanide remains runnable, plus selected lifecycle events. | One socket-triggered callback does not retain the audit owner, schedule future checks, or perform the guarded transaction. |
| Loss of Cyanide's audio lifetime | `DSKeepAlive.m` currently keeps the app eligible to run its timers while a relevant feature is active. | A separately established way to wake or keep a repair owner after suspension or termination. | The demonstrated callback was triggered by an explicit multicast join; the report contains no autonomous future trigger. |

The code paths are [Update Repair](../../Cyanide/tweaks/snowboardlite.m),
[IconServices application repair](../../Cyanide/installer/CNDSnowBoardRemix.m),
[automatic scheduling and Fixer Upper](../../Cyanide/SettingsViewController.m),
and [audio lifetime](../../Cyanide/DSKeepAlive.m).

## Resolution

Schema 13 closes the callback-consumption question, but the proved operation
does not compose directly into unattended SnowBoard reapplication or periodic
shared-cache repair. The missing prerequisites are an owner that can run the
existing user-space transactions, a future wakeup independent of Cyanide's
audio lifetime, and authority to access the exact repair state at that time.
No path in the retained report establishes any of those prerequisites.

This is a boundary on the **current proved operation**, not a claim that every
possible future route is impossible. A later proposal should first name its
owner, wakeup, state access, and cleanup evidence independently; another
chosen-PC success signal alone would not answer the unattended-repair question.
