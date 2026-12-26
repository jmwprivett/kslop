# iOS 26 background scheduling and current KRW

Date: 2026-12-26

Target: iPhone17,2, iOS 26.0, build 23A341

Status: exact-build static trace; no physical background-task experiment

## Question and result

Can Cyanide's current kernel read/write (KRW) change iOS background scheduling
policy so unattended SnowBoard and shared-cache repairs run at least daily,
without the silent-audio lifetime?

The traced BGTask eligibility policy lives in `dasd`'s user-space state and
uses app registration, Background App Refresh preferences, and recent app-use
history. `dasd` sends an eligible launch to FrontBoard. XNU separately holds
suspended task threads; changing kernel thread priority does not launch or
resume Cyanide. No kernel-resident daily scheduling field, durable policy
mutation, or future wakeup was established from current KRW. This is a limit
of the *traced path and proved primitive*, not a proof that every possible
privileged route is impossible.

## Artifacts and method

- The [exact Apple 23A341 iPhone17,2 IPSW](https://updates.cdn-apple.com/2025FallFCS/fullrestores/093-41023/5740BA6D-F4D8-4825-B5BE-CB70E3CF8B79/iPhone17,2_26.0_23A341_Restore.ipsw)
  furnished the `dasd` executable at
  `/usr/libexec/dasd`. Extracted artifact:
  `/tmp/cyanide-23A341-scheduler/23A341__iPhone17,2/usr/libexec/dasd`;
  arm64e UUID `EA4FABD4-BC87-3EAC-9301-38A8F34F303B`, SHA-256
  `bd35d654a89961120844f3aa45817fc87c3a2ca2b9c25bd9c1b1f4a7d53f9141`.
- The existing exact-build SpringBoard binary is
  `build/ipsw-23A341-switcher/23A341__iPhone17,2/System/Library/CoreServices/SpringBoard.app/SpringBoard`.
  The matching split dyld cache at
  `.research/cve-2026-86950/23A341-extracted/23A341__iPhone17,2/dyld_shared_cache_arm64e`
  contains `RunningBoardServices` (image index 50), `FrontBoard` (158),
  `BackgroundTasks` (194), `DuetActivityScheduler` (269), and `RunningBoard`
  (2661). Follow `next_image_offset` in Zword's cache inventory: its page size
  is 64 images even when a larger `--limit` is requested. Sparse index sampling
  incorrectly suggests these later images are missing.
  The locally extracted `BackgroundTasks` and `DuetActivityScheduler` images
  have SHA-256 values `f9e8bc5343c6a4e1df131741394a538ed2f4823ea6b232f9b70375e05342db3f`
  and `be7509e5fb77285ab747f29309d5af5baeaf4ff7233ffaa0f2495885409763e2`.
- The exact-build `/usr/libexec/runningboardd` executable is an arm64e
  launcher, UUID `9FEA9A02-2B5E-3969-9021-E4A229FC0549`, SHA-256
  `7a0b139c95bc2eb6eaa70a78665c53dbd2340085d99fa21fc19d3372bc1a2043`.
  Its entry at
  `0x1000007f8` invokes `[RBDaemon run]`; the relevant implementation is in
  the `RunningBoard` dyld image.
- Static findings below came from Zword analysis, with named Objective-C
  methods and unslid virtual addresses. Inferred pseudocode is not a physical
  execution result. XNU lifecycle facts come from the checked-in
  `build/xnu-12377.1.9` source. No device or VM action was run.

## BGTask request and launch path

| Stage | Exact-build static evidence | Implication |
| --- | --- | --- |
| Submit | `-[_DASDaemonClient submitTaskRequest:withHandler:]` at `0x1000f3030` validates the BGTask activity and submits an accepted activity. Its special health-research branch queries `NSXPCConnection valueForEntitlement` for `com.apple.developer.backgroundtasks.healthresearch`. | A successful submission is not a scheduled execution. The health-research launch reason requires that entitlement. |
| App eligibility | `-[_DASBARScheduler backgroundLaunchAllowedForBGTaskActivity:]` at `0x1000a6ad4` checks installation, background modes, permitted task identifiers, and the per-app launch gate. | These are daemon/app-policy gates, not a kernel CPU-priority setting. |
| Per-app BAR state | `backgroundLaunchAllowedForApp:` at `0x1000a590c` reads daemon-owned enabled, disallowed, killed, and recently launched app sets. `backgroundAppRefreshEnabledForApp:` at `0x1000a6944` reads BAR preferences. `queueHandleBARSettingsChangedNotification:` at `0x1000a2284` cancels tasks after disabling changes. | A one-time KRW write to a thread or process scheduling field would not override these consulted sets. |
| Recent-use gate | `appsLaunchedInLastDays:` at `0x1000a3a18` reads Biome `App.InFocus` history. `queue_cancelBackgroundTasksForUnusedApps` at `0x1000a3e00` passes 14 days (`mov w2,#0xe` at `0x1000a3e20`). Its predicate at `0x1000a4070` cancels pending tasks for apps absent from that set, except activities flagged `allowsUnrestrictedBackgroundLaunches`. A three-day set is also maintained. | A rarely opened Cyanide can lose pending BGTasks. This does not establish a particular cadence for apps that remain eligible. |
| Launch | `-[_DASDaemon launchApplication:applicationURL:additionalOptions:completion:]` at `0x1000cf25c` invokes `FBSOpenApplicationService openApplication:withOptions:completion:`. | FrontBoard is another required launch gate. No kernel scheduler call directly launches the repair owner in this trace. |

The private `allowsUnrestrictedBackgroundLaunches` activity property also
appears in the unused-app, Low Power Mode, and battery policy paths. In the
exact `DuetActivityScheduler` image, the getter at `0x1b64a5908` computes the
result from `isContactTracingBackgroundActivity` or a `launchReason` equal to
`com.apple.das.bghealthresearch`; it is not an arbitrary writable Boolean.
The exact `BackgroundTasks` client image gives ordinary refresh requests
`com.apple.das.bgrefresh` (`-[BGAppRefreshTaskRequest _activity]`,
`0x1abf61d10`) and processing requests `com.apple.das.bgprocessing`
(`-[BGProcessingTaskRequest _activity]`, `0x1abf62290`).
`-[BGHealthResearchTaskRequest _activity]` at `0x1abf62970` uses the special
health-research reason. Thus ordinary Cyanide requests do not get this
exemption through their normal construction. The `dasd` submission branch at
`0x1000f30cc`–`0x1000f30ec` queries the XPC client's
`com.apple.developer.backgroundtasks.healthresearch` entitlement and rejects
a missing or false value for the special reason. The exemption skips selected
policies; it does not bypass later activity selection or FrontBoard launch,
and supplies no once-per-day deadline or SpringBoard-restart event.

## RunningBoard and kernel boundary

The exact-build SpringBoard example
`-[SBLegacyVOIPRefreshWakeTracker beginWakeForApplication:]` at `0x21d7353c4`
requests a FrontBoard workspace background activation. The completion block
at `0x21d73572c` builds a RunningBoard assertion only when that activation
succeeds; a rejected transition logs `SBWorkspace rejected activation`.
`_createAssertionForAppProcessIdentity:` at `0x21d7358cc` includes a
`RBSCPUAccessGrant grantUserInitiated`, running reason, foreground jetsam,
termination resistance, and duration. In `RunningBoardServices`, the
`grantUserInitiated` factory is at `0x18e634eb0` and
`RBSAssertion acquireWithError:` is at `0x18e646a4c`. In the matching
`RunningBoard` server image, `-[RBSCPUAccessGrant(RBProcessState)
preventsSuspension]` at `0x25f77bfd0` returns constant 1. `-[RBProcess
_lock_applySuspendState]` has a branch at `0x25f7764ac` to `-[RBProcess
_lock_resume]` at `0x25f775ecc` when the process state calls for resumption.
Assertion acquisition and descriptor validation are separate gates at
`0x25f78275c` and `0x25f7ccb30`. This establishes an existing-PID resume
path, but not acceptance of a specific Cyanide grant. The Apple-signed
SpringBoard example also does not show a grant alone launching an app.

Our earlier VM Spotlight experiment acquired a narrower SpringBoard-owned
termination-resistance and background-jetsam assertion; RunningBoard still
reported `running-suspended` and CPU role `None`. See
[the retained VM research](vphone-ios26-iconservices-persistence-and-consumer-mappings.md#springboard-owned-spotlight-lifetime-assertion-preflight).
Server acceptance of a CPU/running-reason grant for Cyanide remains unproved.
If accepted, a SpringBoard-owned grant might keep an existing Cyanide PID
runnable without silent audio. It would remain SpringBoard-PID-bound: a
SpringBoard restart loses that owner and the grant, and no static evidence
shows a fresh Cyanide launch or recurring schedule after that boundary.

In XNU, `osfmk/kern/task.c` `task_suspend`/`task_resume` around lines 3748–3907
maintain task `suspend_count` and per-thread holds. `task_pidsuspend` and
`task_pidresume` around lines 4520–4610 maintain separate `pidsuspended`
state and coordinate related transitions. A direct write to one count or flag
would not perform a coherent resume. `kern_memorystatus.c` around lines
3067–3140 addresses jetsam memory priority, not a daily execution grant.

Cyanide's physical KRW uses live process-local socket descriptors
(`Cyanide/kexploit/kexploit_opa334.m`). The launchd-held fileport handoff can
be recovered by a later *running* Cyanide process in the same boot; it does
not wake that process. See [the KRW state machine](../implicit-state-machines.md)
and [the physical capability contract](probe-capability-contract.md).

## Decision and remaining checks

Current KRW has no demonstrated direct path to a daily BGTask launch. The
first plausible route would need a separately established, durable way to
change the user-space scheduling/launch owner's policy or to cause a launch,
plus proof that the repair transaction can run on that invocation. Kernel
thread priority and jetsam priority do not supply that route.

The full FrontBoard server path, exact Cyanide assertion acceptance, and
physical BGTask cadence are not covered by this trace. A later physical
experiment would need separate evidence that the intended wake path actually
launched Cyanide, its handler had working KRW and repair state, and the repair
completed. A BGTask success or submitted request alone would not prove those
outcomes.
