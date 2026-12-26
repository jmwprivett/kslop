# SnowBoard Remix

SnowBoard Remix imports SnowBoard/IconBundles theme artwork and publishes
persistent IconServices records for compatible applications. It uses structured
`IFImage` data and the exact observed descriptor profile, with one pinned
`iconservicesagent` session during a transaction.

Transparent theme artwork is aspect-fitted onto a transparent square canvas.
Alpha is retained through resizing and size-constrained encoding. Opaque input
is not treated as removable-background artwork.

Apply records original stock UUIDs, store hashes, validation tokens, and
LaunchServices source identities before replacing records. Restore verifies
and republishes stock state. An app update or reinstall can change its source
identity; **Update Repair** rebases the journal and repairs newly installed or
updated apps. The manual button remains available, while **Automatic Repair**
keeps Cyanide alive and runs the same journal-aware operation, only while
Cyanide is backgrounded, on external-power edges and every hour while
externally powered. A local LaunchServices and journal snapshot skips the
IconServices session when nothing changed since a successful pass. Opening
Cyanide, enabling the toggle, and completing a
queued action do not request a pass. It does not own or cache any
shared-cache-fix state.

**Manual Icon Fix** independently attempts Hail Mary, Clock, Calendar,
Switcher, and App Library Miniatures in that order. A failure is recorded for
its own component but does not stop later components, so the App Library route
is still attempted after an earlier failure. The activity log records each
component's coordinator, permission, and mutation result. Successful siblings
remain applied. The button does not restart SpringBoard; the next normal
restart adopts any newly written presentation redirects.

**Fixer Upper** is the independent shared-cache monitor. While its toggle,
SnowBoard's durable applied-state marker, and **Icon Fixes** are all active, it
shares the background CPU grant and, only while Cyanide is backgrounded,
performs non-persistent read-only proofs of all eight exact dispatch guards
every hour: Hail Mary, Clock, the three Calendar entries, the two Switcher
entries, and App Library Miniatures. Eight redirected guards are a no-op. One
or more exact stock guards, including an exact original/redirected mix within
a multi-entry route, authorize repair of only their independently proven
components. An unknown component is retried once, then left untouched without
blocking a different exact-stock component. Missing, duplicate, unverifiable,
or unexpected guards remain fail-closed for their own route. Apply accepts a
partial route only when every entry is one of its exact compiled original or
redirected guards. Clock and Calendar use separate route-scoped permission
tickets for automatic repair; the combined ticket remains available to the
explicit full transaction. The monitor never starts
or recovers KRW, never writes a recurring audit report, and never resprings
automatically. A SpringBoard restart can request the same coalesced audit
without replacing the hourly fallback; completed queue actions do not.

Both background features consume only a validated KRW session established by a
user-owned action; background work never starts a fresh exploit acquisition.
Their silent audio runs only while at least one feature is active. Automatic
Repair still requires retained recovery data; Fixer Upper does not. Both share
the queued Apply/Restore mutation gate: background work defers when occupied,
while queue workers wait off the main thread for an in-flight pass. The gate
covers only the SnowBoard mutation, not unrelated queued actions.

Fixer Upper validation status: **Implemented**. Host structural/scheduler tests
cover state ownership, fail-closed repair admission, the shared reducer, and
the non-persistent observation route.

Update Repair audits every unchanged journal against the live persistent
index, store unit, and saved themed/stock hashes. Records that IconServices
conclusively deleted or rebuilt to their byte-exact saved stock state are
republished. A byte-exact stock process-cache response that conclusively
diverges from an intact themed store record is also republished selectively;
the audit already captures both hashes, so this adds no remote read. Intact
descriptors are retained and unknown drift is not overwritten automatically.

Normal Apply targets the full matched catalog; the four-app limit is an
opt-in debug control. Persistent publication success is independent of the
advisory batch index and optional presentation cleanup, so those failures do
not request a redundant republish. Recovery state uses one atomic base journal
plus a bounded append-only checkpoint stream. Apply retains descriptor-level
checkpoints. Restore instead arms every recoverable descriptor for one
application in a single checkpoint, submits one ordered stock matrix through
the pinned transport, and removes the journal after every exact readback
verifies. A partial or interrupted matrix keeps the app journal and is safe to
rerun. Readers require a contiguous, versioned stream and replay it over the
base; a missing, malformed, mismatched, or oversized current-stream record
marks every variant recovery-required.

The live repair scan stays in the already-pinned IconServices batch and does
not add a second catalog/session pass. Its transport-level matrix retains one
app-scoped bundle object, canonical icon/cache, and current LaunchServices
source identity while reading that app's descriptors; cache responses, index
UUID/token pairs, and store units remain independently audited per descriptor.
The retained app context is released when the matrix switches apps or the
batch closes. Repair republishes only affected descriptor records, reuses the
structured-payload cache instead of rerendering, and keeps the other journal
entries in place. Normal Apply does not run the live scan, so its
unchanged-journal fast path remains cheap.

Restore reuses exact `persistent-stock-verified` checkpoints from earlier
attempts, but dispatches all remaining descriptors as one app-scoped stock
matrix. IconServices still regenerates and independently verifies each
descriptor; the optimization removes repeated coordinator crossings and
per-descriptor journal writes. It does not use bundle-clear invalidation or
remote-call SpringBoard after persistent recovery.

When **Icon Fixes** is enabled, base Apply follows persistent publication with
the Hail Mary transparency, Clock, Calendar, Switcher, and App Library
Miniatures redirects before the shared respring. These are shared-cache dispatch
changes: no consumer injection, `RemoteCall`, object migration, or Home
visibility prerequisite is used. A later component failure does not undo an
earlier successful component. Restore All is the blanket reverse path and
restores App Library Miniatures, Switcher, Calendar, Clock, then transparency;
the individual restore operations remain available as the traditional path.

Recovery records live in Application Support under
`SnowBoardRemix/Transactions`. Keep this data while a theme is active. The core
profile includes 64-point Spotlight Apps-list results for every app; the
20-point SnippetUI badge is Safari-specific. Existing 10-record journals gain
the missing 64-point record without republishing their other records.
SpringBoard cache invalidation is temporarily disabled, so some materialized
surfaces may continue to show old pixels until they refresh. See
[research status](research/README.md) for measured coverage and remaining
physical validation.

## Pulsar theme updates

SnowBoard Remix treats repo theme updates separately from **Update Repair**.
Update Repair remains scoped to installed-application identity changes and
never performs network access. The SnowBoard page instead exposes **Check for
Pulsar Update** and, after a verified download, **Apply Pulsar Update**.

Publish the theme archive at this pinned repository path:

`pulsar.theme.zip` at the repository root on the `main` branch of
`jmwprivett/kslop`. The ZIP may have any enclosing directory layout, but it
must contain an `IconBundles` directory with SnowBoard-compatible PNG files.
Commit it as a normal Git blob rather than a Git LFS pointer.

The check uses GitHub's Contents response as the revision record. Download is
limited to 64 MiB, HTTPS is restricted to GitHub's raw-content host, and the
archive is accepted only when its exact Git blob SHA-1 and byte count match
that response. A successful download imports a local copy, records the source
revision, selects Pulsar, and leaves an explicit pending-apply marker. It does
not acquire KRW or publish an icon. Repo-backed Pulsar revisions use one stable
on-device theme slot: each verified download is staged and then replaces the
previous tracked Pulsar files and manifest record. Legacy imports whose stored
theme or source name contains `Pulsar` are folded into that slot on the first
update; other manually imported themes are not deleted.

Applying the downloaded revision uses a dedicated journal migration:

- unchanged icon bytes keep their active records;
- changed icon bytes restore their saved stock matrix before the new matrix is
  published;
- newly covered installed apps are published normally; and
- apps removed from the new theme revision are restored to stock.

The pending marker clears only after the complete migration verifies. A
successful migration leaves presentation pending for the next SpringBoard
restart but does not request or schedule an automatic respring.
