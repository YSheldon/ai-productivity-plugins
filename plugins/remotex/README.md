# RemoteX

[Showcase and examples](https://github.com/YSheldon/ai-productivity-plugins/blob/main/docs/remotex-showcase.md) | [Install and upgrade](https://github.com/YSheldon/ai-productivity-plugins/blob/main/docs/installation.md) | [Change history](https://github.com/YSheldon/ai-productivity-plugins/blob/main/CHANGELOG.md)

Named profiles for remote operations, local credential management, and evidence-backed reporting.

| Need | Entry point |
| --- | --- |
| Systems, architecture evidence, calls, queues, and last use by credential | [Usage reports](docs/usage-reports.md) |
| HTTPS console sign-in through isolated Edge and local secure input | [Web credentials](docs/web-credentials.md) |
| One local approval for site login, ordinary buttons, forms and business changes | [Site authorization](docs/web-site-authorization.md) |
| Exact per-resource review for an explicitly selected granular session | [Task authorization](docs/web-task-authorization.md) |
| Read the authenticated page and passive result codes without copying cookies | [Same-session control](docs/web-credentials.md#same-session-controlled-operations) |
| Profile setup, missing aliases, rotation, and deletion | [Credential lifecycle](docs/credential-lifecycle.md) |
| Authorized tasks without preemption | [Shared VM queue](#shared-vm-queue) |
| SSH, RDP, VMware, and vSphere | [Protocol reference](#ssh-rdp-and-vsphere) |

[View a synthetic report preview and credential workflow](https://github.com/YSheldon/ai-productivity-plugins/blob/main/docs/remotex-showcase.md).

## Recent Versions

Version `0.7.4` prevents Windows background helpers from opening console
windows. Credential prompts, approval dialogs, and RDP stay visible.

Version `0.7.3` limits Windows host-key discovery to `ssh-keyscan -T 60` or
less, with the existing two-second process allowance per attempt. Compatibility
fallback uses the same limit. The requested SSH operation timeout and strict
host-key verification stay unchanged.

Version `0.7.2` repairs the legacy audit admission path. Fully paired, closed or
expired history can reach one native **owner reconciliation** review even when
historical site/account identities cannot be reconstructed. The form separates
recorded verification from technical completion and makes the remaining scope
uncertainty explicit. Unknown outcomes and unfinished work still block recovery.
The original audit/key remain intact; new receipts bind the private inventory
and accepted policy. Older receipts never acquire the new exception. Ordinary
upgrade errors now point to the correct read-only recovery entry point.

Version `0.7.1` adds **owner-reviewed legacy recovery** for a valid integrity
key whose old recovery envelope is missing. Preview with
`remotex_web_authorization_recovery(confirm=false)`; an eligible preview can
open one native review with its `recovery_id` and `confirm=true`. The tool
argument never approves recovery. The owner must reconcile prior effects and
accept the remaining uncertainty in the local window. Unknown writes, corrupt
evidence and active/unknown sessions stay blocked. Original key, private backup,
authenticated receipt and a temporary deny-only fence protect the transition.
Recovery grants no site authority and does not touch credentials or queues.
See [Legacy recovery](docs/web-site-authorization.md#legacy-key-only-recovery).

Version `0.7.0` makes new web sessions use **one-click site authorization**.
Review the exact HTTPS site, saved account and lifetime, then select **Allow
Automation**. The original session initializes and logs in automatically;
ordinary page reads, buttons, non-secret forms and business submissions use the
same grant for up to 12 hours. Sensitive operations retain separate native
confirmation. Revocation, TLS, credential isolation, covering queues and audit
remain enforced. Existing sessions keep their original authorization model.
First use requires the explicit recovery-protocol v2 upgrade after existing web
sessions naturally finish; installation never stops sessions or migrates state.
See [One-click site authorization](docs/web-site-authorization.md).

Version `0.6.9` adds revision-3 independent public-reference review for exact
prelogin requests, including public fixed constants in sensitive-looking fields.
Only the original native window can attest public data, non-auth role and
initialization effects. Frozen wire bytes, reviewed headers, original cookie
context and response checks remain bound; no arbitrary POST is permitted.
New reviews last at most **180 seconds**. A one-shot Windows notification only
focuses the same pending window and never approves or extends it. Complete
reference review is capped at 32 units/request, 96/proposal and 32 KiB; four
active grants and the separate 120-second observation TTL are unchanged.
See [Public-reference review](docs/web-task-authorization.md#revision-3-public-reference-review).

Use **Load Public Review** in the native reference dialog to choose an independently
prepared `RemoteXPublicReview/v1` JSON file; no manual JSON copying is needed.
Inspect the summary, then make the three initially unchecked public/non-auth,
effects/response-check and original prelogin-cookie confirmations as applicable.
**Compare Public Reference**, return with **Back to Request**, review/apply the
recommendation, then separately **Approve Selected**. Full reference and expert
fields remain available. Loading replaces proposed values and clears every
confirmation and comparison proof; it grants nothing and never resets the timer.

Each approval item also shows a recommended effect and its reason. After reviewing
the scope, use **Apply Recommendations to Checked** to classify mixed known
items individually, then **Approve Selected**. Unknown kinds stay unresolved;
the recommendation never supplies public-reference attestations. Typed page reads
show **Read only (fixed)** instead of an ambiguous Not applicable label.

Version `0.6.8` adds native **Initialization Read** review for exact non-secret
pre-login JSON/form POSTs, with required response checks before credential
insertion. Bootstrap remains static GET/HEAD only; sign-in and page-content
reads still need separate approvals. Revision-2 static scopes cover both
pre-auth phases and can be explicitly replaced, carrying all approved rows and
remaining uses without extending their earliest expiry. Four active grants,
one pending proposal, all existing timers, credentials, site/trust and queue
boundaries remain unchanged. The complete new runtime includes the pinned JSON
parser without overwriting old active runtimes. See
[Initialization reads](docs/web-task-authorization.md#revision-2-initialization-reads)
and [static replacement](docs/web-task-authorization.md#bounded-static-grant-replacement).

Version `0.6.7` explains each Effect Review category beside the native dropdown
and shows the selected row's current classification above its request details.
Limit and lifetime tooltips clarify finite counts, read-output budgets, the
120-second review and task grants of up to 12 hours. Help wraps as the window
resizes. Selecting a category only changes the help; Apply to Checked and final
Approve Selected remain separate actions. No permission, deadline, credential,
certificate or queue boundary changes. See [Approval help](docs/web-task-authorization.md#approval-help).

Version `0.6.6` groups already queued startup JS/CSS GET checks into private
transactions of at most 16 checks and 32 KiB. Each request still needs its own
active human-approved scope and count. The complete old audit chain is verified
once per transaction; every original event is durable before permission returns,
with independent revocation and deadline checks. Root documents, images, POSTs
and business operations keep their previous paths. No timeout or authority is
extended, and no permission or audit-prefix cache is introduced.

Version `0.6.5` defaults task read/write grant requests to 12 hours, with new
Edge sessions bounded to 13 hours and a covering queue lease. The operator may
lower the TTL; revocation, fresh references, exact targets/values and finite
counts still apply. The review window remains 120 seconds and high-risk actions
still need a separate 30-second, one-use confirmation. Existing grants, profiles
and leases are not extended. Startup static permits retain both audit events
while verifying the full existing chain once per durable pair; the original
45-second startup budget is unchanged. See [Task authorization](docs/web-task-authorization.md)
and [Login and lifetime](docs/web-credentials.md#login-and-lifetime).

Version `0.6.4` adds diagnostic approval-window lifecycle receipts and remaining
review time. Inspect `approval_ui` instead of inferring display or rejection
from a process ID. Native `shown`, `closed` and fixed-code `error` messages use
a separate private diagnostic pipe, never the approval channel. The original
120-second review and all authority, credential and queue limits are unchanged.

Version `0.6.3` stabilizes approved Edge startup with a bounded static-resource
queue and safe handling of late private authorization replies. Startup document
loading has one total 45-second budget; an explicit login resume can wait up to
55 seconds. These are waiting limits, not longer grants. Human review expiry,
credential isolation, exact request permissions and business-write rules remain
unchanged. Expired replies never revive authority or replay traffic.

Version `0.6.2` adds native batch selection/classification and a review countdown.
Version `0.6.1` fixed native approval-window startup; `0.6.0` added task-level web
approval, including business writes. The local
human window supports batches, partial approval, lower quotas/output limits,
shorter lifetimes, and revocation. Typed operations can click observed controls,
fill exact approved non-secret values, and submit a target-bound workflow.
Network contracts are finite and default-deny from startup; blocked requests are
not replayed. Actual resource before/after values and separately approved reads
support target verification. Legacy content/navigation APIs now return
`approval-required`. See [Task authorization](docs/web-task-authorization.md)
for setup prerequisites, supported control shapes, and uncertainty handling.

Version `0.5.12` makes visible Edge login/probe pages follow the actual window
size instead of a fixed 1280x720 viewport. Same-session observations include
bounded window, viewport, and content dimensions for resize verification.
Existing site, credential, certificate, queue, and session boundaries remain
unchanged. See [Responsive windows](docs/web-credentials.md#responsive-windows).

Version `0.5.11` adds same-session page observation, fresh observed fragment
navigation, and passive business-result summaries after isolated Edge login.
The original MCP process, requester, covering lease, exact origin, and trust
snapshot remain mandatory. It does not attach the isolated page to another
browser controller or attest host browser permissions. No arbitrary scripts,
HTTP calls, form submissions, or cookie exports are exposed.

Version `0.5.10` adds explicitly approved, exact-origin SHA-256 certificate
trust for web profiles. Pins replace CA/hostname identity validation only for
that origin; certificate validity, HTTPS, redirect blocking and credential
isolation remain enforced. Pins can be rotated or revoked through a confirmed
tool. Windows credential prompts now isolate their system module path from
PowerShell 7 parents and return sanitized, correctly classified failures.

Version `0.5.9` adds Windows web credential profiles bound to one HTTPS origin
and account, a local secure setup window, credential-free Edge probes, and
bounded visible Edge login sessions. It keeps password values out of MCP,
command arguments, environment variables and receipts. See
[Web credentials](docs/web-credentials.md) for prerequisites, session ownership,
certificate handling and verification limits.

Version `0.5.8` adds local per-credential usage and system-evidence reports.
Use `remotex_usage_report` for structured results and `remotex_usage_export`
for private HTML, JSON and CSV files. Both accept an optional `credential_ref`
or `profile` and a rolling `days` window (1-365, default 30). Reports cover
historical OS versions, architecture labels and conflicts, call counts, queue
reservations, and last use. See [Usage reports](docs/usage-reports.md) for
measurement definitions and coverage limitations.

Version `0.5.7` adds one-step FIFO queue acquisition for authorized tasks.
`remotex_vm_queue_acquire` claims an available resource, reuses the same task's
active lease, or returns a queued result without preemption or extra queue
confirmation. Host/service conflicts and all remote-operation checks remain in
force.

Version `0.5.6` adds a fixed-purpose service-key deployment tool for the
`lite-cloudquery` management-center key set. It extracts only the two
allowlisted PEM entries from a local ZIP, uploads them through SFTP, and
verifies a root-owned `0700` directory with root-owned `0600` regular files.
It refuses to overwrite an existing destination file; private-key contents never
enter MCP arguments, commands, logs, or results. On Windows, the archive must
be under the approved local root `C:\Work\AI\CloudQuery`.

Version `0.5.3` hardens managed SSH host-key discovery on OpenSSH builds that
report a partial host-key algorithm mismatch. Complete key lines are retained
when the scanner exits non-zero, and an algorithm-only failure receives one
fallback probe limited to `rsa,ecdsa,ed25519`. This affects fingerprint
discovery only; RemoteX never enables deprecated DSA or weakens the SSH login
host-key policy.

Version `0.5.2` adds physical Windows host admission for HLK and other bare-metal
hosts. It uses authenticated host identity plus a cooperative queue without
requiring VMX or VMware profiles. Version `0.5.1` added a confirmed profile setup wizard that previews and creates
credential-backed SSH, RDP, Windows guest, and vSphere profiles. It derives
credential targets, requires a non-preemptive local queue, migrates v1 metadata
to v2 atomically, and opens the visible Windows secure prompt when required.
Version `0.5.0` added reusable `credential_ref` aliases, lifecycle diagnostics,
confirmed deletion, and secret-free asynchronous task IPC.

RemoteX provides named profiles for SSH, Windows Remote Desktop, authenticated Windows guest management, vSphere or ESXi, and VMware Workstation. It uses established local clients:

- ssh and sftp for SSH profiles
- mstsc for RDP profiles
- local PowerShell WinRM sessions for Windows guest profiles
- govc for vSphere or ESXi API profiles
- vmrun for VMware Workstation profiles

RemoteX does not accept passwords, tokens, private-key bodies, or other secret values as tool arguments. Configuration contains endpoints, safe client settings, paths, queue aliases, identity bindings, and credential references only.

## Setup

Copy config/config.example.json to ~/.config/remotex/config.json, or set REMOTEX_CONFIG to another protected JSON file. Run remotex_status with the intended profile before connecting. For SSH profiles, selected-profile readiness proves local configuration and host-key policy only; run remotex_ssh_test to verify that the server accepts the configured public key. Aggregate readiness reports all configured profiles separately.

When a profile does not exist, call `remotex_profile_setup` with `confirm=false`
to validate a sanitized preview. After reviewing the canonical kind, alias,
queue resource, migration state, endpoint digest, and prompt requirement, call
the same tool with `confirm=true`. The confirmed path writes a protected backup,
atomically stores and reads back v2 configuration, and opens `Get-Credential`
only for a derived Windows Credential Manager reference. SSH setup remains
public-key only. Cancellation or prompt failure restores the original config.

RemoteX reads the old SSH_CONFIG file or ~/.config/codex-ssh/config.json when the RemoteX config does not exist. Existing SSH_HOST and SSH_USER environment configuration is also recognized. This compatibility path is read-only.

## Credentials

RemoteX accepts only credential references:

- SSH Agent, managed identity-file paths, or named environment variables for SSH. RemoteX uses public-key authentication only and never falls back to password or keyboard-interactive prompts.
- Windows Credential Manager entries named TERMSRV/host for RDP
- Windows Credential Manager Generic Credentials or native Windows integrated authentication for Windows guest WinRM
- Windows Credential Manager or named environment references for vSphere or ESXi

Version 2 configuration stores reusable references under top-level
`credentials`; profiles select them with `credential_ref`. Version 1 inline
references remain readable. Preview a deterministic migration with
`scripts/migrate_remotex_config.py --config PATH --check`; writing requires
`--write --confirm`, a protected adjacent backup, atomic replacement, and
semantic readback.

Run `remotex_credential_doctor` to batch-check all references. It deduplicates a
missing alias shared by multiple profiles and reports configuration, reference
presence, local protection, and authentication evidence independently. It never
returns usernames or credential values.

For a missing Windows Credential Manager reference, call
`remotex_credential_setup` with a configured profile or `credential_ref` and
`confirm=true`. RemoteX opens a visible local `Get-Credential` prompt; the user
enters the value there, outside chat and the MCP request. Running setup again
rotates the entry. `remotex_credential_delete` removes only a configured
reference after `confirm=true` and absence readback. See
`docs/credential-lifecycle.md`.

Do not put a password in a profile, tool argument, script, shell command, VMX path, audit record, or standard output. RemoteX never uses VMware vmrun -gp or -gu guest-password arguments.

For RDP, configure a matching `TERMSRV/host` reference and use the secure setup
tool or Windows Credential Manager UI. `remotex_rdp_open` fails closed when it
is absent, then starts mstsc without receiving or forwarding a password.

For a Windows guest profile, use a Generic Credential such as RemoteX/windows-guest-lab, or windows-integrated when the current Windows identity is authorized. RemoteX passes credential material only through a local PowerShell stdin envelope and redacts it from process output, errors, receipts, and audit records.

## Composite VM Identity

VMware Workstation operations require a `vm_identity` group. The group must contain exactly one of each:

- VMware Workstation profile with vmx_path and vmware_uuid
- RDP profile
- Windows guest profile with guest_machine_id

Every member must use the same exact queue_resource. RemoteX reads the VMX UUID before a VMware mutation, records the RDP and guest endpoint bindings, and probes the authenticated Windows guest machine identifier before guest mutations. A VMX UUID, guest machine identifier, endpoint configuration, or queue mismatch fails closed before the operation starts.

Physical Windows hosts use `host_identity` instead of `vm_identity`. A physical
host group requires `guest_machine_id` and one exact `queue_resource`; it may
also include one matching RDP profile, but it must not include a VMware profile
or VMX path. RemoteX verifies the authenticated WinRM machine identifier before
guest operations. Physical hosts support guest test, preflight, bounded script,
verified copy, and reboot-wait; VMware power and snapshot capabilities remain
disabled with explicit `physical-host-no-vm-*` failure codes.

Use sanitized stable identifiers only: `vm_identity` and `host_identity` accept
ASCII letters, digits, dots, underscores, colons, and hyphens;
`guest_machine_id` accepts ASCII letters, digits, dots, underscores, and
hyphens; vmware_uuid must be a 128-bit VMware UUID.

remotex_status exposes a per-profile capability matrix for power, snapshot, guest_exec, guest_copy, and reboot_wait, with a failure code when a required client, credential reference, or identity binding is unavailable.

## Shared VM Queue

RemoteX maintains a persistent, process-safe FIFO queue for shared VM access. SSH, RDP, Windows guest, VMware Workstation, and vSphere profiles that address the same VM must use one queue_resource.

The default queue state is under the local RemoteX state directory. REMOTEX_VM_QUEUE_FILE and REMOTEX_VM_QUEUE_LEASE_FILE override these protected local paths.

1. For an authorized target operation, call `remotex_vm_queue_acquire` with its
   profile and a stable ASCII requester unique to the task.
2. Continue on the target only when `acquired=true`. A free resource is acquired
   with a bounded lease; an existing lease for this task is reused without renewal.
3. When queued, report the FIFO position and `blocking_resources`, do independent
   work, and retry acquisition with the same requester. Never bypass an owner or
   earlier waiter.
4. Pass the same requester to mutating operations, renew before expiry, and
   release after work. Cancel an own waiting request when it is no longer needed.

The manual `remotex_vm_queue_claim` API remains available with `confirm=true`.
Older runtimes can use status/request/claim for an already authorized operation
without a second conversational approval solely for queue admission. A status
question alone never requests ownership. Queue admission does not authorize
remote side effects, host trust, credentials, power, reboot, or snapshot actions.

Leases default to four hours and may be configured from 60 seconds to seven days. Expiry never assigns a waiter. remotex_vm_queue_recover_stale requires confirm=true, verifies that the expired lease still matches the queue owner, and releases it only to the unowned state. It records the stale owner recovery and never silently transfers ownership.

The queue coordinates RemoteX processes on one machine. It is not an authorization boundary and cannot detect clients that connect directly outside RemoteX.

## Windows Guest Operations

Windows guest profiles use WinRM only, with Kerberos or Negotiate authentication. Before any guest operation, RemoteX probes an authenticated machine and boot identity. VM guests additionally require VMX-bound identity; physical hosts use host_identity and do not require VMX. Guest scripts are sent through a fixed local PowerShell wrapper, bounded by timeout, memory, process-count, and output limits.

Use remotex_windows_guest_preflight before snapshot or test-sensitive work. It runs a PowerShell 2.0-compatible read-only probe with a caller-supplied policy. The bounded receipt includes operating system and architecture, PowerShell and .NET versions, required KB and cmdlet checks, pending reboot state, free system-drive space, guest UTC and boot identity, and declared process, service, driver, and ETW inactivity checks.

Each failed condition is returned independently in failureCodes. A passing preflight receipt is hash-bound to the composite VM identity and expires according to its declared maximum age.

Use remotex_windows_guest_run_script for bounded PowerShell. It exports no output by default; output_allowlist can expose only named scalar JSON fields. Use remotex_windows_guest_copy_to and remotex_windows_guest_copy_from only with a declared relative_path below staging_root; both return size and SHA-256 readback rather than file contents. remotex_windows_guest_reboot requires confirm=true and succeeds only after a newly authenticated boot identity is observed.

## VMware Workstation Snapshots

Use remotex_vmware_list_snapshots for read-only inventory. Snapshot mutations require the queue owner, a valid composite identity, an existing fresh passing Windows guest preflight receipt, and exact inventory readback:

1. Run remotex_windows_guest_preflight and retain receiptSha256.
2. Call remotex_vmware_snapshot_create with a safe exact snapshot_name, an idempotency_key, and that receipt hash.
3. Use the same key and name to retry safely; changing the name for the same key fails.
4. Call remotex_vmware_snapshot_revert or remotex_vmware_snapshot_delete only with confirm=true.

RemoteX rejects path-like, ambiguous, duplicate, or untracked snapshot names. Revert and delete work only for snapshots previously created by RemoteX under the same VM identity. Every operation returns bounded client metadata, inventory before and after hashes, exact target readback, receipt hash, timeout or return code state, and rawOutputExported=false.

## SSH, RDP, And vSphere

For host_key_policy=managed, call remotex_ssh_host_key_status before the first SSH connection. Verify the fingerprint out of band, then call remotex_ssh_host_key_approve with the exact value and confirm=true. A changed key additionally requires rotation=true; do not weaken strict host-key checking.

The host-key scan tolerates a scanner warning when stdout contains complete
public-key lines. If no key is returned and the diagnostic is an algorithm
negotiation failure, it retries once with the modern `rsa,ecdsa,ed25519`
types. A legacy-only endpoint still fails closed and must be upgraded or
provided with a compatible local OpenSSH scanner; this does not change the
algorithms allowed for an SSH connection.

Use remotex_ssh_run_script for PowerShell, pwsh, cmd, sh, or bash. The fixed launcher is the only remote command placed in the SSH argument vector. Script text and resolved environment values travel through SSH stdin. remotex_ssh_copy_to and remotex_ssh_copy_from use SFTP first and return requested and actual paths, byte counts, hashes, and integrity state.

Synchronous and resumable scripts keep injected values out of process
arguments. Resumable task input is delivered to the worker through one bounded
anonymous pipe and acknowledged before start returns. Version `0.5.0` never
creates `stdin.bin` or `secrets.json`; an explicit cleanup tool is available for
inactive legacy task directories.

remotex_ssh_test returns server-side authentication evidence. If authentication.failureCode is configured-public-key-rejected, the local profile is valid but the target has rejected that identity. Authorize authentication.publicKey.fingerprint through an approved out-of-band channel, then rerun the test. The response also identifies the server-advertised authentication methods and confirms that password fallback was not attempted.

Use remotex_rdp_test to distinguish TCP reachability from saved-credential readiness. Use remotex_vsphere_about for a read-only endpoint check and remotex_vsphere_list_vms for inventory. remotex_vsphere_power requires an explicit profile, inventory path, action, and queue owner. Keep TLS verification enabled and prefer a configured CA.

## Audit And Completion

Every MCP tool call writes start and finish records to a local hash-linked JSONL ledger. The default path is under the local RemoteX state directory; REMOTEX_AUDIT_FILE overrides it. Use remotex_audit_export when an operation needs local provenance or chain verification.

Records contain operation and session identifiers, tool name, timestamps, selected non-secret request metadata, result state, duration, previous-record hash, and current-record hash. Scripts are represented by SHA-256. Raw script output, file contents, credentials, and credential-manager values are excluded.

Report reachability, credential readiness, composite identity status, queue ownership, command acceptance, client return code, timeout, receipt hash, integrity verification, and target readback separately. Starting a GUI, accepting a command, or receiving exit code zero is not proof that the remote system reached the requested final state.

## Tool Summary

- remotex_status
- Profile setup: confirmed preview, v1-to-v2 write, credential prompt, rollback
- Credentials: doctor, secure setup/rotation, confirmed deletion
- Web: profile setup, runtime check, credential-free probe, certificate trust, bounded Edge login, same-session observation/fragment navigation/passive result summaries, session status and close
- Usage: per-credential systems/activity report and local HTML/JSON/CSV export
- SSH: test, command or script execution, transfer, resumable tasks, agent and host-key governance
- RDP: remotex_rdp_test and remotex_rdp_open
- Windows guest: test, preflight, bounded script, verified copy, authenticated reboot wait
- vSphere or ESXi: about, VM inventory, power
- VMware Workstation: running inventory, power, snapshot list, create, revert, delete
- Queue: status, acquire, request, claim, renew, heartbeat, stale recovery, release, cancel
- remotex_audit_export

## Boundaries

RemoteX does not make remote commands intrinsically safe, replace remote authorization, prevent direct out-of-band access, prove a state not covered by an explicit readback, or turn a local cooperative queue into a distributed lock. Use a disposable VM integration environment for real guest, snapshot, and reboot validation before a production rollout.
