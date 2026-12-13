# Windows 10 Replication Toolkit

A portable, auditable way to reproduce the defensible configuration of a reference
Windows 10 Pro 22H2 installation, without copying its harmful, hardware-specific or
personal settings.

The reference machine was audited read-only on 2026-12-12; power settings and the
remaining shell, privacy and task evidence were re-read on 2026-12-13. Nothing on it was
changed. The deliverables were written, syntax-checked and exercised in read-only modes
(`Audit`, `List`, `DryRun`, `Verify`) on the reference machine on 2026-12-13; `Apply` and
`Rollback` remain untested. Test on a disposable VM before using them anywhere important.

---

## Contents

| File | Purpose |
|---|---|
| `Windows-Replication.ps1` | Audits, previews, applies and verifies the portable settings. |
| `Windows-Rollback.ps1` | Restores registry, service, task, power-setting, optional-feature and firewall state from a replication backup. |
| `System-Audit.json` | Structured inventory of the reference machine: OS, hardware, security posture, services, tasks, AppX, updates, power, privacy, network and findings. |
| `System-Differences.json` | 53 documented deviations with baseline, purpose, benefit, dependencies, risks, reversibility and replication decision, plus defaults, exclusions and source conflicts. |
| `_audit/` | Raw evidence captured during the audit. **Contains machine-specific identifiers and personal data. Do not distribute.** |

Reference snapshot: Windows 10 Pro 22H2, build 19045.6456, x64, en-US, MSI PRO Z690-P
DDR4, i9-12900F, 32 GB RAM, NVIDIA GTX 1650 4 GB (an RTX 5070 is also present in the
driver inventory), UEFI + Secure Boot, GPT/NVMe boot.

---

## Quick start

Run from an elevated Windows PowerShell 5.1 session for modes that change the system.
`Audit`, `DryRun`, `Verify` and `List` work unelevated (some checks will be incomplete).

```powershell
# See what exists, what is already set and the security posture
.\Windows-Replication.ps1 -Mode Audit

# List every item with its category, risk and profile
.\Windows-Replication.ps1 -Mode List

# Preview a profile; writes no system configuration
.\Windows-Replication.ps1 -Mode DryRun -Profile Balanced

# Apply the conservative profile (admin)
.\Windows-Replication.ps1 -Mode Apply -Profile Safe

# Apply a profile and include the opt-in debloat list (admin, explicit force)
.\Windows-Replication.ps1 -Mode Apply -Profile Balanced -IncludeDebloat -Force

# Fix harmful source settings instead of copying them (admin, explicit force)
.\Windows-Replication.ps1 -Mode Apply -Repair -Force

# Preview and then apply every category, including Debloat and Repair
.\Windows-Replication.ps1 -Mode DryRun -Complete
.\Windows-Replication.ps1 -Mode Apply -Complete -Force

# Re-read the selected settings later
.\Windows-Replication.ps1 -Mode Verify -Profile Safe
```

If script execution is blocked:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Windows-Replication.ps1 -Mode DryRun
```

Rollback:

```powershell
# Inspect the newest backup without changing anything
.\Windows-Rollback.ps1 -Mode Audit

# Preview the restore
.\Windows-Rollback.ps1 -Mode DryRun -BackupPath .\ReplicationBackup\PC-20261213-120000

# Restore (admin)
.\Windows-Rollback.ps1 -Mode Rollback -BackupPath .\ReplicationBackup\PC-20261213-120000
```

`Windows-Rollback.ps1` resolves the newest folder under `.\ReplicationBackup` when
`-BackupPath` is omitted. Rollback asks for confirmation before changing anything; add
`-Force` for unattended use.

---

## Safety model

- **Audit first.** `-Mode Audit` is the default. It writes only a JSON report and a log.
- **Dry run is inert.** `-Mode DryRun` reports current and target values and writes no
  system configuration.
- **Apply is gated.** It requires an elevated session. `-WhatIf` switches Apply to DryRun.
- **Repair and Debloat need `-Force`.** They are never selected by a profile, `-All`, or
  the default category resolution. Selecting them explicitly still requires `-Force` to
  apply, after reviewing `-Mode DryRun`.
- **`-Complete` is the broadest selection.** It selects every category, including
  Debloat and Repair, in one run. Apply still requires `-Force`; preview it with
  `-Mode DryRun -Complete` first.
- **Every change is backed up.** Before the first write, the script attempts a System
  Restore checkpoint. For each registry key it also exports a `.reg` file and records the
  exact prior value, kind and existence in `manifest.json`. Service start types, task
  states, power schemes, individual AC/DC power-setting values, optional-feature states,
  firewall profiles and removed AppX packages are recorded too. The manifest is refreshed
  after each change, so an interrupted run still leaves a usable backup record.
- **Idempotent.** Each item is compared with the target state first. Items already in the
  desired state are reported as `Skipped`, not rewritten.
- **Verified.** After each write the script re-reads the object and fails the item if the
  change did not take effect.
- **Missing objects are non-fatal.** A service or task that does not exist is reported as
  `NotApplicable`; an AppX package that is already absent counts as satisfied. The run
  continues in either case.
- **Security protections are out of scope for normal replication.** Defender, firewall,
  UAC and Windows Update are never weakened. They are touched only by the opt-in Repair
  category, which restores protective defaults.
- **No hive copies, identifiers or personal data.** The script changes specific values
  only. It does not clone registry hives, hardware IDs, activation data, credentials,
  browser sessions, wallpapers, pins, DNS servers, drivers or installed applications.

Exit codes: `0` success, `1` at least one item failed or verification mismatched, `2` a
fatal error stopped the run.

---

## Modes

### `Windows-Replication.ps1`

| Mode | Admin | Changes system | Output |
|---|---|---|---|
| `Audit` | No | No | Security checks, per-setting current/expected state, `Logs\Audit-*.json` |
| `DryRun` | No | No | Table of would-change/no-change/not-applicable |
| `Apply` | Yes | Yes | Backup manifest, log, per-item results |
| `Verify` | No | No | Verified/mismatch report, `Logs\Verify-*.json` |
| `List` | No | No | All 271 items, categories, risk and profiles |

`Apply` also supports `-Confirm` and `-WhatIf` through `SupportsShouldProcess`.

### `Windows-Rollback.ps1`

| Mode | Admin | Changes system | Output |
|---|---|---|---|
| `Audit` | No | No | Manifest contents and counts |
| `DryRun` | No | No | Current vs recorded restore values |
| `Rollback` | Yes | Yes | Pre-rollback snapshot and `Rollback-Report-*.json` |

---

## Profiles and categories

| Profile | Items | Contents |
|---|---:|---|
| `Safe` (default) | 78 | Privacy, search, shell presentation, visibility, telemetry tasks, low-risk service trims |
| `Balanced` | 206 | Safe + dark mode, visual effects, the 85 power values, power plan, hibernation off, HAGS, GameDVR off, diagnostics services, location denial, notification changes, search-indexing tuning and long paths |
| `Full` | 226 | Balanced + extended service trims (Xbox, SSH agent, WSL installer and others), machine-wide webcam denial, RDP denial and OneDrive sync blocking |
| `Debloat` | 16 | Opt-in AppX removals; requires `-IncludeDebloat` and Apply `-Force` |
| `Repair` | 27 | Opt-in protective fixes; requires `-Repair` and Apply `-Force` |

Categories: `Privacy` (56), `Shell` (19), `Storage` (2), `Network` (2),
`Performance` (90), `Services` (29), `Tasks` (29), `Developer` (1), `Debloat` (16),
`Repair` (27).

Selection precedence: `-Complete` beats `-Categories`, which beats `-Interactive`, which
beats `-All`, which beats `-Profile`. `-IncludeDebloat` and `-Repair` append their
categories. `-All` alone excludes `Repair`, and `Debloat` is included only when
`-IncludeDebloat` is also supplied. `-Complete` is the single-switch way to select all
ten categories.

Interactive selection prompts once per category, defaulting to No for Debloat and Repair.

### What each category does

- **Privacy** — diagnostic data policy, DiagTrack and WAP push services, advertising ID,
  tailored experiences, feedback prompts, consumer content, Cortana/web/cloud search,
  activity history, cross-device clipboard, input personalization, geolocation service,
  location consent and machine policy, online speech consent, input telemetry, diagnostic
  log/dump limits, OneSettings, CEIP, feature experiments, webcam denial (Full), OneDrive
  sync (Full).
- **Shell** — file extensions, Task View, News and Interests (button and policy), Cortana
  button, dark mode (Balanced), legacy visual-effects mask (Balanced), hidden files,
  status bar, hidden 3D Objects icon, taskbar search mode, Start tracking, People band,
  notification sounds, lock-screen toasts.
- **Storage** — Windows Search indexing priority and removable-drive indexing.
- **Network** — Delivery Optimization peer-to-peer disabled and RDP denied (Full).
- **Performance** — Ultimate Performance plan, hibernation off, HAGS, GameDVR off and 85
  GUID-based AC/DC power settings spanning processor, core parking, heterogeneous
  scheduling, storage, PCIe, USB, sleep, display and buttons. Laptop power and hibernation
  changes are skipped unless `-Force`; cooling policy, duty cycling and throttle states
  are deliberately excluded.
- **Services** — telemetry/consumer trims and the Geolocation Service in Safe;
  diagnostics, compatibility, legacy media/phone and Xbox trims in Balanced/Full; optional
  platform trims in Full. `GameInputSvc` is never disabled.
- **Tasks** — telemetry and CEIP tasks in Safe; diagnostic/device, consent, input-sync,
  theme-download and memory-diagnostic tasks in Balanced; Xbox game-save task in Full.
- **Developer** — `LongPathsEnabled=1` in Balanced/Full.
- **Debloat** — removes and deprovisions the 16 consumer AppX packages that the reference
  deprovisioned, including Cortana, Copilot, Edge Game Assist and the Copilot AI provider.
  Opt-in, not automatically reversible.
- **Repair** — removes Defender real-time disabling values, restores Defender cloud and
  sample settings, re-enables automatic Windows Update, removes the redundant 22H2 release
  pin, restores UAC/firewall/WinDefend defaults, re-enables the System Restore and
  WaaSMedic tasks, requires SMB signing, disables LLMNR, restores automatic crash dumps and
  disables PowerShell 2.0/IE11. Never selected by a profile.

---

## Restart guidance

| Change | When it takes effect |
|---|---|
| Privacy, search, telemetry policies | Immediately for new processes; sign-out for all apps |
| Explorer/taskbar values | Restart Explorer or sign out |
| Dark mode / visual effects | Sign out for full effect |
| Power plan, individual power settings, hibernation | Immediately; the active scheme is refreshed with `powercfg /setactive` |
| HAGS (`PERF-03`) | **Reboot required** |
| Long paths (`DEV-01`) | Reboot recommended; applications must opt in |
| Service start types | Immediately for future starts; stop/start behavior varies |
| Repair UAC values (`REPAIR-04/05/06`) | **Reboot required** for `EnableLUA`; prompts may change sooner |
| Repair service `Start` values (`REPAIR-07/08`) | **Reboot required** |
| SMB signing (`REPAIR-18/19`) | **Reboot recommended**; existing sessions may keep the old behavior |
| PS2/IE11 optional features (`REPAIR-25/26/27`) | **Reboot required**; DISM may report a pending state |
| Defender real-time/cloud repair | Usually within seconds; reboot if protection does not report enabled |
| AppX removal | Sign-out/in to clear shell entries; provisioned removal affects new profiles |
| Scheduled tasks | Immediately |

`Apply` logs a "Restart recommended" line for items marked `Reboot` (HAGS, long paths,
UAC repair, Defender/Firewall service repair).

---

## Rollback

`manifest.json` records, per item:

- registry path, name, previous kind, previous value and whether the value/key existed;
- service previous start type, status and delayed-auto flag;
- task previous state;
- active power scheme GUID, each setting's prior AC/DC value and whether it existed, and
  hibernation/fast-startup values;
- optional-feature previous state (PowerShell 2.0 and IE11);
- firewall profile enabled state;
- removed AppX packages (for reporting only).

`Windows-Rollback.ps1` restores these and writes a `PreRollback-*.json` safety snapshot
first, so the rollback itself can be reversed manually.

Rollback limits:

- **AppX removals are not automatic.** Windows deletes the package payload. The report
  lists what to reinstall from the Microsoft Store. Debloat removes packages for the
  account that ran Apply and deprovisions them for new profiles; other existing user
  profiles are not enumerated or cleaned.
- **The duplicated Ultimate Performance plan is not deleted.** The previous active scheme
  is restored; the extra plan remains and can be removed with
  `powercfg /delete <guid>` if desired.
- **Repair runs are restored faithfully.** Rolling back a Repair run puts the prior
  `DisableRealtimeMonitoring`, `NoAutoUpdate`, Defender cloud/sample, release-pin, SMB,
  LLMNR, crash-dump and optional-feature states back if they were present before the
  repair. Only roll back a Repair run if that is genuinely intended.
- HKCU values are restored for the account running the rollback. Run it as the same user
  that ran replication, or restore per profile.
- Service restore attempts to start services that were previously running, but a service
  may fail to start if its dependencies or configuration changed in the meantime.

---

## Important findings on the reference machine

These are documented in `System-Differences.json` or `System-Audit.json`. They are the
reason the toolkit separates replication from repair.

| Severity | Finding | Action |
|---|---|---|
| Critical | Defender real-time protection is disabled; no third-party AV is registered. | Not replicated. Repair removes both disabling values. Re-enable protection manually if Repair cannot. |
| High | `NoAutoUpdate=1` blocks automatic Windows Update. | Not replicated. Repair deletes `NoAutoUpdate`. |
| High | System Restore task `SR` is disabled. | Not replicated. Repair re-enables it; confirm System Protection is on. |
| High | WaaSMedic `MaintenanceWork` is disabled. | Not replicated. Repair re-enables it. |
| Medium | `.NET NGEN` critical tasks, update-wake, `VerifyWinRE`, `AppListBackup`, activation retry and Workplace Join tasks are disabled. | Documented and excluded; re-enable individually if needed. |
| Medium | `GameInputSvc` and all Xbox services are disabled on a gaming machine. | `GameInputSvc` is never touched; Xbox services are Full-profile opt-in only. |
| Medium | PowerShell 2.0 and IE11 features are enabled. | Not replicated. Repair disables both PS2 features and IE11. |
| Medium | Pagefile is custom-sized across C: and F: (1-2 GB / 20-50 GB). | Hardware-specific; not replicated. |
| Medium | Tamper protection is off and Defender cloud/sample settings are reduced. | Not replicated. Repair restores cloud protection and safe sample submission; re-enable tamper protection in Windows Security. |
| Medium | SMB signing is not required and LLMNR is enabled. | Default behavior, not a reference tweak. Repair requires SMB signing and disables LLMNR; test legacy shares/name resolution. |
| Low | Crash dumps are reduced to small dumps and the release is pinned to 22H2. | Not replicated. Repair restores automatic dumps and removes the redundant pin. |
| Low | Hibernation is off while `HiberbootEnabled=1`. | Inconsistent but inert; hibernation off is replicated on desktops, the fast-startup value is not forced. |
| Low | Custom `UserPreferencesMask` and a stale Start-layout policy path. | Mask is Balanced opt-in; the stale policy is inert and excluded. |
| Info | 136 effective power settings were captured from the active Ultimate Performance scheme, including hidden processor values. | 85 defensible AC/DC values are replicated by GUID in Balanced/Full. Cooling policy, duty cycling and throttle states are excluded as thermal/hardware-dependent. |

Healthy protections observed and preserved: UAC enabled (consent prompt on secure
desktop), all firewall profiles enabled, Secure Boot on, SMBv1 off, RDP denied, no
third-party DNS or hosts blocking, SMB `RejectUnencryptedAccess=True`.

---

## Baseline and evidence notes

`System-Differences.json` distinguishes:

- **referenceValue** — what the audited machine has;
- **windowsBaseline** — the likely Windows 10 22H2 default;
- **replicationTarget** — what the script applies, or `null` when excluded.

Where a default is edition-, build-, hardware- or OEM-dependent, `baselineConfidence` is
`Medium` or `Low` and the uncertainty is recorded in the entry, with the most
consequential cases repeated in `uncertainBaselines`. No default was invented to fill a
gap.

The power evidence is a setting-by-setting `powercfg /query` capture of the active scheme
(`_audit/41-power-effective.json`): 136 effective values with subgroup/setting GUIDs and
AC/DC values. The script reproduces 85 of them. The three excluded values are cooling
policy, processor duty cycling and throttle states; they depend on chassis, firmware and
power delivery and are not portable.

Several values that look like tweaks are actually Windows defaults and are recorded under
`defaultsAndNonDifferences`: `Win32PrioritySeparation=2`, CUBIC/normal autotuning,
`NtfsDisableLastAccessUpdate=0x80000002`, 8.3-name creation `2`, prefetcher `3`,
`RejectUnencryptedAccess=True`, RDP denial, and the healthy UAC/firewall/Secure Boot
posture.

---

## Audit limitations

The audit ran without elevation. Therefore:

- DISM feature/capability lists, provisioned AppX enumeration, Defender exclusions,
  firewall rules, `secedit` policy export, BCD and BitLocker/TPM state were unavailable or
  approximated from registry/CIM.
- The provisioned AppX list was derived from `HKLM\...\AppxAllUserStore\InboxApplications`;
  the authoritative DISM list can differ.
- Defender and SMB defaults, News/Interests mode, HAGS, search indexing and crash-dump
  defaults are documented with medium confidence where Microsoft's behavior varies.
- Power values come from the live Ultimate Performance scheme. Per-setting defaults vary
  by plan, OEM image and hardware, so the entries record effective values rather than
  asserted defaults.
- No vanilla Windows 10 VM was available for a direct registry/task diff. Baseline
  confidence is Medium or Low where Microsoft behavior is build- or OEM-dependent.
- This is a point-in-time snapshot. Updates, signatures and applications drift.

---

## Compatibility

- Windows PowerShell 5.1 (primary), PowerShell 7 where the underlying cmdlets/modules
  exist.
- Windows 10 2004+ (build 19041+); most settings also work on Windows 11, but some
  policies and shell values are Windows 10-specific.
- Requires the `ScheduledTasks`, `NetSecurity`, `Defender` and AppX modules present in
  standard Windows 10. Missing modules cause individual checks/items to be reported as
  not applicable rather than aborting the run.
- Domain-joined machines may have policy overrides. `Apply` warns about this.

---

## Operational notes and troubleshooting

- **Run elevated for Apply/Rollback.** The scripts detect this and stop with a clear
  message instead of partially applying changes.
- **Power changes on laptops need `-Force`.** The power plan, hibernation and all 85
  individual power settings are skipped on a detected laptop unless `-Force` is supplied.
- **`-Complete` includes Repair and Debloat.** It is intentionally not the default. Review
  `-Mode DryRun -Complete` before applying; `-Force` is still required.
- **HKCU scope.** Registry writes under `HKCU` affect the account that runs the elevated
  process. If elevation uses a different administrator account, those privacy and shell
  values land in that profile. Run from the intended user's elevated session, or apply the
  machine-wide policies and repeat per profile.
- **Restore point may be skipped.** `Checkpoint-Computer` can fail because System
  Restore is disabled, the 24-hour frequency throttle is active, or the SR task is off.
  The script warns and continues because the `.reg` exports and JSON manifest are the
  primary rollback path. `-SkipRestorePoint` suppresses the attempt.
- **Defender tamper protection** can block removal of the disabling values. If Repair
  reports failure, turn off tamper protection in Windows Security (or re-enable real-time
  protection there), then re-run.
- **AppX errors** are often caused by a package being staged for another user or by the
  Store updating it concurrently. Re-run Apply; already-removed packages are skipped.
- **Do not distribute `_audit/`.** It contains hostnames, account identifiers, adapter
  details, software inventory and other machine-specific evidence. Redact or delete it
  before sharing the toolkit.
- **Windows 10 end of support.** 22H2 reached the end of standard support on 2025-10-14;
  continued updates depend on ESU enrollment. Enabling automatic updates is necessary but
  not sufficient to keep an unenrolled machine patched.

---

## Verification performed

- Both PowerShell files parse with zero errors under the Windows PowerShell 5.1 parser.
- Both JSON files parse with `ConvertFrom-Json`.
- The expanded definition set contains 271 unique item IDs: 56 Privacy, 19 Shell, 2
  Storage, 2 Network, 90 Performance (85 individual power settings plus the plan,
  hibernation, HAGS, GameDVR and two registry values), 29 Services, 29 Tasks, 1 Developer,
  16 Debloat and 27 Repair.
- Profile counts from `-Mode List`: Safe 78, Balanced 206, Full 226, Debloat 16, Repair 27.
- Cross-check: all 271 script item IDs are referenced by a difference or a documented
  protective-default entry in `System-Differences.json`, and every referenced ID exists in
  `Windows-Replication.ps1`. The seven Repair items that enforce UAC, firewall and service
  protective defaults are recorded under `defaultsAndNonDifferences`.
- `-Mode DryRun -Categories Performance` exercised all 85 `PowerSetting` items, including
  GUID lookup, availability checks and AC/DC comparison, without writing changes.
- `-Mode DryRun -Complete` selected all 271 items (104 would change, 164 already matched,
  3 optional features were not applicable without elevation) and wrote no system
  configuration.
- `-Mode Verify -Profile Safe` was executed read-only on the reference machine: 76 of 78
  items verified. The two mismatches are the intended hardening deltas, not faults:
  `PRIV-29` (`PublishUserActivities` was never explicitly set on the reference; the target
  is 0) and `SERV-08` (`WalletService` is Manual on the reference; the target is Disabled).
  Both are documented under D-009 and D-021 in `System-Differences.json`.
- No Apply, Repair or Rollback run was executed against the reference machine. The scripts
  are statically validated, dry-run and verify tested only. Use a VM snapshot before the
  first real run.

---

## Disclaimer

This toolkit encodes one machine's configuration choices, not a universal best practice.
Privacy, power, service and debloat settings involve real tradeoffs. Review the DryRun
output and `System-Differences.json`, keep a backup, and validate on a test system before
deploying. The authors are not responsible for data loss, broken applications, missed
updates or security exposure caused by copying settings without understanding them.

---

## License

This project is licensed under the Vertilax Special License (VSL v1.1) — see
[LICENSE](LICENSE). All rights reserved. Viewing the source does not grant
redistribution, modification or commercialization rights.
