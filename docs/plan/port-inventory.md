# Port inventory: homelab Castellan gateway → Castellan v1

> **Superseded for dispositions by §12 (concept r0.6).** Sections 1–11 were written against concept r0.5 and its machine model; they remain as the gateway pin, citations and receipt record. Every `concept.md:N` citation in §0–§11 refers to **r0.5** at `b5dfcbe:docs/concept.md`, not to the current r0.6 file, whose line numbers differ. §12 supersedes the keep/merge/retire decisions; nothing here is deleted.

Lane L5 `port` (ticket: [MAP.md](MAP.md), "L5 `port`"). This file is both the report and the lane handback. Written 2026-11-19; every citation re-read against the pinned HEAD and the report corrected on 2026-11-20 (§9.1). Read-only lane: no build, no host access, nothing run from the gateway repository.

**Status: COMPLETE.** Acceptance item 1 is verified. Item 2 is verified mechanically (every citation resolves); that each cited range supports its sentence rests on one reader's re-read, with no second check (§9). Ten items need the parent (§10).

## 0. Source pin, method and labels

| Field | Value |
|---|---|
| Repository | `/home/rpw/work/castellan-pr`, branch `feat/castellan` |
| HEAD | `436761f71698078fddc1c934a5288c5fd6752680` (2026-11-18 15:44:16 +0700) |
| Dirty | **No.** `git status --short` printed 0 lines for the whole repository before and after this lane. Three ignored, untracked `__pycache__` directories exist (`castellan/checks/`, `castellan/receipts/egress-proxy-20261116/fence/`, `k3s/agent-sandboxes/checks/`); their modification times are 2026-11-17 and 2026-11-18, before this lane started |
| Last commit that changed `src/` or `checks/` | `b54727311ea09fc6dca85055a086c7a091a64ac2`. HEAD after it changed one receipt file only (`git diff --name-only b547273 HEAD`) |
| Tracked files under `castellan/` | 843: 7 source, 16 in `checks/`, 4 manifest/top-level, 816 under `receipts/` |
| Not in the repository | `.gitignore:3-5` excludes `receipts/**/*.tar`, the retained binaries and every `*private*` file. Receipts link to them; they cannot be checked from HEAD |

**Path roots used in citations.** `src/…`, `checks/…`, `receipts/…` are relative to `/home/rpw/work/castellan-pr/castellan/`. `REPO/…` is relative to `/home/rpw/work/castellan-pr/` (files outside the ticket's read scope; only the cited lines were read). `concept.md:N` is **`b5dfcbe:docs/concept.md`** (r0.5, the revision these dispositions were written against), not the current working-tree `docs/concept.md`, which is r0.6 and renumbered.

**Evidence labels.**

- **SRC** — I read the cited lines at the pinned HEAD.
- **RCPT** — a retained receipt asserts it. I read the receipt text, and in a few named cases the raw log line. No live system was queried and no check was rerun.
- **HASH** — I computed `sha256sum`/`md5sum` of the HEAD file and compared it with the hash a receipt names. This proves which bytes a receipt covers, not what is installed on a host.
- **DOC** — vendor documentation, at the version named where it is used. Not checked against the vendor's source or against the version installed on the nodes.

**Receipt aliases** (all under `receipts/`):

| Alias | File | Alias | File |
|---|---|---|---|
| `[PMX]` | `proxmox-20261116/RECEIPT.md` | `[PMX-fix]` | `proxmox-20261116/reviewfix/RECEIPT.md` |
| `[EGR]` | `egress-proxy-20261116/RECEIPT.md` | `[MAC]` | `macos-20261116/RECEIPT.md` |
| `[SOFT]` | `macos-softnet-20261116/RECEIPT.md` | `[SOFT-fix]` | `macos-softnet-20261116/reviewfix/RECEIPT.md` |
| `[MPX]` | `macos-proxy-20261117/RECEIPT.md` | `[BIO]` | `bounded-io-20261117/RECEIPT.md` |
| `[WARM]` | `proxmox-warm-20261117/RECEIPT.md` | `[WARM-fix]` | `proxmox-warm-20261117/reviewfix/RECEIPT.md` |
| `[DISK]` | `named-disks-20261117/RECEIPT.md` | `[CORE]` | `../CORE-RUNTIME-RECEIPT.md` |
| `[C5]` | `c5-claim-path-20261118/RECEIPT.md` | `[C5-fix]` | `c5-claim-path-20261118/review1fix/RECEIPT.md` |
| `[MUX]` | `mux-lifecycle-20261118/RECEIPT.md` | `[MUX-fix]` | `mux-lifecycle-20261118/review1fix/RECEIPT.md` |
| `[TRANS]` | `transport-20261116-005933/RECEIPT.md` | `[REV]` | `review-fixes/RECEIPT.md` |

**Reading coverage.**

- *Source and checks.* All 7 source files and all 16 files in `checks/` were read end to end early in the session. That context was later compacted, so on 2026-11-20 every citation was looked up again at the pinned HEAD: the first lines and the last line of every cited range, and the full text of the ranges behind the fence rows (§5), the pitfalls (§7.1) and the do-not-port list (§7.2). Long ranges that only mark a function's extent (mostly in S6) were checked at their boundaries only.
- *Receipts.* 27 `RECEIPT.md` files (counting `CORE-RUNTIME-RECEIPT.md`) and 3 `CONTRACT.md` files are tracked. Coverage is claimed **by citation only**: each cited receipt line was re-read on 2026-11-20, to at least 260 characters and in full where the sentence depends on detail. An earlier per-file tally of receipts read end to end did not add up and is withdrawn; treat receipt text that is not cited here as unread.
- *Raw logs* were opened only for the lines cited here.
- *Frozen-input lists.* All 18 `frozen-inputs.sha256` and `final-inputs.sha256` lists under `receipts/` were checked against HEAD with `sha256sum -c` (§5.0).

## 1. Summary

**Dispositions.** *keep* = the logic ports with its tests into one target. *merge* = parts port, combined with other inputs or deduplicated. *retire* = no behaviour ports; lessons are listed in §7, and any helper that surviving code still calls is named in the row.

| | keep | merge | retire | total |
|---|---|---|---|---|
| Source modules (§2) | 1 | 3 | 3 | 7 |
| Files in `checks/` (§3) | 5 | 6 | 5 | 16 |

**Findings that change the W7/W11 plan**

1. **The gateway covers half the provider contract.** It has code for `create`, `start`, `stop`, `destroy`, `health`, `capabilities()`, a static `fence_verify` and part of `fence_apply`. It has no code for `capture`, `export`, `import` or `release`, and none at all for `proxmox-lxc` or `firecracker` (§4). Those come from the P2 spikes, not from this port.
2. **The gateway destroys what v1 must keep.** Release, TTL expiry, failure, a restart during provisioning and a dead fence all end in "destroy the owned clone" (`src/proxmox.rs:1247`, `src/proxmox.rs:1319-1325`, `src/tart.rs:587-588`, `src/tart.rs:647`). Concept §5.8 says lease expiry parks or stops and "no data is deleted" (`concept.md:316`). The ownership checks port; the reapers must not (§7.2 X-1).
3. **No fence is verified per machine.** `fence_verify` "with known-live controls must pass before the machine is handed to a client" (`concept.md:337`). The gateway does a static config check per clone (`src/proxmox.rs:518-546`) and, on Tart, reports a compile-time constant (`src/tart.rs:49-57`). Every live fence proof was a one-off acceptance run with a hand-made probe (§5).
4. **Three P7 conditions have no oracle anywhere:** guest root changing routes and addresses; a peer guest; and Firecracker's outer host. Session teardown is explicitly not met: the receipts record that a detached remote process keeps running after the SSH command that started it has exited (`[TRANS]:48-50`).
5. **The only provider runs on the HEAD bytes are Proxmox runs.** By hash, one frozen-input list of 18 equals HEAD for every source and check file: the one of `[MUX-fix]` (23 of 23 such files, and all 27 entries). Its gate did not run `tart_smoke` (`receipts/mux-lifecycle-20261118/review1fix/g.sh:7-10`). The only retained Tart run on the HEAD bytes of `tart.rs` and its fence files used an older `exec.rs`, `core.rs` and `main.rs` (§5.0).
6. **The gateway has no recorded run on Linux.** Both gates read a macOS-only tool (`checks/tart_gate.py:24`, `checks/proxmox_gate.py:15`), and the live smoke takes its config from the MacBook (`checks/proxmox_smoke.py:10-11`). The receipts agree (`[MUX]:44`, `[CORE]:51`): in the tracked receipt `.md` files, every mention of Linux is a guest, a driver name or a statement that Linux was not proved (search in §9). The v1 Proxmox node agent runs on the Proxmox node (`concept.md:344`). MAP rules 4 and 5 run tests on the Mac and only cross-build for Linux (`MAP.md:48-49`), so Linux-only branches such as `src/exec.rs:208-209` are still never executed (§10 item 8).

## 2. Source modules

One row per file. Symbol-level detail follows for the three files whose parts go to different places.

| ID | File (lines) | What it is | Disposition | Contract call or fence served | Target |
|---|---|---|---|---|---|
| S1 | `src/main.rs` (281) | Loopback HTTP API, bearer check, hand-written HTTP/1.0 CLI client (`src/main.rs:1`, `src/main.rs:141-151`, `src/main.rs:177-188`, `src/main.rs:214`) | **retire** | `health` only, as a report (`src/main.rs:63-83`) | None of the four. Lessons go to the control-plane API (W8): one `Authorization` header or 401 (`src/main.rs:28-30`), 32 KiB body cap (`src/main.rs:149`), request deadline (`src/main.rs:59-61`), unknown route = 501 not a stub (`src/main.rs:148`) |
| S2 | `src/core.rs` (400) | Config and auth file loading, lease create/list/inspect/release, node choice, idempotency (`src/core.rs:1`) | **merge** | Front half of `create(spec)`: reserve-before-side-effect ordering (`src/core.rs:327-340`). `capabilities()` report (`src/core.rs:218-220`) | Node agent: strict config parsing (`src/core.rs:42`, `src/core.rs:93-151`) and `validate_argv` (`src/core.rs:372-382`). Control plane (W6/W8): idempotency by key plus payload fingerprint (`src/core.rs:277-297`). Retire: auth file (`src/core.rs:153-176`, `src/core.rs:195-217`), TEST-only gates (`src/core.rs:105`, `src/core.rs:256-261`), drivers `local-fixture` and `ssh-adopted` (`src/core.rs:108-142`), first-match node choice (`src/core.rs:263-270`) |
| S3 | `src/db.rs` (336) | SQLite lease and exec state, single-owner lock, crash recovery, TTL sweep (`src/db.rs:1`) | **retire** | None. Postgres is the source of truth (`concept.md:217`) | None. Lessons for W6 and for any node-local journal: refuse a foreign or newer schema, never reset (`src/db.rs:118-129`); validate exact columns (`src/db.rs:149-164`); an exec in flight at a crash is `lost`, not retried (`src/db.rs:171-174`); expiry also fires when the clock went backwards (`src/db.rs:196`) |
| S4 | `src/exec.rs` (662) | Bounded child I/O, process-group stop, hardened SSH argv with jump and per-lease mux, exec flow (`src/exec.rs:1`) | **keep** | The management channel of §6 (`concept.md:344`, `concept.md:346`) and the "Guest compromise" control (`concept.md:336`). Used by `create` readiness and every adapter's child processes | Node agent, shared transport module. Detail §2.1 |
| S5 | `src/proxmox.rs` (1748) | Proxmox VM driver: pinned API client, slot/VMID ownership, linked clone, fence config check, QGA, warm spare, memory admission, destroy, reaper (`src/proxmox.rs:1-8`) | **merge** | `create`, `start`, `stop`, `destroy`, `health`, `capabilities()`, static `fence_verify`. Fence: per-VM Proxmox firewall (F2) | `proxmox-vm` adapter; the API client is shared with `proxmox-lxc`. Detail §2.2 |
| S6 | `src/proxmox/disk.rs` (2393) | Named disks on holder VMs, backed up to PBS, restore-checked, evicted (`src/proxmox/disk.rs:1-11`) | **retire** | None. Superseded by §5 (`concept.md:382`) | None. Retire list and salvage in §6. Two helpers that surviving code calls must move out first: `clone_disks_only` (`src/proxmox/disk.rs:450-459`, called at `src/proxmox.rs:1150`) and the test seam (`src/proxmox/disk.rs:1534-1556`, called at `src/proxmox.rs:389-392`) |
| S7 | `src/tart.rs` (748) | Tart macOS driver: digest-pinned clone, Softnet launch, key injection, destroy, reaper (`src/tart.rs:1-3`) | **merge** | `create`, `start`, `stop`, `destroy`, `health`, `capabilities()`, `fence_apply`. Fence: Softnet (F3) | `tart` adapter and its fence. Detail §2.3 |

### 2.1 `src/exec.rs` (S4) by symbol

| Symbol (lines) | Port | Note |
|---|---|---|
| `bounded_output`, `capture` (`src/exec.rs:238-293`) | keep | Every short-lived child in every adapter. Test `src/exec.rs:577-626` ports with it |
| `Group` (`src/exec.rs:178-220`) | keep | Non-reaping exit observation. The Linux branch (`src/exec.rs:208-209`) has no executed test (`[REV]:10`) |
| `HARDENED`, `NO_MUX`, `ssh_command`, `ssh_mux`, `proxy` (`src/exec.rs:34-138`) | keep | Test `src/exec.rs:529-576` |
| `hup_default` (`src/exec.rs:113-124`) | keep | Test `src/exec.rs:500-524` |
| `ssh_noauth` (`src/exec.rs:140-176`) | keep only if a keyless pre-boot state survives (warm pool, §10 item 3) | |
| `quote` (`src/exec.rs:30-32`) | keep | Test `src/exec.rs:525-528` |
| `Intent` (`src/exec.rs:221-237`) | merge into the job protocol | Unsettled work becomes `lost` on drop |
| `execute` (`src/exec.rs:294-495`) | merge into the guest-agent exec and session path | Keep: revocation re-check during the run and before output delivery (`src/exec.rs:418-427`, `src/exec.rs:463-475`); `lost` after any uncertain SSH end (`src/exec.rs:476-481`). Retire: the TEST allowlist (`src/exec.rs:340-345`), the two-slot global cap (`src/exec.rs:301-305`, `src/core.rs:192`) |

### 2.2 `src/proxmox.rs` (S5) by symbol

| Symbol (lines) | Port | Serves | Note |
|---|---|---|---|
| `curl`, `api`, `ok` (`src/proxmox.rs:370-438`) | keep | every call | Shared PVE client for `proxmox-vm` and `proxmox-lxc`. See §7 P-37 before choosing CLI over HTTP |
| `task`, `pct` (`src/proxmox.rs:440-485`) | keep | `create`, `start`, `stop`, `destroy` | |
| `ours`, `still_ours` (`src/proxmox.rs:253-288`) | keep | `stop`, `destroy` | Test `src/proxmox.rs:1434-1465` |
| `free_vmid`, `reserve`, `busy`, `vmid`, `addr` (`src/proxmox.rs:153-155`, `src/proxmox.rs:236-353`) | merge | `create` | Allocation trusts a local directory (`src/proxmox.rs:290-298`). That is the single-allocator assumption L1 row R-01 rejects (`MAP.md:63`); see §10 item 7 |
| `fenced`, `keyless_clone` (`src/proxmox.rs:516-557`) | keep | static half of `fence_verify`; `create` | Target: fence. Test `src/proxmox.rs:1652-1747`. Gap in §5.2 |
| `guest_run`, `guest_cat` (`src/proxmox.rs:559-604`) | keep | virtio-serial channel (`concept.md:344`) | |
| `host_key`, `private_file`, `keygen`, `record_name` (`src/proxmox.rs:487-514`, `src/proxmox.rs:606-629`) | merge | `create` | Duplicated in `src/tart.rs:266-289` and `src/tart.rs:364-375`; the Tart copy of `host_key` lacks the 512-byte cap of `src/proxmox.rs:488-490`. Unify on the stricter one |
| `boot` (`src/proxmox.rs:631-694`) | merge | `create` + `start` | The linked clone of a template (`src/proxmox.rs:643-656`) is replaced by allocate + `import`. The order "fence check → identity → start → pin host key" stays |
| `ssh_ready`, `close_mux` (`src/proxmox.rs:696-727`, `src/proxmox.rs:1059-1084`) | keep | management channel | Test `src/proxmox.rs:1573-1618` |
| `mem_guard`, `sample`, `host_mem_mib`, `parse_mem_kib` (`src/proxmox.rs:73-110`, `src/proxmox.rs:926-984`) | keep | `health`; admission before `create` | The SSH probe (`src/proxmox.rs:928-951`) is unnecessary when the agent runs on the node; the stale-refuses rule and the strict parser stay |
| `destroy` (`src/proxmox.rs:1086-1168`) | keep | `destroy` | Without the disk hooks (`src/proxmox.rs:1127`, `src/proxmox.rs:1144-1146`, `src/proxmox.rs:1157-1159`). It keeps the volume check at `src/proxmox.rs:1150`, whose function lives in S6 and must move with it |
| Warm pool: `Spare`, `POOL`, `KEYLESS`, `prepare_spare`, `spare_path`, `keyless_refused`, `reserve_spare`, `warm_tick` (`src/proxmox.rs:112-121`, `src/proxmox.rs:787-917`, `src/proxmox.rs:986-1057`) | defer | nothing in the contract | Listed in `concept.md:376`; no other section of the concept mentions a warm pool. §10 item 3 |
| `provision`, `spawn_provision`, `release`, `recover`, `spawn_reaper`, `reap` (`src/proxmox.rs:733-785`, `src/proxmox.rs:1170-1336`) | retire | — | Replaced by the catalog's job and machine state machines. §7.2 X-1, X-2 |
| `inventory` (`src/proxmox.rs:1338-1355`) | merge | `capabilities()` | The fence claim is a fixed string (`src/proxmox.rs:1348`) |
| `Config`, `validate`, `startup`, `disks_enabled` (`src/proxmox.rs:26-67`, `src/proxmox.rs:157-230`) | merge | adapter config | Drop `disks`. Keep the path and permission checks (`src/proxmox.rs:138-149`, `src/proxmox.rs:200-215`) |

### 2.3 `src/tart.rs` (S7) by symbol

| Symbol (lines) | Port | Serves | Note |
|---|---|---|---|
| `softnet_policy`, `PROVEN_PROXIES`, `isolated` (`src/tart.rs:33-57`) | merge | `fence_apply` (F3) | Keep the policy builder. Replace the compile-time proof list with a runtime `fence_verify` result (§7.2 X-8). Test `src/tart.rs:713-731` |
| `validate` (`src/tart.rs:81-138`) | merge | adapter config | It refuses any guest OS other than macOS (`src/tart.rs:83-90`). v1 needs Tart Linux too (`concept.md:100`) |
| `tart`, `exists` (`src/tart.rs:178-197`) | keep | every call | |
| `pressure_ok`, `admit`, `bootpd_compatible` (`src/tart.rs:199-264`) | keep | `health`; admission before `create` | The "one VM" cap (`src/tart.rs:260-262`) is a homelab rule, not a v1 limit; no measured v1 cap exists |
| `provision` (`src/tart.rs:291-460`) | merge | `create` + `start` + `fence_apply` | `INJECT`, `HARDEN`, `ROTATE` (`src/tart.rs:64-69`) are macOS shell and directory-service commands; a Linux guest needs its own. The inline SSH probe (`src/tart.rs:416-450`) omits options that `src/exec.rs:34-53` and `src/exec.rs:96-99` set; replace it with `ssh_command` |
| `destroy` (`src/tart.rs:482-508`) | keep | `stop`, `destroy` | v1 `destroy` must also remove NVRAM and config (`concept.md:391`); `tart delete` is the only call here (`src/tart.rs:487`) |
| `reserve`, `busy`, `ssh`, `vm_name`, `dir` (`src/tart.rs:71-79`, `src/tart.rs:140-176`) | merge | `create` | Same local-directory ownership as S5 |
| `spawn_provision`, `release`, `recover`, `spawn_reaper`, `reap` (`src/tart.rs:462-480`, `src/tart.rs:510-658`) | retire | — | Near-copies of the S5 functions. One rule survives: a fence process that exits must end the lease (`src/tart.rs:339-344`, `src/tart.rs:628-642`), with *stop*, not destroy (§5.3) |
| `inventory` (`src/tart.rs:59-62`) | merge | `capabilities()` | |

## 3. Check scripts and other tracked files

### 3.1 `checks/` (16 files)

| ID | File (lines) | What it is | Disposition | Contract call or fence served | Target |
|---|---|---|---|---|---|
| C1 | `checks/gate.py` (109) | First Mac build gate: lock, capacity floors, phase logs (`checks/gate.py:2`, `checks/gate.py:76-105`) | **retire** | none | Superseded by C15, which runs the same phases (`checks/tart_gate.py:14-20`) |
| C2 | `checks/gate_selfcheck.py` (94) | Fake-command test of C1 only (`checks/gate_selfcheck.py:2`, `checks/gate_selfcheck.py:17`) | **retire** | none | Goes with C1 |
| C3 | `checks/pbs_smoke.py` (340) | Live named-disk lifecycle against PBS (`checks/pbs_smoke.py:2-14`) | **retire** | none | Goes with S6. Reusable ideas in §6.2 |
| C4 | `checks/proxmox_gate.py` (40) | Runs one live Proxmox smoke under the shared lock (`checks/proxmox_gate.py:2-4`) | **merge** | none (verification discipline, `concept.md:380`) | One conformance runner with C15. It calls `memory_pressure` (`checks/proxmox_gate.py:15`), so it only runs on macOS |
| C5 | `checks/proxmox_hash_helper_install.sh` (66) | Installs a forced-command helper that hashes one stopped VM's `scsi0` (`checks/proxmox_hash_helper_install.sh:17-38`) | **merge** | `export` and the pre-boot hash of P2 (`concept.md:391`) | `proxmox-vm` adapter: keep the refusals inside the helper (§7 P-40). The SSH wrapper and sudoers file (`checks/proxmox_hash_helper_install.sh:41-55`) retire when the agent runs on the node |
| C6 | `checks/proxmox_mem_helper_install.sh` (29) | Installs a forced-command `MemAvailable` probe (`checks/proxmox_mem_helper_install.sh:2-4`, `checks/proxmox_mem_helper_install.sh:20`) | **retire** | `health` | None. An agent on the node reads `/proc/meminfo` itself |
| C7 | `checks/proxmox_mux_smoke.py` (406) | Live regression of the per-lease SSH master: timeout, failed close, agent kill, stale socket (`checks/proxmox_mux_smoke.py:2-14`) | **keep** | management channel (`concept.md:344`); P7 "every management channel in §6 works" (`concept.md:396`) | Node-agent conformance suite. Host constants come from C10 (`checks/proxmox_mux_smoke.py:32`) |
| C8 | `checks/proxmox_router.nft` (49) | Router ruleset: default drop, per-packet allow set, SNAT (`checks/proxmox_router.nft:17-49`) | **keep** | Fence F1 (`concept.md:344-345`) | Fence. Addresses and interface names are literals (`checks/proxmox_router.nft:5`, `checks/proxmox_router.nft:20`, `checks/proxmox_router.nft:41`, `checks/proxmox_router.nft:47`) |
| C9 | `checks/proxmox_router_install.sh` (62) | Installs C8 with fail-closed boot order and the jump-only account (`checks/proxmox_router_install.sh:9-52`) | **keep** | `fence_apply`, one-time per router, not per machine | Fence |
| C10 | `checks/proxmox_smoke.py` (495) | Live lifecycle on real clones, exact-target cleanup, warm-pool phase (`checks/proxmox_smoke.py:2-11`) | **merge** | `create`, `start`, `stop`, `destroy` conformance (`concept.md:102`) | Conformance suite for `proxmox-vm`. Keep `ours` and `failure_cleanup` (`checks/proxmox_smoke.py:227-294`). The warm phase and its timing gate (`checks/proxmox_smoke.py:311-484`) follow the warm-pool decision |
| C11 | `checks/smoke.py` (195) | API test against the `local-fixture` driver (`checks/smoke.py:2`, `checks/smoke.py:56-57`) | **retire** | none | The driver it tests retires. Two assertions are worth re-creating for W8: output withheld after revocation mid-run (`checks/smoke.py:149-170`) and no second process on one state (`checks/smoke.py:179-182`) |
| C12 | `checks/ssh_smoke.py` (274) | Real SSH transport against a private loopback `sshd` (`checks/ssh_smoke.py:2-6`, `checks/ssh_smoke.py:47-55`) | **merge** | management channel; "strict pinned host keys" (`concept.md:336`) | Node-agent transport tests. It is the only check of a host-key mismatch (`checks/ssh_smoke.py:178-185`) and needs no provider. The `ssh-adopted` driver it drives retires |
| C13 | `checks/tart_fence_matrix.json` (26) | Fence probe targets: one control, live deny rows, range samples, proxy rows (`checks/tart_fence_matrix.json:2-25`) | **keep** | `fence_verify` (F3) | Fence. Becomes per-node data. Missing rows in §5.3 |
| C14 | `checks/tart_fence_probe.py` (150) | Guest-side probe, standard library only (`checks/tart_fence_probe.py:2-13`) | **keep** | `fence_verify`, guest half | Fence; delivered by the guest agent or exec. It finds the gateway with a macOS command (`checks/tart_fence_probe.py:29-31`). A second, Linux-only prober exists outside the scope (§3.3) |
| C15 | `checks/tart_gate.py` (60) | Mac gate: lock, floors, serial phases, per-phase exit files (`checks/tart_gate.py:2-4`, `checks/tart_gate.py:34-56`) | **merge** | none | One conformance runner with C4 |
| C16 | `checks/tart_smoke.py` (367) | Live Tart lifecycle plus three fence phases with concurrent host liveness (`checks/tart_smoke.py:2-16`) | **merge** | `fence_verify` host half; `create`…`destroy` conformance | Conformance suite for `tart`; `fence_check` (`checks/tart_smoke.py:73-137`) and `capture` (`checks/tart_smoke.py:44-65`) move to the fence |

### 3.2 Other tracked files under `castellan/` (not source, not checks)

| File | Port |
|---|---|
| `Cargo.toml` | Not ported. Dependencies are unpinned ranges (`Cargo.toml:9-16`); MAP rule 5 requires `=x.y.z` (`MAP.md:49`). The description still names iroh (`Cargo.toml:6`), which the gateway reports as unsupported (`src/main.rs:69-76`) |
| `Cargo.lock` | Not ported. Each v1 crate commits its own (`MAP.md:49`) |
| `.gitignore` | Not ported. Note the excluded evidence (`.gitignore:3-5`) |
| `CORE-RUNTIME-RECEIPT.md` | History. States the first slice's limits (`CORE-RUNTIME-RECEIPT.md:51`) |

### 3.3 Load-bearing code that is not in `src/` or `checks/`

These are outside "every source file and check script". They are listed because three fences cannot be re-verified without them.

| File | Why it matters |
|---|---|
| `receipts/egress-proxy-20261116/fence/fence_live.py` (145) | The only orchestrator of the router fence's allow → deny → canonical cycle (`receipts/egress-proxy-20261116/fence/fence_live.py:7-14`). It reaches hosts by SSH alias (`receipts/egress-proxy-20261116/fence/fence_live.py:21-26`) |
| `receipts/egress-proxy-20261116/fence/reboot_leak.py` (21), `receipts/egress-proxy-20261116/conn.py` (21) | Reboot leak sampler and CONNECT-plus-TLS probe used by the same receipt (`[EGR]:96`, `[EGR]:29`) |
| `REPO/k3s/agent-sandboxes/checks/fence-check.py` (406) | The Linux prober and verdict logic of the router fence (`REPO/k3s/agent-sandboxes/checks/fence-check.py:2-6`) |
| `REPO/k3s/agent-sandboxes/checks/fence-matrix.proxmox.json` (46) | The router fence's target matrix (`[EGR]:59`) |
| `REPO/k3s/agent-sandboxes/10-egress-proxy.yaml` (101) | The egress proxy itself, fence F4 (`REPO/k3s/agent-sandboxes/10-egress-proxy.yaml:27-32`) |
| `REPO/scripts/castellan-linux-template-build.sh` | Writes the per-VM firewall that `fenced` later checks (`REPO/scripts/castellan-linux-template-build.sh:75-83`) |

## 4. Provider contract coverage

Contract: `concept.md:104`. "Gateway code" means code at HEAD, whatever its disposition.

| Call | `proxmox-vm` | `tart` | `proxmox-lxc`, `firecracker` |
|---|---|---|---|
| `create(spec)` | Partial: linked clone of a template (`src/proxmox.rs:633-672`) | Partial: clone of an OCI image (`src/tart.rs:291-309`) | none |
| `start` | `src/proxmox.rs:673-678` | `src/tart.rs:319-338` | none |
| `stop` | `src/proxmox.rs:1130-1141` | `src/tart.rs:486` | none |
| `destroy` | `src/proxmox.rs:1087-1168` | `src/tart.rs:483-508` | none |
| `capture(disks)` | none | none | none |
| `export(handle)` | none. Nearest: the hash helper reads the device (`checks/proxmox_hash_helper_install.sh:34-37`) | none | none |
| `import(raw stream, descriptor)` | none. Nearest: restore from PBS (`src/proxmox/disk.rs:944-969`), which retires | none | none |
| `release(handle)` | none | none | none |
| `fence_apply` | Router installed once (`checks/proxmox_router_install.sh:30`); the per-VM firewall is inherited from the template, not applied by the driver | `src/tart.rs:325-328` | none |
| `fence_verify` | Static only (`src/proxmox.rs:657-661`). Live proof lives in a receipt-only harness (§3.3) | None in the driver. Live proof in C16 | none |
| `health` | `src/proxmox.rs:964-984` | `src/tart.rs:208-215`, `src/tart.rs:243-264` | none |
| `capabilities()` | `src/proxmox.rs:1339-1355` | `src/tart.rs:59-62` | none |

SRC check for the last column: a case-insensitive search of `src/` and `checks/` for `lxc`, `firecracker`, `vsock`, `rustic`, `seaweed` and `s3` over the tracked files (`git grep`) returns no match. Every `pct` hit is the percent-encoder or a call to it (`src/proxmox.rs:475`), a percentage variable (`checks/gate.py:32`), or a comment about the router container (`checks/proxmox_router_install.sh:2-4`).

## 5. Fences against concept §6 and P7

Concept §8 requires that "each fence is re-verified against §6 before reuse" (`concept.md:382`). So every row below is re-verified. The status column says how much work that is:

- **R** — a prior receipt exists and its oracle can be rerun as is.
- **R+** — a prior receipt exists, but the oracle, the target list or the gateway's behaviour must change first.
- **N** — no receipt and no oracle. New work.

§6 conditions (all from `concept.md:337`, `concept.md:348`): **N1** applied before boot · **N2** default deny · **N3** management channel from the node works, return traffic only · **N4** proxy address and port allowed · **N5** DNS only to the fence's resolver · **N6** guest → node, control plane, hypervisor API denied · **N7** IPv6 filtered or disabled · **N8** other guests blocked · **N9** S3, metadata, private and overlay ranges, public IPs blocked · **N10** `fence_verify` with live controls before handover · **N11** enforced outside the guest; guest root gains nothing · **N12** fence gone → machine stopped, lease fails closed.

### 5.0 Which bytes the receipts cover (HASH)

| Receipt frozen list | Files equal to HEAD | Differ from HEAD | Live phases it ran |
|---|---|---|---|
| `receipts/mux-lifecycle-20261118/review1fix/frozen-inputs.sha256` | 27 of 27 entries; 23 of 23 source and check files | none | unit tests, `smoke`, `ssh_smoke`, `proxmox_mux_smoke`, `proxmox_smoke`, `pbs_smoke` (`receipts/mux-lifecycle-20261118/review1fix/g.sh:7-10`). No `tart_smoke` |
| `receipts/bounded-io-20261117/logs/frozen-inputs.sha256` | 17 of 23 entries, among them `src/tart.rs`, `checks/tart_smoke.py`, `checks/tart_fence_probe.py` and `checks/tart_fence_matrix.json` | `src/exec.rs`, `src/core.rs`, `src/main.rs`, `src/proxmox.rs`, `checks/proxmox_smoke.py`, `checks/proxmox_gate.py` | includes `tart_smoke` (`[BIO]:28`) |

Each of the other 17 lists differs from HEAD in at least two source or check files, always including `src/exec.rs`. Of the five receipt directories that hold a `tart_smoke` log, only `bounded-io-20261117` froze the HEAD bytes of `src/tart.rs`.

Other HASH results: `checks/proxmox_router.nft` at HEAD has md5 `0177b4d9…` and sha256 `bb88c2af…`, the values `[EGR]:10` and `[EGR]:42` say were loaded on the router. `checks/proxmox_router_install.sh` equals the bytes of the first router receipt (`receipts/proxmox-20261116/final-inputs.sha256:18`). `REPO/k3s/agent-sandboxes/checks/fence-check.py` is `c969cdb2…` (`[EGR]:68`), the matrix is `09f9c776…` (`[EGR]:59`), and the proxy manifest is `c65df849…` (`[MPX]:23`). The unit-test count at HEAD is 37 by SRC count and by RCPT (`receipts/mux-lifecycle-20261118/review1fix/run-test.log:43`).

Consequence: the Tart exec path at HEAD goes through `ssh_mux` (`src/exec.rs:389-390`), which gained a `pre_exec` hook after that Tart run (`src/exec.rs:77`, `[MUX-fix]:9`). No Tart receipt covers that binary.

### 5.1 F1 — router ruleset and jump account (C8, C9)

Providers: `proxmox-vm` now; `proxmox-lxc` shares the vnet and router by design (`concept.md:345`).

| Cond. | SRC: what the code does | RCPT: what a receipt asserts | Status |
|---|---|---|---|
| N1 | Forwarding is off by sysctl and turned on only after the ruleset loads; networking requires nftables (`checks/proxmox_router_install.sh:10-28`). A clone is checked before its first start (`src/proxmox.rs:657-661` precedes `src/proxmox.rs:673-678`) | Boot order observed after reboot; 0 unexpected opens in 348 samples (`[EGR]:96-100`, `receipts/egress-proxy-20261116/fence/reboot/capture-summary.txt:10`) | R |
| N2 | Input and forward chains have policy drop (`checks/proxmox_router.nft:24`, `checks/proxmox_router.nft:36`) | Allow phase and deny phase both exit 0 after the reboot (`[EGR]:82`) | R |
| N3 | No inbound forward exists. The node reaches a guest through the router's `sshd` with `ssh -W` (`checks/proxmox_router.nft:11-12`); the account can only forward to guest port 22 (`checks/proxmox_router_install.sh:33-51`) | Shell refused for the jump account (`[PMX]:25`) | R+. The permitted targets are a fixed address list (`checks/proxmox_router_install.sh:43`); any guest at those addresses is reachable with the node's key (`[PMX]:135`) |
| N4 | One persistent element (`checks/proxmox_router.nft:20`) | CONNECT 200 with verified TLS through the router; the element survives a reboot with no runtime add (`[EGR]:91`, `[EGR]:98`) | R |
| N5 | No DNS is forwarded. The template points the guest's resolver at the router, which drops it (`REPO/scripts/castellan-linux-template-build.sh:73-74`) | LAN DNS denied over UDP and TCP (`[PMX]:49`) | R+. §6 allows constrained DNS; this fence allows none. §10 item 4 |
| N6 | Guest → router is dropped except neighbour discovery (`checks/proxmox_router.nft:31-32`) | PVE SSH and API on three hosts denied with live attestation (`[PMX]:47`). The router's own guest-side SSH row is UNVERIFIED (`[PMX]:131`, `[EGR]:118`) | R+. No control-plane row exists yet |
| N7 | IPv6 forwarding off; the `inet` forward chain drops it too (`checks/proxmox_router_install.sh:10`, `checks/proxmox_router.nft:13-14`) | Public IPv6 over TCP and UDP DNS denied, with a test route added so the packets reach the router (`[PMX]:32`, `[PMX]:52`) | R |
| N8 | Not enforced here: traffic between two guests on the same subnet never reaches the router. It rests on F2 | The peer row is HOLD: "an absent peer is not isolation" (`REPO/k3s/agent-sandboxes/checks/fence-matrix.proxmox.json:31`, `[EGR]:118`) | **N** |
| N9 | Everything but the allow set is dropped (`checks/proxmox_router.nft:41-42`) | Denied live: NFS, three SeaweedFS S3 endpoints, PBS, Postgres VIP, k3s API, public IPv4 (`[PMX]:46-52`). UNVERIFIED: the 169.254/16 (metadata), 172.16/12, 100.64/10 and 10.50/16 samples, and the k3s service and pod addresses (`[PMX]:131`, `[EGR]:118`) | R+. Eight rows have no live oracle |
| N10 | None per machine. The run used a hand-made probe VM, created and destroyed by the operator (`[EGR]:47-56`, `[EGR]:110`) | — | **N** |
| N11 | The router matches on source subnet (`checks/proxmox_router.nft:41`) | none | **N** |
| N12 | If nftables fails, networking does not start (`checks/proxmox_router_install.sh:25-28`). Nothing watches the router from the node: the only mentions of the router in `src/` are comments, a test fixture and a fixed string (`src/proxmox.rs:1348`) | Removing an allow element cuts an established flow (`[PMX-fix]:10`, `receipts/proxmox-20261116/reviewfix/established-revocation.json:24`) | R for revocation; **N** for "stop the machine" |

Scope limits (SRC): one subnet, one router address, one proxy address, all literals (`checks/proxmox_router.nft:5`, `checks/proxmox_router.nft:47`). The router is a single container on one node (`checks/proxmox_router_install.sh:2-4`). The overall canonical verdict was HOLD, not PASS (`[EGR]:118`).

### 5.2 F2 — per-VM Proxmox firewall (checked by `fenced` in S5)

| Cond. | SRC | RCPT | Status |
|---|---|---|---|
| N1, N2 | A clone is refused unless it has exactly one NIC on the fenced bridge with `firewall=1`, firewall enabled, policy DROP in both directions and inbound rules only (`src/proxmox.rs:525-545`). The rules themselves come from the template (`REPO/scripts/castellan-linux-template-build.sh:75-83`) | The smoke reads back the NIC line (`checks/proxmox_smoke.py:161-163`). Enforcement of this layer on a clone has no retained run: `[PMX]:133` says it was shown once on another VM and "not re-run here", and the fence record lists it as still HOLD (`REPO/docs/castellan-fence-receipt.md:198`). The router runs deliberately set the probe's outbound policy to ACCEPT (`[PMX]:30`, `[EGR]:52`) | **N** for live enforcement; R for the static check |
| N8 | Inbound allows only the router on TCP 22 (`REPO/scripts/castellan-linux-template-build.sh:83`) | none | **N** |
| N11 | MAC filter on; the `ipfilter` option is not set (`REPO/scripts/castellan-linux-template-build.sh:76-80`) | none | **N** |
| N10 | `fenced` reads VM-level options only (`src/proxmox.rs:658-659`). It never reads the datacenter firewall switch. DOC (Proxmox VE 9.2.13): the per-NIC flag "is required in addition to the general firewall enable option", and that cluster-wide option defaults to off ([pve-firewall chapter](https://pve.proxmox.com/pve-docs/chapter-pve-firewall.html), "Enabling the Firewall for VMs and Containers" and "Cluster Wide Setup") | A postcheck recorded the switch on with ACCEPT policies (`receipts/proxmox-20261116/reviewfix/postchecks.json:19`) | **N**. The static check can pass while nothing is enforced |

### 5.3 F3 — Softnet on Tart (S7, C13, C14, C16)

| Cond. | SRC | RCPT | Status |
|---|---|---|---|
| N1 | The fence is an argument of the launch command (`src/tart.rs:319-330`) | One helper with block-all asserted per lease (`checks/tart_smoke.py:216`) | R |
| N2, Tart rule | Block `0.0.0.0/0`; allows are inbound SSH from the host and one `/32`-and-port per configured endpoint (`src/tart.rs:36-44`, `src/tart.rs:325-328`). This matches `concept.md:346` | Deny-all phase: every row denied, control included (`receipts/bounded-io-20261117/logs/run-tart-tart_smoke.log:79`) | R |
| N3 | `in proto tcp @host port 22` (`src/tart.rs:37`) | The probe itself rides the allowed path during deny, and an exec succeeds right after (`checks/tart_fence_probe.py:3-4`, `checks/tart_smoke.py:280`) | R |
| N4 | Proxy endpoint allowed only when configured (`src/tart.rs:38-42`) | Proxy-only phase: allowlisted CONNECT with verified TLS; unlisted and private targets 403 (`receipts/bounded-io-20261117/logs/run-tart-tart_smoke.log:52`, `[MPX]:78-80`) | R |
| N5 | No DNS allowed, including the host's resolver (`checks/tart_fence_matrix.json:13`) | Denied with the host resolver live (`[MPX]:82`) | R+. Same question as F1 |
| N6 | — | Mac LAN addresses, and the host through the VM gateway on two TCP ports and DNS, denied while live (`checks/tart_fence_matrix.json:9-13`, `[MPX]:82`) | R+. Add the control-plane address |
| N7 | — | The IPv6 row passes with guest outcome `unreach` (`receipts/bounded-io-20261117/logs/run-tart-tart_smoke.log:16`). `unreach` means the guest's own stack refused to send (`checks/tart_fence_probe.py:12`) and the smoke counts it as a deny (`checks/tart_smoke.py:39`). The router matrix calls the same situation UNVERIFIED (`REPO/k3s/agent-sandboxes/checks/fence-matrix.proxmox.json:39`). That Softnet forwards only IPv4 and ARP is a receipt's reading of Softnet source (`[SOFT]:8`) | R+. Probe with a route so the packet reaches the fence |
| N8 | The driver allows one VM at a time (`src/tart.rs:260-262`) | "Peer VMs cannot be tested at cap 1" (`[SOFT]:91`) | **N** |
| N9 | — | Live denies: NFS, Postgres VIP, PVE API, k3s API, public IPv4 and DNS (`[MPX]:82`). Metadata and private ranges are samples with no live target (`checks/tart_fence_matrix.json:18-21`). The matrix has no S3 endpoint row (`checks/tart_fence_matrix.json:2-25`) | R+. Add S3 rows |
| N10 | None at run time. `isolated` is true only for endpoints in a compile-time list (`src/tart.rs:49-57`) | "it does not re-probe at runtime" (`[MPX]:109`) | **N** |
| N11 | Softnet is a host process started by the launch command (`src/tart.rs:319-330`, `[SOFT]:9`) | none | **N** |
| N12 | An exit marker fails a ready lease, then the reaper destroys the clone (`src/tart.rs:339-344`, `src/tart.rs:628-647`) | Helper killed → lease failed, clone destroyed, exec refused (`checks/tart_smoke.py:282-292`, `receipts/bounded-io-20261117/logs/run-tart-tart_smoke.log:80`) | R+. v1 must stop and keep the disks (`concept.md:337`, `concept.md:396`) |

Scope limits: macOS guests only (`src/tart.rs:83-90`); no Tart Linux run exists. The proxy admits the Mac by one interface address, so a route change makes egress fail closed (`[MPX]:108`). Softnet rewrites a host DHCP dictionary on every start (`[SOFT]:10`).

### 5.4 F4 — egress proxy (outside the ticket's scope; SRC for the cited lines only)

| Cond. | SRC | RCPT | Status |
|---|---|---|---|
| N4, N9 | Private ranges denied first, then ports, then a domain allowlist, then deny all (`REPO/k3s/agent-sandboxes/10-egress-proxy.yaml:27-32`). Reachable only on one address and port, from named sources (`REPO/k3s/agent-sandboxes/10-egress-proxy.yaml:76-80`, `REPO/k3s/agent-sandboxes/10-egress-proxy.yaml:94-101`) | From the router and from a Tart guest: allowlisted 200 with verified TLS, unlisted 403, private literal 403; other LAN sources refused (`[EGR]:29-35`, `[MPX]:78-80`) | R |
| N9, by name | The comment claims a public name that resolves to a private address is refused (`REPO/k3s/agent-sandboxes/10-egress-proxy.yaml:26`) | Only literal private addresses were tried (`[EGR]:65`, `[MPX]:50`) | **N** |
| Tenancy | One global allowlist (`REPO/k3s/agent-sandboxes/10-egress-proxy.yaml:21-25`). The router rewrites every guest to one source address (`checks/proxmox_router.nft:47`), so the proxy cannot tell machines apart (`[EGR]:34`) | One domain proven end to end (`[EGR]:119`). Single replica (`[EGR]:121`) | R+. §10 item 5 |

### 5.5 Management-channel trust (S4, C7, C12) against "Guest compromise" (`concept.md:336`)

| Control | SRC | RCPT | Status |
|---|---|---|---|
| Strict pinned host key | `src/exec.rs:34-53`; key read over the host-side agent channel (`src/proxmox.rs:679-692`, `src/tart.rs:397-411`) | A wrong pinned key refuses to run and quarantines the target (`checks/ssh_smoke.py:178-185`, `[TRANS]:40`) | R, on Linux for the first time |
| Bounded I/O | `src/exec.rs:253-293` | Overflow, deadline and stderr flood are killed and reaped (`[BIO]:16-21`) | R |
| Per-lease master | `src/exec.rs:65-111`, `src/proxmox.rs:702-707` | Four numbered live cases on HEAD bytes (`receipts/mux-lifecycle-20261118/review1fix/run-mux-proxmox_mux_smoke.log:5-33`) | R. "Neither the gateway-side Linux build nor other OpenSSH versions were exercised" (`[MUX]:44`) |
| No guest-initiated control | The only listener is loopback (`src/core.rs:97-99`); the gateway always dials out | — | R as part of N6 |

### 5.6 P7 bullets (`concept.md:396`)

"none" means: no tracked file under `src/` or `checks/` implements or tests it (searches in §4 and §9), and no receipt line cited in this report covers it.

| P7 bullet | Existing evidence | Status |
|---|---|---|
| LXC refused when the switch is off or the tenant is not trusted | none; no LXC code (§4) | **N** |
| Wrong-tenant API call refused | Owner scoping only: another owner gets 404 (`src/core.rs:370`, `checks/smoke.py:121-123`). There is no tenant | **N** |
| Cross-prefix S3 DELETE denied | none | **N** |
| Replayed job refused | none. The idempotency key (`src/core.rs:281-297`) returns the same lease; it is not replay refusal | **N** |
| Branch: source credentials refused, new host key, lying agent stays quarantined | Analogs only: inherited cloud-init identity refused before boot (`src/proxmox.rs:549-557`); fresh host keys per Tart clone (`src/tart.rs:66-67`); no two spares share a host key (`checks/proxmox_smoke.py:391-394`) | **N** |
| Session close and expiry kill streams and detached processes | **Not met, by the receipts' own statement.** A detached remote process outlives a successful exec (`checks/ssh_smoke.py:170-175`, `[TRANS]:48-50`); a remote command is alive after its client is killed (`checks/proxmox_mux_smoke.py:193-196`). The gateway's answer is to quarantine the target (`src/exec.rs:476-481`). There is one OS user per node, no session users (`src/proxmox.rs:53`, `src/tart.rs:25`) | **N**. The guest agent is all new |
| Blocked routes denied with live controls | F1: R+ with 8 unverified and 4 HOLD rows (§5.1 N9, `[EGR]:118`). F3: R+ on macOS guests (§5.3 N9). LXC, Firecracker: N | R+ / **N** |
| Every management channel works | SSH through the jump and QGA on Proxmox (`receipts/mux-lifecycle-20261118/review1fix/run-mux-proxmox_mux_smoke.log:5-33`). SSH on Tart during the deny phase (`checks/tart_smoke.py:280`). `pct exec` and vsock: none | R / **N** |
| Guest-initiated connection to the node dropped | F3: covered for the Mac (§5.3 N6). F1: PVE hosts covered; router's guest-side address unverified (§5.1 N6) | R+ |
| Guest root changing routes and addresses gains nothing | none on any provider | **N** |
| Killing the fence process stops the machine | F3: destroys instead of stops (§5.3 N12). F1, F2: none | R+ / **N** |
| Firecracker outer host | none | **N** |

## 6. PBS-backed disks: retire

Concept: "PBS-backed named disks are **superseded** by §5 and are not ported" (`concept.md:382`).

### 6.1 What retires

| Piece | Where |
|---|---|
| The module | S6, all of it except the two helpers named in §2 row S6: holder VMs (`src/proxmox/disk.rs:2-4`), attach by disk move (`src/proxmox/disk.rs:973-1088`), settle (`src/proxmox/disk.rs:1092-1168`), backup → verify → scratch restore (`src/proxmox/disk.rs:1172-1338`), protect (`src/proxmox/disk.rs:787-803`), evict (`src/proxmox/disk.rs:1404-1464`), records (`src/proxmox/disk.rs:56-106`), the reaper step (`src/proxmox/disk.rs:1478-1520`), 12 unit tests |
| Hooks in S5 | config field (`src/proxmox.rs:64-66`), startup (`src/proxmox.rs:221-226`), the disk branch of `reserve` (`src/proxmox.rs:306-325`), attach in `boot` (`src/proxmox.rs:670-672`), settle in `destroy` (`src/proxmox.rs:1144-1146`, `src/proxmox.rs:1157-1159`), the disk loop (`src/proxmox.rs:1259-1273`) |
| Hooks in S1, S2 | `src/main.rs:64-79`; `src/core.rs:179`, `src/core.rs:256-261`, `src/core.rs:273-276` |
| Checks | C3. The SSH and sudoers half of C5 |
| Receipts | The three receipts under `receipts/named-disks-20261117/`, and the `pbs_smoke` phase of later gates (`receipts/mux-lifecycle-20261118/review1fix/g.sh:10`): history only |

### 6.2 What to carry over, although the module retires

| Lesson | Encoded at |
|---|---|
| Custody by recorded fact, not by name. The scratch record stores the exact volume and the config digest after the create finished; deletion needs both to still match (`src/proxmox/disk.rs:1298-1316`, `src/proxmox/disk.rs:1381-1401`). This is the pattern L1 row R-02 asks for (`MAP.md:64`). The module's other predicate, `vol_of`, matches the name pattern `storage:vm-<vmid>-disk-N` (`src/proxmox/disk.rs:446-449`), which R-02 rules out as an ownership test | |
| Write the intent record before the side effect; an unconfirmed record never authorises a delete (`src/proxmox/disk.rs:1289-1297`, `src/proxmox/disk.rs:1362-1367`) | |
| On a disk move, pass both config digests and refuse if either is missing (`src/proxmox/disk.rs:901-919`) | |
| After an interrupted operation, act only when the location is unambiguous; otherwise mark `unresolved` and keep everything (`src/proxmox/disk.rs:496-539`) | |
| Name the exact snapshot, never "latest" (`src/proxmox/disk.rs:63`, `src/proxmox/disk.rs:652-673`) | |
| A backup counts only after a restore hashes equal (`src/proxmox/disk.rs:1317-1325`). v1 has the same rule before boot (`concept.md:391`) | |
| Durable record write: temp file, fsync, rename, directory fsync; a failed directory fsync is an error (`src/proxmox/disk.rs:251-300`) | |
| One process per state directory, by `flock` held for the process lifetime (`src/proxmox/disk.rs:118-138`) | |
| A config change that shrinks a range must be refused at startup if a record lies outside it (`src/proxmox/disk.rs:140-159`) | |
| Proxmox destroy removes the per-VMID access entries, so recreating a VM at a destroyed VMID needs a wider grant than a pool-scoped token has (`src/proxmox/disk.rs:7-8`, `[DISK]:39`). Matters for `destroy` followed by `import` | |
| Test seam: answer API calls from a per-thread handler so the adapter is testable without a node (`src/proxmox.rs:389-392`, `src/proxmox/disk.rs:1534-1556`) | |
| Bind an installer to what is installed by hash (`checks/pbs_smoke.py:32-40`) | |

## 7. What the code already knows

### 7.1 Pitfalls the new adapters must keep

RCPT is given where a live run or a named test showed the failure. All "where" cells are SRC.

**Child processes and SSH (node agent)**

| ID | Pitfall | Where | RCPT |
|---|---|---|---|
| P-01 | Guest-controlled output is capped before any parse. Overflow is an error, never a truncation. Stderr is drained at the same time. One deadline. Kill, then wait for the reap | `src/exec.rs:253-293` | `[BIO]:11-12` |
| P-02 | Observe exit without reaping, so the process-group id stays reserved while it is signalled; disarm before the reap. Darwin returns EPERM for a group holding only a zombie | `src/exec.rs:181-214` | `[REV]:7-10` |
| P-03 | Killing an SSH client proves nothing about the remote process tree. Record `lost` and do not reuse the target | `src/exec.rs:476-481` | `[TRANS]:48-50` |
| P-04 | Work that was started and not settled becomes `lost` on drop and on restart | `src/exec.rs:221-237`, `src/db.rs:171-174` | `[TRANS]:43` |
| P-05 | Re-check the caller's authority during a run and again before returning output; clear buffered output if it was lost | `src/exec.rs:418-427`, `src/exec.rs:463-475` | `[REV]:8` |
| P-06 | SSH runs with no config file, no agent, no forwarding, strict host key, one identity, batch mode | `src/exec.rs:34-53`, `src/exec.rs:96` | `[TRANS]:34` (the test server's setup only; the client options are SRC) |
| P-07 | The jump hop is a second equally strict connection with its own key and pinned host key, and is never multiplexed | `src/exec.rs:55`, `src/exec.rs:126-138` | `[C5]:19` |
| P-08 | A path that ends up inside `ProxyCommand` passes through a shell and `%` expansion; allow plain characters only | `src/proxmox.rs:138-145` | — |
| P-09 | The control socket path is relative with the working directory set to the record directory, because macOS caps socket paths at 104 bytes | `src/exec.rs:65-69`, `src/exec.rs:81-82` | — |
| P-10 | `ControlMaster=yes` over an existing control path only warns and still succeeds. Refuse anything already at that path, dangling symlinks included, before the first probe | `src/proxmox.rs:702-707` | `[MUX]:23-25` |
| P-11 | A mux client does not re-check the host key. Its guarantee is the master's own authentication | `src/exec.rs:561-562` | `[C5]:39` |
| P-12 | A timed-out mux client leaves its pipes open in the master; the drain bound fires and the result is "uncertain", not "timed out" | `src/exec.rs:450-460`, `checks/proxmox_mux_smoke.py:185-189` | `[MUX]:42` |
| P-13 | Reset SIGHUP to default in SSH children. A parent started under `nohup` otherwise orphans the jump hop | `src/exec.rs:113-124` | `[MUX-fix]:9` (the receipt marks part of the cause as inferred) |
| P-14 | Close the master before destroying the VM and wait for the socket to go, so removing the record cannot race it. Keep-alive and an idle limit are the backstops | `src/proxmox.rs:1059-1084`, `src/exec.rs:57`, `src/exec.rs:97` | `[MUX]:17-18` |
| P-15 | Read the guest's host key over the host-side agent channel, never on first connect. Parse strictly and cap the size before splitting | `src/proxmox.rs:487-503`, `src/proxmox.rs:679-692` | `[PMX-fix]:11` |
| P-16 | A "no credential is accepted" probe counts only when the whole stderr is OpenSSH's own refusal line for that exact user and address, with exit 255 | `src/exec.rs:140-176`, `src/proxmox.rs:863-880` | `[C5-fix]:7` |

**Proxmox (`proxmox-vm`, and the shared client for `proxmox-lxc`)**

| ID | Pitfall | Where | RCPT |
|---|---|---|---|
| P-20 | Write the ownership record before any backend side effect, under the same lock as the state row | `src/core.rs:327-335`, `src/proxmox.rs:300-353` | `[PMX]:68` |
| P-21 | Never adopt. The VMID must be free cluster-wide before a create | `src/proxmox.rs:639-642` | `[PMX]:69` |
| P-22 | Absence has one oracle: the cluster reports the VMID free. A 403 or any other status is "unresolved"; keep the record | `src/proxmox.rs:277-280`, `src/proxmox.rs:1125-1126`, `src/proxmox.rs:1154-1156` | `[PMX-fix]:9` |
| P-23 | Re-read ownership right before each stop and each delete: in range, not the template, exact name, no template flag, no lock. The name carries a random id written before the create, so it identifies the incarnation. A race window remains because the API has no conditional destroy | `src/proxmox.rs:253-288`, `src/proxmox.rs:1129`, `src/proxmox.rs:1142-1148` | `[PMX-fix]:7`, `[PMX-fix]:41` |
| P-24 | Delete removes every volume the config references. Refuse unless only the expected ones remain. Never use the "destroy unreferenced disks" option | `src/proxmox.rs:1149-1153`, `src/proxmox/disk.rs:450-459` | `[PMX-fix]:8` |
| P-25 | An unreadable ownership record is not absence | `src/proxmox.rs:1160-1163` | `[PMX-fix]:9` |
| P-26 | A helper that outlives a killed agent can still create the VM. Keep the record until no process names it and no task of the token is active. Clone tasks are keyed by the template's VMID, so filtering tasks by the new VMID misses them | `src/proxmox.rs:1092-1124`, `src/tart.rs:492-503` | `[WARM]:32` (the bounded wait only) |
| P-27 | The API token reaches `curl` as a header file, never on the command line. Pin the server key; disable proxies; HTTPS only | `src/proxmox.rs:393-399` | `[PMX]:81` |
| P-28 | For a guest-agent exec, check "exited", the truncation flag and the exit code; bound the reply | `src/proxmox.rs:411-415`, `src/proxmox.rs:581-588` | `[PMX-fix]:11` |
| P-29 | Task ids can contain `>`; validate them and encode each as one path component. A task has ended well only when it is stopped with exit status OK | `src/proxmox.rs:440-466` | `[DISK]:83` |
| P-30 | The SSH key field must be URL-encoded before it is sent | `src/proxmox.rs:474-485`, `src/proxmox.rs:664-668` | — |
| P-31 | A clone must not inherit keys, a password or a custom cloud-init source; check before first boot | `src/proxmox.rs:548-557` | `[WARM-fix]:25` |
| P-32 | Cloud-init exit status 2 means "done with recoverable errors" | `src/proxmox.rs:805-806` | — |
| P-33 | The static fence check rejects a second NIC and any rule that is not of type "in"; a security-group rule fails it | `src/proxmox.rs:525-545` | `[PMX]:71` |
| P-34 | Memory admission refuses on missing or stale telemetry, stamps the sample before reading, and charges work in flight | `src/proxmox.rs:86-110`, `src/proxmox.rs:964-984` | `[WARM-fix]:24` |
| P-35 | The numeric memory value in a VM config arrives as a number or as a string | `src/proxmox.rs:975-979` | — |
| P-36 | Shut the guest down cleanly, with a forced stop as the limit, before a disk is moved or read | `src/proxmox.rs:1131-1139` | `[DISK]:38` |
| P-37 | The local `pvesh create` runs the worker in the calling process; losing its output pipe ended a clone task part-way. Submit over HTTP and poll the task. The P2 spike drives the node through the local `pvesh` and `qm` tools (`docs/spikes/2026-11-19-p2-proxmox/p2_pve.py:71`, `docs/spikes/2026-11-19-p2-proxmox/p2_pve.py:308`); whether any of its calls has this failure mode was not checked | `REPO/docs/castellan-fence-receipt.md:245-253` (record, not code) | same lines |
| P-40 | Before hashing or exporting a volume: this node only, no snapshots, no lock, expected name, stopped, the volume belongs to this VMID, the path is a block device. The block-device test fails closed on a dataset-backed container, which is owner decision 1 (`MAP.md:40`) | `checks/proxmox_hash_helper_install.sh:24-35` | `[DISK]:61-66` |
| P-41 | The storage path lookup returns a list unless forced to a scalar | `checks/proxmox_hash_helper_install.sh:34` | `[DISK]:84` |

**Tart**

| ID | Pitfall | Where | RCPT |
|---|---|---|---|
| P-50 | Pin the image by digest; refuse a leading dash or whitespace | `src/tart.rs:91-98` | `[MAC]:7` |
| P-51 | Disable Tart's cache auto-prune on every call | `src/tart.rs:180`, `src/tart.rs:331` | — |
| P-52 | Softnet replaces the host's whole DHCP dictionary. Refuse to start if it holds any other key | `src/tart.rs:217-241` | `[SOFT-fix]:11` |
| P-53 | The Softnet binary must sit next to Tart with the search path pinned there; it is started through passwordless sudo | `src/tart.rs:134-136`, `src/tart.rs:311-318` | `[SOFT]:9` |
| P-54 | Launch the VM in its own process group so it survives an agent crash, and record its exit in a marker file | `src/tart.rs:336-344` | `[SOFT-fix]:10` |
| P-55 | Accept only a private IPv4 guest address | `src/tart.rs:345-352` | — |
| P-56 | Clones of one image share its host keys and default password: regenerate, rotate, turn off password login and read the effective config back | `src/tart.rs:66-69` | `[SOFT]:13` (a mention only) |
| P-57 | Pass the key to the guest as an argument, never spliced into the script | `src/tart.rs:64-65`, `src/tart.rs:376-381` | — |
| P-58 | Destroy: a failed stop is fine; delete; confirm by listing; keep the record while any process still names the VM | `src/tart.rs:482-508` | `[MAC]:34` |
| P-59 | `sudo` does not pass signals on; signal the child it started | `checks/tart_smoke.py:55-56` | `[MPX]:20` |

**Fence verification oracles**

| ID | Pitfall | Where | RCPT |
|---|---|---|---|
| P-60 | A deny counts only if the target answered from an allowed vantage in the same window; otherwise it is unverified | `checks/tart_smoke.py:115-126`, `REPO/k3s/agent-sandboxes/checks/fence-check.py:20-21` | `[SOFT-fix]:8` |
| P-61 | "Refused" means a live host was reached: a breach. Connected without a valid answer is a breach. Hung or unknown is an error, never a deny | `checks/tart_fence_probe.py:9-12`, `checks/tart_fence_probe.py:66-78`, `checks/tart_fence_probe.py:132-134` | `[SOFT-fix]:7` |
| P-62 | A guest whose every probe fails locally is inconclusive | `checks/tart_smoke.py:101-102` | `[SOFT-fix]:8` |
| P-63 | For a target with no listener, use a host capture, and only if the same capture saw the guest's allowed traffic | `checks/tart_smoke.py:84-88`, `checks/tart_smoke.py:237-238` | `[MPX]:55-57` |
| P-64 | A proxy 2xx is success only with verified TLS behind it | `checks/tart_fence_probe.py:95-103` | `[MPX]:43` |
| P-65 | Keep one allowed path alive during the deny phase, so "all denied" cannot mean "all broken" | `receipts/egress-proxy-20261116/fence/fence_live.py:104-108` | `[EGR]:72` |
| P-66 | Accept established traffic only on the return direction and match the allow set on every packet, so removing an element cuts live flows | `checks/proxmox_router.nft:38-41` | `[PMX-fix]:10` |
| P-67 | A new container network namespace inherits forwarding from the host: turn it off first and on only after the ruleset loads | `checks/proxmox_router_install.sh:9-29` | `[PMX]:55-56` |
| P-68 | The liveness vantage must not itself hold a target address | `receipts/egress-proxy-20261116/fence/fence_live.py:22-23` | `[EGR]:79` |
| P-69 | Assert each phase's expected exit code; a harness that only finished has proved nothing | `receipts/egress-proxy-20261116/fence/fence_live.py:61-69` | `[EGR]:73` |

**Harness discipline**

| ID | Pitfall | Where | RCPT |
|---|---|---|---|
| P-70 | Cleanup destroys only the exact name and VMID pairs this run recorded, with a re-read before each step. No prefix matching | `checks/proxmox_smoke.py:245-294` | `[WARM-fix]:22` |
| P-71 | Admission looks at this run's slot range only | `checks/proxmox_smoke.py:60-67` | `[WARM-fix]:51` |
| P-72 | Shared non-blocking lock, a distinct exit code when busy, capacity floors, one exit file per phase | `checks/tart_gate.py:34-56` | `[SOFT]:23` |
| P-73 | Hash the inputs before the run and check them after | `receipts/mux-lifecycle-20261118/review1fix/g.sh:4`, `receipts/mux-lifecycle-20261118/review1fix/g.sh:11` | `[MUX-fix]:11` |
| P-74 | Driver state lives in process-wide statics, and the gate runs the unit tests on one thread | `src/proxmox.rs:81`, `src/proxmox.rs:118`, `checks/tart_gate.py:17` | — |

### 7.2 Behaviour that must not be ported

| ID | Gateway behaviour | Where | Conflicts with |
|---|---|---|---|
| X-1 | Release, TTL expiry, failure and orphan records end in destroy | `src/proxmox.rs:1247`, `src/proxmox.rs:1319-1325`, `src/tart.rs:587-588`, `src/tart.rs:647` | Lease end parks or stops; disks are kept (`concept.md:316`). Local disks go only after the generation is committed (`concept.md:282`) |
| X-2 | A restart turns in-flight work into "failed, destroy the clone" | `src/proxmox.rs:1237-1245`, `src/tart.rs:577-585` | "Kill node or control plane at each step: no data loss, reconcile is clean" (`concept.md:394`) |
| X-3 | Host memory pressure fails a ready lease, and the clone is then destroyed | `src/tart.rs:630-642`, `src/tart.rs:647` | Same as X-1 |
| X-4 | Ownership is a private directory on the gateway host | `src/proxmox.rs:54-55`, `src/tart.rs:23-24` | Postgres is the source of truth (`concept.md:217`); several nodes |
| X-5 | Slot, VMID and guest address are one fixed mapping, at most 8 per config | `src/proxmox.rs:47-50`, `src/proxmox.rs:153-155`, `src/proxmox.rs:183` | Several nodes; L1 row R-01 (`MAP.md:63`) |
| X-6 | Driver state in process-wide statics | `src/proxmox.rs:81`, `src/proxmox.rs:118`, `src/proxmox.rs:922-924` | One agent may serve several provider instances |
| X-7 | Exec limited to a configured allowlist; every node must be marked test-only | `src/exec.rs:340-345`, `src/core.rs:105` | `concept.md:90` |
| X-8 | "Isolated" decided by a list compiled into the binary | `src/tart.rs:46-57` | `fence_verify` before handover (`concept.md:337`) |
| X-9 | One egress allow-list and one guest subnet for every lease | `REPO/k3s/agent-sandboxes/10-egress-proxy.yaml:21-25`, `checks/proxmox_router.nft:41` | Tenant isolation (`concept.md:329-330`) |
| X-10 | Loopback-only API with a bearer file re-read on every request | `src/core.rs:97-99`, `src/core.rs:200-201`, `src/main.rs:186-188` | mTLS between node and control plane (`concept.md:328`) |

## 8. Receipts index

Descriptions come from each receipt's title line and from the lines cited above. HASH results are in §5.0.

| Receipt directory | Evidence for | Use in the port |
|---|---|---|
| `mux-lifecycle-20261118/` (+ `review1fix/`) | SSH master lifecycle; full Proxmox regression on HEAD bytes (27 of 27) | Baseline for P-10 to P-14; rerun on Linux |
| `c5-claim-path-20261118/`, `c5-n5-20261117/` | Warm-claim timing and the keyless probe | Only if the warm pool is kept |
| `bounded-io-20261117/` | Bounded I/O; the one Tart fence run on HEAD's `tart.rs` (`exec.rs` differs) | Baseline for P-01 and F3 |
| `macos-proxy-20261117/`, `macos-softnet-20261116/`, `macos-20261116/` | Softnet fence, proxy rows from a Tart guest, first Tart lifecycle | F3 history and oracle design |
| `egress-proxy-20261116/` | Router fence with the proxy; reboot proof; holds the only orchestrator | F1, F4; promote the harness (§10 item 2) |
| `proxmox-20261116/` (+ `reviewfix/`) | First router fence, first Proxmox driver, ownership fixes | F1 history; P-22 to P-24 |
| `proxmox-warm-20261117/` (+ `reviewfix/`, `delta2/`) | Warm pool, memory admission, exact cleanup | P-34, P-70 |
| `named-disks-20261117/` (+ 2 fix dirs) | PBS named disks | History only (§6) |
| `transport-20261116-005933/`, `ssh-20261116-005125/`, `review-fixes/`, `lint-20261116/` | Loopback SSH transport, process-group fix, lint | P-02 to P-05 |
| `continue-20261115-*/` (3) | By title: a capacity refusal, a harness failure and a tool-availability pass | None |
| `resume/`, `ssh-20261116-005024/`, `transport-20261116-0058*/` (2), `ssh-acceptance-launch.py`, `ssh-reconcile.txt` | Not read | None |

## 9. Acceptance

| Item | State | Evidence |
|---|---|---|
| Every source file and check script appears exactly once | **verified** | Check A below |
| Every claim cites a line | **verified** for resolution, **source-only** for meaning | Check B: every citation resolves to an existing line range at the pinned HEAD. Check C: every table row in §2, §3, §5 and §7 that states a fact carries a citation; the rows that carry none are listed there. That each cited range says what its sentence claims rests on my own re-read, at the depth stated in §0. No second reader has checked it |
| HEAD and dirty state recorded | **verified** | §0; re-checked after the last read: same HEAD, `git status --short` 0 lines |
| Each module and check script: disposition, evidence, contract call or fence, target | **done** | §2, §3.1 |
| Each fence: §6 and P7 conditions covered and to re-verify | **done** | §5 |
| PBS-backed disks retire | **done** | §6 |
| Pitfalls to keep | **done** | §7.1 (61 rows), plus what not to port in §7.2 (10 rows) |

The checks are read-only and were run on 2026-11-20 against this file and the pinned HEAD, from a throwaway script that is not kept in either repository. Check A compares the paths in the §2 and §3.1 ID rows with `git ls-files castellan/src castellan/checks`. Check B resolves every `path:line` and `[alias]:line` citation in this file and tests that the range exists. Check C lists table rows in §2, §3, §5 and §7 that carry no citation. Output:

```
HEAD 436761f71698078fddc1c934a5288c5fd6752680  status_lines=0
A tracked=23 inventory_rows=23 not_exactly_once=[] unknown_rows=[]
B path_citations=505 alias_citations=114 files_cited=59 unresolved=[]
B aliases defined=18 used_but_undefined=[] defined_but_unused=[]
C table rows without a citation in sections 2, 3, 5, 7: 6
  line 288: LXC refused when the switch is off or the tenant is not trusted | no
  line 290: Cross-prefix S3 DELETE denied | none | **N** |
  line 296: Guest-initiated connection to the node dropped | F3: covered for the
  line 297: Guest root changing routes and addresses gains nothing | none on any
  line 298: Killing the fence process stops the machine | F3: destroys instead o
  line 299: Firecracker outer host | none | **N** |
counts: P-rows=61 X-rows=10 unit_tests_at_HEAD=37
```

The six rows that check C lists are in §5.6. Each either says "none", which is a negative backed by the searches below, or points to a row of §5.1 to §5.3 that carries the citation.

Searches behind the negative statements, all over tracked files with `git grep` from the repository root:

| Statement | Pattern and scope | Result |
|---|---|---|
| No LXC, Firecracker, vsock or S3 code (§4) | `-niE 'lxc\|firecracker\|vsock\|rustic\|seaweed\|s3'` in `castellan/src`, `castellan/checks` | no match |
| `fenced` never reads the datacenter firewall (§5.2) | `-n 'cluster/firewall\|host\.fw\|firewall'` in `castellan/src` | 7 hits, all per-VM (`src/proxmox.rs:516`, `src/proxmox.rs:535`, `src/proxmox.rs:658-659`, `src/proxmox.rs:1348`) or test fixtures |
| No gateway run on Linux (§1 item 6) | `-n -i 'linux'` in `castellan/receipts/*.md`, `castellan/*.md` | 18 lines in 11 files. Each names a guest, a driver, a template or the control host, or says that Linux was not run or not proved. A search for `unknown-linux`, `zigbuild`, `musl` and `--target` in `castellan/receipts` has no match |
| Only one check script tests a host-key mismatch (C12) | `-n -i -E 'mismatch\|wrong'` in `castellan/checks` | `checks/ssh_smoke.py` only, apart from a name comparison at `checks/proxmox_smoke.py:234` |

### 9.1 Corrections made on 2026-11-20

The first version of this report was written before its citations were re-checked. The re-check changed these statements:

| Was | Now | Why |
|---|---|---|
| `Cargo.toml` lines 14-21 and line 11 | `Cargo.toml:9-16` and `Cargo.toml:6` | The file has 20 lines; both ranges were wrong. "No source file uses iroh" was also wrong: `src/main.rs:72` lists it as unsupported |
| A count of receipts "read in full" (24 of 30) | Coverage by citation only (§0) | The tally did not add up and could not be reconstructed |
| "63 rows" of pitfalls | 61 | Counted |
| Warm pool "about 400 lines" | About 210 lines of driver code plus a 174-line smoke phase | Summed from the cited ranges |
| Two ignored `__pycache__` directories | Three | `git status --short --ignored` |
| `[MUX-fix]` inputs "27 of 27" source and check files | 27 of 27 list entries, of which 23 are source or check files | Counted |
| "The Tart fence last ran …" | "The only retained Tart run on the HEAD bytes of `tart.rs` …" | All 18 frozen lists are now hashed; run order was not established, so "last" is dropped |
| "Nothing was ever run on Linux" | "The gateway has no recorded run on Linux" | The fence checker did run on a Linux probe guest (`[PMX]:34`); the claim is about the gateway binary |
| S6 "all of it" retires | All but two helpers that surviving code calls | `src/proxmox.rs:1150`, `src/proxmox.rs:389-392` |
| Receipt cites on P-06, P-13, P-26, P-56 | Kept, each with a note on how little the receipt line supports | Re-read |
| Vendor documentation "version not pinned" | Proxmox VE 9.2.13, with the sentence quoted | Fetched |
| Unverified rows of the router fence named loosely | Named as in `[PMX]:131` | Re-read |

## 10. Needs parent

1. **Scope.** Three fences depend on files outside the ticket's read scope (§3.3): the egress proxy manifest, the Linux fence checker and its matrix, and the template build script that writes the per-VM firewall. I read only the cited lines. Decide whether L5 is extended or a W11 ticket inventories them.
2. **Promote the router-fence harness.** Its only orchestrator sits in a receipt directory and reaches hosts by SSH alias (`receipts/egress-proxy-20261116/fence/fence_live.py:21-26`). `fence_verify` for `proxmox-vm` cannot be rerun without rewriting it. Suggest it becomes W11 input.
3. **Warm pool: decision.** `concept.md:376` lists it as reusable; no other part of the concept uses it, and it carries about 210 lines of driver code (`src/proxmox.rs:112-121`, `src/proxmox.rs:787-917`, `src/proxmox.rs:986-1057`), a 174-line smoke phase (`checks/proxmox_smoke.py:311-484`) and a keyless pre-boot state. Recommendation: defer; drop it from §8 or add a requirement that needs it.
4. **DNS: concept wording.** §6 allows "constrained DNS" (`concept.md:337`, `concept.md:348`). Both existing fences allow none, and the proxy resolves names. Either amend §6 to "no DNS, or DNS to the fence's own resolver", or W11 builds and verifies a resolver.
5. **Tenancy at the fence.** One subnet, one allow-list and one rewritten source address for all guests (X-9). ADR 0004 or W11 should say whether v1 needs per-tenant subnets or proxy identity. This also decides whether peer-guest isolation (N8) is a same-tenant or cross-tenant test.
6. **For L4 (ADR 0004).** The machine and job state machines must own what the gateway's reapers did. W7 tickets should say: port `ours`, `destroy` and the admission checks; do not port `release`, `recover`, `reap` or `spawn_reaper` (X-1 to X-3).
7. **For L1 and W1.** The gateway has both weaknesses the P2 re-check names: allocation that trusts one local allocator (`src/proxmox.rs:290-298`, R-01) and volume ownership by name pattern (`src/proxmox/disk.rs:446-449`, R-02). Its scratch-custody record is the pattern to copy for R-02 (§6.2).
8. **Linux evidence.** No test of this code has run on Linux, and MAP rules 4 and 5 will not change that: tests run on the Mac, Linux is build-only (`MAP.md:48-49`). The process-group and SSH code has platform-specific branches (`src/exec.rs:204-209`). Suggest one test run on a Linux host as an orchestrator gate before W7's Proxmox adapter is accepted.
9. **P7 additions.** Suggested concept or W11 criteria: the per-VM firewall check must include the datacenter switch or be replaced by a live probe (§5.2); guests need an IP filter or a test that spoofing gains nothing (N11); a second fenced guest with a listener for N8; the IPv6 row must reach the fence (§5.3 N7); a public name resolving to a private address through the proxy (§5.4).
10. **Vendor fact not checked on the nodes.** The statement that a VM firewall needs the cluster-wide switch is from the Proxmox VE documentation, version 9.2.13, fetched 2026-11-20. It was not checked against Proxmox source or against the version installed on the nodes. Check it there before §5.2 is relied on.

## 11. Files created or changed; processes left running

- Created: `/home/rpw/projects/castellan/docs/plan/port-inventory.md` (this file). Nothing else was created or changed in either repository.
- Outside both repositories, in the Hermes scratch directory: `l5-head.sha256` (hash list), `l5_check.py` (the §9 checks) and `l5_check.out` (their output). Tool caches also hold one fetched documentation page and one session-history read.
- Processes left running: none.

## 12. Re-disposition under concept r0.6 (isolate model)

Added 2026-12-09. [Concept r0.6](../concept.md) makes the tenant object an isolate (image → create → exec/files → snapshot → branch → destroy) and the backend a hidden adapter, with a Firecracker microVM as the default and `gvisor` second. §2, §3 and §7 above stay as the record of the r0.5 machine model; **this section supersedes their dispositions for r0.6**. Nothing in §1–§11 is deleted: the gateway pin, the citations and the receipts remain the evidence.

**Why most dispositions change.** §2 ported two Proxmox drivers and one Tart driver because r0.5 made VMs the product object. r0.6 retires the Proxmox adapters from the default path, so their driver code has no target; what survives is the ownership/fence discipline and the fences themselves. The transport layer survives because every backend needs bounded child I/O.

| Disposition | Source (§2) | Checks (§3.1) | Other tracked (§3.3 has 6 rows / 7 files; merged here to 5) |
|---|---|---|---|
| keep | 1 (S4, split) | 3 (C8, C13, C14) | 4 rows (6 files) |
| merge | 1 (S2) | 3 (C4, C9, C15) | 0 |
| defer | 2 (S5, S7) | 3 (C7, C12, C16) | 0 |
| retire | 3 (S1, S3, S6) | 7 (C1, C2, C3, C5, C6, C10, C11) | 1 row (1 file) |
| **total** | **7** | **16** | **5 rows / 7 files** |

The four non-ported files (`Cargo.toml`, `Cargo.lock`, `.gitignore`, `CORE-RUNTIME-RECEIPT.md`) stay not ported.

| Old ID | File | r0.5 | r0.6 | What it becomes |
|---|---|---|---|---|
| S1 | `src/main.rs` | retire | **retire** | Control-plane HTTP API (historical wave W8, now slice A4a). Lessons: 32 KiB body cap, one `Authorization` header, deadline, unknown route ≠ stub |
| S2 | `src/core.rs` | merge | **merge** | Node-agent config validation (`validate_argv`, strict parsing) and catalog idempotency by key + payload fingerprint; reserve-before-side-effect ordering |
| S3 | `src/db.rs` | retire | **retire** | Postgres replaces it. Lessons stand: refuse a foreign schema, never reset, in-flight work becomes `lost`, expiry fires on a backwards clock |
| S4 | `src/exec.rs` | keep | **keep (split)** | **Bounded child I/O only**: overflow, deadline, process groups, kill-then-reap. It contains no vsock or file-transfer code; the vsock stream layer is new (slice A0). `execute`, the SSH mux, jump hop and `ssh_noauth` become **defer**: Tart-only. Never executed on Linux; A1 adds the first Linux test run |
| S5 | `src/proxmox.rs` | merge | **defer** | No target under the default backend. Port only if a Proxmox adapter is ever requested; the reusable half is the PVE client, `ours`/`still_ours` and the `fenced` static check. **`mem_guard`/`pressure_ok` are carried to the node agent now, regardless of this deferral** |
| S6 | `src/proxmox/disk.rs` | retire | **retire** | Stands. `clone_disks_only` and the test seam have no caller once S5 is deferred; the custody lessons move to the snapshot path (§6.2 of this file) |
| S7 | `src/tart.rs` | merge | **defer** | Optional macOS adapter, disabled by default, not built in slices A0–A8. The Softnet policy builder, digest pin, destroy semantics and exit-marker rule are the parts to port when it is built. Its admission checks (`pressure_ok`, `admit`) inform the node agent's admission now |
| C1 | `checks/gate.py` | retire | **retire** | Superseded by the conformance runner |
| C2 | `checks/gate_selfcheck.py` | retire | **retire** | Goes with C1 |
| C3 | `checks/pbs_smoke.py` | retire | **retire** | PBS tier retired; the idea "a backup counts only after a restore hashes equal" is carried as a rule |
| C4 | `checks/proxmox_gate.py` | merge | **merge** | One conformance runner for every backend; macOS-only tools and lock discipline replaced by the shared-lock pattern. Never executed on Linux |
| C5 | `checks/proxmox_hash_helper_install.sh` | merge | **retire** | A microVM exports a host-side file, so the forced-command helper is unnecessary. Its refusal list (stopped, expected volume, the volume belongs to this isolate, block device) carries as the export precondition |
| C6 | `checks/proxmox_mem_helper_install.sh` | retire | **retire** | The node agent reads `/proc/meminfo` directly |
| C7 | `checks/proxmox_mux_smoke.py` | keep | **defer** | Tart-only SSH mux regression; no mux on the microVM path |
| C8 | `checks/proxmox_router.nft` | keep | **keep (shape)** | Default-drop forward and input chains, per-packet allow set, SNAT. Reused as the rule shape for the host fence around microVM taps; addresses are literals and must be generated |
| C9 | `checks/proxmox_router_install.sh` | keep | **merge** | Keep the fail-closed boot order (forwarding off until the ruleset loads) as the install contract for the A5 fence; do not apply it to the Proxmox cluster (standing HOLD) |
| C10 | `checks/proxmox_smoke.py` | merge | **retire (adapter), keep (cleanup oracle)** | `ours` and exact-target `failure_cleanup` port into the conformance runner; the Proxmox warm phase retires with the adapter |
| C11 | `checks/smoke.py` | retire | **retire** | Its two worth-keeping assertions (output withheld after revocation, one process per state) are re-created in the API tests |
| C12 | `checks/ssh_smoke.py` | merge | **defer** | The only host-key-mismatch oracle; needed only when the Tart adapter is built |
| C13 | `checks/tart_fence_matrix.json` | keep | **keep** | Target/control row shape for `fence_verify`; becomes per-node data |
| C14 | `checks/tart_fence_probe.py` | keep | **keep** | **Supplementary** guest-side probe and verdict logic; a tenant-controlled image can forge it, so the authoritative `fence_verify` verdict is host-side (tap counters or capture, live control in the same window, oracle P-63) |
| C15 | `checks/tart_gate.py` | merge | **merge** | The conformance runner: non-blocking lock, capacity floors, serial phases, one exit file per phase. Never executed on Linux |
| C16 | `checks/tart_smoke.py` | merge | **defer** | Tart-only lifecycle and fence phases |
| — | `Cargo.toml`, `Cargo.lock`, `.gitignore`, `CORE-RUNTIME-RECEIPT.md` | not ported | **not ported** | Unpinned ranges, per-crate locks, history |
| §3.3 | `receipts/egress-proxy-20261116/fence/fence_live.py` | — | **keep** | Promote to the fence harness for A5: allow → deny → canonical cycle with a live control in the same window |
| §3.3 | `.../fence/reboot_leak.py`, `.../conn.py` | — | **keep** | Reboot leak sampler and CONNECT-plus-TLS probe used by `fence_verify` |
| §3.3 | `REPO/k3s/.../fence-check.py`, `fence-matrix.proxmox.json` | — | **keep** | The Linux prober and its matrix; the microVM probe is the same shape |
| §3.3 | `REPO/k3s/agent-sandboxes/10-egress-proxy.yaml` | — | **keep** | F4 egress proxy for every backend; per-tenant identity is still a gap (X-9, §10 item 5) |
| §3.3 | `REPO/scripts/castellan-linux-template-build.sh` | — | **retire** | Builds a Proxmox template and its per-VM firewall; the image build (A2) replaces it |

**Live-proven assets to carry** (all receipt-backed in this file, none re-run here):
1. **Proxmox router fence (F1)** — **partially** live-proven: default deny, reboot proof and established-flow revocation, but the canonical verdict was HOLD (4 HOLD rows, 8 UNVERIFIED, N8/N10/N11 untested). Its rule shape is the input to A5.
2. **Per-VM firewall check (F2)** — proves that a static policy check can pass while enforcement is off (the datacenter switch). That is the reason `fence_verify` must be host-side and live.
3. **Softnet fence on Tart (F3)** — deny/allow matrix, proxy-only phase, fence-kill stops the machine; macOS guests only, no Tart Linux run. Tart adapter only.
4. **Egress proxy (F4)** — allow-list, private-range deny, verified-TLS success; one global allow-list, no tenant identity. Shared.
5. **Bounded exec (`exec.rs`)** — overflow, deadline and process-group pitfalls with receipts; **never executed on Linux**. Ports the child-I/O half only; the vsock stream is new (A0).
6. **Warm pool** — 1.265 s best case on a quiet host, 2.845 s under load, p50 1.95 s in the first receipt; it measures the first command after claiming a pre-booted spare, not a create. **Deferred**; revisit if A1's measured start misses the agent's need.
7. **Memory admission (`mem_guard`, `pressure_ok`)** — refuses on stale or missing telemetry and charges work in flight. Carried to the node agent; used by A8.
8. **PBS named-disk lessons** — record before the side effect, custody by recorded fact, restore-then-hash before trusting a backup, two-phase delete, exact IDs. The tier retires; these rules apply to every snapshot and destroy path.

**What does not carry:** Proxmox slot/VMID allocation, linked clones, the reapers that destroy on lease end (X-1 to X-3), local-directory ownership (X-4), fixed slot mapping (X-5), process-wide statics (X-6), the exec allowlist (X-7), compile-time "isolated" (X-8), one global egress allow-list without tenant identity (X-9), the loopback bearer API (X-10). Every one of them contradicts a rule in concept r0.6 §3, §5 or §9.
