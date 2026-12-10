# A1 follow-up delta check (review-4 N19-N24): PR #7 at e0aaa72

- **Reviewer:** opus, the review-4 author. A different model family from the builder (DeepSeek). Read-only; no code edited.
- **Scope:** PR https://github.com/NevrLabs/castellan/pull/7, branch `castellan/a1-followups`, base `main`, **pinned head `e0aaa7255ea8c29e173825a2078037c52fa83fa8`**. The baseline is review 4 (`origin/castellan/concept-r06:docs/reviews/2026-12-09-a1-review-4.md`, APPROVE at `2809b4b`).
- **Pin:** `git rev-parse origin/castellan/a1-followups` = `e0aaa72…` before reading. The PR's `headRefOid` was also `e0aaa72…` (`updatedAt` 2026-12-10T02:58:05Z). The pin was confirmed again after this file was written (see the end).
- **Range:** `bfa7e8e` (merge of PR #4) is a merge of `2809b4b` and `ccf0f31`. `git diff --quiet 2809b4b bfa7e8e -- crates/castellan-microvm docs/adr/0009-*` is empty, so the A1 delta is exactly `bfa7e8e..e0aaa72` (`74186db` and `e0aaa72`). It covers 37 files under `crates/castellan-microvm/` and one line of ADR 0009. The other files in `2809b4b..e0aaa72` (castellan-api, BUILD-MAP, reviews) came in through main's merges of PRs #1, #2, #3 and #5, so they are not this PR.
- **Method:** I read the pinned bytes with `git archive e0aaa72` into scratch, without touching the shared checkout. I parsed `red-guards.py`'s `MUTATIONS` with `ast.literal_eval`. I hand-decoded every `peers` fixture (netlink header, `unix_diag_req`, `unix_diag_msg`, attributes). **Nothing was built or run** (cargo is blocked on this host). Where I say a mutation is verdict-level or label-only and the receipt message does not say so itself, I derived it from source; those places say "inferred".

## Receipts (bound to the pin)

| Receipt | Binding | Content |
|---|---|---|
| [receipts/gate.log](/home/rpw/projects/castellan/crates/castellan-microvm/receipts/gate.log) (at pin) | 157/157 `shasum` input rows equal the pinned blobs. No fixture file at the pin is unpinned | `fmt --check`, `clippy`, tests 4 + 88 + 52 + 20 = **164** (base: 154; +10 = 9 attestation + 1 launch; no test removed), musl build, `exit=0` |
| [receipts/red-guards.log](/home/rpw/projects/castellan/crates/castellan-microvm/receipts/red-guards.log) (at pin) | 157/157 rows equal the pinned blobs | 144 `==` blocks; every `MUTATIONS` name has a block; `red-guards: 144 mutations, 0 failures`; **0** panics under `src/`. Base: 133, so 11 new (full-dump, names-request, seq, MULTI, errno, `split`, shape, columns, edge-into-held, id length, sun_path) |
| `red-guards.py --check`, reproduced in Python | every target string occurs exactly once in its file at the pin; every named test exists | 144 mutations, **18** prefixed `backup:`; the README table has 18 rows |

## Closure table

| ID | Disposition | Evidence at the pin | What proves it / what is left |
|---|---|---|---|
| **N19** | **PARTIAL (minor)** | `red-guards.py` 144/18; README:21-49; fixtures `no-seccomp-field`, `dup-uid`, `stale` | **Closed:** (a) The three fixtures review 3 named are clean. `no-seccomp-field` differs from `ok` only by one removed `Seccomp:` line (`Threads: 3`, three blocks). `dup-uid` adds one `Uid:` line (`Threads: 3`). `stale` is `at=1765300060`, after `CONFIGURED` (`…050`) and 340 s old at the test's `now`. All three reds are now verdict-level (`… must be refused, not fenced`, receipt :654-695). (b) Peer-on-listener has a mutation (`red-guards.py:1301`, `if !accepted.contains(&held_end)` at `src/attest.rs:1186`), verdict red. So do the column shape (`:1285` → `unix-columns`, a non-hex `Flags`) and the row shape (`:1269` → `unix-newline`). (c) Review 4's two misfiled backups lost the prefix, and both are verdict reds: `peer-dangling must be refused, not fenced` and `anon-unknown / vcpu-no-id must be refused, not fenced`. (d) Every one of the 18 `backup:` reds fails on a fault, not on the verdict (audit below). (e) "Five" is gone. README:275-279 now says B's listener is absent. **Left:** the "126 turn the case `Fenced`" count includes one label-only mutation (N25), and the not-fixed list is not in the README (N27) |
| **N20** | **PARTIAL (minor)** | `tests/jailer.rs:140-153` (`spec_for`), `:299-350`; `tests/launch.rs:156-171`; README:51-57 | **Closed:** all four jailer identity mutations now fail with `expected a refusal, got ["/usr/local/bin/jailer", … "--uid", "0", …]` (receipt :257-259 and the next three blocks). `spec_for` builds the plan for the same bad ids, and `ChrootPlan::new` accepts it, so `check_identity` decides alone. Second-peer is labelled `backup:` and names node identity. The receipt agrees: `got [ExtraPeer(123461)]`. The rule is stated at README:51-57. **Not closed: path collision (N25).** |
| **N21** | **CLOSED (code); doc PARTIAL** | `src/attest.rs:748` (`body.split('\n')`), `:776-791`; fixtures `unix-cr` (`…sock\r`, confirmed with `cat -A`) and `unix-newline` (`evil` row); mutations `red-guards.py:1258`, `:1269` | `split` → `lines` turns `unix-cr` `Fenced` (receipt: `unix-cr must be refused, not fenced`). Without the shape guard, `unix-newline` is `Fenced`. Both are verdict-level. The DoS ceiling is stated (README:229-234). Non-UTF-8 is named as L3's, but only in the module doc (`src/attest.rs:104-105`). One doc over-claim is new (N27) |
| **N22** | **CLOSED (code); one claim overstated** | `src/attest.rs:879-897` (request line), `:983-1005` (`full_dump_request`), `:919` (seq), `:923` (`NLM_F_MULTI`), `:930-937` (DONE errno) | Field check below. Each of the six fixtures decodes to exactly one fault. `narrow`: `udiag_states=0x1`. `no-dump`: flags `0x1`. `no-request`: no request line. `seq`: the first message has seq 2. `multi`: the first message has flags `0x0`. `done-error`: errno −1. **Mutations:** seq, MULTI and errno each have their own verdict red. `narrow` and `no-dump` **share one** mutation, which removes the whole request check (`red-guards.py:1200`). `no-request` is a backup. So "one mutation each" is 5 mutations for 6 checks, and the request's own field conditions are pinned only for `states` and `NLM_F_DUMP` (N26). "One dump per netns" has become "one **host-netns** dump" (README:141, `src/attest.rs:109`) |
| **N23** | **CLOSED** | `src/jailer.rs:321` (`MAX_ID_LEN = 32`), `:326-330`; `src/launch.rs:35` (`SUN_PATH_MAX = 108`), `:251-262` (`bytes >= SUN_PATH_MAX` → `vsock socket path too long`) | Bound check below. Both mutations are verdict reds: `expected a refusal, got {` at `tests/launch.rs:65`, and `"xxx…"(33) must not be a jail id`. The id mutation is load-bearing on its own: a 33-character id under the standard base is 107 bytes, which passes the `sun_path` check, so only `MAX_ID_LEN` refuses it |
| **N24** | **CLOSED (this PR's half)** | `src/jailer.rs:94-99`; README:173-176, :198-206 | The wording is what review 4 prescribed: values validated once, and provenance is L2's. **Tracker half still open (orchestrator, `concept-r06`):** the BUILD-MAP L2 row (`BUILD-MAP.md:196`) still has no `fstat`-on-`O_NOFOLLOW\|O_EXCL` clause, so README:206's "(BUILD-MAP)" points at an item that does not exist yet. The ADR 0009 nit is fixed (`ADR review 2` → `A1 review 2`) |

### Re-applying the mutations (named guard → its case)

I read every one of the 144 entries against its receipt block. Per family:

- **New this PR (11):** all are verdict-level except the `names-request` backup. Each turns its own fixture `Fenced` (`peers-narrow`, `peers-no-dump`, `peers-seq`, `peers-multi`, `peers-done-error`, `unix-cr`, `unix-newline`, `unix-columns`, `peer-listener`) or lets a launch config through (`id length`, `sun_path`). None of them is a rename or a crash: the receipt has 0 `src/` panics, and each named test exists at the pin.
- **Messages that do not say which way they failed** (`assertion left == right`, a `matches!`): I traced each one. The `..`, sibling, non-UTF-8, strictly-inside and digest-hex mutations make `in_chroot`/`Sha256::parse` return `Ok`, so the `Option` comparison fails on `None`, not on a different rule (inferred). For `NLMSG_DONE`, the one-message dump in the test carries seq 1 and `0x2`, so it passes the new binding and is `Fenced` (inferred). `HostUid` uses a capture that is consistent with the bad expectation, so it is `Fenced` (inferred). The odd one out is the **path collision** (N25).

### Backup labels against what actually refuses (18 rows)

| Backup | The receipt's refusal | Label |
|---|---|---|
| cgroup `=` | `left == right` (`io.max` → `unknown cgroup` `src/jailer.rs:670`; `cpu.max` `100000=1` → `unbounded cgroup`, inferred) | correct |
| cgroup key is a path | `left == right` (`memory/max` → `unknown cgroup`, inferred) | correct |
| link entry with no kind | `got [HostLink { name: "lo", kind: "loopback" }]` | refused, but by `lo` losing its "only link" status, not by eth0 (`src/attest.rs:1475-1487`). The README row says "any second link is `HostLink`". Nit: it is the loopback that is reported |
| links do not parse | `got [Missing("the host link list")]` | correct |
| tun by rdev | `got [UnknownFd 10:200]` | correct |
| deleted node | `got [TunFd …]`, `[UnknownFd 10:238]` | correct |
| one accepted connection | `got [ExtraPeer(123461)]` | correct (node identity) |
| expected ids (range, zero) | `PrivilegedUid(0) must be refused by the expectation itself`; per-thread `WrongId` (`src/attest.rs:1326-1333`) | correct **for the `ok` capture the test uses**. See the Info note |
| `max_age` bounded | `max_age: [Unbound … older than the bound …]` | correct for `max_age = 0`. The loop never reaches `u64::MAX`. See the Info note |
| `configured_at > now` | `Unbound … predates the VM-configured marker` | correct. No window exists: `future` refuses `at > now`, and `pre-config` refuses `at < configured_at` |
| message fits / attribute fits | `got [Malformed("an unfinished …"), Missing(…)]` | correct |
| self peer | `got [ExtraPeer(123457), ExtraPeer(123457)]` | correct |
| no pairs | `got [Missing("the peer of a vsock connection")]` | correct |
| process / socket identity / no vCPU | `Unbound … another pid's` / `[ExtraPeer(123458)]` / `UnknownFd … vCPU 0 of 0` | correct |
| names the request | `got [Malformed("… not a full dump"), …]` | correct: the first reply line is parsed as the request and fails `NLM_F_DUMP` |

### N22: the request-binding fields at the pin

`struct unix_diag_req` starts at offset 16: family `u8`@16, protocol @17, pad @18, `udiag_states` @20, `udiag_ino` @24, `udiag_show` @28, `cookie[2]` @32/@36. `full_dump_request` (`src/attest.rs:983-1005`) checks:

- the length is exactly 16 + 24, and `nlmsg_len` equals it;
- the type is 20;
- `flags & 0x300 == 0x300`;
- family = 1, states = `u32::MAX`, ino = 0, `show & 4`, and both cookies are 0.

It returns `nlmsg_seq` @8. The reply loop then requires each message's seq @8 to equal that value (`:919`) and `NLM_F_MULTI` (`:923`), and on `NLMSG_DONE` it requires a 4-byte errno of 0 (`:934-936`). I decoded the test constant `REQUEST` (`tests/attestation.rs:24-25`) to len 40, type 20, flags `0x301`, seq 1, family 1, states `0xffffffff`, ino 0, show 4, cookies 0. Every pre-existing `peers` fixture keeps its message types and payloads byte-for-byte; only the request line, `NLM_F_MULTI` and the 20-byte DONE were added. That matches the kernel. `sk_diag_fill` emits `NLM_F_MULTI` parts. `netlink_dump_done` emits DONE with `NLM_F_MULTI` and an `int` errno. Dump replies echo the request's seq. I did not run this against a kernel; that is L3.

### N23: the bound

The host path is `<base>/<exec>/<id>/root/vsock-<id>.sock`. With `/srv/jailer` + `/firecracker` that is 23 + 1 + 5 + 7 + 5 = **41 + 2·len(id)**. At `MAX_ID_LEN` = 32 it is **105 bytes** (a 1-character id gives 43; `iso-1` gives 51). The guard refuses at `>= 108`, so the longest accepted path is 107 bytes plus the NUL. That fits `sun_path[108]`, and it matches Rust std's `UnixStream::connect` (`path must be shorter than SUN_LEN`). The constant's doc arithmetic (`src/jailer.rs:316-320`) is correct. The test's long-base case is 133 bytes, and the test asserts it is ≥ 108 (`tests/launch.rs:313-316`). The API's sandbox ids are `sb-` plus 16 hex characters = 19 (`castellan-api/src/http.rs:581`, `:1182`), under the new bound. `castellan-api` does not depend on this crate, so narrowing 64 → 32 breaks no caller at the pin. The in-chroot name (`/vsock-<id>.sock`, ≤ 44 bytes) is unaffected.

## The not-fixed list: is it labelled, and can it give a false `Fenced`?

| Item | Labelled where | Can it give a false `Fenced`? |
|---|---|---|
| Table name / table count / line before a table (`src/attest.rs:763`, `:772-774`, `:804`) | PR body only | **No.** Each pushes `Malformed`. A missing isolate table leaves the held listener in neither table → `NonUnixSocket` |
| `NLMSG_ERROR`, message after DONE, unknown type, `PEER len != 8` (`:939`, `:908`, `:955`, `:1025`) | PR body only | **No.** Each pushes `Malformed`. An `NLMSG_ERROR` without `NLM_F_MULTI` is refused earlier by `:923` (the PR body says so) |
| `NLM_F_MULTI` before the type dispatch | PR body | **No.** It only refuses earlier |
| `MSG_TRUNC` (whole messages lost at a datagram boundary) | **nowhere durable**: not in the README, not in `src/`, not in BUILD-MAP L3 (`BUILD-MAP.md:197`); only in review 4 and the PR body | **No, by the model (inferred from source).** Every connection Firecracker accepted appears as a held, non-listening row on this isolate's name in the host `/proc/net/unix` table, independently of `sock_diag`. A second connector is `ExtraPeer` from `accepted.iter().skip(1)` (`src/attest.rs:1162-1164`). The pair list only has to supply the one accepted socket's peer, and it must equal `node_socket_inode` (`:1205-1218`). Losing messages can only remove that pair (→ `Missing("the peer of a vsock connection")`) or drop irrelevant pairs. Every other held socket is classified by the tables (`:1117-1140`). Dropping messages cannot create the required pair. The same argument covers a narrowed dump: the N22 binding is defence in depth, not the fence |
| Non-UTF-8 names | module doc `src/attest.rs:104-105` (L3) | **No.** Lossy conversion inserts U+FFFD and never collapses a name into `/vsock-<id>.sock`. An exact match on the vsock name only ever refuses (`:1144-1148`) or scopes a pair, and the scoping is never applied to a held end |
| Both tables from `sock_diag` | README:233-234 (L3 option) | **No.** This is the availability ceiling (N21) |

**There is no new BLOCKER.** No item on the not-fixed list yields a false `Fenced` at this pin. The labelling is the N27 minor.

## New findings

| ID | Severity | file:line | What is wrong | Minimum fix |
|---|---|---|---|---|
| **N25** | **minor (proof honesty; blocks this follow-up)** | `tests/launch.rs:156-171`; `red-guards.py:105`; receipt :233-236; README:24, :54-55; PR #7 body (N20, Evidence) | **The path-collision red is still label-only and unlabelled.** The first case sets `s.rootfs.path = kernel()` but leaves `rootfs.sha256 = ROOT_SHA` and uses `observed()`, which keys `kernel()` → `KERNEL_SHA`. With the collision guard removed, `check_digests` refuses with `digest mismatch` (`src/launch.rs:326-334`). The receipt shows exactly that: `panicked at tests/launch.rs:162:5: assertion left == right failed`, not `expected a refusal`. The second case (rootfs on the socket path, with a coherent `Observed`) would be a verdict red, but it is never reached. So README:54-55 ("so the name check passes"), the PR body's N20 sentence and "**126** turn the case `Fenced`" are each wrong by this one mutation (it is 125) | Run the socket-path case first, or make the first case coherent (`s.rootfs.sha256 = s.kernel.sha256`). Re-run `red`, and check that the receipt says `expected a refusal, got {` for this block. No code change |
| **N26** | minor (test gap; fails closed) | `red-guards.py:1200-1214`; `src/attest.rs:985-1003`; PR #7 body (N22) | "Six checks, one mutation each" does not match the receipt. `narrow` and `no-dump` share one whole-function mutation, and `no-request` is a backup. Inside `full_dump_request`, only `states` and `NLM_F_DUMP` have fixtures. Deleting the `udiag_show & UDIAG_SHOW_PEER`, family, ino, cookie or length/type condition alone would survive. By the N22 table above none of these can fence: a request without `SHOW_PEER` gives no pairs → `Missing` | Correct the PR body sentence. Optionally add one fixture per remaining field (`show = 0` is the useful one) |
| **N27** | minor (doc) | README:18 ("one negative control per rule"), README:59-61, README:137-140; `src/attest.rs:101-103` | (a) **The not-fixed list is not in the README.** Table name/count, line before a table, `NLMSG_ERROR`, after-DONE, unknown type and `PEER len != 8` have no test at all, yet README:18 says every rule has a negative control and README:59-61 says the unmutated tests are positive/golden/structural or share a mutated rule. Neither mentions these. `MSG_TRUNC` appears nowhere in the crate, and non-UTF-8 only in the module doc. Carried, untested and unmutated as before: `cgroup-garbage`/`cgroup-v1` (`a_cgroup_line_that_does_not_parse_is_malformed`), `netns-garbage`, `no-header`, `slave-only`, and the redundant two-held-ends guard (review 4 asked for that redundancy to be stated). (b) "every `\n`-separated line must have the exact seven-column row shape, so the fragment after an injected newline is `Malformed` whatever it claims" is false for a fragment that is blank or starts with `Num`. Both are skipped silently (`src/attest.rs:749-751`, `:769-771`). That is harmless, because injection only adds rows and the part before the newline is still judged, but the sentence is absolute | Add one "Not covered" paragraph to the README listing the parser guards that have no test, `MSG_TRUNC` (fails closed by the model above; L3 refuses it anyway) and non-UTF-8 (L3). Change "whatever it claims" to "unless it is blank or a `Num` header line, which is skipped". Doc only |

**Info (no action required for this PR):**
- Two backups label correctly *for the fixture each test uses*, but in each case the guard is the only defence against an input no test runs:
  - `max_age`: the loop `[0, u64::MAX]` (`tests/attestation.rs:982-986`) fails on `0` first. Without the guard, `max_age = u64::MAX` would be `Fenced`, because `bind`'s age check `now − at > max_age` (`src/attest.rs:463`) can never be true (inferred).
  - The expected-ids range: the `ok` capture shows `Uid: 1000001`, so `WrongId` refuses. A capture *consistent* with `uid = 0` passes `Ok(v) if v == want` (`src/attest.rs:1326`) and would be `Fenced` without the guard (inferred).
  - README:52-54 ("the identity-of-expected test uses a status that matches every field it is given") holds only for the `HostUid`/`HostGid` tuples. `the_expected_ids_themselves_are_checked` is byte-identical to `2809b4b`.
  - Review 4's N19 allowed "label it", so these are not defects. Splitting `u64::MAX` and a consistent `uid 0` capture into their own cases would turn them into proofs.
- The `no-kind` README row: see the backup table.
- The N24 BUILD-MAP L2 clause and the N17 residuals are still the orchestrator's on `concept-r06`.

## Regression scan of `bfa7e8e..e0aaa72` outside N19-N24

- **The evidence format changed** (a `peers` body now starts with `request <hex>`). This is documented in the module-doc table (`src/attest.rs:52`), README:126-132 and README:255-265. Every pre-existing `peers` fixture was migrated without changing its message types or payloads (my decode diff against `2809b4b`). It is an L3 contract change, and it is correctly stated.
- **`split('\n')`:** the trailing empty segment and a lone `\r` line are skipped by `trim().is_empty()`, the same as before. `body_lines` already used `split`, so the trailer counts are unchanged.
- **`SUN_PATH_MAX` moved** from `attest.rs` (private) to `launch.rs` (pub): the same value. The attestation's name bound `name.len() > 108` is unchanged.
- **The id bound went from 64 to 32 characters.** No caller at the pin is broken (see N23).
- **Tests:** none deleted or renamed. 10 were added. 164 = the receipt.
- **ADR 0009:** one word.
- I found no other behaviour change. No new panic sites under `src/` (`get`/bounded indexing only; `full_dump_request` indexes only after its length equality check).

## What was and was not verified

- **Verified (source and receipts):** the pin; that the receipts are bound to it (157/157 both); mutation uniqueness and that every named test exists; the outcome of every mutation in the receipt; the fixture decodes; the N22 offsets; the N23 arithmetic; and that no `castellan-api` caller is affected.
- **Inferred, not run:** every "verdict-level (inferred)" and every "would be `Fenced`" above; the `MSG_TRUNC` / non-UTF-8 no-false-`Fenced` arguments (from the model's source and kernel semantics, with no kernel run).
- **Not verified:** any build or test run on this host; a run on Linux (none exists; L1); any real `sock_diag` bytes (L3); the PR's CI (none cited).

## Verdict

N19 PARTIAL, N20 PARTIAL, N21 CLOSED (code), N22 CLOSED (code), N23 CLOSED, N24 CLOSED (this PR's half). New: N25, N26 and N27, all minor; none produces a false `Fenced`, and there is no new BLOCKER.

N25 blocks because it is the exact N20 item this follow-up exists to close, and the README and the PR body still claim it. The fix is a test reorder plus a `red` re-run, and a diff check suffices to confirm it. N26 and N27 are doc and test-gap minors that may land in the same push.

Pin re-confirmed after writing: `origin/castellan/a1-followups` = `e0aaa7255ea8c29e173825a2078037c52fa83fa8`.

VERDICT: HOLD — N25
