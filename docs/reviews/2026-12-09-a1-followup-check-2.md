# A1 follow-up delta check, round 2 (N25-N27): PR #7 at 40c3344

- **Reviewer:** opus, the author of review 4 and of the first delta check. A different model family from the builder (DeepSeek). Read-only: I edited no code.
- **Scope:** PR https://github.com/NevrLabs/castellan/pull/7, branch `castellan/a1-followups`, base `main`, **pinned head `40c3344edf3d54d92c7f5c71b53373586de16730`**. The baseline is the first delta check (`origin/castellan/concept-r06:docs/reviews/2026-12-09-a1-followup-check.md`, HOLD on N25 at `e0aaa72`).
- **Pin before reading:** `git rev-parse origin/castellan/a1-followups` = `40c3344…`. The PR's `headRefOid` was also `40c3344…` (`updatedAt` 2026-12-10T06:24:02Z).
- **Range:** `e0aaa72..40c3344` is one commit, `40c3344`. It changes 17 files, all under `crates/castellan-microvm/` (`git diff --name-only` has nothing outside the crate).
- **Method:** I extracted the pinned bytes with `git archive 40c3344` into scratch and did not touch the shared checkout. I parsed `MUTATIONS` with `ast.literal_eval` and decoded every new `peers` fixture field by field against `ok/peers`. I diffed the red receipt block by block against the `e0aaa72` receipt. **Nothing was built or run** (cargo is blocked on this host). Anything I derived from source rather than read off a receipt is marked "inferred".

## Receipts (bound to the pin)

| Receipt | Binding | Content |
|---|---|---|
| [receipts/gate.log](/home/rpw/projects/castellan/crates/castellan-microvm/receipts/gate.log) (at pin) | **165/165** input rows equal the pinned blobs (re-hashed). Every `fixtures/attest/*/*` file at the pin has a row | `touch`, `fmt --check`, `clippy -D warnings`, tests 4 + 90 + 52 + 20 = **166**, `cross=x86_64-unknown-linux-musl ok`, `exit=0` |
| [receipts/red-guards.log](/home/rpw/projects/castellan/crates/castellan-microvm/receipts/red-guards.log) (at pin, `mode=red`, 06:17 UTC) | **165/165** rows equal the pinned blobs | 154 `==` blocks, all `RED … (as required)`. Ends `red-guards: 154 mutations, 0 failures`, `exit=0` |
| `red-guards.py --check`, re-done in Python | every target string occurs exactly once in its file; every named test exists | 154 mutations, **17** prefixed `backup:`. The README backup table has 17 data rows. 166 `#[test]` = the receipt |

Block diff against `e0aaa72`: one block was removed (`backup: … names the request it answers`). Eleven were added: the same mutation without the prefix, plus ten request-condition mutations. One block changed its failure line: the path collision (below). Every other block has the same panic message. The only differences are line shifts from the test-file edits, and the `HashSet` print order in `admission: the global cap is hard`, which is non-deterministic and does not matter.

## Closure table

| ID | Disposition | Evidence at the pin | The check that proves it |
|---|---|---|---|
| **N25** | **CLOSED** | [tests/launch.rs:156-172](/home/rpw/projects/castellan/crates/castellan-microvm/tests/launch.rs:156); `src/launch.rs:151-156`, `:251-275`, `:279-298`, `:301-335`; `red-guards.py:105-111`; receipt block "A1 launch: two host paths may not collide" | **Mutation re-applied mentally** (`if path.as_path() == other_path.as_path()` → `if false`, `src/launch.rs:289`). The socket-path case now runs first (`:162-167`), with `rootfs.path = <root>/vsock-iso-1.sock`. **`check_spec`** passes: id `iso-1`, no NIC, 2 vCPUs, 1024 MiB, one vsock, CID 3. **`check_vsock_name`** passes: the host path is 51 bytes (< 108), and `uds` equals `root.join("vsock-iso-1.sock")`. **`check_digests`** passes: `obs` has `kernel()` → `KERNEL_SHA` (= pinned) and the socket path → `ROOT_SHA` (= the pinned rootfs). **`in_chroot`** passes for all three paths. So `config_json` returns `Ok` and `refused()` panics at `:65`. The receipt says exactly that: `panicked at tests/launch.rs:65:21: expected a refusal, got {`. Before, it said `assertion left == right` at `:162`. With the guard in place, `check_collisions` runs before the name and digest checks (`:154`), so the green result is `path collision`. The kernel-path case (`:168-171`) is coherent as well: `rootfs.sha256 = kernel.sha256`, and `observed()` maps `kernel()` → `KERNEL_SHA` for both lookups. So it would also be a verdict red on its own (inferred: it is never reached under the mutation). Owner, nlink and filesystem checks do not apply: they belong to the jailer `ChrootPlan`, not to `config_json`. README:52-55 and the PR body's N20 and N25 paragraphs describe the case correctly. The count is now honest: 125 real proofs at `e0aaa72` + collision + names-request + 10 new = **137**, and 154 − 17 = 137 |
| **N26** | **CLOSED** | `src/attest.rs:984-1008` (`full_dump_request`), `:884-887` (marker); `red-guards.py:1213-1306`; `tests/attestation.rs` (`a_request_narrowed_by_one_field_is_malformed`, `a_request_that_is_not_the_full_dump_shape_is_malformed`, `a_peer_capture_that_does_not_name_its_request_is_malformed`); 8 new fixture dirs + `peers-no-request` | **Fixtures, decoded against `ok`.** In every new fixture the header line and all three reply lines are byte-identical to `ok/peers`. Only the request differs, by one field: `family` 1→2; `ino` 0→1; `show` 4→0; `cookie[0]` 0→1; `cookie[1]` 0→1; `type` 20→21; `nlmsg-len` `nlmsg_len` 40→44 (40 bytes); `long` 44 bytes with `nlmsg_len` 44, so `nlmsg_len == len` still holds and only the total-length condition fails. Each fixture's trailer uses the same convention as `ok` (`peers-long` is 8 bytes longer, `peers-no-request` is 8 bytes shorter). `peers-narrow` (states `0x1`) and `peers-no-dump` (flags `0x301`→`0x1`) are also one-field changes. **Mutations.** Each one replaces exactly one disjunct: `\|\| X` → `\|\| false`, or the leading `if X` → `if false`. Every other condition in the same `if` stays. `NLM_F_DUMP` is its own `if` (`:992`) → `if false {`. Each target occurs once. **Receipt.** All ten new blocks fail with `<that fixture> must be refused, not fenced` at `tests/attestation.rs:107`, and the fixture named is the one that changed that field. So each red is a verdict red and decided by exactly that condition. No fixture can be caught by a second condition, because the other fields equal `ok`. Neither loop test can hide one: `refused_for` panics on the first `Fenced`. **No-request.** The body's first line is `ok`'s request hex without `request `. Unmutated, `strip_prefix` fails → `Malformed("a sock_diag request")`. Mutated (`unwrap_or(request_line.trim())`), the hex parses to `ok`'s request → `Fenced`; the receipt says `peers-no-request must be refused, not fenced`. It is an independent proof, and the `backup:` label and its README row are gone. The old whole-call mutation (`:1199-1212`) stays. It now proves the call site consumes the result (`peers-narrow` and `peers-no-dump` are both `Fenced`) and is not counted per field. Indexing under the `long`/`nlmsg_len` mutations stays in bounds: `len` is 40 or 44, and the highest read is `[36..40]` |
| **N27** | **CLOSED** | [README.md:70-88](/home/rpw/projects/castellan/crates/castellan-microvm/README.md:70) §"Not covered"; README:18, :157-159; `src/attest.rs:100-106` vs `:749-752`, `:770-772` | §"Not covered" lists every item the first check asked for. The parser guards: table name, table count, row before a table (`unix_scan` `:763-775`, `:805-806`); after-DONE, `NLMSG_ERROR`, unknown type, `PEER len != 8` (`:909-911`, `:940`, `:956`, `socket_pair` `:1026`). The `NLM_F_MULTI` pre-emption of `NLMSG_ERROR`. `MSG_TRUNC`, with the fail-closed argument and L3 ownership. Non-UTF-8 names (L3). The carried-but-unmutated fixtures (`cgroup-garbage`/`cgroup-v1`, `netns-garbage`, `no-header`, `slave-only`) and the redundant two-held-ends guard. README:18 now says "a negative control for every rule that has a fixture here (\"Not covered\" lists those without one)" instead of "one per rule". **The newline sentence matches the code.** `unix_scan` skips a `trim().is_empty()` line (`:750-752`) and any line starting with `Num` (`:770-772`) before the shape check. `src/attest.rs:102-104` and README:158-159 now say a blank or `Num` fragment is skipped. `gate.sh:27-29`: `CASTELLAN_GATE_DIR` falls back to the old path, and `red-guards.py` has no hard-coded work dir |

## Regression scan of `e0aaa72..40c3344` outside N25-N27

- **`src/`:** the only `src/` change is to comment lines in `attest.rs`: every `+`/`-` line in its diff is `//!`. `launch.rs`, `jailer.rs`, `admit.rs`, `lib.rs`, `Cargo.toml`, `tests/jailer.rs` and `tests/admission.rs` are byte-identical (`git diff --quiet`). **The decider and generator behaviour is unchanged.**
- **Tests:** one was renamed (`a_peer_capture_without_its_request_is_malformed` → `…_that_does_not_name_its_request_is_malformed`), and its mutation was retargeted. Two were added. None was deleted. 164 + 2 = 166 = the receipt.
- **Fixtures:** `peers-no-request` changed meaning, as intended. It now carries the request bytes, unmarked. The 8 new dirs only add `peers`, so the other six probes come from `ok/`.
- **`gate.sh`:** the fallback is unchanged. The header's rsync recipe still names the default dir (nit, below). The lock, the touch and the input hashing are untouched.
- **No new panic sites** (no `src/` code changed).

## The not-fixed list still cannot produce a false `Fenced`

Decision code at the pin is byte-identical to `e0aaa72` apart from comments, so the first check's table applies unchanged.

| Item | Why it cannot fence |
|---|---|
| Table name, count, row before a table | Each pushes `Malformed`. A missing isolate table leaves the held listener unclassified → `NonUnixSocket` |
| `NLMSG_ERROR`, after-DONE, unknown type, `PEER len != 8` | Each pushes `Malformed`. `NLMSG_ERROR` is refused even earlier by `NLM_F_MULTI` (`:924`) |
| `MSG_TRUNC` | Lost messages can only remove pairs. The one required pair (the accepted socket ↔ `node_socket_inode`) cannot be created by loss → `Missing("the peer of a vsock connection")`. Extra connectors are caught from the `unix` tables, not from `sock_diag` (inferred, as before) |
| Non-UTF-8 names | They cannot enter `&str` evidence. A lossy U+FFFD never equals `/vsock-<id>.sock`, and an exact name match only refuses or scopes (inferred, as before) |
| Carried-but-unmutated fixtures / two-held-ends guard | They refuse, and they are redundant to mutated guards. Removing them weakens a test, not the fence |

## Nits (no action required to merge)

- PR #7 body, N22 paragraph: "plus the **seven** request-condition cases". There are **eight** new `peers-request-*` dirs (cookie-0, cookie-1, family, ino, long, nlmsg-len, show, type). The task brief and the N26 paragraph both say 8 correctly.
- README:72-73: "These refuse a hostile or truncated capture, but have no fixture and no mutation". The `MSG_TRUNC` and non-UTF-8 bullets are not refusals by this crate, and the last bullet's fixtures do exist. Each bullet states its own status correctly, so this is wording only.
- `gate.sh:2-9`: the usage recipe does not mention `CASTELLAN_GATE_DIR`. A per-lane run has to set it on the `ssh` side and rsync to that dir; only the comment at `:27-28` says so.
- The Info items from the first check are still open as labelled backups, not defects: the `max_age = u64::MAX` case and a capture consistent with `uid 0`.

## What was and was not verified

- **Verified (source and receipts):**
  - the pin, before and after;
  - both receipts' 165/165 hash binding;
  - mutation uniqueness and that every named test exists;
  - the 154/17 counts and the 166 test count;
  - every new and changed red block's failure line;
  - the one-field decode of all 8 new fixtures plus `no-request`, `narrow` and `no-dump`;
  - that `src/` changed in comments only;
  - the README §"Not covered" contents and the newline sentence against `unix_scan`.
- **Inferred, not run:**
  - that the kernel-path collision case would also be a verdict red on its own;
  - the `MSG_TRUNC` and non-UTF-8 no-false-`Fenced` arguments.
- **Not verified:**
  - any build or test run on this host;
  - a Linux run (L1);
  - real `sock_diag` bytes (L3);
  - the PR's CI (none cited).

## Verdict

N25 CLOSED: the path-collision red is now a verdict red (`expected a refusal, got {` at `tests/launch.rs:65`), and the collision guard alone decides it. N26 CLOSED: ten one-field fixtures and mutations, each a verdict red on its own fixture, and the no-request proof is now independent. N27 CLOSED: the README carries §"Not covered", and the newline sentence matches the code. No regression was found, and no item on the not-fixed list can produce a false `Fenced`. The four nits above are wording and do not block.

Pin re-confirmed after writing: `origin/castellan/a1-followups` = `40c3344edf3d54d92c7f5c71b53373586de16730`.

VERDICT: APPROVE — N25, N26, N27 closed
