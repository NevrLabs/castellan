# castellan-guest — slice A0, offline half

The guest agent that will run inside every Castellan isolate, and the node-side client that talks
to it over one byte stream (AF_VSOCK on Linux; any `Read + Write` in tests). Contract:
[`docs/concept.md`](../../docs/concept.md) §3 (object model), §4.2 (backend), §6 (adapters), §7.1
(bounded exec), §8 row A0, §9 (hostile guest). Port inventory row S4 — bounded child I/O only.

**This is the offline half.** No microVM is booted, no rootfs is assembled, and nothing here has
run on Linux yet. What runs today is the whole protocol, in one process, over a socketpair.

## Layout

| File | What it is |
|---|---|
| `src/proto.rs` | Frame codec and message types. Every length checked before it is used. |
| `src/exec.rs` | Bounded child I/O: one process group, one deadline, capped streams, kill then reap. |
| `src/server.rs` | Guest side: one request at a time, strict ids, refusals instead of guesses. |
| `src/client.rs` | Node side: its own bounds, never the guest's. |
| `src/vsock.rs` | `AF_VSOCK` listener. Linux only; compiled by the cross build, not yet executed. |
| `src/bin/castellan-agent.rs` | The binary the image ships. |

## Wire format

```text
frame = len:u32 (= 9 + payload.len(), big-endian) | id:u64 | kind:u8 | payload
```

| kind | direction | meaning |
|---|---|---|
| `0x01` EXEC | node → guest | argv, env, cwd, deadline, stdout/stderr caps |
| `0x02` PUT_BEGIN / `0x03` PUT_DATA / `0x04` PUT_END | node → guest | one file, streamed |
| `0x05` GET | node → guest | one file back |
| `0x06` RESET_IDENTITY | node → guest | identity-reset hook |
| `0x07` QUIESCE | node → guest | `1` freeze, `2` thaw |
| `0x81` EXEC_CHUNK / `0x82` EXEC_EXIT | guest → node | streamed output, then the outcome |
| `0x83` FILE_CHUNK / `0x84` OK / `0x85` ERROR | guest → node | file data, acknowledgement, refusal |

Rules that are enforced, not documented:

- `MAX_FRAME` is 1 MiB and is checked against the 4-byte header **before** the body is allocated.
  A peer claiming 4 GiB is refused with `OVERSIZE`; `tests/hostile_guest.rs` proves this with a
  counting global allocator in both directions.
- A frame shorter than its own header, a frame cut off by EOF, an unknown kind, a non-strict
  payload (trailing bytes, a boolean that is not 0/1, a length running past the body) is refused.
  Nothing in the decoder indexes, unwraps or divides by a peer-supplied value.
- Request ids must strictly increase. 0 is reserved for a fault that cannot be attributed. A
  repeat is `DUPLICATE`; nothing is executed twice.
- A refusal is an `ERROR` frame with a code and a bounded message. A frame that cannot be parsed
  cannot be resynchronised either, so the connection closes after the refusal.

## Bounds

| Bound | Value | Where |
|---|---|---|
| Frame body | 1 MiB | both directions |
| stdout / stderr cap | request value, clamped to 8 MiB | guest honours, node enforces its own |
| exec deadline | request value, clamped to 1 h | guest: process group killed at the deadline |
| put size | declared length ≤ 16 GiB, enforced byte for byte | guest |
| get size | caller's `max` | node |
| error message | 200 characters | guest |

Overflow is **reported, not hidden**: `ExecExit.stdout_truncated` is set and `stdout_total` still
counts every byte the child produced, because the reader keeps draining after the cap (a capped
reader that stops reading kills a child with a full pipe). A node-side overflow is an error
instead — the node does not accept a guest's word about its own output.

## Hooks

`GuestHooks` is the seam for A3. `reset_identity` and `quiesce(Freeze | Thaw)` are defined here,
served over the wire, and unit-tested with fakes that record the order they were called in. The
binary deliberately ships an `Unwired` implementation that refuses: identity reset's first real
consumer is the branch path (A3), quiesce's is `fs-quiesced` capture. No filesystem freeze exists
in this slice.

## Gate

Builds and tests run on the MacBook under the shared verification lock, never on the editing host:

```bash
rsync -a --delete --exclude target --exclude receipts \
    crates/castellan-guest/ macbook:castellan-work/guest/
ssh macbook 'bash -s -- gate' < crates/castellan-guest/gate.sh \
    > crates/castellan-guest/receipts/gate.log 2>&1
```

`gate` = `fmt --check`, `clippy --all-targets -D warnings`, the tests, then
`cargo zigbuild --target x86_64-unknown-linux-musl` (aarch64 is the fallback). `dev` skips clippy
and formats. Receipts: `receipts/red.log` (tests failing before the implementation) and
`receipts/gate.log`.

## Not in this slice

Live microVM boot and rootfs assembly (owner-approved live work for A0, not this branch); the
AF_VSOCK path has never accepted a real connection; no PTY; no node-side idle timeout on a silent
guest — bounding *time* per connection belongs to the mux/transport layer, which is A1's.
