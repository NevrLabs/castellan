#!/usr/bin/env python3
"""Probe: does MSG_DONTWAIT bound one send on a blocking AF_UNIX stream socket?

The A0 review (N12) prescribes `libc::send(..., MSG_DONTWAIT)` so the client's write bound does
not depend on the caller's `O_NONBLOCK` flag. That holds on Linux. On macOS it does not, and the
offline gate runs on macOS, so the client keeps the re-assert fallback the same review allows.

Run: python3 probe-msg-dontwait.py     (raw output in receipts/msg-dontwait-macos.log)
Measured on macOS: the sender blocks inside `send`, so the watchdog fires.
Expected on Linux, **unmeasured**: BlockingIOError within the first few sends. Until A1's live run
(BUILD-MAP L1) records it, the Linux half rests on the kernel's documented `MSG_DONTWAIT`
behaviour and on `a_send_after_the_flag_is_cleared_still_holds_the_deadline`.
"""

import signal
import socket
import sys
import time


def watchdog(*_):
    print("BLOCKED: send() did not return in %ds -- MSG_DONTWAIT was not honoured" % 7)
    sys.exit(9)


signal.signal(signal.SIGALRM, watchdog)
signal.alarm(7)

print("MSG_DONTWAIT=%#x" % getattr(socket, "MSG_DONTWAIT", 0))
near, far = socket.socketpair()  # AF_UNIX, SOCK_STREAM
near.setblocking(True)  # exactly the case N12 is about: no O_NONBLOCK set by the caller
start = time.time()
total = 0
while True:
    try:
        total += near.send(b"x" * 65536, socket.MSG_DONTWAIT)
    except BlockingIOError:
        print("EAGAIN after %.3fs, %d bytes queued" % (time.time() - start, total))
        break
signal.alarm(0)
