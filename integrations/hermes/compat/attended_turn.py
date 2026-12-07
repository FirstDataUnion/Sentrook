"""Drives one interactive `hermes chat` turn in a pseudo-terminal, as the owner at a terminal would.

    python3 attended_turn.py <transcript> <prompt> <command> [args...]

Waits for the prompt line (declining Hermes's first-run metrics offer if it shows), types <prompt>, and when
Sentrook's approval card appears answers it with the first choice (allow once). Ends when the mock model's closing
text appears, then exits the chat. Prints one line and exits 0 when the card was shown and the turn finished;
otherwise exits 1 saying which part did not happen. The raw terminal output goes to <transcript>.

With `ATTENDED_NO_CARD=<seconds>` it expects no card instead: it waits for the closing text, keeps the chat open
that many seconds more (for a sub-agent still running after the turn), and exits 0 when no card was shown in all
that time, 1 when one was (it is not answered).
"""

from __future__ import annotations

import fcntl
import os
import pty
import re
import select
import signal
import struct
import sys
import termios
import time

CARD = "Sentrook security check"
OFFER = "Help improve Hermes?"
DONE = "compat turn done"
START_WAIT = 90
CARD_WAIT = 120
DONE_WAIT = 90
ANSI = re.compile(r"\x1b\[[0-9;?<>]*[a-zA-Z~]|\x1b\][^\x07]*\x07|\x1b[()][A-Z0-9]")


def main() -> int:
    transcript, prompt, *argv = sys.argv[1:]
    pid, fd = pty.fork()
    if pid == 0:
        os.environ.setdefault("TERM", "xterm-256color")
        os.environ["COLUMNS"], os.environ["LINES"] = "120", "40"
        os.execvp(argv[0], argv)
    fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", 40, 120, 0, 0))
    raw = bytearray()
    log = open(transcript, "wb")  # noqa: SIM115

    def pump(secs: float, until: str | None = None, start: int = 0) -> bool:
        """Read output for up to `secs`; True as soon as `until` shows after offset `start` of the plain text."""
        end = time.monotonic() + secs
        while time.monotonic() < end:
            ready, _, _ = select.select([fd], [], [], 0.2)
            if ready:
                try:
                    data = os.read(fd, 65536)
                except OSError:
                    data = b""
                if not data:
                    return until is not None and until in plain()[start:]
                raw.extend(data)
                log.write(data)
                log.flush()
            if until is not None and until in plain()[start:]:
                return True
        return False

    def plain() -> str:
        return ANSI.sub("", raw.decode("utf-8", "replace"))

    def finish(code: int, line: str) -> int:
        try:
            os.write(fd, b"/exit\r")
            pump(5)
        except OSError:
            pass
        try:
            os.kill(pid, signal.SIGKILL)
        except OSError:
            pass
        print(line)
        return code

    # The prompt line ("❯") is drawn once the chat is ready for input. A fresh profile is first offered shared
    # metrics; Enter takes its default, "No thanks".
    deadline = time.monotonic() + START_WAIT
    offered = False
    while not pump(1, "❯"):
        if not offered and OFFER in plain():
            offered = True
            pump(3)
            os.write(fd, b"\r")
        if time.monotonic() > deadline:
            return finish(1, "the chat never showed its prompt")
    pump(2)
    for ch in prompt.encode():
        os.write(fd, bytes([ch]))
        pump(0.03)
    pump(1)
    mark = len(plain())
    os.write(fd, b"\r")
    linger = os.environ.get("ATTENDED_NO_CARD")
    if linger:
        if not pump(DONE_WAIT, DONE, mark):
            return finish(1, "the turn did not finish")
        pump(float(linger))
        if CARD in plain()[mark:]:
            return finish(1, "a Sentrook approval card was shown in the terminal")
        return finish(0, "the turn finished and no card was shown in the terminal")
    if not pump(CARD_WAIT, CARD, mark):
        return finish(1, "no Sentrook approval card was shown in the terminal")
    pump(1)
    os.write(fd, b"\r")  # the first choice: allow once
    if not pump(DONE_WAIT, DONE, mark):
        return finish(1, "the card was shown but the turn did not finish after it was answered")
    return finish(0, "the card was shown in the terminal and the turn finished")


if __name__ == "__main__":
    sys.exit(main())
