"""Run R4 prompts in a private pseudo-terminal with synthetic links."""

import contextlib
import fcntl
import importlib.util
import os
import pty
import select
import struct
import subprocess
import sys
import termios
import time
import unittest
from pathlib import Path


BASE = Path(__file__).resolve().parents[1]
PEER = "socks5://sample:example@peer.example.org:1080"
EXIT = "ss://2022-blake3-aes-128-gcm:YWJjZGVmZ2hpamtsbW5vcA%3D%3D@exit.example.org:1080"
PROBE = """
import sys
sys.path.insert(0, ".")
from src import manager as m

def prompts():
    try:
        link = m._prompt_peer()
        print("ACCEPTED", len(link), flush=True)
        m.prompt_value("EXIT_FIELD", m.exit_value)
        print("EXIT_OK", flush=True)
        m.ask("NEXT_FIELD")
    except m.Cancelled:
        print("CANCELLED", flush=True)
    if sys.modules.get("readline"):
        assert sys.modules["readline"].get_current_history_length() == 0

m.menu = prompts
m.main([])
"""


class InputEcho(unittest.TestCase):
    def terminal(self, *, language="en", no_readline=False):
        scope = contextlib.ExitStack()
        self.addCleanup(scope.close)
        master, slave = pty.openpty()
        scope.callback(os.close, slave)
        scope.callback(os.close, master)
        os.set_blocking(master, False)
        fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 36, 256, 0, 0))
        self.master = master
        self.pending = b""
        script = PROBE
        if no_readline:
            script = "import sys; sys.modules['readline'] = None\n" + script
        self.proc = scope.enter_context(subprocess.Popen(
            [sys.executable, "-I", "-u", "-c", script],
            cwd=BASE, stdin=slave, stdout=slave, stderr=slave,
            env=dict(os.environ, TERM="xterm-256color", R4_LANG=language, NO_COLOR="1"),
        ))
        scope.callback(self.proc.kill)

    def until(self, marker):
        deadline = time.monotonic() + 5
        needle = marker.encode()
        while needle not in self.pending:
            if time.monotonic() >= deadline:
                self.fail("Missing expected terminal output: " + marker)
            if select.select([self.master], [], [], .05)[0]:
                with contextlib.suppress(BlockingIOError):
                    self.pending += os.read(self.master, 16384)
            elif self.proc.poll() is not None:
                self.fail("Input process exited before: " + marker)
        before, _, self.pending = self.pending.partition(needle)
        return before

    def write(self, value):
        data = value.encode()
        deadline = time.monotonic() + 5
        while data:
            if time.monotonic() >= deadline:
                self.fail("Terminal stalled while entering a line")
            ready, writable, _ = select.select([self.master], [self.master], [], .05)
            if ready:
                with contextlib.suppress(BlockingIOError):
                    self.pending += os.read(self.master, 16384)
            if writable:
                with contextlib.suppress(BlockingIOError):
                    data = data[os.write(self.master, data):]

    def type_visible(self, value):
        self.write(value)
        # Echo must appear before Enter, not as part of a later summary.
        self.until(value)
        self.write("\n")

    def test_retry_landing_and_cancel(self):
        self.terminal()
        self.until("blank to cancel  ")
        bad = "ss://example@bad.example.org:abc"
        self.type_visible(bad)
        self.assertNotIn(bad.encode(), self.until("blank to cancel  "))
        self.type_visible(PEER)
        self.until("ACCEPTED " + str(len(PEER)))
        self.until("EXIT_FIELD  ")
        self.type_visible(EXIT)
        self.until("EXIT_OK")
        self.until("NEXT_FIELD  ")
        self.type_visible(":q")
        self.until("CANCELLED")
        self.assertEqual(self.proc.wait(timeout=5), 0)

    def test_minimal_python_fallback(self):
        self.terminal(language="zh", no_readline=True)
        self.until("留空取消  ")
        self.type_visible(PEER)
        self.until("ACCEPTED " + str(len(PEER)))
        self.until("EXIT_FIELD  ")
        self.type_visible(":q")
        self.until("CANCELLED")
        self.assertEqual(self.proc.wait(timeout=5), 0)

    @unittest.skipUnless(importlib.util.find_spec("readline"), "requires readline")
    def test_long_paste_is_not_cut_at_the_canonical_line_limit(self):
        self.terminal()
        self.until("blank to cancel  ")
        link = PEER + "#" + "a" * 5200 + "END"
        self.write(link)
        self.until("END")
        self.write("\n")
        self.until("ACCEPTED " + str(len(link)))
        self.until("EXIT_FIELD  ")
        self.type_visible(":q")
        self.until("CANCELLED")
        self.assertEqual(self.proc.wait(timeout=5), 0)

    def test_pipe_does_not_print_input_again(self):
        result = subprocess.run(
            [sys.executable, "-I", "-c", PROBE], cwd=BASE, check=True,
            input=f"{PEER}\n{EXIT}\n:q\n", text=True, capture_output=True,
        )
        self.assertIn("CANCELLED", result.stdout)
        for link in (PEER, EXIT):
            self.assertNotIn(link, result.stdout + result.stderr)

    def test_multiline_paste_cannot_become_a_command(self):
        from src import manager as m
        with self.assertRaises(RuntimeError):
            m.answer("1\n2")
        self.assertEqual(m.answer("1\r\n"), "1")
