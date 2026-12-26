#!/usr/bin/env python3
"""Offline loopback-only tests for the P12 artex-pivot managed session helper."""
import os
import socket
import subprocess
import sys
import threading
import time
import unittest
from pathlib import Path

SCRIPT = str(Path(__file__).resolve().parent / "artex-pivot")


def free_port() -> int:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def wait_connect(port: int, timeout: float = 3.0) -> socket.socket:
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        try:
            return socket.create_connection(("127.0.0.1", port), timeout=0.3)
        except OSError as e:
            last = e
            time.sleep(0.05)
    raise AssertionError(f"could not connect to 127.0.0.1:{port}: {last}")


class EchoServer:
    def __init__(self):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.port = self.sock.getsockname()[1]
        self.sock.listen(16)
        self.sock.settimeout(0.2)
        self.stop = threading.Event()
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self):
        while not self.stop.is_set():
            try:
                conn, _ = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._echo, args=(conn,), daemon=True).start()

    def _echo(self, conn):
        try:
            conn.settimeout(2.0)
            while True:
                data = conn.recv(4096)
                if not data:
                    break
                conn.sendall(data)
        except OSError:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def close(self):
        self.stop.set()
        try:
            self.sock.close()
        except OSError:
            pass


def start_pivot(args):
    return subprocess.Popen(
        [sys.executable, SCRIPT] + args,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )


class PivotTests(unittest.TestCase):
    def setUp(self):
        self.procs = []

    def tearDown(self):
        for p in self.procs:
            if p.poll() is None:
                p.terminate()
                try:
                    p.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    p.kill()
                    p.wait()

    def spawn(self, args):
        p = start_pivot(args)
        self.procs.append(p)
        return p

    def test_invalid_listen_host_rejected(self):
        proc = subprocess.run(
            [sys.executable, SCRIPT, "listener", "--listen", "0.0.0.0:4444"],
            capture_output=True, text=True, timeout=10,
        )
        self.assertEqual(proc.returncode, 2)
        self.assertIn("loopback", proc.stderr)

    def test_listener_accepts_and_drains(self):
        port = free_port()
        self.spawn(["listener", "--listen", f"127.0.0.1:{port}"])
        c = wait_connect(port)
        c.sendall(b"hello-listener")
        c.close()
        time.sleep(0.1)

    def test_port_forward_relays(self):
        echo = EchoServer()
        self.addCleanup(echo.close)
        local = free_port()
        self.spawn(["port-forward", "--listen", f"127.0.0.1:{local}", "--target", f"127.0.0.1:{echo.port}"])
        c = wait_connect(local)
        try:
            c.sendall(b"forward-ok")
            self.assertEqual(c.recv(64), b"forward-ok")
        finally:
            c.close()

    def test_socks5_connect_relays(self):
        echo = EchoServer()
        self.addCleanup(echo.close)
        local = free_port()
        self.spawn(["socks", "--listen", f"127.0.0.1:{local}"])
        c = wait_connect(local)
        try:
            c.sendall(b"\x05\x01\x00")
            self.assertEqual(self._recv_exact(c, 2), b"\x05\x00")
            req = b"\x05\x01\x00\x01" + socket.inet_aton("127.0.0.1") + echo.port.to_bytes(2, "big")
            c.sendall(req)
            reply = self._recv_exact(c, 10)
            self.assertEqual(reply[:2], b"\x05\x00")
            c.sendall(b"socks-ok")
            self.assertEqual(c.recv(64), b"socks-ok")
        finally:
            c.close()

    def test_reverse_shell_connects_and_runs(self):
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", 0))
        port = srv.getsockname()[1]
        srv.listen(1)
        srv.settimeout(5)
        self.addCleanup(srv.close)
        self.spawn(["reverse-shell", "--connect", f"127.0.0.1:{port}"])
        conn, _ = srv.accept()
        try:
            conn.settimeout(3)
            conn.sendall(b"echo P12_PIVOT_OK\n")
            data = b""
            deadline = time.time() + 3
            while b"P12_PIVOT_OK" not in data and time.time() < deadline:
                chunk = conn.recv(4096)
                if not chunk:
                    break
                data += chunk
            self.assertIn(b"P12_PIVOT_OK", data)
        finally:
            conn.close()

    @staticmethod
    def _recv_exact(conn, n):
        buf = b""
        while len(buf) < n:
            chunk = conn.recv(n - len(buf))
            if not chunk:
                raise AssertionError("short read")
            buf += chunk
        return buf


if __name__ == "__main__":
    unittest.main(verbosity=2)
