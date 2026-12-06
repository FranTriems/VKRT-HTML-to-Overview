"""Pinned-demo browser capture. Offline mode fails closed without a qualified asset cache.
Use macro_capture.py for the streaming capture entry point.
"""
from __future__ import annotations

import argparse
import base64
import ctypes
from ctypes import wintypes
from datetime import datetime, timezone
import hashlib
import http.client
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import math
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
from urllib.parse import urlsplit

import apng

SOURCE_SHA256 = "80f0f2ada5fc8fe25641557403923ebe80e88eb6dff0f94b28728b2de7e119f7"
TAILWIND = "https://cdn.tailwindcss.com/"
FONT_CSS = "https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@300;400;500;600;700;800&display=swap"
FONT_URL = re.compile(r"https://fonts\.gstatic\.com/s/jetbrainsmono/v[0-9]+/[A-Za-z0-9_-]+\.woff2\Z")
MAX_ASSET = 8 * 1024 * 1024
MAX_ASSETS = 24 * 1024 * 1024
MAX_WIRE = 24 * 1024 * 1024
DISK_LIMIT = 2 * 1024**3
WALL_LIMIT = 300


class Hold(RuntimeError):
    pass


def require(ok, message):
    if not ok:
        raise Hold(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def utc():
    return datetime.now(timezone.utc).isoformat()


def local_path(value):
    p = Path(value)
    require(p.is_absolute() and not str(p).startswith(("\\\\", "//")), "absolute local path required")
    require(".." not in p.parts and ":" not in str(p)[2:], "path traversal/alternate stream")
    for part in (p, *p.parents):
        if part.exists():
            info = part.lstat()
            require(not part.is_symlink() and not (getattr(info, "st_file_attributes", 0) & 0x400),
                    "reparse/symlink path refused")
    return p.resolve()


def require_fixed_drive(path):
    """Refuse network/removable drives; use a local fixed Windows volume."""
    require(os.name == "nt" and bool(path.drive), "Windows fixed drive required")
    fn = ctypes.WinDLL("kernel32", use_last_error=True).GetDriveTypeW
    fn.argtypes = [wintypes.LPCWSTR]
    fn.restype = wintypes.UINT
    require(fn(path.anchor) == 3, "output must reside on a local fixed drive")


def load_source(path):
    with Path(path).open("rb") as stream:
        body = stream.read(1024 * 1024 + 1)
    require(len(body) <= 1024 * 1024 and sha(body) == SOURCE_SHA256, "SOURCE_DIGEST_MISMATCH")
    return body


def reserve_output(path, protected):
    """Exclusive creation. Even an existing empty directory is a collision."""
    path = local_path(path)
    require(path.parent.is_dir() and path != path.parent, "output parent must already exist")
    for root in protected:
        require(not path.is_relative_to(Path(root).resolve()), "output is inside a protected source tree")
    require(not any((p / ".git").exists() for p in (path.parent, *path.parent.parents)),
            "output ancestor is a Git worktree")
    try:
        path.mkdir()
    except FileExistsError as exc:
        raise Hold("OUTPUT_COLLISION") from exc
    return path


def private_acl(path):
    """Protect the fresh output tree; grant full access only to owner and SYSTEM."""
    adv = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    descriptor = ctypes.c_void_p()
    dacl = ctypes.c_void_p()
    present, defaulted = wintypes.BOOL(), wintypes.BOOL()
    adv.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, ctypes.POINTER(ctypes.c_void_p), ctypes.c_void_p]
    adv.GetSecurityDescriptorDacl.argtypes = [ctypes.c_void_p, ctypes.POINTER(wintypes.BOOL), ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(wintypes.BOOL)]
    adv.SetNamedSecurityInfoW.argtypes = [wintypes.LPWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p]
    adv.SetNamedSecurityInfoW.restype = wintypes.DWORD
    kernel.LocalFree.argtypes = [ctypes.c_void_p]
    require(adv.ConvertStringSecurityDescriptorToSecurityDescriptorW(
        "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;OW)", 1, ctypes.byref(descriptor), None), "private ACL conversion failed")
    try:
        require(adv.GetSecurityDescriptorDacl(descriptor, ctypes.byref(present), ctypes.byref(dacl), ctypes.byref(defaulted)), "private ACL extraction failed")
        require(present.value and adv.SetNamedSecurityInfoW(str(path), 1, 0x80000004, None, None, dacl, None) == 0,
                "private ACL application failed")
    finally:
        kernel.LocalFree(descriptor)


class Budget:
    def __init__(self, output):
        self.output = output
        self.deadline = time.monotonic() + WALL_LIMIT
        self.reason = None
        self.finished = threading.Event()
        self.job = None
        self.peak_disk = 0
        self.worker = None

    def check(self):
        require(self.reason is None, self.reason or "resource monitor")
        require(time.monotonic() < self.deadline, "WALL_TIMEOUT")

    def watch(self):
        while not self.finished.wait(0.5):
            try:
                self.check()
                size = 0
                for root, dirs, files in os.walk(self.output, followlinks=False):
                    for name in dirs + files:
                        p = Path(root) / name
                        try:
                            st = p.lstat()
                        except FileNotFoundError:
                            continue
                        require(not (getattr(st, "st_file_attributes", 0) & 0x400), "output reparse point")
                        if name in files:
                            size += st.st_size
                self.peak_disk = max(self.peak_disk, size)
                require(size <= DISK_LIMIT, "DISK_LIMIT")
            except Exception as exc:
                self.reason = str(exc)
                if self.job:
                    self.job.terminate()
                return

    def start(self):
        self.worker = threading.Thread(target=self.watch, daemon=True)
        self.worker.start()

    def close(self):
        self.finished.set()
        if self.worker:
            self.worker.join(3)
            require(not self.worker.is_alive(), "resource monitor cleanup timeout")


class WindowsJob:
    """Assign the suspended browser before any browser code can run."""
    def __init__(self):
        class Basic(ctypes.Structure):
            _fields_ = [("ProcessTime", ctypes.c_int64), ("JobTime", ctypes.c_int64),
                        ("Flags", wintypes.DWORD), ("MinWS", ctypes.c_size_t),
                        ("MaxWS", ctypes.c_size_t), ("Active", wintypes.DWORD),
                        ("Affinity", ctypes.c_size_t), ("Priority", wintypes.DWORD),
                        ("Scheduling", wintypes.DWORD)]
        class IO(ctypes.Structure):
            _fields_ = [(name, ctypes.c_uint64) for name in
                        ("ReadOps", "WriteOps", "OtherOps", "ReadBytes", "WriteBytes", "OtherBytes")]
        class Extended(ctypes.Structure):
            _fields_ = [("Basic", Basic), ("IO", IO), ("ProcessMemory", ctypes.c_size_t),
                        ("JobMemory", ctypes.c_size_t), ("PeakProcess", ctypes.c_size_t),
                        ("PeakJob", ctypes.c_size_t)]
        self.kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        k = self.kernel
        k.CreateJobObjectW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR]
        k.CreateJobObjectW.restype = wintypes.HANDLE
        k.SetInformationJobObject.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD]
        k.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
        k.TerminateJobObject.argtypes = [wintypes.HANDLE, wintypes.UINT]
        k.CloseHandle.argtypes = [wintypes.HANDLE]
        k.QueryInformationJobObject.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD, ctypes.c_void_p]
        self.handle = k.CreateJobObjectW(None, None)
        require(bool(self.handle), "job creation failed")
        limits = Extended()
        limits.Basic.Flags = 0x2000 | 0x200 | 0x8  # kill on close, job memory, process count
        limits.Basic.Active = 24
        limits.JobMemory = 2 * 1024**3
        if not k.SetInformationJobObject(self.handle, 9, ctypes.byref(limits), ctypes.sizeof(limits)):
            self.close()
            raise Hold("job limits failed")

    def attach_and_resume(self, process):
        require(self.kernel.AssignProcessToJobObject(self.handle, wintypes.HANDLE(int(process._handle))),
                "browser job assignment failed")
        ntdll = ctypes.WinDLL("ntdll")
        ntdll.NtResumeProcess.argtypes = [wintypes.HANDLE]
        ntdll.NtResumeProcess.restype = ctypes.c_long
        require(ntdll.NtResumeProcess(wintypes.HANDLE(int(process._handle))) == 0, "browser resume failed")

    def terminate(self):
        if self.handle:
            self.kernel.TerminateJobObject(self.handle, 2)

    def drain(self):
        class Accounting(ctypes.Structure):
            _fields_ = [("User", ctypes.c_int64), ("Kernel", ctypes.c_int64),
                        ("PeriodUser", ctypes.c_int64), ("PeriodKernel", ctypes.c_int64),
                        ("Faults", wintypes.DWORD), ("Total", wintypes.DWORD),
                        ("Active", wintypes.DWORD), ("Terminated", wintypes.DWORD)]
        end = time.monotonic() + 5
        while time.monotonic() < end:
            account = Accounting()
            require(self.kernel.QueryInformationJobObject(self.handle, 1, ctypes.byref(account), ctypes.sizeof(account), None),
                    "job cleanup accounting unavailable")
            if account.Active == 0:
                return
            time.sleep(0.05)
        raise Hold("browser descendants did not exit")

    def close(self):
        if self.handle:
            self.kernel.CloseHandle(self.handle)
            self.handle = None


def discover_browser(explicit):
    candidates = [Path(explicit)] if explicit else [Path(p) for p in (
        r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe")]
    for candidate in candidates:
        if candidate.is_file():
            candidate = local_path(candidate)
            require(candidate.name.lower() in {"msedge.exe", "chrome.exe", "chromium.exe"}, "unsupported browser executable")
            return candidate
    raise Hold("installed Chromium/Edge not found; no download permitted")


class Assets:
    """Explicit fetch of original endpoints only, with no ambient credentials/proxy."""
    def __init__(self, allowed, result, budget):
        self.allowed = allowed
        self.records = result
        self.budget = budget
        self.data = {}
        self.total = 0
        self.ua = ""

    @staticmethod
    def permitted(url):
        return (url in (TAILWIND, FONT_CSS) or bool(FONT_URL.fullmatch(url))
                or bool(re.fullmatch(r"https://cdn\.tailwindcss\.com/[0-9]+\.[0-9]+\.[0-9]+", url)))

    def fetch(self, url, depth=0):
        require(self.allowed, "ORIGINAL_ASSETS_PERMISSION_REQUIRED")
        require(depth <= 3 and self.permitted(url), "asset URL/redirect not allowed")
        if url in self.data:
            return self.data[url]
        self.budget.check()
        parsed = urlsplit(url)
        connection = http.client.HTTPSConnection(parsed.hostname, timeout=10, context=ssl.create_default_context())
        try:
            connection.request("GET", parsed.path + (("?" + parsed.query) if parsed.query else ""),
                               headers={"User-Agent": self.ua, "Accept-Encoding": "identity", "Accept": "*/*"})
            response = connection.getresponse()
            record = {"url": url, "status": response.status, "at_utc": utc(),
                      "content_type": response.getheader("Content-Type", ""),
                      "content_encoding": response.getheader("Content-Encoding", "identity")}
            self.records.append(record)
            if response.status in (301, 302, 303, 307, 308):
                target = response.getheader("Location", "")
                if target.startswith("/") and not target.startswith("//"):
                    target = "https://" + parsed.hostname + target
                require(parsed.hostname == "cdn.tailwindcss.com" and self.permitted(target), "unapproved redirect")
                record["redirect"] = target
                payload, mime = self.fetch(target, depth + 1)
            else:
                require(response.status == 200 and record["content_encoding"] == "identity", "asset HTTP status/encoding")
                body = bytearray()
                while True:
                    self.budget.check()
                    part = response.read(65536)
                    if not part:
                        break
                    body.extend(part)
                    require(len(body) <= MAX_ASSET and self.total + len(body) <= MAX_ASSETS, "asset byte limit")
                payload, mime = bytes(body), record["content_type"].split(";", 1)[0].strip().lower()
                expected = ({"text/css"} if url == FONT_CSS else
                            {"font/woff2", "application/font-woff", "application/octet-stream"} if FONT_URL.fullmatch(url) else
                            {"text/javascript", "application/javascript"})
                require(mime in expected and payload, "asset MIME/empty body")
                self.total += len(payload)
            record.update(sha256=sha(payload), bytes=len(payload))
            self.data[url] = (payload, mime)
            return payload, mime
        finally:
            connection.close()

    def prepare(self):
        self.fetch(TAILWIND)
        css, _ = self.fetch(FONT_CSS)
        require(sha(css) == "6a908df3eb3ca545bd8e4c79e45c9431d2dda5ae4c05155157245e247072020c", "FONT_CSS_REFERENCE_DRIFT")
        text = css.decode("utf-8", errors="strict")
        require("@import" not in text.lower(), "unexpected font CSS import")
        urls = set(re.findall(r"url\(\s*['\"]?([^)'\"\s]+)['\"]?\s*\)", text))
        require(0 < len(urls) <= 32 and all(FONT_URL.fullmatch(url) for url in urls), "font CSS dependency scope")
        for url in sorted(urls):
            self.fetch(url)


class SourceServer:
    """Exact-byte source plus a deny-all HTTP proxy. No filesystem browsing."""
    def __init__(self, body):
        self.body = body
        self.token = "/" + secrets.token_hex(24) + "/source.html"
        self.requests = []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def setup(self):
                super().setup()
                self.connection.settimeout(2)

            def log_message(self, *_args):
                pass

            def do_GET(self):
                expected = f"127.0.0.1:{outer.server.server_port}"
                target = self.path
                allowed = (target in (outer.token, "http://" + expected + outer.token)
                           and self.headers.get("Host") == expected
                           and not self.headers.get("Authorization")
                           and not self.headers.get("Cookie"))
                if len(outer.requests) < 128:
                    outer.requests.append({"source": allowed, "method": "GET"})
                self.send_response(200 if allowed else 403)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Cache-Control", "no-store")
                self.send_header("Connection", "close")
                self.send_header("Content-Length", str(len(outer.body)) if allowed else "0")
                self.end_headers()
                if allowed:
                    self.wfile.write(outer.body)

            def do_CONNECT(self):
                try:
                    self.send_error(403, "External transport denied")
                except (ConnectionAbortedError, ConnectionResetError, BrokenPipeError):
                    pass

            def do_POST(self):
                try:
                    self.send_error(403, "Method denied")
                except (ConnectionAbortedError, ConnectionResetError, BrokenPipeError):
                    pass

        self.server = HTTPServer(("127.0.0.1", 0), Handler)
        self.server.timeout = 1
        self.thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True)
        self.url = f"http://127.0.0.1:{self.server.server_port}{self.token}"

    def start(self):
        self.thread.start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(3)
        require(not self.thread.is_alive(), "loopback server cleanup timeout")


class WebSocket:
    """Small RFC6455 client restricted to a discovered loopback CDP endpoint."""
    def __init__(self, port, path):
        require(type(port) is int and 1 <= port <= 65535, "CDP port")
        require(re.fullmatch(r"/devtools/browser/[A-Za-z0-9-]+", path), "CDP endpoint")
        self.sock = socket.create_connection(("127.0.0.1", port), timeout=5)
        self.buffer = bytearray()
        try:
            key = base64.b64encode(secrets.token_bytes(16)).decode("ascii")
            request = (f"GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n"
                       "Upgrade: websocket\r\nConnection: Upgrade\r\n"
                       f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n")
            self.sock.sendall(request.encode("ascii"))
            deadline = time.monotonic() + 5
            while b"\r\n\r\n" not in self.buffer:
                require(len(self.buffer) < 8192 and time.monotonic() < deadline, "CDP handshake limit")
                self.sock.settimeout(max(0.001, deadline - time.monotonic()))
                part = self.sock.recv(1024)
                require(part, "CDP handshake EOF")
                self.buffer.extend(part)
            raw, rest = bytes(self.buffer).split(b"\r\n\r\n", 1)
            self.buffer = bytearray(rest)
            lines = raw.decode("ascii").split("\r\n")
            require(lines[0].split(" ")[1] == "101", "CDP handshake status")
            headers = {}
            for line in lines[1:]:
                name, value = line.split(":", 1)
                require(name.lower() not in headers, "duplicate websocket header")
                headers[name.lower()] = value.strip()
            expected = base64.b64encode(hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode("ascii")).digest()).decode("ascii")
            require(headers.get("sec-websocket-accept") == expected
                    and headers.get("upgrade", "").lower() == "websocket"
                    and "upgrade" in headers.get("connection", "").lower()
                    and "sec-websocket-extensions" not in headers, "CDP handshake validation")
        except BaseException:
            self.sock.close()
            raise

    def exact(self, count, deadline):
        require(count <= MAX_WIRE, "websocket message limit")
        while len(self.buffer) < count:
            remaining = deadline - time.monotonic()
            require(remaining > 0, "CDP_TIMEOUT")
            self.sock.settimeout(remaining)
            try:
                part = self.sock.recv(min(65536, count - len(self.buffer)))
            except socket.timeout as exc:
                raise Hold("CDP_TIMEOUT") from exc
            require(part, "CDP_EOF")
            self.buffer.extend(part)
        result = bytes(self.buffer[:count])
        del self.buffer[:count]
        return result

    def send(self, payload, opcode=1):
        require(len(payload) <= MAX_WIRE, "outbound CDP limit")
        size = len(payload)
        header = bytes([0x80 | opcode])
        header += (bytes([0x80 | size]) if size < 126 else
                   b"\xfe" + struct.pack(">H", size) if size <= 65535 else
                   b"\xff" + struct.pack(">Q", size))
        mask = secrets.token_bytes(4)
        masked = bytes(v ^ mask[i % 4] for i, v in enumerate(payload))
        self.sock.settimeout(5)
        self.sock.sendall(header + mask + masked)

    def receive(self, deadline):
        parts = bytearray()
        fragmented = False
        while True:
            first, second = self.exact(2, deadline)
            final, opcode = bool(first & 0x80), first & 15
            require(first & 0x70 == 0 and second & 0x80 == 0, "websocket RSV/server mask")
            size = second & 127
            if size == 126:
                size = struct.unpack(">H", self.exact(2, deadline))[0]
                require(size >= 126, "noncanonical websocket length")
            elif size == 127:
                size = struct.unpack(">Q", self.exact(8, deadline))[0]
                require(65536 <= size <= MAX_WIRE, "websocket length limit")
            require(size + len(parts) <= MAX_WIRE, "fragmented message limit")
            if opcode >= 8:
                require(final and size <= 125 and opcode in (8, 9, 10), "websocket control frame")
                body = self.exact(size, deadline)
                if opcode == 8:
                    raise Hold("CDP closed")
                if opcode == 9:
                    self.send(body, 10)
                continue
            require((not fragmented and opcode == 1) or (fragmented and opcode == 0), "websocket fragment sequence")
            parts.extend(self.exact(size, deadline))
            if final:
                value = json.loads(parts.decode("utf-8"))
                require(type(value) is dict, "CDP object required")
                return value
            fragmented = True

    def close(self):
        self.sock.close()


class CDP:
    def __init__(self, transport, budget, source_url, assets, receipts):
        self.transport, self.budget = transport, budget
        self.source_url, self.assets, self.receipts = source_url, assets, receipts
        self.serial = 0
        self.session = None
        self.pending = set()
        self.failures = []
        self.loaded = False
        self.network_count = 0

    def send(self, method, params=None, *, browser=False):
        self.serial += 1
        msg = {"id": self.serial, "method": method, "params": params or {}}
        if self.session and not browser:
            msg["sessionId"] = self.session
        self.transport.send(json.dumps(msg, separators=(",", ":")).encode("utf-8"))
        return self.serial

    def call(self, method, params=None, *, browser=False, timeout=8):
        self.budget.check()
        target = self.send(method, params, browser=browser)
        deadline = min(self.budget.deadline, time.monotonic() + timeout)
        while True:
            self.budget.check()
            response = self.transport.receive(deadline)
            if "id" in response:
                require("error" not in response, "CDP rejected " + method + ": " + str(response.get("error"))[:400])
                if response["id"] == target:
                    require(not self.failures, "; ".join(self.failures))
                    return response.get("result", {})
                require(response["id"] in self.pending, "unexpected CDP response")
                self.pending.remove(response["id"])
            else:
                self.event(response)

    def acknowledge(self, method, params):
        require(len(self.pending) < 128, "CDP pending limit")
        self.pending.add(self.send(method, params))

    def event(self, event):
        method, p = event.get("method"), event.get("params", {})
        if method == "Fetch.requestPaused":
            request, ident = p["request"], p["requestId"]
            url = request["url"]
            self.network_count += 1
            require(self.network_count <= 256, "page request limit")
            headers = {k.lower(): v for k, v in request.get("headers", {}).items()}
            valid = request["method"] == "GET" and not any(k in headers for k in ("authorization", "cookie", "proxy-authorization"))
            if valid and url == self.source_url:
                self.acknowledge("Fetch.continueRequest", {"requestId": ident})
            elif valid and url in self.assets.data:
                body, mime = self.assets.data[url]
                self.receipts.append({"url": url, "sha256": sha(body), "bytes": len(body), "delivery": "CDP exact response body"})
                self.acknowledge("Fetch.fulfillRequest", {
                    "requestId": ident, "responseCode": 200,
                    "responseHeaders": [{"name": "Content-Type", "value": mime},
                                        {"name": "Access-Control-Allow-Origin", "value": "*"},
                                        {"name": "Cache-Control", "value": "no-store"}],
                    "body": base64.b64encode(body).decode("ascii")})
            elif valid and url == self.source_url.rsplit("/", 2)[0] + "/favicon.ico":
                self.acknowledge("Fetch.fulfillRequest", {"requestId": ident, "responseCode": 204})
            else:
                self.acknowledge("Fetch.failRequest", {"requestId": ident, "errorReason": "BlockedByClient"})
                self.failures.append("unexpected page dependency/request")
        elif method == "Page.loadEventFired":
            self.loaded = True
        elif method in {"Inspector.targetCrashed", "Inspector.detached", "Target.targetCrashed", "Target.detachedFromTarget"}:
            self.failures.append("page/target lost: " + method)
        elif method == "Runtime.exceptionThrown":
            self.failures.append("page exception: " + json.dumps(p)[:600])
        elif method == "Runtime.consoleAPICalled" and p.get("type") in {"error", "warning", "warn", "assert"}:
            message = " ".join(str(arg.get("value", arg.get("description", ""))) for arg in p.get("args", []))
            if not (p.get("type") in {"warning", "warn"} and message.startswith("cdn.tailwindcss.com should not be used in production")):
                self.failures.append("page console: " + message[:600])
        elif method == "Log.entryAdded" and p.get("entry", {}).get("level") == "error":
            self.failures.append("browser page log: " + str(p["entry"].get("text", ""))[:600])
        elif method == "Network.loadingFailed" and not p.get("canceled"):
            self.failures.append("resource load failed: " + p.get("errorText", "unknown"))
        elif method == "Target.attachedToTarget" and p.get("targetInfo", {}).get("type") != "page":
            self.failures.append("unexpected worker/target")

    def evaluate(self, expression):
        answer = self.call("Runtime.evaluate", {"expression": expression, "returnByValue": True, "awaitPromise": True})
        require("exceptionDetails" not in answer, "observer evaluation exception")
        require("value" in answer.get("result", {}), "observer returned no value")
        return answer["result"]["value"]


# Observational code only: no canvas drawing, CSS/DOM edits, timer replacement,
# random seeding, source rewriting, animation hooks or replacement rendering.
# Readbacks are scheduled after load, behind the source's existing animation RAF.
OBSERVER = r"""
(() => {
  const s = {errors: [], events: [], samples: [], frames: 0, lastRAF: 0,
             maxRAFGap: 0, lost: false, overflow: false, shaders: [], gl: null};
  const err = x => { if (s.errors.length < 32) s.errors.push(String(x)); };
  addEventListener('error', e => err(e.message || 'resource error'), true);
  addEventListener('unhandledrejection', e => err(e.reason));
  addEventListener('webglcontextlost', () => {s.lost = true;}, true);
  addEventListener('pagehide', () => err('page hidden/unloaded'));
  document.addEventListener('visibilitychange', () => {if(document.hidden) err('document hidden');});
  const flags = () => {
    const logo = document.querySelector('#ascii-logo');
    return {burst: !!logo?.classList.contains('glitch-burst'),
            gold: !!document.querySelector('.logo-wrapper')?.classList.contains('gold-glitch'),
            scrambling: document.querySelectorAll('.scrambling').length};
  };
  let previous = '', lastSample = 0;
  const event = () => {
    const f = flags(), key = JSON.stringify([f.burst, f.gold]);
    if (key !== previous) {
      if (s.events.length < 256) s.events.push({t: performance.now(), ...f});
      else s.overflow = true;
      previous = key;
    }
  };
  const hash = a => {let h = 2166136261; for(let i=0;i<a.length;i++) h=Math.imul(h^a[i],16777619); return (h>>>0).toString(16);};
  function sample(now) {
    s.frames++;
    if(s.lastRAF) s.maxRAFGap = Math.max(s.maxRAFGap, now-s.lastRAF);
    s.lastRAF = now;
    event();
    if(now-lastSample >= 90) {
      lastSample = now;
      try {
        const canvas = document.querySelector('#storm-canvas');
        const gl = canvas.getContext('webgl');
        if(!gl || gl.isContextLost()) throw Error('missing/lost WebGL');
        const program = gl.getParameter(gl.CURRENT_PROGRAM);
        if(!program || !gl.getProgramParameter(program, gl.LINK_STATUS)) throw Error('unlinked/current program absent');
        const ext = gl.getExtension('WEBGL_debug_renderer_info');
        if(!ext) throw Error('GL renderer unavailable');
        s.gl = {linked: true, current_program: true, lost: gl.isContextLost(),
                renderer: gl.getParameter(ext.UNMASKED_RENDERER_WEBGL),
                vendor: gl.getParameter(ext.UNMASKED_VENDOR_WEBGL),
                version: gl.getParameter(gl.VERSION), shading: gl.getParameter(gl.SHADING_LANGUAGE_VERSION),
                viewport: Array.from(gl.getParameter(gl.VIEWPORT)),
                buffer: [gl.drawingBufferWidth, gl.drawingBufferHeight],
                attributes: gl.getContextAttributes()};
        s.shaders = gl.getAttachedShaders(program).map(x => ({type: gl.getShaderParameter(x,gl.SHADER_TYPE),
                  compiled: gl.getShaderParameter(x,gl.COMPILE_STATUS), source: gl.getShaderSource(x)}));
        const pixels = new Uint8Array(32*32*4);
        gl.readPixels(0, Math.max(0, gl.drawingBufferHeight-32), 32, 32, gl.RGBA, gl.UNSIGNED_BYTE, pixels);
        const glError = gl.getError();
        if(glError !== gl.NO_ERROR) throw Error('GL error '+glError);
        let cloudColors = new Set();
        for(let i=0;i<pixels.length;i+=4) cloudColors.add(pixels[i]+','+pixels[i+1]+','+pixels[i+2]);
        const rain = document.querySelector('#rain-canvas');
        const rp = rain.getContext('2d').getImageData(0,0,rain.width,rain.height).data;
        let rh = 2166136261, wet = 0;
        for(let i=3;i<rp.length;i+=16) {rh=Math.imul(rh^rp[i],16777619); if(rp[i]) wet++;}
        const item = {t:now, uniform_time:gl.getUniform(program,gl.getUniformLocation(program,'u_time')),
                      cloud:hash(pixels), cloud_colors:cloudColors.size, rain:(rh>>>0).toString(16), wet,
                      ...flags()};
        if(s.samples.length<1200) s.samples.push(item); else s.overflow=true;
      } catch(e) {err(e.message);}
    }
    requestAnimationFrame(sample);
  }
  addEventListener('load', () => {
    new MutationObserver(event).observe(document.querySelector('#stage'), {subtree:true,attributes:true,attributeFilter:['class']});
    event();
    setTimeout(() => requestAnimationFrame(sample), 900);
  }, {once:true});
  Object.defineProperty(window, '__vkrtObservation', {value: () => {
    const logo=document.querySelector('#ascii-logo'), r=logo?.getBoundingClientRect();
    return {now:performance.now(), ready:document.readyState, hidden:document.hidden,
      viewport:[innerWidth,innerHeight,devicePixelRatio], errors:s.errors.slice(), lost:s.lost,
      overflow:s.overflow, frames:s.frames, lastRAF:s.lastRAF, maxRAFGap:s.maxRAFGap,
      gl:s.gl, shaders:s.shaders, event_count:s.events.length, sample_count:s.samples.length,
      last_sample:s.samples.at(-1), ...flags(), logo:logo?.textContent,
      slogan:document.querySelector('#slogan-main')?.textContent,
      subtitle:document.querySelector('#slogan-sub')?.textContent,
      rect:r?[r.left,r.top,r.right,r.bottom]:null,
      fonts:{status:document.fonts.status, faces:Array.from(document.fonts).map(f=>({family:f.family,weight:f.weight,status:f.status,style:f.style})),
      checks:[400,700].map(w=>({weight:w,loaded:document.fonts.check(w+' 16px "JetBrains Mono"',
        'VKRT fricción arquitectura control Arte Ciencia Tiempo ██╗╔═║╚╝░▒▓ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789@#%&*+=?/\\<>')}))}}
  }});
  Object.defineProperty(window, '__vkrtHistory', {value:()=>({events:s.events.slice(),samples:s.samples.slice()})});
})();
"""


def validate_probe(probe, width, height):
    require(probe.get("ready") == "complete" and not probe.get("hidden"), "page incomplete/hidden")
    require(not probe.get("errors") and not probe.get("lost") and not probe.get("overflow"), "scene observer error/loss/overflow")
    require(probe.get("viewport") == [width, height, 1], "viewport/DPR drift")
    gl = probe.get("gl") or {}
    require(gl.get("linked") and gl.get("current_program") and not gl.get("lost"), "NO_LINKED_WEBGL")
    require(gl.get("viewport") == [0, 0, width, height] and gl.get("buffer") == [width, height], "GL buffer/viewport drift")
    require(gl.get("renderer") and not re.search(r"swiftshader|llvmpipe|software|microsoft basic", gl["renderer"], re.I), "GL backend absent/software fallback")
    fonts = probe.get("fonts", {})
    require(fonts.get("status") == "loaded" and len(fonts.get("checks", [])) == 2
            and all(x.get("loaded") for x in fonts["checks"]), "FONT_ABSENT")
    require(any(f.get("status") == "loaded" and "JetBrains Mono" in f.get("family", "") for f in fonts.get("faces", [])), "FONT_FACE_NOT_LOADED")
    require(probe.get("now", 0) - probe.get("lastRAF", -1000) < 250, "animation stalled")
    sample = probe.get("last_sample") or {}
    require(sample.get("cloud_colors", 0) > 1 and sample.get("wet", 0) > 0, "blank storm/rain readback")


# Exact stable-phase font usage observed on the unmodified demo.
FONT_SELECTOR = "#ascii-logo .logo-glyph, #slogan-main, #slogan-sub"


def font_usage_ok(fonts):
    return bool(fonts) and all(isinstance(f, dict) and type(f.get("glyphCount")) is int
        and f["glyphCount"] > 0 and f.get("isCustomFont") is True
        and isinstance(f.get("familyName"), str) and f["familyName"].startswith("JetBrains Mono") for f in fonts)


# Reference font profile for this demo; not a universal font policy.
FONT_BASELINE = [{'index': 0,
  'text': '█',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 1,
  'text': '█',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 2,
  'text': '╗',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 3,
  'text': '█',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 4,
  'text': '█',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 5,
  'text': '╗',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 6,
  'text': '█',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 7,
  'text': '█',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 8,
  'text': '╗',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 9,
  'text': '█',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 10,
  'text': '█',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 11,
  'text': '╗',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 12,
  'text': '█',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 13,
  'text': '█',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 14,
  'text': '█',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 15,
  'text': '█',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 16,
  'text': '█',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 17,
  'text': '█',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 18,
  'text': '╗',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 19,
  'text': '█',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 20,
  'text': '█',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 21,
  'text': '█',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 22,
  'text': '█',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 23,
  'text': '█',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 24,
  'text': '█',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 25,
  'text': '█',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 26,
  'text': '█',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 27,
  'text': '╗',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 28,
  'text': '█',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 29,
  'text': '█',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 30,
  'text': '║',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 31,
  'text': '█',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 32,
  'text': '█',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 33,
  'text': '║',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 34,
  'text': '█',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 35,
  'text': '█',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 36,
  'text': '║',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 37,
  'text': '█',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 38,
  'text': '█',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 39,
  'text': '╔',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 40,
  'text': '╝',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 41,
  'text': '█',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 42,
  'text': '█',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 43,
  'text': '╔',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 44,
  'text': '═',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 45,
  'text': '═',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 46,
  'text': '█',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 47,
  'text': '█',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 48,
  'text': '╗',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 49,
  'text': '╚',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 50,
  'text': '═',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 51,
  'text': '═',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 52,
  'text': '█',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 53,
  'text': '█',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 54,
  'text': '╔',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 55,
  'text': '═',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 56,
  'text': '═',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 57,
  'text': '╝',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 58,
  'text': '█',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 59,
  'text': '█',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 60,
  'text': '║',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 61,
  'text': '█',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 62,
  'text': '█',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 63,
  'text': '║',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 64,
  'text': '█',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 65,
  'text': '█',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 66,
  'text': '█',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 67,
  'text': '█',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 68,
  'text': '█',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 69,
  'text': '╔',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 70,
  'text': '╝',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 71,
  'text': '█',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 72,
  'text': '█',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 73,
  'text': '█',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 74,
  'text': '█',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 75,
  'text': '█',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 76,
  'text': '█',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 77,
  'text': '╔',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 78,
  'text': '╝',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 79,
  'text': '█',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 80,
  'text': '█',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 81,
  'text': '║',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 82,
  'text': '╚',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 83,
  'text': '█',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 84,
  'text': '█',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 85,
  'text': '╗',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 86,
  'text': '█',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 87,
  'text': '█',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 88,
  'text': '╔',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 89,
  'text': '╝',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 90,
  'text': '█',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 91,
  'text': '█',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 92,
  'text': '╔',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 93,
  'text': '═',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 94,
  'text': '█',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 95,
  'text': '█',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 96,
  'text': '╗',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 97,
  'text': '█',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 98,
  'text': '█',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 99,
  'text': '╔',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 100,
  'text': '═',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 101,
  'text': '═',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 102,
  'text': '█',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 103,
  'text': '█',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 104,
  'text': '╗',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 105,
  'text': '█',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 106,
  'text': '█',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 107,
  'text': '║',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 108,
  'text': '╚',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 109,
  'text': '█',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 110,
  'text': '█',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 111,
  'text': '█',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 112,
  'text': '█',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 113,
  'text': '╔',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 114,
  'text': '╝',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 115,
  'text': '█',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 116,
  'text': '█',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 117,
  'text': '║',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 118,
  'text': '█',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 119,
  'text': '█',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 120,
  'text': '╗',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 121,
  'text': '█',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 122,
  'text': '█',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 123,
  'text': '║',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 124,
  'text': '█',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 125,
  'text': '█',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 126,
  'text': '║',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 127,
  'text': '█',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 128,
  'text': '█',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 129,
  'text': '║',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 130,
  'text': '╚',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 131,
  'text': '═',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 132,
  'text': '═',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 133,
  'text': '═',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 134,
  'text': '╝',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 135,
  'text': '╚',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 136,
  'text': '═',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 137,
  'text': '╝',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 138,
  'text': '╚',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 139,
  'text': '═',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 140,
  'text': '╝',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 141,
  'text': '╚',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 142,
  'text': '═',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 143,
  'text': '╝',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 144,
  'text': '╚',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 145,
  'text': '═',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 146,
  'text': '╝',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 147,
  'text': '╚',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 148,
  'text': '═',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 149,
  'text': '╝',
  'fonts': [{'familyName': 'Cascadia Code',
             'glyphCount': 1,
             'isCustomFont': False,
             'postScriptName': 'CascadiaCodeRoman-Bold'}]},
 {'index': 150,
  'text': 'donde la fricción se vuelve evidencia,\n'
          'la evidencia se vuelve arquitectura,\n'
          'y la arquitectura se vuelve control.',
  'fonts': [{'familyName': 'JetBrains Mono',
             'glyphCount': 110,
             'isCustomFont': True,
             'postScriptName': 'JetBrains-Mono'}]},
 {'index': 151,
  'text': 'Arte - Ciencia - Tiempo',
  'fonts': [{'familyName': 'JetBrains Mono',
             'glyphCount': 23,
             'isCustomFont': True,
             'postScriptName': 'JetBrains-Mono'}]}]

def font_profile_ok(index, text, fonts):
    if type(index) is not int or not 0 <= index < len(FONT_BASELINE):
        return False
    expected = FONT_BASELINE[index]
    return (text == expected["text"] and isinstance(fonts, list)
            and all(isinstance(f, dict) and type(f.get("glyphCount")) is int and type(f.get("isCustomFont")) is bool for f in fonts)
            and fonts == expected["fonts"])

def font_row(cdp, node, index, text):
    fonts = cdp.call("CSS.getPlatformFontsForNode", {"nodeId": node})["fonts"]
    row = {"index": index, "text": text, "codepoints": [f"U+{ord(c):04X}" for c in text], "element_fonts": fonts}
    # An empty result is not evidence of fallback. Ask the actual direct text node,
    # only for a single nonempty text child. Never override nonempty bad evidence.
    if not fonts:
        desc = cdp.call("DOM.describeNode", {"nodeId": node, "depth": 1})["node"]
        kids = desc.get("children", [])
        if len(kids) == 1 and kids[0].get("nodeType") == 3 and kids[0].get("nodeValue") == text:
            ids = cdp.call("DOM.pushNodesByBackendIdsToFrontend", {"backendNodeIds": [kids[0]["backendNodeId"]]})["nodeIds"]
            if len(ids) == 1 and ids[0] > 0:
                fonts = cdp.call("CSS.getPlatformFontsForNode", {"nodeId": ids[0]})["fonts"]
                row["text_node_fonts"] = fonts
    row["status"] = "PASS" if font_profile_ok(index, text, fonts) else ("NO_GLYPH_EVIDENCE" if not fonts else "FONT_PROFILE_DRIFT")
    return row


def qualify_fonts(cdp, result, phase, original, budget, width, height):
    audits = result.setdefault("font_audits", {}).setdefault(phase, [])
    expected = [c for c in original[0] if c not in " \n"] + [original[1], original[2]]
    deadline = time.monotonic() + 35
    # Chunking avoids making 152 sequential calls in one 4-second stable interval.
    # Each chunk is accepted only with unchanged mutation counter and restored text.
    rows = []
    for offset in range(0, len(expected), 16):
        for attempt in range(3):
            while True:
                budget.check()
                require(time.monotonic() < deadline, "FONT_STABLE_PHASE_TIMEOUT")
                before = cdp.evaluate("__vkrtObservation()")
                if stable_text(before, original) and before["fonts"]["status"] == "loaded":
                    validate_probe(before, width, height)
                    break
                time.sleep(0.05)
            root = cdp.call("DOM.getDocument", {"depth": 0})["root"]["nodeId"]
            nodes = cdp.call("DOM.querySelectorAll", {"nodeId": root, "selector": FONT_SELECTOR})["nodeIds"]
            texts = cdp.evaluate("Array.from(document.querySelectorAll(" + json.dumps(FONT_SELECTOR) + "),n=>n.textContent)")
            require(len(nodes) == len(expected), "unexpected glyph/DOM count")
            subset = [font_row(cdp, nodes[i], i, texts[i]) for i in range(offset, min(offset + 16, len(expected)))]
            after = cdp.evaluate("__vkrtObservation()")
            stable = (texts == expected and stable_text(after, original)
                      and before["event_count"] == after["event_count"]
                      and after["fonts"]["status"] == "loaded")
            audits.append({"offset": offset, "attempt": attempt + 1, "stable": stable,
                           "event_counts": [before["event_count"], after["event_count"]], "rows": subset})
            if stable:
                validate_probe(after, width, height)
                rows.extend(subset)
                break
        else:
            raise Hold("FONT_STABLE_PHASE_TIMEOUT")
    result.setdefault("font_summary", {})[phase] = {"nodes": len(rows), "failed": [r for r in rows if r["status"] != "PASS"]}
    require(len(rows) == len(expected) and all(r["status"] == "PASS" for r in rows), "FONT_PROFILE_DRIFT_DETAILED")
    return rows


def verify_shader(probe, source):
    # HTML's parser normalizes line endings; source bytes on disk stay immutable.
    script = source.decode("utf-8").replace("\r\n", "\n").replace("\r", "\n")
    expected = [re.search(r"const " + name + r" = `([\s\S]*?)`;", script).group(1)
                for name in ("VERT_SRC", "FRAG_SRC")]
    actual = probe.get("shaders", [])
    require(len(actual) == 2 and all(s.get("compiled") for s in actual), "shader compile status")
    require(sorted(s["source"] for s in actual) == sorted(expected), "actual shader differs from source")
    return [{"type": s["type"], "compiled": s["compiled"], "sha256": sha(s["source"].encode("utf-8"))} for s in actual]


class Browser:
    def __init__(self, executable, output, server, budget, width, height):
        self.output, self.budget = output, budget
        self.profile = Path(tempfile.mkdtemp(prefix=".browser-", dir=output)).resolve()
        require(self.profile.drive == output.drive, "ephemeral profile must share output drive")
        self.job = None
        self.process = None
        self.log_thread = None
        self.transport = None
        self.arguments = [str(executable), "--headless=new", "--remote-debugging-address=127.0.0.1",
            "--remote-debugging-port=0", "--user-data-dir=" + str(self.profile),
            "--no-first-run", "--no-default-browser-check", "--disable-background-networking",
            "--disable-extensions", "--disable-component-extensions-with-background-pages", "--disable-default-apps",
            "--disable-component-update", "--disable-domain-reliability", "--disable-sync",
            "--disable-quic", "--disable-breakpad", "--disable-crash-reporter",
            "--disable-features=OptimizationHints,MediaRouter,AutofillServerCommunication,Translate",
            "--proxy-server=http://127.0.0.1:" + str(server.server.server_port),
            "--proxy-bypass-list=<-loopback>", "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1",
            "--window-size=" + str(width) + "," + str(height), "about:blank"]

    def start(self):
        self.job = WindowsJob()
        self.budget.job = self.job
        system = Path(os.environ.get("SystemRoot", r"C:\Windows"))
        require(system.is_absolute() and system.is_dir(), "Windows system directory unavailable")
        env = {"SystemRoot": str(system), "WINDIR": str(system),
               "TEMP": str(self.profile), "TMP": str(self.profile),
               "LOCALAPPDATA": str(self.profile), "APPDATA": str(self.profile)}
        self.process = subprocess.Popen(self.arguments, cwd=self.profile, env=env,
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            creationflags=subprocess.CREATE_NO_WINDOW | 0x4, close_fds=True)
        self.job.attach_and_resume(self.process)

        def log_pump():
            size = 0
            try:
                with (self.output / "browser.log").open("xb") as log:
                    while True:
                        part = self.process.stdout.read(4096)
                        if not part:
                            return
                        size += len(part)
                        if size > 1024 * 1024:
                            self.budget.reason = "BROWSER_LOG_LIMIT"
                            self.job.terminate()
                            return
                        log.write(part)
            except Exception as exc:
                self.budget.reason = "browser log failure: " + type(exc).__name__
                self.job.terminate()

        self.log_thread = threading.Thread(target=log_pump, daemon=True)
        self.log_thread.start()
        deadline = time.monotonic() + 15
        active = self.profile / "DevToolsActivePort"
        while not active.exists():
            self.budget.check()
            require(self.process.poll() is None, "browser exited before CDP")
            require(time.monotonic() < deadline, "BROWSER_START_TIMEOUT")
            time.sleep(0.05)
        require(active.stat().st_size <= 1024, "CDP discovery file size")
        lines = active.read_text(encoding="ascii").splitlines()
        require(len(lines) == 2 and lines[0].isdigit(), "CDP discovery file incomplete")
        self.transport = WebSocket(int(lines[0]), lines[1])
        return self.transport

    def close(self):
        problems = []
        if self.transport:
            self.transport.close()
        if self.job:
            self.job.terminate()
        if self.process:
            try:
                # Also covers failure to assign a still-suspended process to the job.
                if self.process.poll() is None:
                    self.process.kill()
                self.process.wait(timeout=5)
            except Exception as exc:
                problems.append("browser process cleanup: " + type(exc).__name__)
        if self.job:
            try:
                self.job.drain()
            except Exception as exc:
                problems.append(str(exc))
            self.job.close()
            self.budget.job = None
        if self.log_thread:
            self.log_thread.join(5)
            if self.log_thread.is_alive():
                problems.append("browser log thread cleanup timeout")
        if self.process and self.process.stdout:
            self.process.stdout.close()
        if not problems:
            try:
                resolved = local_path(self.profile)
                require(resolved.parent == self.output.resolve() and resolved.name.startswith(".browser-"), "profile cleanup boundary")
                for root, dirs, files in os.walk(resolved, followlinks=False):
                    for name in dirs + files:
                        local_path(Path(root) / name)
                shutil.rmtree(resolved)
            except Exception as exc:
                problems.append("private profile cleanup failed: " + type(exc).__name__)
        require(not problems, "; ".join(problems))


def wait_until(deadline, budget):
    while time.monotonic() < deadline:
        budget.check()
        time.sleep(min(0.02, max(0, deadline - time.monotonic())))


def compact_probe(p):
    return {key: p[key] for key in ("now", "event_count", "sample_count", "burst", "gold", "scrambling", "frames", "lastRAF")}


def scene_text(source):
    text = source.decode("utf-8").replace("\r\n", "\n").replace("\r", "\n")
    return (re.search(r'<pre id="ascii-logo"[^>]*>([\s\S]*?)</pre>', text).group(1),
            re.search(r'<p id="slogan-main">([\s\S]*?)</p>', text).group(1),
            re.search(r'<div id="slogan-sub">([^<]*)</div>', text).group(1))


# No target filtering. The sole exception is the exact unattached Chrome omnibox WebUI.
# No extension targets, workers, other pages, unknown types or duplicate IDs.
def target_identity(targets, product, url, expected_id=None):
    require(isinstance(targets, list) and 1 <= len(targets) <= 2, "unexpected target count")
    require(all(isinstance(t, dict) and isinstance(t.get("targetId"), str)
                and t["targetId"] and type(t.get("attached")) is bool for t in targets), "malformed target census")
    require(len({t["targetId"] for t in targets}) == len(targets), "duplicate target id")
    pages = [t for t in targets if t.get("type") == "page"]
    require(len(pages) == 1 and pages[0].get("url") == url, "unexpected capture page")
    page = pages[0]
    if expected_id is None:
        require(not page["attached"], "startup page already attached")
    else:
        require(page["targetId"] == expected_id and page["attached"], "capture page identity/attachment changed")
    extras = [t for t in targets if t is not page]
    require(not extras or (len(extras) == 1 and product.startswith(("Chrome/", "HeadlessChrome/"))
            and extras[0].get("type") == "browser_ui"
            and extras[0].get("url") == "chrome://omnibox-popup.top-chrome/"
            and not extras[0]["attached"]), "unexpected non-page target")
    return page["targetId"]


def target_census(cdp, result, product, url, expected_id=None):
    targets = cdp.call("Target.getTargets", browser=True)["targetInfos"]
    rows = []
    for t in targets:
        u = str(t.get("url", ""))
        rows.append({"type": t.get("type"), "attached": t.get("attached"),
                     "url_class": u if u in ("about:blank", "chrome://omnibox-popup.top-chrome/") else
                     ("exact-source" if u == url else urlsplit(u).scheme + ":<redacted>"),
                     "target_id_sha256": sha(str(t.get("targetId", "")).encode())})
    result.setdefault("target_censuses", []).append(rows)
    return target_identity(targets, product, url, expected_id)


def stable_text(probe, original):
    return (not probe["gold"] and not probe["burst"] and probe["scrambling"] == 0
            and (probe["logo"], probe["slogan"], probe["subtitle"]) == original)


def capture(cdp, args, output, result, budget, source, product, page_id, source_url):
    original = scene_text(source)
    deadline = time.monotonic() + 20
    while True:
        budget.check()
        require(time.monotonic() < deadline, "SCENE_READY_TIMEOUT")
        probe = cdp.evaluate("typeof __vkrtObservation === 'function' ? __vkrtObservation() : null")
        if probe and probe.get("errors"):
            raise Hold("scene startup errors: " + str(probe["errors"]))
        if probe and probe.get("gl") and probe.get("fonts", {}).get("status") == "loaded" and stable_text(probe, original):
            break
        time.sleep(0.05)
    validate_probe(probe, args.width, args.height)
    result["shader_binding"] = verify_shader(probe, source)
    result["scene_before_font"] = probe
    result["font_platform_start"] = qualify_fonts(cdp, result, "start", original, budget, args.width, args.height)
    # Font inspection itself takes time; start from a newly observed complete scene.
    first = cdp.evaluate("__vkrtObservation()")
    validate_probe(first, args.width, args.height)
    result["scene_start"] = first
    result["capture_start_utc"] = utc()
    (output / "frames").mkdir()
    frames = result["frames"]
    count = args.fps * args.seconds
    start = time.monotonic()
    first_mid = None
    for i in range(count):
        budget.check()
        wait_until(start + i / args.fps, budget)
        if i % args.fps == 0:
            target_census(cdp, result, product, source_url, page_id)
        require(time.monotonic() - start <= args.seconds * 1.25 + 1, "capture overrun")
        before = cdp.evaluate("__vkrtObservation()")
        validate_probe(before, args.width, args.height)
        begin = time.monotonic()
        screenshot = cdp.call("Page.captureScreenshot", {"format": "png", "fromSurface": True,
                              "captureBeyondViewport": False, "optimizeForSpeed": False}, timeout=5)
        end = time.monotonic()
        after = cdp.evaluate("__vkrtObservation()")
        validate_probe(after, args.width, args.height)
        require(len(screenshot.get("data", "")) <= 4 * ((apng.MAX_FILE + 2) // 3), "screenshot size limit")
        body = base64.b64decode(screenshot["data"], validate=True)
        png = apng.read_png(body)
        require((png.width, png.height) == (args.width, args.height), "SCREENSHOT_SIZE_CHANGED")
        middle = (begin + end) / 2
        if first_mid is None:
            first_mid = middle
        path = f"frames/{i:06d}.png"
        with (output / path).open("xb") as stream:
            stream.write(body)
        item = {"path": path, "sha256": sha(body), "timestamp_ms": (middle - first_mid) * 1000,
                "delay_ms": None, "request_start_ms": (begin - first_mid) * 1000,
                "response_end_ms": (end - first_mid) * 1000, "timestamp_uncertainty_ms": (end - begin) * 500,
                "browser_bracket_ms": [before["now"], after["now"]],
                "before": compact_probe(before), "after": compact_probe(after),
                "stable_phase": before["event_count"] == after["event_count"],
                "restored": stable_text(before, original) and stable_text(after, original),
                "bytes": len(body)}
        if frames:
            frames[-1]["delay_ms"] = item["timestamp_ms"] - frames[-1]["timestamp_ms"]
        frames.append(item)
    wait_until(first_mid + args.seconds, budget)
    capture_end = time.monotonic()
    frames[-1]["delay_ms"] = (capture_end - first_mid) * 1000 - frames[-1]["timestamp_ms"]
    final = cdp.evaluate("__vkrtObservation()")
    validate_probe(final, args.width, args.height)
    require(verify_shader(final, source) == result["shader_binding"], "shader changed during capture")
    result["scene_end"] = final
    result["live_history"] = cdp.evaluate("__vkrtHistory()")
    result["font_platform_end"] = qualify_fonts(cdp, result, "end", original, budget, args.width, args.height)
    result["capture_end_utc"] = utc()
    duration = (capture_end - first_mid) * 1000
    cadence = (len(frames) - 1) * 1000 / (frames[-1]["timestamp_ms"] - frames[0]["timestamp_ms"])
    result["achieved"] = {"frames": len(frames), "duration_ms": duration,
        "effective_fps": len(frames) * 1000 / duration, "interframe_fps": cadence,
        "max_gap_ms": max(f["delay_ms"] for f in frames),
        "timestamp_method": "host monotonic screenshot request/response midpoint; uncertainty retained; not a GPU presentation timestamp"}
    minimum = max(12, 0.8 * args.fps)
    require(result["achieved"]["effective_fps"] >= minimum and cadence >= minimum, "INSUFFICIENT_EFFECTIVE_FPS")
    require(all(0 < f["delay_ms"] <= 250 for f in frames), "capture gap/nonmonotonic time")
    require(duration >= args.seconds * 1000, "capture shorter than requested")
    require(final["frames"] > first["frames"] and final["maxRAFGap"] <= 250, "scene RAF stalled")
    samples = [s for s in result["live_history"]["samples"] if first["now"] <= s["t"] <= final["now"]]
    require(len(samples) >= args.seconds * 5 and len({s["cloud"] for s in samples}) >= 5
            and len({s["rain"] for s in samples}) >= len(samples) * 0.8,
            "cloud/rain motion not witnessed")
    require(all(a["uniform_time"] < b["uniform_time"] for a, b in zip(samples, samples[1:])), "shader time not advancing")


def verify_glitches(result):
    events = result["live_history"]["events"]
    frames = result["frames"]
    complete = []
    for index in range(1, len(events) - 3):
        a, b, c, d = events[index:index + 4]
        if events[index - 1]["gold"] or [(e["gold"], e["burst"]) for e in (a, b, c, d)] != [(True, True), (True, False), (True, True), (False, False)]:
            continue
        require(100 <= b["t"] - a["t"] <= 250 and 190 <= c["t"] - a["t"] <= 350
                and 450 <= d["t"] - a["t"] <= 750, "gold glitch timing incomplete")
        phases = []
        for left, right in ((a, b), (b, c), (c, d)):
            phases.append([i for i, frame in enumerate(frames)
                           if frame["stable_phase"] and left["t"] <= frame["browser_bracket_ms"][0]
                           and frame["browser_bracket_ms"][1] < right["t"]])
        restored = [i for i, frame in enumerate(frames) if frame["restored"]
                    and d["t"] < frame["browser_bracket_ms"][0] < d["t"] + 1000]
        if all(phases) and restored:
            require(any(frames[i]["pixels"]["gold_samples"] > 0 for i in phases[0])
                    and any(frames[i]["pixels"]["gold_samples"] > 0 for i in phases[2]), "gold color absent in exported pulse frames")
            complete.append({"onset_ms": a["t"], "end_ms": d["t"], "phase_frames": phases,
                             "restored_frame": restored[0]})
    require(len(complete) >= 2, "INCOMPLETE_GOLD_GLITCH: need two captured full double pulses, gaps and restoration")
    require(all(4700 <= b["onset_ms"] - a["onset_ms"] <= 5300 for a, b in zip(complete, complete[1:])), "glitch cadence not witnessed")
    return complete


def assemble(output, result, budget):
    seen = set()
    reference = None
    rect = result["scene_start"]["rect"]
    for frame in result["frames"]:
        budget.check()
        path = output / frame["path"]
        body = path.read_bytes()
        require(sha(body) == frame["sha256"], "captured PNG changed")
        png = apng.read_png(body)
        metadata = (png.ihdr, png.metadata)
        if reference is None:
            reference = metadata
        require(metadata == reference, "screenshot color metadata changed")
        pixels = apng.pixel_diagnostics(png, rect)
        frame["pixels"] = pixels
        require(pixels["sample_colors"] >= 16, "blank/near-uniform screenshot")
        require(pixels["decoded_sha256"] not in seen, "REPEATED_STATIC_FRAME")
        seen.add(pixels["decoded_sha256"])
    result["complete_glitches"] = verify_glitches(result)
    paths = [output / f["path"] for f in result["frames"]]
    timing = apng.write_apng(paths, [f["delay_ms"] for f in result["frames"]],
                            output / "overview.png", plays=1, check=budget.check)
    for frame, encoded in zip(result["frames"], timing):
        frame["apng_delay"] = encoded
    poster_index = next((i for i, f in enumerate(result["frames"]) if f["restored"]), None)
    require(poster_index is not None, "no restored poster frame")
    with paths[poster_index].open("rb") as src, (output / "poster.png").open("xb") as dst:
        shutil.copyfileobj(src, dst, 65536)
    with (output / "overview.png").open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    result["animation"] = {"path": "overview.png", "sha256": digest,
        "bytes": (output / "overview.png").stat().st_size, "plays": 1,
        "seamless_loop_proven": False, "independent_decoded_pixel_check": "NOT_RUN"}
    result["poster"] = {"path": "poster.png", "source_frame": poster_index,
                        "sha256": result["frames"][poster_index]["sha256"]}


def parser():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--source", required=True, type=Path)
    p.add_argument("--output", required=True, type=Path)
    p.add_argument("--width", type=int, default=960)
    p.add_argument("--height", type=int, default=540)
    p.add_argument("--fps", type=int, default=15)
    p.add_argument("--seconds", type=int, default=12)
    p.add_argument("--browser", type=Path)
    p.add_argument("--allow-original-assets", action="store_true")
    return p


def parameters(args):
    require(320 <= args.width <= 1920 and 180 <= args.height <= 1080, "viewport bounds")
    require(12 <= args.fps <= 30 and 12 <= args.seconds <= 30, "fps/seconds bounds")
    require(args.width * args.height * args.fps * args.seconds <= 220_000_000, "pixel-work limit")


def run(args):
    result = {"schema": "vkrt.overview.candidate.v1", "status": "HOLD", "authority": "NONE",
        "promotion_authorized": False, "started_utc": utc(), "failure_reasons": [], "frames": [],
        "source_sha256_expected": SOURCE_SHA256, "dependencies": [], "deliveries": [],
        "dependency_state": "NOT_FETCHED_NO_QUALIFIED_CACHE", "offline_cache_supported": False,
        "requested": {"width": args.width, "height": args.height, "fps": args.fps, "seconds": args.seconds},
        "original_assets_permission_flag": args.allow_original_assets,
        "external_acceptance": "NOT_RUN", "human_scene_witness": "REQUIRED",
        "github_playback_witness": "NOT_RUN", "cleanup": "NOT_STARTED",
        "limits": {"wall_seconds": WALL_LIMIT, "browser_job_bytes": 2 * 1024**3,
                   "browser_processes": 24, "output_bytes": DISK_LIMIT, "png_bytes": apng.MAX_FILE,
                   "asset_bytes": MAX_ASSETS, "log_bytes": 1024 * 1024}}
    output = budget = server = browser = None
    try:
        parameters(args)
        require(os.name == "nt" and sys.version_info[:2] == (3, 14) and struct.calcsize("P") == 8,
                "64-bit Windows CPython 3.14 required")
        source_path = local_path(args.source)
        output_path = local_path(args.output)
        require_fixed_drive(output_path)
        output = reserve_output(output_path, [Path(__file__).resolve().parent, source_path.parent])
        private_acl(output)
        require(shutil.disk_usage(output).free >= 3 * 1024**3, "need 3 GiB free output space")
        budget = Budget(output)
        budget.start()
        source = load_source(source_path)
        result["source_sha256"] = sha(source)
        result["source_bytes"] = len(source)
        require(args.allow_original_assets, "OFFLINE_HOLD: no qualified cache; separate original-assets permission required")
        executable = discover_browser(args.browser)
        result["browser_path"] = str(executable)
        with executable.open("rb") as stream:
            result["browser_executable_sha256"] = hashlib.file_digest(stream, "sha256").hexdigest()
        assets = Assets(True, result["dependencies"], budget)
        server = SourceServer(source)
        server.start()
        browser = Browser(executable, output, server, budget, args.width, args.height)
        transport = browser.start()
        cdp = CDP(transport, budget, server.url, assets, result["deliveries"])
        version = cdp.call("Browser.getVersion", browser=True)
        require(re.fullmatch(r"(?:HeadlessChrome|Chrome|Edg)/[0-9.]+", version.get("product", "")), "browser product not Chromium/Edge")
        result["browser_version"] = version
        result["browser_arguments"] = browser.arguments
        result["gpu_system_info"] = cdp.call("SystemInfo.getInfo", browser=True)
        assets.ua = version["userAgent"]
        assets.prepare()
        result["dependency_state"] = "ORIGINAL_BODIES_FETCHED_HASHED_PENDING_PAGE_QUALIFICATION"
        product = version["product"]
        page_id = target_census(cdp, result, product, "about:blank")
        cdp.session = cdp.call("Target.attachToTarget", {"targetId": page_id, "flatten": True}, browser=True)["sessionId"]
        for domain in ("Page", "Runtime", "Network", "DOM", "CSS", "Log", "Inspector"):
            cdp.call(domain + ".enable")
        cdp.call("Network.setCacheDisabled", {"cacheDisabled": True})
        cdp.call("Network.setBypassServiceWorker", {"bypass": True})
        cdp.call("Fetch.enable", {"patterns": [{"urlPattern": "*", "requestStage": "Request"}]})
        cdp.call("Emulation.setDeviceMetricsOverride", {"width": args.width, "height": args.height,
                 "deviceScaleFactor": 1, "mobile": False})
        cdp.call("Page.addScriptToEvaluateOnNewDocument", {"source": OBSERVER})
        cdp.call("Page.bringToFront")
        navigation = cdp.call("Page.navigate", {"url": server.url})
        require(not navigation.get("errorText"), "navigation failed")
        capture(cdp, args, output, result, budget, source, product, page_id, server.url)
        target_census(cdp, result, product, server.url, page_id)
        delivered = {d["url"] for d in result["deliveries"]}
        require({TAILWIND, FONT_CSS}.issubset(delivered) and any(FONT_URL.fullmatch(u) for u in delivered), "original dependency delivery incomplete")
        result["dependency_state"] = "ORIGINAL_BODIES_DELIVERED_FONT_AND_SCENE_CHECKS_COMPLETED"
        require(load_source(source_path) == source, "source drift during capture")
        result["source_server"] = {"served_sha256": sha(source), "requests": server.requests}
        require(any(r["source"] for r in server.requests), "exact source was not served")
        # Close all live resources before CPU-only decoding/muxing.
        browser.close()
        browser = None
        server.close()
        server = None
        result["cleanup"] = "BROWSER_JOB_DRAINED_PROFILE_REMOVED_SERVER_CLOSED"
        assemble(output, result, budget)
        budget.check()
        result["status"] = "CANDIDATE_PENDING_INDEPENDENT_ORACLE"
    except (Exception, KeyboardInterrupt) as exc:
        result["failure_reasons"].append(type(exc).__name__ + ": " + str(exc)[:2000])
    finally:
        cleanup_errors = []
        for resource, label in ((browser, "browser"), (server, "source server"), (budget, "budget")):
            if resource:
                try:
                    resource.close()
                except Exception as exc:
                    cleanup_errors.append(label + " cleanup: " + str(exc)[:1000])
                    result["failure_reasons"].append(cleanup_errors[-1])
        if browser is not None or server is not None:
            result["cleanup"] = "FAILED" if cleanup_errors else "BROWSER_JOB_DRAINED_PROFILE_REMOVED_SERVER_CLOSED"
        if budget:
            result["peak_observed_disk_bytes"] = budget.peak_disk
            if budget.reason:
                result["failure_reasons"].append(budget.reason)
        if result["failure_reasons"]:
            result["status"] = "HOLD"
        result["finished_utc"] = utc()
        if output:
            try:
                with (output / "RESULT.json").open("x", encoding="utf-8", newline="\n") as stream:
                    json.dump(result, stream, ensure_ascii=False, indent=2, allow_nan=False)
                    stream.write("\n")
            except Exception as exc:
                result["status"] = "HOLD"
                result["failure_reasons"].append("RESULT persistence failed: " + type(exc).__name__)
    # Never emit source, frames, browser log, profile details or credentials to stdout.
    print(json.dumps({"status": result["status"], "result_written": bool(output and (output / "RESULT.json").is_file()),
                      "failure_reasons": result["failure_reasons"]}, ensure_ascii=True))
    return 0 if result["status"] == "CANDIDATE_PENDING_INDEPENDENT_ORACLE" else 2


if __name__ == "__main__":
    raise SystemExit(run(parser().parse_args()))
