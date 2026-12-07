"""Lab sensor: turns an strace execve/clone trace into process-creation events.

The attack runs inside the target machine under
    strace -f -qq -tt -s 4096 -e trace=execve,clone,clone3,fork,vfork -o TRACE bash -s
so the kernel's own record of every program started (including children and pipes) is
captured. Each successful execve becomes one event in the field layout of Sysmon for Linux
(Image, CommandLine, ParentImage, ParentCommandLine, ProcessId, ParentProcessId, User),
which is what Sigma `product: linux / category: process_creation` rules are written for.

Limits, stated plainly: shell built-ins (echo > file, history -c, cd) start no program and
therefore produce no event, exactly as with Sysmon for Linux; file writes and network
connections are not recorded by this sensor.
"""
from __future__ import annotations

import re
from datetime import datetime, timezone

_LINE = re.compile(r"^(\d+)\s+(\d\d:\d\d:\d\d\.\d+)\s+(.*)$")
_STR = re.compile(r'"((?:[^"\\]|\\.)*)"(\.\.\.)?')
_RET = re.compile(r"=\s+(-?\d+)(?:\s+\w+.*)?$")


def _unescape(s: str) -> str:
    out, i = [], 0
    while i < len(s):
        c = s[i]
        if c == "\\" and i + 1 < len(s):
            n = s[i + 1]
            simple = {"n": "\n", "t": "\t", "r": "\r", "\\": "\\", '"': '"', "v": "\v", "f": "\f", "a": "\a", "b": "\b"}
            if n in simple:
                out.append(simple[n]); i += 2; continue
            if n == "x" and re.match(r"[0-9a-fA-F]{2}", s[i + 2:i + 4]):
                out.append(chr(int(s[i + 2:i + 4], 16))); i += 4; continue
            m = re.match(r"[0-7]{1,3}", s[i + 1:])
            if m:
                out.append(chr(int(m.group(0), 8))); i += 1 + len(m.group(0)); continue
        out.append(c); i += 1
    return "".join(out)


def _argv(call: str) -> tuple[str, list[str]]:
    """execve("/usr/bin/x", ["x", "-a"], 0x... /* n vars */) -> path, argv."""
    strs = [_unescape(m.group(1)) for m in _STR.finditer(call)]
    if not strs:
        return "", []
    bracket = call.find("[")
    close = call.find("], ", bracket)
    argv = [_unescape(m.group(1)) for m in _STR.finditer(call[bracket:close + 1])] if bracket != -1 else []
    return strs[0], argv


def parse(trace: str, *, host: str, user: str, day: str, root_pid: int | None = None) -> list[dict]:
    """Return one event per successful execve, oldest first. The tracer's own first program
    (the `bash -s` that reads the attack script) is returned with "_root": True."""
    image: dict[int, str] = {}        # pid -> image it is running
    cmd: dict[int, str] = {}
    parent: dict[int, int] = {}
    pending: dict[int, str] = {}      # unfinished calls per pid
    events: list[dict] = []
    first = None
    for raw in trace.splitlines():
        m = _LINE.match(raw.strip())
        if not m:
            continue
        pid, ts, rest = int(m.group(1)), m.group(2), m.group(3)
        if rest.startswith("<... "):                       # resumed call
            name = rest[5:].split(" ", 1)[0]
            head = pending.pop(pid, "")
            rest = head + rest.split("resumed>", 1)[-1] if head else name + "(" + rest.split("resumed>", 1)[-1]
        elif rest.endswith("<unfinished ...>"):
            pending[pid] = rest[: -len("<unfinished ...>")]
            continue
        name = rest.split("(", 1)[0]
        ret = _RET.search(rest)
        if not ret:
            continue
        rv = int(ret.group(1))
        if name in ("clone", "clone3", "fork", "vfork"):
            if rv > 0:
                parent[rv] = pid
                image.setdefault(rv, image.get(pid, ""))
                cmd.setdefault(rv, cmd.get(pid, ""))
            continue
        if name != "execve" or rv != 0:
            continue
        path, argv = _argv(rest)
        if not path:
            continue
        ppid = parent.get(pid, 0)
        line = " ".join(argv) if argv else path
        if first is None:
            first = pid
        ev = {
            "Platform": "linux", "Computer": host, "User": user,
            "UtcTime": f"{day} {ts[:12]}", "ProcessId": pid, "ParentProcessId": ppid,
            "Image": path, "CommandLine": line,
            "ParentImage": image.get(pid) or image.get(ppid, ""),
            "ParentCommandLine": cmd.get(pid) or cmd.get(ppid, ""),
            "CurrentDirectory": "/root" if user == "root" else f"/home/{user}",
        }
        if pid == first:
            ev["_root"] = True
        events.append(ev)
        image[pid], cmd[pid] = path, line
    return events


def auth_events(log: str, *, host: str, since: str = "") -> list[dict]:
    """sshd lines from /var/log/auth.log -> events (product linux, service auth)."""
    out = []
    for line in log.splitlines():
        if " sshd" not in line or (since and line[:26] < since):
            continue
        ts, _, msg = line.partition(" ")
        msg = msg.split(" ", 1)[-1]  # drop hostname
        ev = {"Platform": "linux", "_product": "linux", "service": "auth", "Computer": host,
              "UtcTime": ts[:23].replace("T", " "), "message": msg}
        m = re.search(r"rhost=(\S+)|from (\d+\.\d+\.\d+\.\d+)", msg)
        if m:
            ev["SourceIp"] = m.group(1) or m.group(2)
        u = re.search(r"user[= ](\S+)", msg)
        if u:
            ev["TargetUserName"] = u.group(1)
        out.append(ev)
    return out


def today() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d")
