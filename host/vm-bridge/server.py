#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""vm-bridge - one stdio MCP server in front of many VMs.

The MCP client configuration stays a single entry no matter how many VMs
exist: every tool takes a VM name (`vm`), and the VM table lives here.

The VM table is the collector's dynamic registry (dynamic_vms.json, override
with $VM_BRIDGE_DYNAMIC): collector.py writes an entry only after a heartbeat
passes mTLS client-certificate auth AND the mandatory VMware ownership check
(vmrun .vmx + host ARP MAC match). There is no static/fallback inventory:
if the collector is not running or nothing is registered, no VM is available
(fail-closed).

Backends per VM (both optional at runtime, served by the guest-side helpers):
  agent : HTTP on agent_port   (vm-agent: POST /cmd, GET /shot, GET /ping)
  mcp   : SSE MCP on mcp_port  (windows-mcp, FastMCP SSE; Bearer auth_key)

Tools:
  vm_list                       registered VMs + agent /ping probe
  vm_cmd(vm, cmd, timeout?)     run PowerShell through vm-agent
  vm_shot(vm)                   JPEG screenshot through vm-agent
  vm_mcp_list(vm)               list tools exposed by that VM's windows-mcp
  vm_mcp_call(vm, tool, args?)  call a tool on that VM's windows-mcp

Protocol: MCP over stdio, newline-delimited JSON-RPC 2.0. Standard library
only. stdout carries protocol frames; logs go to stderr.
"""

import base64
import http.client
import json
import os
import queue
import socket
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

SERVER_NAME = "vm-bridge"
SERVER_VERSION = "0.1.0"
DEFAULT_PROTOCOL = "2024-11-05"


class BridgeError(RuntimeError):
    pass


def log(*parts):
    print("[vm-bridge]", *parts, file=sys.stderr, flush=True)


# ---------------------------------------------------------------------------
# Dynamic VM registry (written by collector.py only)
# ---------------------------------------------------------------------------

class VM:
    def __init__(self, raw):
        if not isinstance(raw, dict):
            raise BridgeError("registry entry is not an object")
        self.name = str(raw.get("name", "")).strip()
        if not self.name:
            raise BridgeError("registry entry has empty name")
        self.host = str(raw.get("host", "")).strip()
        if not self.host:
            raise BridgeError("vm %r has no host" % self.name)
        try:
            self.agent_port = int(raw.get("agent_port", 8001))
            self.mcp_port = int(raw.get("mcp_port", 8000))
            self.timeout = float(raw.get("timeout", 60))
        except (TypeError, ValueError) as exc:
            raise BridgeError("vm %r has invalid port/timeout: %s" % (self.name, exc))
        self.auth_key = str(raw.get("auth_key") or "")
        self.mcp_path = str(raw.get("mcp_path") or "/sse")
        self.tags = list(raw.get("tags") or [])

    @property
    def agent_base(self):
        return "http://%s:%d" % (self.host, self.agent_port)

    @property
    def mcp_base(self):
        return "http://%s:%d" % (self.host, self.mcp_port)


def default_dynamic_path():
    return os.environ.get("VM_BRIDGE_DYNAMIC") or os.path.join(
        os.path.dirname(os.path.abspath(__file__)), "dynamic_vms.json")


def load_vms(path=None, now=None):
    """Live VMs from the collector's registry; expired entries are ignored.

    Fail-closed: an empty/missing registry is an error, there is no static
    fallback - only collector-verified (mTLS + VMware ownership) VMs exist.
    """
    path = path or default_dynamic_path()
    now = time.time() if now is None else now
    try:
        with open(path, "r", encoding="utf-8") as fh:
            raw = json.load(fh)
    except OSError:
        raise BridgeError("no VM registered: registry %s not found (is collector.py running?)" % path)
    except ValueError as exc:
        raise BridgeError("registry %s is not valid JSON: %s" % (path, exc))
    vms = {}
    for item in raw.get("vms", []) if isinstance(raw, dict) else []:
        if not isinstance(item, dict):
            continue
        try:
            if float(item.get("expires_at", 0)) <= now:
                continue
            vm = VM(item)
        except (TypeError, ValueError, BridgeError):
            continue
        vms[vm.name] = vm
    if not vms:
        raise BridgeError("no VM registered: %s has no live entries (collector running? heartbeat ok?)" % path)
    return vms


# ---------------------------------------------------------------------------
# HTTP helpers
# ---------------------------------------------------------------------------

def _http(vm, method, url, data=None, headers=None, timeout=None):
    req = urllib.request.Request(url, data=data, method=method, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=timeout if timeout is not None else vm.timeout) as resp:
            return resp.status, resp.headers.get("Content-Type", ""), resp.read()
    except urllib.error.HTTPError as exc:
        body = exc.read()[:400].decode("utf-8", "replace")
        raise BridgeError("%s: HTTP %d from %s: %s" % (vm.name, exc.code, url, body.strip()))
    except (urllib.error.URLError, socket.timeout, TimeoutError, OSError) as exc:
        raise BridgeError("%s: cannot reach %s: %s" % (vm.name, url, exc))


# ---------------------------------------------------------------------------
# vm-agent backend (guest HTTP daemon on agent_port)
# ---------------------------------------------------------------------------

def agent_ping(vm, timeout=3.0):
    try:
        _, _, body = _http(vm, "GET", vm.agent_base + "/ping", timeout=timeout)
        return bool(json.loads(body.decode("utf-8", "replace")).get("ok"))
    except (BridgeError, ValueError):
        return False


def agent_cmd(vm, cmd, timeout=None):
    timeout = float(timeout or vm.timeout)
    payload = json.dumps({"cmd": cmd, "timeout": int(timeout)}).encode("utf-8")
    _, _, body = _http(vm, "POST", vm.agent_base + "/cmd", data=payload,
                       headers={"Content-Type": "application/json"}, timeout=timeout + 10)
    try:
        obj = json.loads(body.decode("utf-8", "replace"))
    except ValueError:
        raise BridgeError("%s: /cmd returned non-JSON body" % vm.name)
    if not isinstance(obj, dict) or "code" not in obj:
        raise BridgeError("%s: unexpected /cmd response" % vm.name)
    return {"code": obj.get("code"), "out": obj.get("out", ""), "err": obj.get("err", "")}


def agent_shot(vm):
    _, ctype, body = _http(vm, "GET", vm.agent_base + "/shot")
    if not ctype.startswith("image/"):
        raise BridgeError("%s: /shot returned %r" % (vm.name, ctype or "no content-type"))
    return ctype, body


# ---------------------------------------------------------------------------
# windows-mcp backend (SSE MCP, FastMCP legacy SSE: GET /sse + POST messages)
# ---------------------------------------------------------------------------

class McpSseSession:
    """One persistent MCP-over-SSE session with a VM's windows-mcp server."""

    def __init__(self, vm):
        self.vm = vm
        self._inbox = queue.Queue()
        self._next_id = 0
        self._id_lock = threading.Lock()
        self._ready = threading.Event()
        self._connect_error = None
        self._post_url = None
        self._conn = None
        self._reader = None
        self._closed = False
        self._init_lock = threading.RLock()
        self._initialized = False

    # -- connection ---------------------------------------------------------
    def _headers(self):
        headers = {}
        if self.vm.auth_key:
            headers["Authorization"] = "Bearer " + self.vm.auth_key
        return headers

    def _start(self):
        headers = self._headers()
        headers["Accept"] = "text/event-stream"
        try:
            conn = http.client.HTTPConnection(self.vm.host, self.vm.mcp_port, timeout=self.vm.timeout)
            conn.request("GET", self.vm.mcp_path, headers=headers)
            resp = conn.getresponse()
        except (OSError, socket.timeout, http.client.HTTPException) as exc:
            raise BridgeError("%s: cannot open MCP SSE stream: %s" % (self.vm.name, exc))
        if resp.status != 200:
            detail = resp.read()[:200].decode("utf-8", "replace").strip()
            conn.close()
            raise BridgeError("%s: MCP SSE GET %s -> HTTP %d %s" % (
                self.vm.name, self.vm.mcp_path, resp.status, detail))
        self._conn = conn
        self._reader = threading.Thread(target=self._read_loop, args=(resp,),
                                        name="mcp-sse-" + self.vm.name, daemon=True)
        self._reader.start()
        if not self._ready.wait(timeout=self.vm.timeout):
            raise BridgeError("%s: MCP SSE stream did not send an endpoint event" % self.vm.name)
        if self._connect_error:
            err, self._connect_error = self._connect_error, None
            raise BridgeError(err)

    def _read_loop(self, resp):
        event = None
        try:
            while True:
                raw = resp.readline()  # bytes, blocks until a line arrives
                if not raw:
                    break
                line = raw.decode("utf-8", "replace").rstrip("\r\n")
                if line.startswith("event:"):
                    event = line[6:].strip()
                elif line.startswith("data:"):
                    data = line[5:].strip()
                    if event == "endpoint" and data:
                        self._post_url = urllib.parse.urljoin(self.vm.mcp_base + "/", data)
                        self._ready.set()
                    elif event == "message" and data:
                        self._inbox.put(data)
                elif line == "":
                    event = None
        except (OSError, socket.timeout, http.client.HTTPException) as exc:
            if not self._ready.is_set():
                self._connect_error = "%s: MCP SSE stream failed: %s" % (self.vm.name, exc)
        finally:
            self._closed = True
            self._ready.set()
            self._inbox.put(None)

    # -- messaging ----------------------------------------------------------
    def _post(self, payload):
        body = json.dumps(payload).encode("utf-8")
        headers = self._headers()
        headers["Content-Type"] = "application/json"
        _http(self.vm, "POST", self._post_url, data=body, headers=headers)

    def rpc(self, method, params=None, timeout=None, _ensure=True):
        if _ensure:
            self._ensure()
        with self._id_lock:
            self._next_id += 1
            msg_id = self._next_id
        payload = {"jsonrpc": "2.0", "id": msg_id, "method": method}
        if params is not None:
            payload["params"] = params
        self._post(payload)
        deadline = time.time() + float(timeout or self.vm.timeout)
        while True:
            remaining = deadline - time.time()
            if remaining <= 0:
                raise BridgeError("%s: timeout waiting for %s response" % (self.vm.name, method))
            try:
                raw = self._inbox.get(timeout=remaining)
            except queue.Empty:
                raise BridgeError("%s: timeout waiting for %s response" % (self.vm.name, method))
            if raw is None:
                self._reset()
                raise BridgeError("%s: MCP SSE connection closed during %s" % (self.vm.name, method))
            try:
                obj = json.loads(raw)
            except ValueError:
                continue
            if obj.get("id") != msg_id:
                continue  # notification or stale response
            if "error" in obj:
                err = obj["error"] or {}
                raise BridgeError("%s: %s failed: %s" % (self.vm.name, method, err.get("message", err)))
            return obj.get("result") or {}

    def _notify(self, method, params=None):
        payload = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            payload["params"] = params
        self._post(payload)

    def _reset(self):
        self._closed = True
        try:
            if self._conn is not None:
                self._conn.close()
        except OSError:
            pass
        self._conn = None
        self._post_url = None
        self._initialized = False
        self._ready.clear()
        self._inbox = queue.Queue()

    def _ensure(self):
        with self._init_lock:
            if self._initialized and not self._closed:
                return
            if self._closed or self._conn is None:
                self._start()
            if not self._initialized:
                self._do_initialize()

    def _do_initialize(self):
        result = self.rpc("initialize", {
            "protocolVersion": DEFAULT_PROTOCOL,
            "capabilities": {},
            "clientInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
        }, _ensure=False)
        self._notify("notifications/initialized")
        self._initialized = True
        return result

    # -- MCP operations -----------------------------------------------------
    def list_tools(self):
        return self.rpc("tools/list", {}).get("tools", [])

    def call_tool(self, name, arguments=None):
        return self.rpc("tools/call", {"name": name, "arguments": arguments or {}})


_sessions = {}
_sessions_lock = threading.Lock()


def get_session(vm):
    with _sessions_lock:
        session = _sessions.get(vm.name)
        if session is None or session._closed:
            session = McpSseSession(vm)
            _sessions[vm.name] = session
        return session


def drop_session(vm):
    with _sessions_lock:
        session = _sessions.pop(vm.name, None)
    if session is not None:
        session._reset()


# ---------------------------------------------------------------------------
# Tool implementations
# ---------------------------------------------------------------------------

def tool_vm_list(ctx, args):
    vms = ctx.get_vms()
    rows = []
    for vm in vms.values():
        rows.append({
            "name": vm.name,
            "host": vm.host,
            "agent_port": vm.agent_port,
            "mcp_port": vm.mcp_port,
            "agent_up": agent_ping(vm),
            "mcp_auth": bool(vm.auth_key),
            "tags": vm.tags,
        })
    return [{"type": "text", "text": json.dumps({"vms": rows}, ensure_ascii=False, indent=2)}], False


def tool_vm_cmd(ctx, args):
    vm = ctx.require_vm(args)
    cmd = args.get("cmd")
    if not isinstance(cmd, str) or not cmd.strip():
        raise BridgeError("'cmd' must be a non-empty string")
    timeout = args.get("timeout")
    if timeout is not None:
        try:
            timeout = float(timeout)
        except (TypeError, ValueError):
            raise BridgeError("'timeout' must be a number of seconds")
        if not (1 <= timeout <= 3600):
            raise BridgeError("'timeout' must be between 1 and 3600 seconds")
    res = agent_cmd(vm, cmd, timeout)
    text = "exit=%s\n--- stdout ---\n%s\n--- stderr ---\n%s" % (res["code"], res["out"], res["err"])
    return [{"type": "text", "text": text}], False


def tool_vm_shot(ctx, args):
    vm = ctx.require_vm(args)
    ctype, body = agent_shot(vm)
    return [{"type": "image", "data": base64.b64encode(body).decode("ascii"), "mimeType": ctype}], False


def tool_vm_mcp_list(ctx, args):
    vm = ctx.require_vm(args)
    try:
        tools = get_session(vm).list_tools()
    except BridgeError:
        drop_session(vm)
        raise
    brief = [{"name": t.get("name"), "description": t.get("description", "")} for t in tools]
    return [{"type": "text", "text": json.dumps({"vm": vm.name, "tools": brief}, ensure_ascii=False, indent=2)}], False


def tool_vm_mcp_call(ctx, args):
    vm = ctx.require_vm(args)
    tool = args.get("tool")
    if not isinstance(tool, str) or not tool.strip():
        raise BridgeError("'tool' must be a non-empty string")
    arguments = args.get("arguments") or {}
    if not isinstance(arguments, dict):
        raise BridgeError("'arguments' must be an object")
    try:
        result = get_session(vm).call_tool(tool, arguments)
    except BridgeError:
        drop_session(vm)
        raise
    content = result.get("content")
    if not isinstance(content, list):
        content = [{"type": "text", "text": json.dumps(result, ensure_ascii=False)}]
    return content, bool(result.get("isError"))


# ---------------------------------------------------------------------------
# MCP tool registry
# ---------------------------------------------------------------------------

TOOL_DEFS = [
    {
        "name": "vm_list",
        "description": "List collector-verified registered VMs and probe each vm-agent (/ping).",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "vm_cmd",
        "description": "Run a PowerShell command inside the VM's interactive session via vm-agent and return exit code, stdout, stderr.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "vm": {"type": "string", "description": "VM name from the bridge registry"},
                "cmd": {"type": "string", "description": "PowerShell command to run in the guest"},
                "timeout": {"type": "integer", "minimum": 1, "maximum": 3600, "description": "Seconds (default: per-VM timeout)"},
            },
            "required": ["vm", "cmd"],
            "additionalProperties": False,
        },
    },
    {
        "name": "vm_shot",
        "description": "Capture a JPEG screenshot of the VM desktop via vm-agent.",
        "inputSchema": {
            "type": "object",
            "properties": {"vm": {"type": "string", "description": "VM name from the bridge registry"}},
            "required": ["vm"],
            "additionalProperties": False,
        },
    },
    {
        "name": "vm_mcp_list",
        "description": "List the tools that the VM's windows-mcp server exposes (UI automation: click/type/screenshot...).",
        "inputSchema": {
            "type": "object",
            "properties": {"vm": {"type": "string", "description": "VM name from the bridge registry"}},
            "required": ["vm"],
            "additionalProperties": False,
        },
    },
    {
        "name": "vm_mcp_call",
        "description": "Call one tool on the VM's windows-mcp server. Use vm_mcp_list first to see the available tool names and schemas.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "vm": {"type": "string", "description": "VM name from the bridge registry"},
                "tool": {"type": "string", "description": "Tool name on that VM's windows-mcp server"},
                "arguments": {"type": "object", "description": "Arguments object for that tool (default: {})"},
            },
            "required": ["vm", "tool"],
            "additionalProperties": False,
        },
    },
]

HANDLERS = {
    "vm_list": tool_vm_list,
    "vm_cmd": tool_vm_cmd,
    "vm_shot": tool_vm_shot,
    "vm_mcp_list": tool_vm_mcp_list,
    "vm_mcp_call": tool_vm_mcp_call,
}


# ---------------------------------------------------------------------------
# Server context & JSON-RPC dispatch
# ---------------------------------------------------------------------------

class Context:
    def __init__(self):
        self._vms = None
        self._lock = threading.Lock()

    def get_vms(self):
        with self._lock:
            if self._vms is None:
                self._vms = load_vms()
            return self._vms

    def require_vm(self, args):
        name = args.get("vm")
        if not isinstance(name, str) or not name:
            raise BridgeError("'vm' must be a non-empty string")
        vms = self.get_vms()
        if name not in vms:
            raise BridgeError("unknown vm %r; known: %s" % (name, ", ".join(sorted(vms))))
        return vms[name]


def _result(msg_id, result):
    return {"jsonrpc": "2.0", "id": msg_id, "result": result}


def _error(msg_id, code, message):
    return {"jsonrpc": "2.0", "id": msg_id, "error": {"code": code, "message": message}}


def handle_request(req, ctx):
    if not isinstance(req, dict) or req.get("jsonrpc") != "2.0" or "method" not in req:
        if isinstance(req, dict) and ("result" in req or "error" in req):
            return None  # response to a server-initiated request: not expected, ignore
        msg_id = req.get("id") if isinstance(req, dict) else None
        return _error(msg_id, -32600, "invalid request")

    method = req["method"]
    has_id = "id" in req
    msg_id = req.get("id")
    params = req.get("params") if isinstance(req.get("params"), dict) else {}

    if method == "initialize":
        client_proto = params.get("protocolVersion")
        proto = client_proto if isinstance(client_proto, str) and client_proto else DEFAULT_PROTOCOL
        return _result(msg_id, {
            "protocolVersion": proto,
            "capabilities": {"tools": {"listChanged": False}},
            "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
        })

    if method.startswith("notifications/"):
        return None

    if method == "ping":
        return _result(msg_id, {})

    if method == "tools/list":
        return _result(msg_id, {"tools": TOOL_DEFS})

    if method == "tools/call":
        name = params.get("name")
        handler = HANDLERS.get(name)
        if handler is None:
            return _error(msg_id, -32602, "unknown tool: %r" % (name,))
        args = params.get("arguments")
        if args is None:
            args = {}
        if not isinstance(args, dict):
            return _result(msg_id, {"content": [{"type": "text", "text": "error: 'arguments' must be an object"}], "isError": True})
        try:
            content, is_error = handler(ctx, args)
        except BridgeError as exc:
            content, is_error = [{"type": "text", "text": "error: %s" % exc}], True
        except Exception as exc:  # noqa: BLE001 - never let a tool crash the bridge
            log("internal error in %s: %r" % (name, exc))
            content, is_error = [{"type": "text", "text": "error: internal bridge error: %r" % (exc,)}], True
        return _result(msg_id, {"content": content, "isError": bool(is_error)})

    if not has_id:
        return None
    return _error(msg_id, -32601, "method not found: %s" % method)


def main():
    try:
        sys.stdin.reconfigure(encoding="utf-8", errors="replace")
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except AttributeError:
        pass
    ctx = Context()
    out = sys.stdout
    for line in sys.stdin:
        text = line.strip()
        if not text:
            continue
        try:
            req = json.loads(text)
        except ValueError as exc:
            resp = _error(None, -32700, "parse error: %s" % exc)
        else:
            resp = handle_request(req, ctx)
        if resp is not None:
            out.write(json.dumps(resp, ensure_ascii=False) + "\n")
            out.flush()


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        pass
