#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""End-to-end tests for vm-bridge: mock guest daemons + real stdio MCP server.

Run from the repository root:
    python -m unittest discover -s host/vm-bridge/tests -v
"""

import base64
import json
import os
import queue
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

SERVER_PY = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "server.py")


class MockGuest:
    """One HTTP server playing both vm-agent (8001) and windows-mcp SSE (8000)."""

    def __init__(self):
        self.mcp_queue = queue.Queue()
        self.mcp_tools = [
            {"name": "Click", "description": "click UI element", "inputSchema": {"type": "object"}},
            {"name": "Type", "description": "type text", "inputSchema": {"type": "object"}},
        ]
        guest = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *args):
                pass

            def _json(self, obj, code=200):
                body = json.dumps(obj).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            # ---- vm-agent -------------------------------------------------
            def do_GET(self):
                if self.path == "/ping":
                    return self._json({"ok": True})
                if self.path == "/shot":
                    body = b"\xff\xd8\xff\xe0FAKEJPEG"
                    self.send_response(200)
                    self.send_header("Content-Type", "image/jpeg")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                if self.path.startswith("/sse"):
                    if self.headers.get("Authorization") != "Bearer test-key":
                        return self._json({"error": "unauthorized"}, 401)
                    self.send_response(200)
                    self.send_header("Content-Type", "text/event-stream")
                    self.send_header("Cache-Control", "no-cache")
                    self.end_headers()
                    self.wfile.write(b"event: endpoint\ndata: /messages/?session_id=t1\n\n")
                    self.wfile.flush()
                    while True:
                        try:
                            msg = guest.mcp_queue.get(timeout=15)
                        except queue.Empty:
                            break
                        if msg is None:
                            break
                        frame = ("event: message\ndata: %s\n\n" % msg).encode("utf-8")
                        self.wfile.write(frame)
                        self.wfile.flush()
                    return
                return self._json({"err": "not found"}, 404)

            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(length) if length else b""
                if self.path == "/cmd":
                    try:
                        req = json.loads(raw.decode("utf-8"))
                    except ValueError:
                        return self._json({"code": -1, "out": "", "err": "bad json"})
                    return self._json({"code": 0, "out": "ran: %s\n" % req.get("cmd", ""), "err": ""})
                if self.path.startswith("/messages"):
                    if self.headers.get("Authorization") != "Bearer test-key":
                        return self._json({"error": "unauthorized"}, 401)
                    try:
                        req = json.loads(raw.decode("utf-8"))
                    except ValueError:
                        return self._json({"error": "bad json"}, 400)
                    self.send_response(202)
                    self.send_header("Content-Length", "2")
                    self.end_headers()
                    self.wfile.write(b"ok")
                    method = req.get("method")
                    if method == "notifications/initialized":
                        return
                    msg_id = req.get("id")
                    if method == "initialize":
                        resp = {"jsonrpc": "2.0", "id": msg_id, "result": {
                            "protocolVersion": req.get("params", {}).get("protocolVersion", "2024-11-05"),
                            "capabilities": {"tools": {}},
                            "serverInfo": {"name": "mock-windows-mcp", "version": "0"}}}
                    elif method == "tools/list":
                        resp = {"jsonrpc": "2.0", "id": msg_id, "result": {"tools": guest.mcp_tools}}
                    elif method == "tools/call":
                        p = req.get("params", {})
                        text = "called %s %s" % (p.get("name"), json.dumps(p.get("arguments", {}), sort_keys=True))
                        resp = {"jsonrpc": "2.0", "id": msg_id, "result": {
                            "content": [{"type": "text", "text": text}], "isError": False}}
                    else:
                        resp = {"jsonrpc": "2.0", "id": msg_id,
                                "error": {"code": -32601, "message": "unknown method"}}
                    guest.mcp_queue.put(json.dumps(resp))
                    return
                return self._json({"err": "not found"}, 404)

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    def close(self):
        self.mcp_queue.put(None)
        self.httpd.shutdown()
        self.httpd.server_close()


class BridgeClient:
    def __init__(self, proc):
        self.proc = proc
        self.next_id = 0

    def send(self, method, params=None):
        self.next_id += 1
        req = {"jsonrpc": "2.0", "id": self.next_id, "method": method}
        if params is not None:
            req["params"] = params
        self.proc.stdin.write(json.dumps(req) + "\n")
        self.proc.stdin.flush()
        line = self.proc.stdout.readline()
        if not line:
            raise AssertionError("bridge exited: %s" % self.proc.stderr.read())
        return json.loads(line)

    def call_tool(self, name, arguments):
        resp = self.send("tools/call", {"name": name, "arguments": arguments})
        return resp["result"]


class BridgeTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.guest = MockGuest()
        cls.tmp = tempfile.TemporaryDirectory()
        dyn = os.path.join(cls.tmp.name, "dynamic_vms.json")
        with open(dyn, "w", encoding="utf-8") as fh:
            json.dump({"vms": [{
                "name": "mock", "host": "127.0.0.1",
                "agent_port": cls.guest.port, "mcp_port": cls.guest.port,
                "auth_key": "test-key", "timeout": 10,
                "expires_at": time.time() + 3600,
            }]}, fh)
        env = dict(os.environ, VM_BRIDGE_DYNAMIC=dyn, PYTHONIOENCODING="utf-8")
        cls.proc = subprocess.Popen(
            [sys.executable, "-u", SERVER_PY],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, encoding="utf-8", env=env)
        cls.client = BridgeClient(cls.proc)
        init = cls.client.send("initialize", {
            "protocolVersion": "2024-11-05", "capabilities": {},
            "clientInfo": {"name": "test", "version": "0"}})
        assert init["result"]["serverInfo"]["name"] == "vm-bridge", init
        cls.proc.stdin.write(json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}) + "\n")
        cls.proc.stdin.flush()

    @classmethod
    def tearDownClass(cls):
        try:
            cls.proc.stdin.close()
        except Exception:
            pass
        cls.proc.terminate()
        try:
            cls.proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            cls.proc.kill()
        cls.guest.close()
        cls.tmp.cleanup()

    def test_initialize_echoes_protocol(self):
        self.assertEqual(self.client.next_id, 1)

    def test_tools_list(self):
        resp = self.client.send("tools/list", {})
        names = [t["name"] for t in resp["result"]["tools"]]
        self.assertEqual(names, ["vm_list", "vm_cmd", "vm_shot", "vm_mcp_list", "vm_mcp_call"])

    def test_vm_list_probes_agent(self):
        res = self.client.call_tool("vm_list", {})
        self.assertFalse(res["isError"])
        data = json.loads(res["content"][0]["text"])
        self.assertEqual(len(data["vms"]), 1)
        self.assertEqual(data["vms"][0]["name"], "mock")
        self.assertTrue(data["vms"][0]["agent_up"])

    def test_vm_cmd(self):
        res = self.client.call_tool("vm_cmd", {"vm": "mock", "cmd": "echo hi"})
        self.assertFalse(res["isError"], res)
        text = res["content"][0]["text"]
        self.assertIn("exit=0", text)
        self.assertIn("ran: echo hi", text)

    def test_vm_shot_returns_image(self):
        res = self.client.call_tool("vm_shot", {"vm": "mock"})
        self.assertFalse(res["isError"], res)
        item = res["content"][0]
        self.assertEqual(item["type"], "image")
        self.assertEqual(item["mimeType"], "image/jpeg")
        self.assertTrue(base64.b64decode(item["data"]).startswith(b"\xff\xd8"))

    def test_vm_mcp_list_and_call(self):
        res = self.client.call_tool("vm_mcp_list", {"vm": "mock"})
        self.assertFalse(res["isError"], res)
        tools = json.loads(res["content"][0]["text"])["tools"]
        self.assertIn("Click", [t["name"] for t in tools])
        res = self.client.call_tool("vm_mcp_call", {
            "vm": "mock", "tool": "Click", "arguments": {"x": 1, "y": 2}})
        self.assertFalse(res["isError"], res)
        self.assertIn("called Click", res["content"][0]["text"])
        self.assertIn('"x": 1', res["content"][0]["text"])

    def test_unknown_vm_is_tool_error(self):
        res = self.client.call_tool("vm_cmd", {"vm": "nope", "cmd": "echo hi"})
        self.assertTrue(res["isError"])
        self.assertIn("unknown vm", res["content"][0]["text"])

    def test_unknown_method(self):
        resp = self.client.send("bogus/method", {})
        self.assertEqual(resp["error"]["code"], -32601)

    def test_malformed_frame_gets_parse_error(self):
        self.proc.stdin.write("this is not json\n")
        self.proc.stdin.flush()
        resp = json.loads(self.proc.stdout.readline())
        self.assertEqual(resp["error"]["code"], -32700)


if __name__ == "__main__":
    unittest.main(verbosity=2)
