"""Interaction-session VM command & screenshot HTTP daemon.

Runs inside the VM as a logon scheduled task so it lives in session 1
(the visible desktop session) as Administrator.  Exposes:

  POST /cmd   {"cmd": "<powershell command>", "timeout": 60}
      -> {"code": N, "out": "...", "err": "..."}
  GET  /shot  -> JPEG bytes of the primary desktop
  GET  /ping  -> {"ok": true}

No JSON parsing dependency: the body is parsed with a small tolerant
scanner (handles escaped quotes/newlines).
"""
import base64
import http.server
import io
import json
import os
import re
import socket
import socketserver
import ssl
import subprocess
import sys
import threading
import time
import urllib.request

HOST = "0.0.0.0"
PORT = 8001
PS = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"


def _read_json(body):
    try:
        return json.loads(body.decode("utf-8", "replace") or "{}")
    except Exception:
        return {}


def _run_ps(cmd, timeout):
    try:
        p = subprocess.run(
            [PS, "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", cmd],
            capture_output=True, timeout=timeout,
        )
        return p.returncode, p.stdout.decode("utf-8", "replace"), p.stderr.decode("utf-8", "replace")
    except subprocess.TimeoutExpired:
        return -2, "", "timeout after %ss" % timeout
    except Exception as e:  # noqa: BLE001
        return -1, "", repr(e)


SHOT_PS = r"""
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
$b=[System.Windows.Forms.Screen]::PrimaryScreen.Bounds
$bmp=New-Object System.Drawing.Bitmap $b.Width,$b.Height
$g=[System.Drawing.Graphics]::FromImage($bmp)
$g.CopyFromScreen($b.Location,[System.Drawing.Point]::Empty,$b.Size)
$ms=New-Object System.IO.MemoryStream
$enc=[System.Drawing.Imaging.ImageCodecInfo]::GetImageEncoders() | Where-Object { $_.MimeType -eq 'image/jpeg' }
$ep=New-Object System.Drawing.Imaging.EncoderParameters 1
$ep.Param[0]=New-Object System.Drawing.Imaging.EncoderParameter ([System.Drawing.Imaging.Encoder]::Quality,60L)
$bmp.Save($ms,$enc,$ep)
[Convert]::ToBase64String($ms.ToArray())
$g.Dispose(); $bmp.Dispose(); $ms.Dispose()
"""


class Handler(http.server.BaseHTTPRequestHandler):
    server_version = "vmcmd/1.0"

    def log_message(self, *a):  # quiet
        pass

    def _send(self, code, data, ctype="application/json"):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        try:
            self.wfile.write(data)
        except Exception:
            pass

    def do_GET(self):
        if self.path.startswith("/ping"):
            self._send(200, b'{"ok":true}')
            return
        if self.path.startswith("/shot"):
            rc, out, err = _run_ps(SHOT_PS, 60)
            if rc != 0:
                self._send(500, json.dumps({"err": err[-500:], "out": out[-300:]}).encode())
                return
            try:
                raw = base64.b64decode("".join(out.split()))
                self._send(200, raw, "image/jpeg")
            except Exception as e:  # noqa: BLE001
                self._send(500, json.dumps({"err": repr(e)}).encode())
            return
        self._send(404, b'{"err":"not found"}')

    def do_POST(self):
        if not self.path.startswith("/cmd"):
            self._send(404, b'{"err":"not found"}')
            return
        try:
            n = int(self.headers.get("Content-Length", "0"))
        except Exception:
            n = 0
        body = self.rfile.read(n) if n else b""
        obj = _read_json(body)
        cmd = obj.get("cmd", "")
        try:
            timeout = int(obj.get("timeout", 60))
        except Exception:
            timeout = 60
        if not cmd:
            self._send(400, b'{"code":-3,"out":"","err":"empty cmd"}')
            return
        rc, out, err = _run_ps(cmd, timeout)
        data = json.dumps({"code": rc, "out": out, "err": err}).encode("utf-8")
        self._send(200, data)


class ThreadedServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


# ---------------------------------------------------------------------------
# Optional heartbeat to the host-side vm-bridge collector (mTLS).
#
# Enabled by environment variables (see setup-windows-mcp.ps1 / README):
#   VM_BRIDGE_COLLECTOR  https://<host-only-ip>:8787
#   VM_BRIDGE_VM_ID      vm-id matching the client certificate SAN + .vmx name
#   VM_BRIDGE_PKI_DIR    optional; defaults to %USERPROFILE%\.windows-mcp\pki
#   VM_BRIDGE_CA / VM_BRIDGE_CERT / VM_BRIDGE_KEY  optional explicit paths
#   VM_BRIDGE_MCP_PORT   optional, default 8000
#   VM_BRIDGE_HEARTBEAT_INTERVAL  optional, default 30 s
#   VM_BRIDGE_PKI_PASSWORD  optional, only if the client key is encrypted
# ---------------------------------------------------------------------------

def _mcp_auth_key():
    cfg = os.path.join(os.path.expanduser("~"), ".windows-mcp", "config.toml")
    try:
        with open(cfg, "r", encoding="utf-8") as fh:
            text = fh.read()
    except OSError:
        return ""
    match = re.search(r'(?m)^\s*auth_key\s*=\s*"([^"]*)"', text)
    return match.group(1) if match else ""


def heartbeat_once(agent_port):
    collector = os.environ.get("VM_BRIDGE_COLLECTOR", "").rstrip("/")
    pki_dir = os.environ.get("VM_BRIDGE_PKI_DIR",
                             os.path.join(os.path.expanduser("~"), ".windows-mcp", "pki"))
    ca = os.environ.get("VM_BRIDGE_CA", os.path.join(pki_dir, "ca.crt"))
    cert = os.environ.get("VM_BRIDGE_CERT", os.path.join(pki_dir, "client.crt"))
    key = os.environ.get("VM_BRIDGE_KEY", os.path.join(pki_dir, "client.key"))
    ctx = ssl.create_default_context(cafile=ca)
    ctx.load_cert_chain(cert, key, password=os.environ.get("VM_BRIDGE_PKI_PASSWORD") or None)
    body = json.dumps({
        "vm_id": os.environ.get("VM_BRIDGE_VM_ID", ""),
        "agent_port": agent_port,
        "mcp_port": int(os.environ.get("VM_BRIDGE_MCP_PORT", "8000")),
        "auth_key": _mcp_auth_key(),
    }).encode("utf-8")
    req = urllib.request.Request(collector + "/heartbeat", data=body, method="POST",
                                 headers={"Content-Type": "application/json"})
    # use our mTLS context (client cert + private CA), and bypass any system/env proxy
    https = urllib.request.HTTPSHandler(context=ctx)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), https)
    with opener.open(req, timeout=10) as resp:
        resp.read()


def _heartbeat_loop(agent_port):
    while True:
        try:
            heartbeat_once(agent_port)
        except Exception as exc:  # noqa: BLE001 - keep trying, log to stderr
            sys.stderr.write("heartbeat error: %r\n" % (exc,))
            sys.stderr.flush()
        time.sleep(float(os.environ.get("VM_BRIDGE_HEARTBEAT_INTERVAL", "30")))


def main():
    port = int(sys.argv[1]) if len(sys.argv) > 1 else PORT
    if os.environ.get("VM_BRIDGE_COLLECTOR") and os.environ.get("VM_BRIDGE_VM_ID"):
        threading.Thread(target=_heartbeat_loop, args=(port,), daemon=True).start()
    srv = ThreadedServer((HOST, port), Handler)
    srv.serve_forever()


if __name__ == "__main__":
    main()
