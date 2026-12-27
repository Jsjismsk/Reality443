"""Exercise Caddy, Xray and optional shadowsocks-rust on loopback only."""

import contextlib
import http.client
import json
import os
from pathlib import Path
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import time
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from src import manager as m

HOST = "site.example.org"
LOCAL = "127.0.0.1"


def loopback_port(used, udp=False):
    while True:
        with socket.socket() as s:
            s.bind((LOCAL, 0))
            port = s.getsockname()[1]
            if port in used:
                continue
            if udp:
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                    try:
                        sock.bind((LOCAL, port))
                    except OSError:
                        continue
            used.add(port)
            return port


@contextlib.contextmanager
def running(args, port):
    proc = subprocess.Popen(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for _ in range(100):
            if proc.poll() is not None:
                raise RuntimeError("Test process stopped during startup")
            try:
                with socket.create_connection((LOCAL, port), timeout=0.2):
                    break
            except OSError:
                time.sleep(0.05)
        else:
            raise RuntimeError("Local listener did not start")
        yield
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=4)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()


def request(port, path, tls=True):
    with socket.create_connection((LOCAL, port), timeout=5) as raw:
        with (ssl.create_default_context().wrap_socket(raw, server_hostname=HOST)
              if tls else raw) as s:
            s.sendall(f"GET {path} HTTP/1.1\r\nHost: {HOST}\r\nConnection: close\r\n\r\n".encode())
            r = http.client.HTTPResponse(s)
            r.begin()
            return r.status, r.headers, r.read()


def check_client(d, program, items):
    # Keep validation offline. The production template also references
    # geodata, which a fresh Mihomo installation may download automatically.
    template = """proxy-groups:
- name: Verify
  type: select
  proxies:
  - __ALL_PROXIES__
rules:
- MATCH,Verify
"""
    for label, proxies in (
        ("local", [m.mihomo_proxy_from_client(c) for c, _ in items]),
        ("import", [m.uri_to_mihomo(m.link_for(c)) for c, _ in items]),
    ):
        cfg = d / (label + ".yaml")
        cfg.write_text(m.render_mihomo_yaml(proxies, template))
        if subprocess.run(
            [program, "-t", "-d", d, "-f", cfg], capture_output=True, timeout=30
        ).returncode:
            raise RuntimeError(f"Mihomo rejected {label} configuration")
        print("Mihomo", label, "OK")


def check_vision(d, program, c, web, cert):
    """Test actual Vision streams with Mihomo, including the URI import path."""
    profiles = [m.mihomo_proxy_from_client(c), m.uri_to_mihomo(m.link_for(c))]
    for proxy in profiles:
        assert proxy["flow"] == "xtls-rprx-vision"
    # Avoid launching two clients when the two exports are identical.
    for proxy in profiles[:1] if profiles[0] == profiles[1] else profiles:
        check_mihomo_request(d, program, proxy, web, cert)
    if m.profile(c) in m.ENC_MODES:
        # Negative control: a direct connection would pass this check too.
        # Without the flow the server must reject the old client.
        stale = profiles[0].copy()
        del stale["flow"]
        check_mihomo_request(d, program, stale, web, cert, reject=True)


def check_mihomo_request(d, program, proxy, web, cert, *, reject=False):
    port = loopback_port({web, proxy["port"]})
    login = "test:" + os.urandom(16).hex()
    api_port = loopback_port({port, web, proxy["port"]})
    api_secret = os.urandom(24).hex()
    config = {
        "external-controller": f"{LOCAL}:{api_port}", "secret": api_secret,
        "socks-port": port, "allow-lan": False, "bind-address": LOCAL,
        "authentication": [login], "log-level": "error", "mode": "rule",
        "proxies": [dict(proxy, name="Verify", server=LOCAL)], "rules": ["MATCH,Verify"],
    }
    cfg = d / "vision.yaml"
    cfg.write_text(json.dumps(config))
    with running([program, "-d", d, "-f", cfg], port):
        # The SOCKS listener can be accepting connections while the provider
        # is still starting. Confirm that the actual test proxy is registered.
        deadline = time.monotonic() + 8
        while time.monotonic() < deadline:
            control = http.client.HTTPConnection(LOCAL, api_port, timeout=1)
            try:
                control.request("GET", "/proxies/Verify", headers={"Authorization": "Bearer " + api_secret})
                response = control.getresponse()
                if response.status == 200 and json.loads(response.read())["name"] == "Verify":
                    break
            except (OSError, http.client.HTTPException):
                pass
            finally:
                control.close()
            time.sleep(0.05)
        else:
            raise RuntimeError("Mihomo did not make the test node available")
        result = subprocess.run([
            "curl", "--disable", "-fsS", "--noproxy", "", "--max-time", "10",
            "--socks5", f"{LOCAL}:{port}", "--proxy-user", login,
            "--cacert", cert, "--resolve", f"{HOST}:{web}:{LOCAL}", f"https://{HOST}:{web}/",
        ], capture_output=True, timeout=15)
        if reject:
            if result.returncode == 0:
                raise RuntimeError("Mihomo reached the test site without Vision")
        elif result.returncode or result.stdout != (d / "www/index.html").read_bytes():
            raise RuntimeError(f"Mihomo failed the Vision transfer (curl {result.returncode})")


def exercise(d, caddy, xray, mihomo=None, ssserver=None, sslocal=None):
    cert, key = d / "site.crt", d / "site.key"
    subprocess.run([
        "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
        "-keyout", key, "-out", cert, "-subj", f"/CN={HOST}",
        "-addext", f"subjectAltName=DNS:{HOST}",
    ], check=True, capture_output=True)
    os.environ.update(SSL_CERT_FILE=str(cert), XDG_DATA_HOME=str(d), XDG_CONFIG_HOME=str(d))
    (d / "xray").symlink_to(xray)
    used = set()
    web, plain, http_backend = [loopback_port(used) for _ in range(3)]
    alternate, alternate_backend = loopback_port(used), loopback_port(used)
    items = []
    for mode in m.LABELS:
        port = 443 if mode in ("x25519", "xhttp") else loopback_port(used, udp=True)
        items.append(m.make_pair(HOST, xray, mode, port=port, hop_range=""))
    items.append(m.make_pair(HOST, xray, "xhttp", port=alternate, name="XHTTP high port"))
    if mihomo:
        check_client(d, mihomo, items)
    # Exercise a server-side landing route without publishing its credentials.
    ss = next(c for c, _ in items if m.profile(c) == "ss2022")
    landing = m.link_for(ss).replace("@" + HOST + ":", "@" + LOCAL + ":")
    items.append(m.make_pair(HOST, xray, "socks5", port=loopback_port(used), exit_ss=landing))
    if ssserver:
        items.append(m.make_pair(HOST, xray, "ws-enc", port=loopback_port(used), exit_ss=landing))
        items.append(m.make_pair(HOST, xray, "ss2022", port=loopback_port(used, udp=True), exit_ss=landing))
    m.render(d, HOST, xray, items)
    assert landing not in (d / "client.txt").read_text()
    m.prepare_caddy(d, caddy)
    # Only substitute loopback test addresses, the temp root and an offline
    # certificate. Keep the generated routing, headers and TLS settings.
    cfg = json.loads((d / "caddy.json").read_text().replace("/opt/reality443", str(d))
                     .replace("127.0.0.1:18443", f"{LOCAL}:{http_backend}")
                     .replace("127.0.0.1:18444", f"{LOCAL}:{alternate_backend}"))
    assert cfg["apps"]["tls"]["certificates"]["automate"] == [HOST]
    cfg["apps"]["tls"] = {"certificates": {"load_files": [
        {"certificate": str(cert), "key": str(key)}
    ]}}
    for server in cfg["apps"]["http"]["servers"].values():
        ports = {":80": plain, "127.0.0.1:8443": web, f":{alternate}": alternate}
        server["listen"] = [f"{LOCAL}:{ports[item]}" for item in server["listen"]]
        server["automatic_https"] = {"disable": True}
        if f"{LOCAL}:{plain}" not in server["listen"]:
            server["tls_connection_policies"] = [{}]
    (d / "local.json").write_text(json.dumps(cfg))
    feed = "/sub-" + "a" * 64
    (d / "subscriptions" / feed[1:]).write_bytes(b"proxies: []\n")
    for name in (".env", "test.key", "sub-backup"):
        (d / "www" / name).write_bytes(b"fixture")
    config = json.loads((d / "xray.json").read_text())
    # The real direct outbound blocks private destinations by default.
    # Permit just the temporary test site in this isolated configuration.
    config["outbounds"][0]["settings"]["firewall"].insert(
        0, {"action": "allow", "ip": [LOCAL], "port": str(web)}
    )
    public = loopback_port(used)
    for (client, _), ib in zip(items, config["inbounds"]):
        ib["listen"] = LOCAL
        if ib["port"] == 443:
            ib["port"] = client["port"] = public
        if ib["port"] == 18443:
            ib["port"], client["port"] = http_backend, web
        elif ib["port"] == 18444:
            ib["port"] = alternate_backend
        stream = ib["streamSettings"]
        if "realitySettings" in stream:
            stream["realitySettings"]["target"] = f"{LOCAL}:{web}"
        if "tlsSettings" in stream:
            stream["tlsSettings"]["certificates"] = [
                {"certificateFile": str(cert), "keyFile": str(key)}
            ]
    (d / "xray.json").write_text(json.dumps(config))
    if ssserver:
        (d / "ssserver").symlink_to(ssserver)
        (d / "sslocal").symlink_to(sslocal)
        # In this fixture Rust can reach only loopback. Xray limits the
        # destination further to the one temporary HTTPS port above.
        runner = d / "ss_runtime.py"
        fixture = m.SS_RUNTIME.replace(
            "127.0.0.0/8\n",
            f"[outbound_block_all]\n[outbound_allow_list]\n{LOCAL}/32\n[outbound_block_list]\n",
            1,
        )
        assert fixture != m.SS_RUNTIME
        runner.write_text(fixture)
        with patch.object(m, "SS_RUNTIME", fixture):
            m.check_core(d, xray, config)
        service = [sys.executable, "-I", runner]
    else:
        m.sub([xray, "run", "-test", "-c", d / "xray.json"])
        service = [xray, "run", "-c", d / "xray.json"]
    with running([caddy, "run", "--config", d / "local.json"], web), running(service, public):
        for port in [web] + [c["port"] for c, _ in items if m.profile(c) in m.REALITY_MODES]:
            m.page(HOST, port)
            m.check_h2(HOST, port)
        m.check_redirect(HOST, plain)
        code, headers, body = request(public, feed)
        assert code == 200 and body == b"proxies: []\n"
        assert headers["Cache-Control"] == "private, no-store"
        assert headers["Content-Disposition"] == 'inline; filename="subscription.yaml"'
        for path in ("/.env", "/test.key", "/sub-backup", "/sub-" + "b" * 64):
            code, headers, body = request(public, path)
            assert code == 404 and "Content-Disposition" not in headers and not body
        assert request(plain, feed, False)[0] == 404
        assert all(request(alternate, path)[0] == 404 for path in ("/", feed))
        assert request(plain, "/gallery", False)[1]["Location"] == f"https://{HOST}/gallery"
        print("Site, TLS, HTTP redirect and subscription isolation OK")
        failed = []
        for c, _ in items:
            mode = m.profile(c)
            if c.get("r4-exit-ss"):
                mode += " → SS2022"
            try:
                outbound = m.outbound(c)
                tls = outbound.get("streamSettings", {}).get("tlsSettings")
                if tls is not None:
                    tls["certificates"] = [{"certificateFile": str(cert), "usage": "verify"}]
                with patch.object(m, "outbound", return_value=outbound), patch.object(m, "say"):
                    m.verify_proxy(c, [(LOCAL, web, HOST, "/", 200)])
                if mihomo and m.profile(c) in m.VISION_MODES:
                    check_vision(d, mihomo, c, web, cert)
                    print("Mihomo Vision", mode, "OK")
                if c["type"] == "ss" and c.get("r4-exit-ss"):
                    # The Rust SS-to-SS route must not expose a direct UDP path.
                    assert m.mihomo_proxy_from_client(c)["udp"] is False
                    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as udp:
                        udp.bind((LOCAL, c["port"]))
                print(mode, "OK")
            except Exception as e:
                print(mode, "FAILED", m.human_error(e))
                failed.append(mode)
        if failed:
            raise SystemExit("Failed local checks: " + ", ".join(failed))


if __name__ == "__main__":
    if (len(sys.argv) not in (3, 4, 6) or not shutil.which("openssl")
            or len(sys.argv) >= 4 and not shutil.which("curl")):
        raise SystemExit(
            "Usage: python3 tools/check-local.py CADDY XRAY [MIHOMO [SSSERVER SSLOCAL]] (requires openssl, curl with Mihomo)"
        )
    os.umask(0o077)
    with tempfile.TemporaryDirectory() as tmp, patch.object(m, "root", Path(tmp)):
        exercise(Path(tmp), *[Path(p).resolve(strict=True) for p in sys.argv[1:]])
