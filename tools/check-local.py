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
    if m.profile(c) == "enc":
        # Negative control: a direct connection would pass this check too.
        # Without the flow the server must reject the old client.
        stale = profiles[0].copy()
        del stale["flow"]
        check_mihomo_request(d, program, stale, web, cert, reject=True)


def wait_for_mihomo(port, login, probe):
    # Mihomo can accept SOCKS connections before its providers and rules
    # finish loading. Verify a distinct, loopback-only DIRECT route first.
    user, password = login.encode().split(b":", 1)
    auth = bytes((1, len(user))) + user + bytes((len(password),)) + password
    request = b"\x05\x01\x00\x01" + socket.inet_aton(LOCAL) + probe.getsockname()[1].to_bytes(2, "big")
    marker = os.urandom(24)
    probe.settimeout(0.4)
    deadline = time.monotonic() + 6
    while time.monotonic() < deadline:
        try:
            with socket.create_connection((LOCAL, port), timeout=0.5) as sock:
                sock.sendall(b"\x05\x01\x02")
                if m.readn(sock, 2) != b"\x05\x02":
                    raise RuntimeError("SOCKS authentication unavailable")
                sock.sendall(auth)
                if m.readn(sock, 2) != b"\x01\x00":
                    raise RuntimeError("SOCKS login failed")
                sock.sendall(request)
                if m.readn(sock, 2) != b"\x05\x00":
                    raise RuntimeError("SOCKS connect failed")
                sock.sendall(marker)
                with probe.accept()[0] as received:
                    received.settimeout(0.5)
                    if m.readn(received, len(marker)) == marker:
                        return
        except (OSError, RuntimeError):
            time.sleep(0.05)
    raise RuntimeError("Mihomo did not initialize its loopback test route")


def check_mihomo_request(d, program, proxy, web, cert, *, reject=False):
    with socket.socket() as probe:
        probe.bind((LOCAL, 0))
        probe.listen()
        mihomo_transfer(d, program, proxy, web, cert, probe, reject)


def mihomo_transfer(d, program, proxy, web, cert, probe, reject):
    probe_port = probe.getsockname()[1]
    port = loopback_port({web, proxy["port"], probe_port})
    login = "test:" + os.urandom(16).hex()
    config = {
        "socks-port": port, "allow-lan": False, "bind-address": LOCAL,
        "authentication": [login], "log-level": "error", "mode": "rule",
        "proxies": [dict(proxy, name="Verify", server=LOCAL)],
        "rules": [f"AND,((IP-CIDR,{LOCAL}/32,no-resolve),(DST-PORT,{probe_port})),DIRECT", "MATCH,Verify"],
    }
    cfg = d / "vision.yaml"
    cfg.write_text(json.dumps(config))
    with running([program, "-d", d, "-f", cfg], port):
        wait_for_mihomo(port, login, probe)
        # The actual TLS transfer is performed exactly once, even for
        # the negative control where a missing Vision flow must fail.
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
    web, plain, legacy = [loopback_port(used) for _ in range(3)]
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
        items.append(m.make_pair(HOST, xray, "ss2022", port=loopback_port(used, udp=True), exit_ss=landing))
    m.render(d, HOST, xray, items)
    assert landing not in (d / "client.txt").read_text()
    m.prepare_caddy(d, caddy)
    # Only substitute loopback test addresses, the temp root and an offline
    # certificate. Keep the generated routing, headers and TLS settings.
    cfg = json.loads((d / "caddy.json").read_text().replace("/opt/reality443", str(d))
                     .replace("127.0.0.1:18443", f"{LOCAL}:{legacy}")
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
            ib["port"], client["port"] = legacy, web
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
                if mihomo and mode in m.VISION_MODES:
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


def exercise_reality(d, caddy, xray, mihomo=None):
    """Verify real TLS fallback, browser redirects and authenticated clients without external traffic."""
    target = "public.example.org"
    cert, key = d / "lab.crt", d / "lab.key"
    subprocess.run([
        "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
        "-keyout", key, "-out", cert, "-subj", f"/CN={HOST}",
        "-addext", f"subjectAltName=DNS:{HOST},DNS:{target}",
    ], check=True, capture_output=True)
    os.environ.update(SSL_CERT_FILE=str(cert), XDG_DATA_HOME=str(d), XDG_CONFIG_HOME=str(d))
    used = {443, 8443, *range(18443, 18500)}
    web, plain, origin, destination, public, router, legacy = [loopback_port(used) for _ in range(7)]
    pin = "93.184.216.101"
    sample = b"local test response"
    for scenario in ("direct", "shared", "owned-redirect"):
        folder = d / scenario
        folder.mkdir()
        (folder / "xray").symlink_to(xray)
        shared = scenario != "direct"
        endpoint = HOST if shared else "192.0.2.19"
        modes = m.REALITY_MODES if not shared else ("xhttp-mlkem" if scenario == "shared" else "x25519",)
        items = [m.make_pair(endpoint, xray, mode, port=loopback_port(used) if i else 443,
                             reality_target=target if scenario != "owned-redirect" else "",
                             redirect_domain=target if shared else "") for i, mode in enumerate(modes)]
        if shared:
            items.append(m.make_pair(endpoint, xray, "xhttp", port=443))
        with patch.object(m, "root", folder), patch.object(m.targets, "resolve", return_value=pin):
            # The fixture replaces these placeholders with ephemeral ports
            # before starting Xray. Existing host listeners are never touched.
            m.render(folder, endpoint, xray, items, web=shared, build_home=False,
                     reusable_xhttp={18443, 18444})
            assert m.pairs(folder) == items
            if mihomo:
                check_client(folder, mihomo, items)
            (folder / "www").mkdir()
            (folder / "www/index.html").write_bytes(sample)
            feed = "/sub-" + "c" * 64
            if shared:
                (folder / "subscriptions" / feed[1:]).write_bytes(b"proxies: []\n")
                m.prepare_caddy(folder, caddy)
                cfg = json.loads((folder / "caddy.json").read_text().replace("/opt/reality443", str(folder))
                                 .replace("127.0.0.1:18443", f"{LOCAL}:{legacy}"))
                assert cfg["apps"]["tls"]["certificates"]["automate"] == [HOST]
                servers = cfg["apps"]["http"]["servers"]
                for server in servers.values():
                    ports = {":80": plain, "127.0.0.1:8443": web}
                    server["listen"] = [f"{LOCAL}:{ports[item]}" for item in server["listen"]]
                    server["automatic_https"] = {"disable": True}
                    if f"{LOCAL}:{plain}" not in server["listen"]:
                        server["tls_connection_policies"] = [{}]
            else:
                assert not m.web_enabled(folder)
                cfg = {"admin": {"disabled": True}, "apps": {"http": {"servers": {}}}}
                servers = cfg["apps"]["http"]["servers"]
            cfg["apps"]["tls"] = {"certificates": {"load_files": [
                {"certificate": str(cert), "key": str(key)}
            ]}}
            for host, port, content in [(target, origin, "external fallback"), (HOST, destination, sample.decode())]:
                servers[host] = {
                    "listen": [f"{LOCAL}:{port}"], "automatic_https": {"disable": True},
                    "tls_connection_policies": [{}], "protocols": ["h1", "h2"],
                    "routes": [{"match": [{"host": [host]}],
                                "handle": [{"handler": "static_response", "body": content}]}],
                }
            (folder / "lab.json").write_text(json.dumps(cfg))
            model = json.loads((folder / "xray.json").read_bytes())
            model["outbounds"][0]["settings"]["firewall"].insert(
                0, {"action": "allow", "ip": [LOCAL], "port": str(destination)})
            for (client, _), ib in zip(items, model["inbounds"]):
                ib["listen"] = LOCAL
                if m.profile(client) == "xhttp":
                    ib["port"], client["port"] = legacy, web
                    continue
                if ib["port"] == 443:
                    ib["port"] = client["port"] = public
                real = ib["streamSettings"]["realitySettings"]
                addr = real["target"]
                if addr == pin + ":443":
                    assert real["xver"] == 0
                    real["target"] = f"{LOCAL}:{origin}"
                else:
                    assert real["xver"] == 1
                    assert addr == ("127.0.0.1:18444" if scenario == "shared" else "127.0.0.1:8443")
                    real["target"] = f"{LOCAL}:{router if scenario == 'shared' else web}"
            if scenario == "shared":
                helper = model["inbounds"][-1]
                assert helper["listen"] == LOCAL and helper["port"] == 18444
                helper["port"], helper["settings"]["port"] = router, web
                for outbound, port in zip(model["outbounds"][-2:], [origin, web]):
                    outbound["settings"]["redirect"] = f"{LOCAL}:{port}"
            (folder / "lab-xray.json").write_text(json.dumps(model))
            with running([caddy, "run", "--config", folder / "lab.json"], origin), \
                    running([xray, "run", "-c", folder / "lab-xray.json"], public):
                if shared:
                    m.page(HOST, public)
                    m.check_h2(HOST, public)
                    code, headers, _ = request(public, "/any?secret=must-not-leak")
                    assert code == 302 and headers["Location"] == "https://" + target + "/"
                    assert headers["Referrer-Policy"] == "no-referrer"
                    assert request(public, feed)[::2] == (200, b"proxies: []\n")
                    for path in ("/sub-invalid", "/.env", "/test.key", "/sub-" + "d" * 64):
                        assert request(public, path)[0] == 404
                    assert request(plain, feed, False)[0] == 404
                    m.check_redirect(HOST, plain)
                for c, _ in items:
                    if c.get(m.targets.external):
                        m.targets.check_fallback(c)
                    outbound = m.outbound(c)
                    tls = outbound.get("streamSettings", {}).get("tlsSettings")
                    if tls is not None:
                        tls["certificates"] = [{"certificateFile": str(cert), "usage": "verify"}]
                        outbound["settings"]["port"] = public
                    with patch.object(m, "outbound", return_value=outbound), patch.object(m, "say"):
                        m.verify_proxy(c, [(LOCAL, destination, HOST, "/", 200)])
                    if mihomo and m.profile(c) in m.REALITY_MODES:
                        check_vision(folder, mihomo, c, destination, cert)
                    print("REALITY", scenario, m.profile(c), "OK")


if __name__ == "__main__":
    if (len(sys.argv) not in (3, 4, 6) or not shutil.which("openssl")
            or len(sys.argv) >= 4 and not shutil.which("curl")):
        raise SystemExit(
            "Usage: python3 tools/check-local.py CADDY XRAY [MIHOMO [SSSERVER SSLOCAL]] (requires openssl, curl with Mihomo)"
        )
    os.umask(0o077)
    with tempfile.TemporaryDirectory() as tmp, patch.object(m, "root", Path(tmp)):
        exercise(Path(tmp), *[Path(p).resolve(strict=True) for p in sys.argv[1:]])
        exercise_reality(Path(tmp), *[Path(p).resolve(strict=True) for p in sys.argv[1:4]])
