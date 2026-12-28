"""REALITY handshake names, verified upstreams and shared HTTPS listeners."""

import errno
import http.client
import ipaddress
import socket
import ssl
import urllib.parse


class RealityTargets:
    external = "r4-reality-target"
    redirect = "r4-reality-redirect"
    pinned = "r4-reality-address"
    router = "r4-reality-sni"
    backend = "r4-reality-web"
    upstream = "r4-reality-external"
    wrong = "The REALITY endpoint, SNI and fallback settings are inconsistent."
    private = "The target must resolve only to public addresses outside this server."
    failed = "Cannot verify the external HTTPS site. Check DNS, its certificate and its response to GET /."
    unsupported = "The external REALITY site must support TLS 1.3, HTTP/2 and a valid HTTPS certificate."

    def __init__(self, manager):
        self.m = manager

    def require(self, condition, reason=None):
        self.m.require(condition, self.m.tr(reason or self.wrong))

    def prompt(self):
        m = self.m
        m.say("The server address is where clients connect. The REALITY name is used for TLS.")
        mode = m.choose("REALITY website", {
            "1": "Own domain · serve the local website",
            "2": "External domain · forward the TLS handshake",
            "3": "Own domain on 443 · redirect browser visits",
            "0": "Back",
        })
        if mode == "0":
            return None
        if mode == "1":
            return {}
        if mode == "2":
            m.say("Choose a public HTTPS site with TLS 1.3 and HTTP/2. Its DNS must not point here.")
            m.say("Fallback passes TLS through. The browser address stays the same.")
            return {"reality_target": m.prompt_value("External REALITY domain", m.host)}
        m.say("The entry domain must point here. Only ordinary web visits redirect. Paths and queries are not forwarded.")
        m.say("A browser that uses a bare IP or a different TLS name may reject the certificate before any redirect.")
        redirect = m.prompt_value("Destination domain for HTTPS redirect", m.host)
        sni = m.choose("REALITY handshake name", {
            "1": "Use my entry domain", "2": "Use the redirect destination as external SNI", "0": "Back",
        })
        if sni == "0":
            return None
        return {"redirect_domain": redirect, **({"reality_target": redirect} if sni == "2" else {})}

    def configure(self, client, inbound, domain, target="", redirect=""):
        self.require(self.m.profile(client) in self.m.REALITY_MODES)
        for key, value in ((self.external, target), (self.redirect, redirect)):
            if value:
                self.require(isinstance(value, str))
                name = self.m.host(value)
                self.require(name != domain, "The external domain must differ from your server address.")
                client[key] = name
            else:
                client.pop(key, None)
        client.pop(self.pinned, None)
        sni = client.get(self.external) or self.m.host(domain)
        if redirect:
            self.require(client["port"] == 443, "Browser redirects require a REALITY listener on TCP 443.")
            self.m.host(domain)
        client["servername"] = sni
        stream = inbound["streamSettings"]
        stream["realitySettings"]["serverNames"] = [sni]
        if client["network"] == "xhttp":
            client["xhttp-opts"]["host"] = stream["xhttpSettings"]["host"] = sni

    @classmethod
    def redirect_for(cls, clients):
        return next((c[cls.redirect] for c in clients if c.get(cls.redirect) and c["port"] == 443), "")

    def active_redirect(self):
        root = self.m.root
        return self.redirect_for(self.m.clients(root)) if (root / "client.yaml").is_file() else ""

    @staticmethod
    def public_ip(address):
        ip = ipaddress.ip_address(address)
        return (ip.is_global and not ip.is_multicast and not ip.is_reserved and not ip.is_unspecified
                and not ip.is_loopback and not ip.is_link_local and not getattr(ip, "ipv4_mapped", None)
                and "%" not in str(ip))

    def addresses(self, name, endpoint):
        self.require(self.m.host(name) == name and name != endpoint, self.private)
        try:
            rows = socket.getaddrinfo(name, 443, 0, socket.SOCK_STREAM)
            addresses = list(dict.fromkeys(item[4][0] for item in rows))
            self.require(addresses, self.failed)
            # A server behind 1:1 NAT may not have its public IP on an
            # interface. Check the advertised endpoint as well as local binds.
            server_ips = ({row[4][0] for row in socket.getaddrinfo(endpoint, 443, 0, socket.SOCK_STREAM)}
                          if self.m.is_domain(endpoint) else {endpoint})
            self.require(server_ips and not server_ips.intersection(addresses), self.private)
            # Reject mixed public/private answers and any address assigned to
            # this machine before contacting even the first candidate.
            for address in addresses:
                self.require(self.public_ip(address), self.private)
                family = socket.AF_INET6 if ":" in address else socket.AF_INET
                try:
                    with socket.socket(family, socket.SOCK_STREAM) as probe:
                        probe.bind((address, 0))
                except OSError as exc:
                    if exc.errno in (errno.EADDRNOTAVAIL, errno.EAFNOSUPPORT):
                        continue
                    raise
                raise RuntimeError(self.m.tr(self.private))
            return addresses
        except (OSError, ValueError, UnicodeError):
            raise RuntimeError(self.m.tr(self.failed)) from None

    def check_https(self, name, address, port, *, reality=True, endpoint=""):
        # No proxy environment, redirects, user credentials or existing cookies.
        # TLS always uses the intended SNI, including when testing loopback.
        context = ssl.create_default_context()
        if reality:
            context.minimum_version = ssl.TLSVersion.TLSv1_3
            context.set_alpn_protocols(["h2"])
            with socket.create_connection((address, port), timeout=5) as sock:
                with context.wrap_socket(sock, server_hostname=name) as tls:
                    self.require(tls.selected_alpn_protocol() == "h2", self.unsupported)
        context.set_alpn_protocols(["http/1.1"])
        with socket.create_connection((address, port), timeout=5) as sock:
            with context.wrap_socket(sock, server_hostname=name) as tls:
                tls.sendall(("GET / HTTP/1.1\r\nHost: " + name + "\r\nConnection: close\r\n\r\n").encode("ascii"))
                with http.client.HTTPResponse(tls) as response:
                    response.begin()
                    self.require(200 <= response.status < 400, self.failed)
                    if 300 <= response.status < 400:
                        location = response.getheader("Location") or ""
                        dest = urllib.parse.urlsplit(urllib.parse.urljoin("https://" + name + "/", location))
                        self.require(dest.scheme == "https" and dest.hostname and dest.hostname != endpoint
                                     and location and not (dest.hostname == name and dest.path in ("", "/")
                                                          and not dest.query), self.failed)

    def resolve(self, name, endpoint, *, reality):
        m = self.m
        addresses = self.addresses(name, endpoint)
        # Try the resolver's preferred address first and include the other
        # family early on machines with partial IPv6 connectivity.
        first = addresses[0]
        opposite = next((ip for ip in addresses if (":" in ip) != (":" in first)), None)
        if opposite:
            addresses.remove(opposite)
            addresses.insert(1, opposite)
        reason = self.unsupported if reality else self.failed
        with m.busy("Verify the external HTTPS site"):
            for address in addresses[:4]:
                try:
                    self.check_https(name, address, 443, reality=reality, endpoint=endpoint)
                    return address
                except RuntimeError as exc:
                    reason = str(exc)
                except (OSError, ValueError, http.client.HTTPException):
                    continue
        raise RuntimeError(m.tr(reason))

    def validate(self, client, inbound, domain, *, saved=False):
        m = self.m
        target, redirect = client.get(self.external), client.get(self.redirect)
        self.require(bool(target or redirect) and client["server"] == domain)
        for name in (target, redirect):
            if name:
                self.require(isinstance(name, str) and m.host(name) == name and name != domain,
                             "The external domain must differ from your server address.")
        self.require(not target or target != client.get("r4-relay-host"),
                     "The external REALITY site cannot be the front-end relay.")
        self.require(not redirect or (client["port"] == 443 and m.is_domain(domain)),
                     "Browser redirects require a REALITY listener on TCP 443.")
        if saved and target:
            address = client.get(self.pinned)
            self.require(isinstance(address, str) and self.public_ip(address) and address != domain, self.private)
        sni = target or domain
        stream = inbound["streamSettings"]
        self.require(client["servername"] == sni and stream["security"] == "reality"
                     and stream["realitySettings"]["serverNames"] == [sni])
        if client["network"] == "xhttp":
            self.require(client["xhttp-opts"]["host"] == sni == stream["xhttpSettings"]["host"])

    def prepare(self, items, domain, local_names):
        checked = {}
        for client, inbound in items:
            target, redirect = client.get(self.external), client.get(self.redirect)
            if not (target or redirect):
                continue
            self.require(self.m.profile(client) in self.m.REALITY_MODES)
            self.validate(client, inbound, domain)
            for name, reality in ((target, True), (redirect, False)):
                if not name:
                    continue
                self.require(name not in local_names, self.private)
                if (name, reality) not in checked and (name, True) not in checked:
                    checked[name, reality] = self.resolve(name, domain, reality=reality)
                if reality:
                    client[self.pinned] = checked[name, True]

    def destination(self, client):
        return self.m._format_netloc(client[self.pinned], 443)

    def shared(self, client, port):
        # A single extra loopback-only inbound handles the original TLS
        # ClientHello. Only the exact external name can reach the pinned
        # target. All other names stay on local Caddy, including ACME,
        # panel links and subscriptions. Neither destination is client-set.
        self.require(type(port) is int and 18443 <= port <= 18499)
        helper = {
            "tag": self.router, "listen": "127.0.0.1", "port": port,
            "protocol": "dokodemo-door",
            "settings": {"network": "tcp", "address": "127.0.0.1", "port": 8443},
            "streamSettings": {"network": "tcp", "sockopt": {"acceptProxyProtocol": True}},
            "sniffing": {"enabled": True, "destOverride": ["tls"], "routeOnly": True},
        }
        outbounds = [
            {"tag": self.upstream, "protocol": "freedom", "settings": {"redirect": self.destination(client)}},
            {"tag": self.backend, "protocol": "freedom",
             "settings": {"redirect": "127.0.0.1:8443", "proxyProtocol": 1}},
        ]
        rules = [
            {"inboundTag": [self.router], "domain": ["full:" + client[self.external]], "outboundTag": self.upstream},
            {"inboundTag": [self.router], "outboundTag": self.backend},
        ]
        return helper, outbounds, rules

    def split_inbounds(self, model, clients, domain, web):
        inbounds = model["inbounds"]
        self.require(isinstance(inbounds, list))
        mixed = next((c for c in clients if web and c.get(self.external) and c["port"] == 443), None)
        if mixed:
            self.require(len(inbounds) == len(clients) + 1)
            helper = inbounds[-1]
            expected, outbounds, rules = self.shared(mixed, helper["port"])
            self.require(helper == expected and model["routing"]["rules"][:2] == rules
                         and model["outbounds"][-2:] == outbounds)
            inbounds = inbounds[:-1]
        for client, inbound in zip(clients, inbounds):
            if not (client.get(self.external) or client.get(self.redirect)):
                continue
            self.require(self.m.profile(client) in self.m.REALITY_MODES)
            self.validate(client, inbound, domain, saved=True)
            settings = inbound["streamSettings"]["realitySettings"]
            if client is mixed:
                self.require(settings["target"] == "127.0.0.1:" + str(helper["port"]) and settings["xver"] == 1)
            elif client.get(self.external):
                self.require(settings["target"] == self.destination(client) and settings["xver"] == 0)
            else:
                self.require(settings["target"] == "127.0.0.1:8443" and settings["xver"] == 1)
        return inbounds

    def check_fallback(self, client):
        try:
            self.check_https(client[self.external], "127.0.0.1", client["port"], endpoint=client["server"])
        except (OSError, ValueError, RuntimeError, http.client.HTTPException):
            raise RuntimeError(self.m.tr("REALITY fallback failed on TCP {port}. Check the target or run r4 refresh.")
                               .format(port=client["port"])) from None

    @staticmethod
    def redirect_block(name, paths):
        # A fixed Location with no path or query prevents leaking links and
        # panel tokens to a target. Existing XHTTP paths must reach Caddy.
        excluded = ("        not path " + " ".join(p + "*" for p in paths) + "\n") if paths else ""
        return ("""    @r4_browser {
        method GET HEAD
        not path_regexp (?i)(^|/)([.]|sub-)|[.](env|key|pem|bak|sql|swp)$
""" + excluded + """    }
    handle @r4_browser {
        header Cache-Control "no-store"
        redir https://""" + name + """/ 302
    }
""")
