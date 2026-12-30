"""Opt-in checks and updates against a single, pinned Reality443 release."""

import contextlib
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import subprocess as sp
import sys
import tempfile
import urllib.parse
import urllib.request


R4_RELEASES = "https://github.com/Jsjismsk/Reality443/releases"
R4_LATEST_API = "https://api.github.com/repos/Jsjismsk/Reality443/releases/latest"
UPDATE_METADATA_ERROR = "The release metadata or checksum is invalid. No update was started."
UPDATE_NETWORK_ERROR = "Cannot reach the official release. Check your network and retry."
RELEASE_NUMBER = r"(?:0|[1-9][0-9]{0,8})\.(?:0|[1-9][0-9]{0,8})\.(?:0|[1-9][0-9]{0,8})"


class ReleaseRedirect(urllib.request.HTTPRedirectHandler):
    """Allow only HTTPS redirects to GitHub's release file hosts."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        dest = urllib.parse.urlsplit(newurl)
        if dest.scheme != "https" or dest.netloc not in {
            "github.com",
            "release-assets.githubusercontent.com",
            "objects.githubusercontent.com",
        }:
            raise ValueError("redirect")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


class ReleaseUpdates:
    def __init__(self, manager):
        self.m = manager

    @staticmethod
    def fetch(url, limit):
        request = urllib.request.Request(
            url,
            headers={"User-Agent": "Reality443-updater", "Cache-Control": "no-cache"},
        )
        with urllib.request.build_opener(ReleaseRedirect()).open(request, timeout=15) as response:
            if response.status != 200:
                raise OSError("HTTP")
            data = response.read(limit + 1)
        if not data or len(data) > limit:
            raise ValueError("size")
        return data

    @staticmethod
    def asset_names(tag):
        return ("components.json", "install.sh", f"Reality443-{tag}-offline.run")

    def metadata(self):
        try:
            release = json.loads(self.fetch(R4_LATEST_API, 1 << 20))
        except (OSError, http.client.HTTPException):
            # Public GitHub API rate limits can be shared by many VPSs. Only
            # transport failures use the official latest stable download URL.
            sums = self.fetch(R4_RELEASES + "/latest/download/SHA256SUMS", 8192)
            files = {}
            for line in sums.decode("ascii").splitlines():
                digest, name = line.split("  ")
                if name in files or not re.fullmatch("[0-9a-f]{64}", digest):
                    raise ValueError("manifest")
                files[name] = digest
            (tag,) = [
                hit[1]
                for key in files
                if (hit := re.fullmatch(rf"Reality443-(v{RELEASE_NUMBER})-offline\.run", key))
            ]
            if not set(self.asset_names(tag)) <= files.keys():
                raise ValueError("incomplete")
            return tag, files

        tag = release["tag_name"]
        if (
            not re.fullmatch("v" + RELEASE_NUMBER, tag)
            or release["draft"] is not False
            or release["prerelease"] is not False
            or release["html_url"] != f"{R4_RELEASES}/tag/{tag}"
        ):
            raise ValueError("release")
        files = {}
        for name in self.asset_names(tag):
            (asset,) = [a for a in release["assets"] if a["name"] == name]
            if (
                asset["state"] != "uploaded"
                or asset["browser_download_url"] != f"{R4_RELEASES}/download/{tag}/{name}"
                or not re.fullmatch("sha256:[0-9a-f]{64}", asset["digest"])
                or type(asset["size"]) is not int
                or asset["size"] <= 0
            ):
                raise ValueError("asset")
            files[name] = asset["digest"][7:]
        return tag, files

    def asset(self, tag, files, name):
        data = self.fetch(f"{R4_RELEASES}/download/{tag}/{name}", 512 * 1024)
        if hashlib.sha256(data).hexdigest() != files[name]:
            raise ValueError("checksum")
        return data

    def catalog(self, tag, files):
        items = json.loads(self.asset(tag, files, "components.json"))
        arch = self.m.bundle.release()
        programs = {}
        for key, expected in self.m.COMPONENTS.items():
            item = items[key]
            version = item["version"]
            if item["repo"] != expected["repo"] or not (
                version == "R4"
                if key.startswith("r4-")
                else re.fullmatch("v?" + RELEASE_NUMBER, version)
            ):
                raise ValueError("package")
            build = item["builds"][arch]["programs"]
            for name in expected["builds"][arch]["programs"]:
                digest = build[name]["sha256"]
                if not re.fullmatch("[0-9a-f]{64}", digest):
                    raise ValueError("component")
                programs[name] = (tag[1:] if version == "R4" else version, digest)
        return programs

    def installer(self, tag, files):
        data = self.asset(tag, files, "install.sh")
        package_hash = files[self.asset_names(tag)[2]]
        # Bind what the operator previewed to the exact catalog the installer
        # verifies inside the selected architecture's package.
        catalog_hash = files["components.json"]
        lines = data.splitlines()
        if (
            not data.startswith(b"#!/bin/sh\n# Reality443 | Linux\n")
            or f"version='{tag[1:]}'".encode() not in lines
            or f"full_sha='{package_hash}'".encode() not in lines
            or f"components_sha='{catalog_hash}'".encode() not in lines
        ):
            raise ValueError("version")
        return data

    def checked(self, fn, *args):
        try:
            return fn(*args)
        except (OSError, http.client.HTTPException):
            raise RuntimeError(self.m.tr(UPDATE_NETWORK_ERROR)) from None
        except (AttributeError, KeyError, TypeError, ValueError, RecursionError):
            raise RuntimeError(self.m.tr(UPDATE_METADATA_ERROR)) from None

    def compare(self, tag, files):
        m = self.m
        latest = tag[1:]
        local = tuple(map(int, m.VERSION.split(".")))
        remote = tuple(map(int, latest.split(".")))
        programs = self.checked(self.catalog, tag, files)
        available, rows = m.bundle.inventory_data()
        repair = False
        if local == remote and os.geteuid() == 0:
            if not available:
                repair = True
            else:
                try:
                    m.bundle.verify()
                except RuntimeError:
                    # A damaged payload can be restored by downloading the
                    # same release. Activation still requires a trusted store.
                    repair = True
        pending = False
        for row in rows:
            version, digest = programs[row["key"]]
            if local == remote and (row["sha256"], row["version"]) != (digest, version):
                raise RuntimeError(m.tr(UPDATE_METADATA_ERROR))
            row["latest"] = version
            row["changed"] = any(p["sha256"] != digest for p in row["installed"])
            pending |= row["changed"]
        return dict(
            current=m.VERSION,
            latest=latest,
            update_available=local < remote or (local == remote and (pending or repair)),
            newer_local=local > remote,
            repair=repair,
            offline=available,
            programs=rows,
        )

    def display(self, report):
        m = self.m
        m.field("Latest stable R4", "v" + report["latest"])
        rows = []
        for row in report["programs"]:
            current = ", ".join(
                m.tr("Unknown")
                if p["version"] == "unknown"
                else m.VERSION
                if p["version"] == "R4"
                else p["version"]
                for p in row["installed"]
            )
            rows.append(
                (
                    row["name"],
                    current or "–",
                    row["latest"],
                    "Update" if row["changed"] else ("Unchanged" if current else "Bundle only"),
                )
            )
        m.table(("Software", "Installed", "Latest bundle", "Action"), rows)
        if report["newer_local"]:
            m.warn("The local R4 version is newer. Downgrades are blocked.")
        elif report["repair"]:
            m.warn("Application cache repair required.")
        elif not report["update_available"]:
            m.ok("R4 and installed components are up to date.")

    def install(self, tag, files):
        m = self.m
        script = self.checked(self.installer, tag, files)
        # The verified installer acquires the R4 lock in its activation child.
        # Do not hold it while downloading or waiting for that child.
        with tempfile.TemporaryDirectory(prefix="r4-online-") as folder:
            path = Path(folder) / "install.sh"
            with path.open("xb") as output:
                output.write(script)
            result = sp.run(
                ["/bin/sh", str(path), "--upgrade"],
                env={
                    "R4_LANG": m.language,
                    "HOME": "/root",
                    "PATH": os.environ["PATH"],
                },
                stdin=sp.DEVNULL,
            )
            m.require(
                result.returncode == 0,
                m.tr("Online update failed. Check the preceding messages."),
            )
        live = m.bundle.bin_dir / "r443"
        failure = m.tr("Cannot verify the installed version. Run r4 version and r4 software --verify.")
        m.require(m.bundle.trusted(live), failure)
        for args in (["version"], ["software", "--verify", "--json"]):
            check = sp.run([str(live), *args], capture_output=True, timeout=180)
            m.require(check.returncode == 0, failure)
            if args[0] == "version":
                m.require(check.stdout.strip() == tag[1:].encode(), failure)
            else:
                try:
                    info = json.loads(check.stdout)
                    m.require(info["verified"] is True and info["release"] == tag[1:], failure)
                    m.require(
                        bool(info["programs"])
                        and all(
                            program["sha256"] == instance["sha256"]
                            for program in info["programs"]
                            for instance in program["installed"]
                        ),
                        failure,
                    )
                except (ValueError, KeyError, TypeError):
                    raise RuntimeError(failure) from None
        return live

    def run(self, *, interactive=False, apply=False, as_json=False):
        m = self.m
        if not as_json:
            m.banner("Check for online updates")
            m.field("Current R4", "v" + m.VERSION)
        with (
            m.busy("Checking release and installed components")
            if not as_json
            else contextlib.nullcontext()
        ):
            tag, files = self.checked(self.metadata)
            report = self.compare(tag, files)
        if as_json:
            print(json.dumps(report, ensure_ascii=False))
            return
        self.display(report)
        if not report["update_available"] or not (interactive or apply):
            return
        m.require(os.geteuid() == 0, m.tr("Run this command as root."))
        m.warn(
            "Keep configuration and data. Only affected services restart. Back up important data first."
        )
        if (
            interactive
            and m.choose(
                "Online update",
                {"1": "Update R4 and installed components", "0": "Back"},
            )
            != "1"
        ):
            return
        m.apps.require_independent_session()
        live = self.install(tag, files)
        m.ok("R4 version and bundled files verified.")
        if interactive:
            sys.stdout.flush()
            os.execv(str(live), [str(live), "menu"])
