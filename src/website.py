"""Offline public-suffix lookup and the built-in static website."""

import base64
import functools
import html
import io
import ipaddress
from pathlib import Path
import zipfile
import zlib


# Replaced at build time. Only unpack the website when it is needed.
BUNDLED_SITE = None
BUNDLED_SUFFIXES = None


@functools.lru_cache(maxsize=1)
def public_suffix_rules():
    if BUNDLED_SUFFIXES is None:
        body = Path(__file__).with_name("public_suffix_list.dat").read_text()
    else:
        body = zlib.decompress(base64.b64decode(BUNDLED_SUFFIXES)).decode("ascii")
    return frozenset(line for line in body.splitlines() if line and not line.startswith("//"))


def site_brand(domain):
    """Return the label immediately before the longest matching public suffix."""
    name = domain.strip().lower().rstrip(".")
    try:
        ipaddress.ip_address(name)
    except ValueError:
        pass
    else:
        return "Landscape"
    labels = name.split(".")
    rules = public_suffix_rules()
    length = 1
    for i in range(len(labels)):
        suffix = ".".join(labels[i:])
        if "!" + suffix in rules:
            length = len(labels) - i - 1
            break
        if suffix in rules:
            length = max(length, len(labels) - i)
        if i > 0 and "*." + suffix in rules:
            length = max(length, len(labels) - i + 1)
    if len(labels) <= length:
        return "Landscape"
    label = labels[-length - 1]
    if label.startswith("xn--"):
        try:
            decoded = label.encode("ascii").decode("idna")
            if all(c.isalnum() or c == "-" for c in decoded):
                label = decoded
        except UnicodeError:
            pass
    return " ".join(s.capitalize() for s in label.split("-") if s) or "Landscape"


def site_documents(domain, html_only=False):
    brand = html.escape(site_brand(domain)).encode("utf-8")
    if BUNDLED_SITE is None:
        if __package__:
            from .site_build import compile_site
        else:
            from site_build import compile_site
        originals = compile_site()
    else:
        with zipfile.ZipFile(io.BytesIO(base64.b64decode(BUNDLED_SITE))) as archive:
            originals = {key: archive.read(key) for key in archive.namelist()
                         if not html_only or key.endswith(".html")}
    return {path: body.replace(b"@@BRAND@@", brand) if path.endswith(".html") else body
            for path, body in originals.items() if not html_only or path.endswith(".html")}


def create_gallery(folder, domain):
    for rel, data in site_documents(domain).items():
        target = folder / rel
        for parent in target.relative_to(folder).parents:
            if parent != Path("."):
                (folder / parent).mkdir(mode=0o755, parents=True, exist_ok=True)
                (folder / parent).chmod(0o755)
        with target.open("xb") as stream:
            stream.write(data)
        target.chmod(0o644)
