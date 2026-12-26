"""Cell-aware terminal layout shared by the source and standalone manager."""

import shutil
import unicodedata


def screen_width():
    return max(16, min(108, shutil.get_terminal_size((80, 24)).columns - 1))


def plain_text(value):
    # Terminal controls and bidi overrides have no place in node labels.
    return "".join(
        c if c.isprintable() or c == "\u200d" else " " for c in str(value)
    ).strip()


def glyphs(text):
    """Group combining characters, flag pairs and joined emoji when wrapping."""
    cluster, size = "", 0
    for c in text:
        n = ord(c)
        flag = 0x1F1E6 <= n <= 0x1F1FF
        if cluster and (unicodedata.category(c) in ("Mn", "Me")
                        or c == "\u200d" or 0x1F3FB <= n <= 0x1F3FF):
            cluster += c
            if c == "\ufe0f":
                size = 2
        elif cluster and (cluster.endswith("\u200d") or (
            flag and len(cluster) == 1 and 0x1F1E6 <= ord(cluster) <= 0x1F1FF
        )):
            cluster += c
            size = 2
        else:
            if cluster:
                yield cluster, size
            cluster = c
            size = 2 if unicodedata.east_asian_width(c) in "WF" else 1
    if cluster:
        yield cluster, size


def cell_width(value):
    return sum(size for _, size in glyphs(value))


def wrap_cells(text, columns):
    """Prefer word breaks but never discard a long domain, IPv6 or command."""
    if cell_width(text) <= columns:
        return [text]
    result = []
    line = ""
    used = 0
    for char, cells in glyphs(text):
        if line and used + cells > columns:
            split = line.rfind(" ")
            if split > 0 and char != " ":
                result.append(line[:split])
                line = line[split + 1:]
                used = cell_width(line)
            if used + cells > columns:
                result.append(line.rstrip())
                line, used = "", 0
        if line or char != " ":
            line += char
            used += cells
    if line:
        result.append(line)
    return result or [""]
