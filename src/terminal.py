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


# Six ASCII rows, no external font, terminal queries or subprocesses.
# Both cuts align the rising strokes and stay one cell wide in CJK locales.
_WORDMARK = (
    r"     ____                   __  _   __            __ __    __ __    _____",
    r"    / __ \  ___   ____ _   / / (_) / /_  __  __  / // /   / // /   /__  /",
    r"   / /_/ / / _ \ / __ `/  / / / / / __/ / / / / / // /_  / // /_    /_ <",
    r"  / _, _/ /  __// /_/ /  / / / / / /_  / /_/ / /__  __/ /__  __/  ___/ /",
    r" /_/ |_|  \___/ \__,_/  /_/ /_/  \__/  \__, /    /_/      /_/    /____/",
    r"                                      /____/",
)
_MONOGRAM = (
    r"     ____     __ __    __ __    _____",
    r"    / __ \   / // /   / // /   /__  /",
    r"   / /_/ /  / // /_  / // /_    /_ <",
    r"  / _, _/  /__  __/ /__  __/  ___/ /",
    r" /_/ |_|     /_/      /_/    /____/",
)


def logo_lines(width, available, colors):
    """Use the largest mark that fits above the current set of actions."""
    for shape in (_WORDMARK, _MONOGRAM, ("Reality443",)):
        span = max(map(len, shape))
        if span <= width and len(shape) <= available:
            break
    else:
        return []
    margin = " " * min(2, (width - span) // 2)
    lines = []
    for row, line in enumerate(shape):
        if not colors:
            lines.append(margin + line)
            continue
        parts = [margin]
        previous = None
        for x, char in enumerate(line):
            # Offset the ramp along the slant rather than across the strokes.
            pos = min(span - 1, x + row)
            tone = colors[round(pos * (len(colors) - 1) / (span - 1))]
            if char != " " and tone != previous:
                parts.append("\033[" + tone + "m")
                previous = tone
            parts.append(char)
        lines.append("".join(parts) + "\033[0m")
    return lines
