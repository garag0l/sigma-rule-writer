#!/usr/bin/env python3
"""Regenerate docs/demo.svg from a real run of the generator.

    python3 docs/make_demo.py

Standard library only. The SVG shows exactly what the command prints, so the
picture can never drift from the tool.
"""
import os
import re
import subprocess
import sys
from xml.sax.saxutils import escape

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
IDEAS = [
    "powershell launched with an encoded command (-enc)",
    "aws cloudtrail ConsoleLogin without MFA",
]
KEY = "#79c0ff"       # yaml keys
STR = "#a5d6ff"       # scalar values
LEVEL = {"critical": "#ff7b72", "high": "#e3b341", "medium": "#d2a8ff", "low": "#56d364"}
FG, MUTED, BG, BAR = "#e6edf3", "#8b949e", "#0d1117", "#161b22"
CHAR_W, LINE_H, PAD, FONT = 8.4, 20, 18, 14
KEY_RE = re.compile(r"^(\s*)([A-Za-z0-9_.|]+):(.*)$")


def render_line(text):
    """Return a list of (fill, bold, chunk) for one YAML line."""
    m = KEY_RE.match(text)
    if not m:
        return [(MUTED, False, text)]
    indent, key, rest = m.groups()
    parts = [(FG, False, indent), (KEY, True, key + ":")]
    val = rest.strip()
    if val:
        colour = LEVEL.get(val.lower(), STR) if key == "level" else STR
        parts.append((colour, False, " " + val))
    return parts


def main():
    rows = []  # list of lists of (fill, bold, chunk); prompts are a single bold chunk
    for idea in IDEAS:
        rows.append([(FG, True, '$ python3 scripts/sigma_from_text.py "%s"' % idea)])
        res = subprocess.run([sys.executable, "scripts/sigma_from_text.py", idea],
                             cwd=ROOT, capture_output=True, text=True)
        for raw in res.stdout.rstrip("\n").split("\n"):
            rows.append(render_line(raw))
        rows.append([(FG, False, "")])
    rows.pop()

    def width_of(row):
        return sum(len(c[2]) for c in row)

    width = int(PAD * 2 + CHAR_W * max(width_of(r) for r in rows))
    top = 44
    height = top + LINE_H * len(rows) + PAD
    out = [
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %d %d" width="%d" role="img" '
        'aria-label="A plain-English detection idea turned into a Sigma rule by sigma_from_text.py">' % (width, height, width),
        '<rect width="100%%" height="100%%" rx="10" fill="%s"/>' % BG,
        '<rect width="100%%" height="32" rx="10" fill="%s"/><rect y="20" width="100%%" height="12" fill="%s"/>' % (BAR, BAR),
        '<circle cx="20" cy="16" r="6" fill="#ff5f56"/><circle cx="40" cy="16" r="6" fill="#ffbd2e"/><circle cx="60" cy="16" r="6" fill="#27c93f"/>',
        '<g font-family="ui-monospace,SFMono-Regular,Menlo,Consolas,\'Liberation Mono\',monospace" font-size="%d" xml:space="preserve">' % FONT,
    ]
    for i, row in enumerate(rows):
        y = top + LINE_H * i + FONT
        x = PAD
        spans = []
        for fill, bold, chunk in row:
            if chunk == "":
                continue
            weight = ' font-weight="bold"' if bold else ""
            spans.append('<tspan x="%d" y="%d" fill="%s"%s>%s</tspan>'
                         % (x, y, fill, weight, escape(chunk)) if False
                         else '<tspan fill="%s"%s>%s</tspan>' % (fill, weight, escape(chunk)))
            x += int(len(chunk) * CHAR_W)
        if spans:
            out.append('<text x="%d" y="%d">%s</text>' % (PAD, y, "".join(spans)))
    out.append("</g></svg>")
    path = os.path.join(ROOT, "docs", "demo.svg")
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(out) + "\n")
    print("wrote %s (%d rows, %dx%d)" % (os.path.relpath(path, ROOT), len(rows), width, height))


if __name__ == "__main__":
    main()
