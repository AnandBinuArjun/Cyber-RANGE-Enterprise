"""Release polish: compute real WCAG contrast ratios and remove unmeasured (fabricated) chart content from the dashboard."""

from __future__ import annotations

from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[2]


def lum(hex_color: str) -> float:
    h = hex_color.lstrip("#")
    rgb = [int(h[i : i + 2], 16) / 255 for i in (0, 2, 4)]
    lin = [c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4 for c in rgb]
    return 0.2126 * lin[0] + 0.7152 * lin[1] + 0.0722 * lin[2]


def ratio(a: str, b: str) -> float:
    la, lb = sorted((lum(a), lum(b)), reverse=True)
    return (la + 0.05) / (lb + 0.05)


if __name__ == "__main__":
    pairs = {
        "text on bg": ("#F2F0E9", "#090A0B"),
        "text on surface": ("#F2F0E9", "#141618"),
        "muted on bg": ("#9CA3AF", "#090A0B"),
        "muted on surface": ("#9CA3AF", "#141618"),
        "accent on bg": ("#FF6B35", "#090A0B"),
        "accent on surface": ("#FF6B35", "#141618"),
        "healthy on bg": ("#52E5B5", "#090A0B"),
        "healthy on surface": ("#52E5B5", "#141618"),
    }
    for name, (fg, bg) in pairs.items():
        print(f"CONTRAST {name}: {ratio(fg, bg):.2f}:1")

    server = ROOT / "apps/dashboard/server.mjs"
    src = server.read_text(encoding="utf-8")
    pattern = re.compile(
        r"\n\s*<!-- SVG Telemetry Ingestion.*?</svg>\s*</div>", re.DOTALL
    )
    replacement = (
        "\n            <p style=\"font-size:11.5px; color:var(--muted); margin:10px 0 0;\">"
        "Coverage counts are derived from repository fixtures only. "
        "No latency or time-series metric is displayed until real, measured telemetry exists.</p>"
    )
    new_src, n = pattern.subn(replacement, src)
    print("SPARKLINE_BLOCKS_REMOVED:", n)
    server.write_text(new_src, encoding="utf-8")
