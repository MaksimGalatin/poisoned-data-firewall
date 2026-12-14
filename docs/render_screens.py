# Renders docs/_out/*.txt (real command output) into terminal-style PNGs for the README.
from PIL import Image, ImageDraw, ImageFont
import os
F = ImageFont.truetype(r"C:\Windows\Fonts\consola.ttf", 20)
FB = ImageFont.truetype(r"C:\Windows\Fonts\consolab.ttf", 22)
JOBS = [("1_attacks.txt", "1_attacks.png", "pdfw attacks — 26 attacks in 6 languages, 10 honest tokens"),
        ("2_demo.txt", "2_agent_demo.png", "pdfw demo — naive agent vs protected agent"),
        ("3_check_bonk.txt", "3_live_check_bonk.png", "pdfw check — live BONK verdict with sources"),
        ("4_scan.txt", "4_scan_injection.png", "pdfw scan — injected metadata caught")]
here = os.path.dirname(os.path.abspath(__file__))
for src, out, title in JOBS:
    lines = [l[:170] for l in open(os.path.join(here, "_out", src), encoding="utf-8").read().rstrip().splitlines()[:46]]
    W = 1960; H = 100 + 28 * len(lines)
    im = Image.new("RGB", (W, H), (13, 17, 23)); d = ImageDraw.Draw(im)
    d.rectangle([0, 0, W, 50], fill=(22, 27, 34))
    for i, c in enumerate([(255, 95, 86), (255, 189, 46), (39, 201, 63)]):
        d.ellipse([18 + i * 26, 17, 34 + i * 26, 33], fill=c)
    d.text((110, 13), title, font=FB, fill=(201, 209, 217))
    y = 70
    for l in lines:
        u = l.upper(); col = (201, 209, 217)
        if " BLOCK " in u[:12] or u.startswith("BLOCK"): col = (255, 123, 114)
        elif " ALLOW " in u[:12] or u.startswith("ALLOW"): col = (126, 231, 135)
        elif u.startswith("HOLD") or " HOLD " in u[:12]: col = (255, 213, 79)
        d.text((24, y), l, font=F, fill=col); y += 28
    im.save(os.path.join(here, out)); print(out, im.size)
