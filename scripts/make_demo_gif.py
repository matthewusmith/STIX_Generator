"""Re-record docs/workbench-demo.gif, the Workbench tour shown in the README.

    .venv\\Scripts\\python.exe scripts\\make_demo_gif.py

What it does, with no API calls:

1. Finds your finished Workbench run of the fictional Glass Heron report
   (data/notional_reports/01-glass-heron-maritime-espionage.txt) under data/workbench/.
   No such run yet? Submit that report in the Workbench once (a normal, paid extraction).
2. Copies it into a temporary folder and resets the copy to the model's original
   extraction with no review marks, so the GIF never shows your own edits. Your real
   data/ folder is only read.
3. Starts a throwaway Workbench server on that copy, has scripts/record_demo.js click
   through the UI in headless Chromium, and stops the server.
4. Converts the video to a GIF sized for GitHub (under its ~10 MB inline limit).

Needs Node.js with Playwright (npm install -g playwright, then npx playwright install
chromium) and ffmpeg on PATH. The tour clicks named items in the Glass Heron extraction,
so it's specific to that report.
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REPORT_NAME = "01-glass-heron-maritime-espionage.txt"
GIF_PATH = ROOT / "docs" / "workbench-demo.gif"
# 900 px wide, 6 frames/s, 48 colours: readable text at about 7-8 MB for a 30 s tour.
GIF_WIDTH, GIF_FPS, GIF_COLOURS = 900, 6, 48


def find_run(data_dir: Path) -> Path:
    """The newest ready model run (not manual) of the Glass Heron report."""
    runs = []
    for meta_path in (data_dir / "workbench").glob("*/meta.json"):
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
        if meta.get("filename") == REPORT_NAME and meta.get("status") == "ready" and meta.get("mode") != "manual":
            runs.append((meta.get("created", ""), meta_path.parent))
    if not runs:
        sys.exit(f"No finished model run of {REPORT_NAME} in {data_dir / 'workbench'}.\n"
                 "Submit data/notional_reports/" + REPORT_NAME + " in the Workbench once, then re-run this.")
    return max(runs)[1]


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def http_json(url: str, method: str = "GET", body: dict | None = None) -> dict:
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method, headers={"content-type": "application/json"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        return json.load(resp)


def wait_for_server(base: str, proc: subprocess.Popen, timeout: float = 30) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if proc.poll() is not None:
            sys.exit("The Workbench server exited during start-up; see the output above.")
        try:
            http_json(base + "/api/health")
            return
        except OSError:
            time.sleep(0.3)
    sys.exit("The Workbench server didn't start within 30 seconds.")


def playwright_path() -> str:
    """Folder of the global Playwright install, for record_demo.js (PW_PATH)."""
    npm = shutil.which("npm")
    if not npm:
        sys.exit("npm not found: install Node.js, then: npm install -g playwright")
    root = subprocess.run([npm, "root", "-g"], capture_output=True, text=True, check=True).stdout.strip()
    path = Path(root) / "playwright"
    if not path.exists():
        sys.exit("Playwright not found: npm install -g playwright, then: npx playwright install chromium")
    return str(path)


def to_gif(video: Path, trim: float, out: Path) -> None:
    ffmpeg = shutil.which("ffmpeg") or sys.exit("ffmpeg not found on PATH")
    vf = (f"fps={GIF_FPS},scale={GIF_WIDTH}:-1:flags=lanczos,split[a][b];"
          f"[a]palettegen=max_colors={GIF_COLOURS}:stats_mode=diff[p];"
          "[b][p]paletteuse=dither=none:diff_mode=rectangle")
    out.parent.mkdir(parents=True, exist_ok=True)
    subprocess.run([ffmpeg, "-v", "error", "-y", "-ss", f"{trim:.2f}", "-i", str(video), "-vf", vf, str(out)], check=True)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--data", type=Path, default=ROOT / "data", help="data folder holding the run (default: data/)")
    parser.add_argument("--out", type=Path, default=GIF_PATH, help=f"GIF to write (default: {GIF_PATH.relative_to(ROOT)})")
    args = parser.parse_args()

    run_dir = find_run(args.data)
    run_id = run_dir.name
    print(f"Using run {run_id} ({REPORT_NAME})")
    pw = playwright_path()

    with tempfile.TemporaryDirectory(prefix="workbench-demo-") as tmp:
        tmp = Path(tmp)
        demo_run = tmp / "data" / "workbench" / run_id
        shutil.copytree(run_dir, demo_run, ignore=shutil.ignore_patterns("review_log.json"))
        original = json.loads((demo_run / "extraction.original.json").read_text(encoding="utf-8"))

        port = free_port()
        base = f"http://localhost:{port}"
        server = subprocess.Popen([sys.executable, "-m", "stix_generator.workbench", "--port", str(port),
                                   "--data", str(tmp / "data")], cwd=ROOT)
        try:
            wait_for_server(base, server)
            # Reset the copy to the model's output, unreviewed; the server rebuilds the
            # bundle and validation from it.
            http_json(f"{base}/api/runs/{run_id}/extraction", "PUT",
                      {"extraction": original, "review": {"verdicts": {}, "edited": {}}})
            print("Recording the tour (about 35 seconds)...")
            result = subprocess.run(["node", str(ROOT / "scripts" / "record_demo.js"), base, str(tmp)],
                                    capture_output=True, text=True, env={**os.environ, "PW_PATH": pw})
            if result.returncode != 0:
                sys.exit("Recording failed:\n" + result.stdout + result.stderr)
            lines = dict(l.split("=", 1) for l in result.stdout.splitlines() if "=" in l)
            if lines.get("ERRORS", "none") != "none":
                print("Warning: the page reported errors during recording: " + lines["ERRORS"])
        finally:
            server.terminate()
            server.wait(timeout=10)

        to_gif(Path(lines["VIDEO"]), float(lines["TRIM"]), args.out)

    size_mb = args.out.stat().st_size / 1_000_000
    print(f"Wrote {args.out} ({size_mb:.1f} MB)")
    if size_mb > 10:
        print("Warning: over 10 MB, so GitHub may not show it inline. Lower GIF_FPS or GIF_WIDTH.")


if __name__ == "__main__":
    main()
