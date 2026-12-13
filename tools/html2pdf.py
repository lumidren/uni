"""Turn an HTML file into a PDF with the Edge or Chrome already installed (no extra tools).

    py tools/html2pdf.py input.html output.pdf
"""
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from mobius.lab.browser import find_browser  # noqa: E402


def html_to_pdf(source: Path, target: Path) -> bool:
    browser = find_browser()
    if not browser:
        print("no Chromium-based browser found")
        return False
    target.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="mobius-pdf-") as profile:
        cmd = [browser, "--headless", "--disable-gpu", "--no-first-run", "--disable-extensions", f"--user-data-dir={profile}",
               "--no-pdf-header-footer", f"--print-to-pdf={target.resolve()}", source.resolve().as_uri()]
        subprocess.run(cmd, capture_output=True, timeout=120)
    return target.exists() and target.stat().st_size > 1000


if __name__ == "__main__":
    ok = html_to_pdf(Path(sys.argv[1]), Path(sys.argv[2]))
    print(("wrote " if ok else "FAILED ") + sys.argv[2])
    sys.exit(0 if ok else 1)
