"""Copies the shared design system into each desktop app's ui/ folder.

Run after editing anything in shared/ui-kit:  python shared/ui-kit/sync.py
"""

import pathlib
import shutil

KIT = pathlib.Path(__file__).resolve().parent
ROOT = KIT.parent.parent
FILES = ["base.css", "icons.js", "dom.js", "api.js"]
APPS = [ROOT / "server" / "console" / "ui", ROOT / "client" / "desktop" / "ui"]

for app in APPS:
    target = app / "kit"
    target.mkdir(parents=True, exist_ok=True)
    for name in FILES:
        shutil.copyfile(KIT / name, target / name)
    print(f"synced {len(FILES)} files -> {target.relative_to(ROOT)}")
