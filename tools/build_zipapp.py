"""Build the dependency-free CLI archive, with optional report libraries."""
from pathlib import Path
from zipfile import ZipFile, ZIP_DEFLATED
import os

project = Path(__file__).resolve().parents[1]
target = project / "souie.pyz"
stage = target.with_suffix(".pyz.tmp")
with ZipFile(stage, "w", compression=ZIP_DEFLATED, compresslevel=9) as z:
    z.writestr("__main__.py", "from souie.cli import main\nraise SystemExit(main())\n")
    for p in sorted((project/"souie").rglob("*")):
        if p.is_file() and (p.suffix == ".py" or p.parent.name == "ui") and "__pycache__" not in p.parts:
            z.write(p, p.relative_to(project))
os.replace(stage, target)
print(target)
