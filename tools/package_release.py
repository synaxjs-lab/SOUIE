"""Bundle release source via a positive allowlist and create asset checksums."""
from pathlib import Path
from zipfile import ZipFile, ZIP_DEFLATED
import argparse,hashlib,re,sys
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from souie import __version__
TOP_FILES={"README.md","CHANGELOG.md","LICENSE","PRIVACY.md","SECURITY.md","RELEASE-NOTES.md","pyproject.toml","requirements.txt","requirements-desktop.txt","requirements-build.txt","desktop_launcher.py","setup_local.py","souie.pyz","Start-Windows.cmd","Install-Windows.cmd","Uninstall-Windows.cmd","start-linux.sh",".gitignore"}
DIRS={"souie","tests","tools","packaging","docs","mobile","examples",".github"}
ALLOWED_EXTENSIONS={".py",".js",".cjs",".html",".css",".png",".json",".jsonc",".md",".txt",".pdf",".cmd",".sh",".iss",".yml",".yaml",".toml",".env",".jsx",".ts",".tsx",".sql",".vue",".svelte",".cfg",".ini",".properties",".lock",".example"}
def eligible(rel):
    if len(rel.parts)==1:return rel.name in TOP_FILES
    if rel.parts[0] not in DIRS:return False
    if any(x in {".git","__pycache__",".venv","node_modules",".pytest_cache"} for x in rel.parts):return False
    if rel.name.startswith(".env") and rel.parts[0]!="examples":return False
    # Only known public synthetic example trees; never arbitrary selected projects.
    if rel.parts[0]=="examples" and rel.parts[1] not in {"repair-lab","react-repair-lab","verification-lab","framework-review-lab","reports","synthetic-advisories.json"}:return False
    return rel.suffix.lower() in ALLOWED_EXTENSIONS or rel.name in {"Dockerfile",".gitignore",".env"}
def source_zip(path):
    path.parent.mkdir(parents=True,exist_ok=True)
    with ZipFile(path,"x",ZIP_DEFLATED,compresslevel=9) as z:
        for p in sorted(ROOT.rglob("*")):
            if p.is_file() and not p.is_symlink():
                rel=p.relative_to(ROOT)
                if eligible(rel):z.write(p,Path("SOUIE-v"+__version__)/rel)
    with ZipFile(path) as z:
        if z.testzip() is not None:raise RuntimeError("Source archive corruption")
        for required in ("README.md","souie.pyz","LICENSE","PRIVACY.md",".github/workflows/build.yml","examples/framework-review-lab/web/.env.example","examples/reports/SOUIE-demo-summary.json"):
            if f"SOUIE-v{__version__}/{required}" not in z.namelist():raise RuntimeError("Missing source file: "+required)
    print(path)
def checksums(directory):
    files=sorted(p for p in directory.iterdir() if p.is_file() and p.name!="SHA256SUMS.txt")
    if not files:raise ValueError("No assets found.")
    lines=[]
    for p in files:
        if not re.fullmatch(r"[A-Za-z0-9._-]+",p.name):raise ValueError("Unexpected artifact filename")
        h=hashlib.sha256()
        with p.open("rb") as f:
            for chunk in iter(lambda:f.read(1024*1024),b""):h.update(chunk)
        digest=h.hexdigest()
        lines.append(f"{digest}  {p.name}\n")
    (directory/"SHA256SUMS.txt").write_text("".join(lines),encoding="ascii")
if __name__=="__main__":
    parser=argparse.ArgumentParser()
    parser.add_argument("mode",choices=("source","checksums","verify-tag"))
    parser.add_argument("target")
    args=parser.parse_args()
    if args.mode=="verify-tag":
        if args.target!="v"+__version__:raise SystemExit("Tag does not match source version.")
    elif args.mode=="source":source_zip(Path(args.target))
    else:checksums(Path(args.target))
