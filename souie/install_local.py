"""Per-user offline source install; no network, privilege elevation or PATH edits."""
from __future__ import annotations
import argparse
import json
import os
from pathlib import Path
import shutil
import stat
import sys
import tempfile
from souie import __version__

def linked(p):
    st=p.lstat()
    return p.is_symlink() or bool(getattr(st,"st_file_attributes",0)&0x400)

def default_base():
    if os.name=="nt":
        return Path(os.environ.get("LOCALAPPDATA",str(Path.home()/"AppData"/"Local")))/"SOUIE"
    return Path(os.environ.get("XDG_DATA_HOME",str(Path.home()/".local"/"share")))/"souie"

def verify_directory(path):
    if path.exists() and (linked(path) or not path.is_dir()):raise ValueError("Install storage must be a normal directory.")
    if path.is_symlink():raise ValueError("Install storage must not be a link.")

def payload(project):
    files=[project/"desktop_launcher.py",project/"souie.pyz",project/"README.md",project/"LICENSE",project/"requirements.txt",project/"requirements-desktop.txt"]
    files.extend(p for p in (project/"souie").rglob("*") if p.is_file() and (p.suffix==".py" or p.parent.name=="ui") and "__pycache__" not in p.parts)
    files.extend(p for p in (project/"docs").glob("*.md") if p.is_file())
    for f in files:
        if not f.is_file() or linked(f) or not f.resolve().is_relative_to(project):
            raise ValueError("Bundled installer payload is missing or linked.")
    return files

def install(project,base,version=__version__):
    project=project.resolve();base=base.absolute()
    if base.resolve().is_relative_to(project):raise ValueError("Choose an installation directory outside the source package.")
    verify_directory(base)
    base.mkdir(parents=True,exist_ok=True,mode=0o700)
    versions=base/"versions";verify_directory(versions);versions.mkdir(exist_ok=True,mode=0o700)
    destination=versions/version
    if destination.exists() or destination.is_symlink():
        raise ValueError("This version already exists; it has not been overwritten. Launch it or uninstall that version first.")
    stage=Path(tempfile.mkdtemp(prefix=".souie-install-",dir=versions))
    try:
        for f in payload(project):
            target=stage/f.relative_to(project);target.parent.mkdir(parents=True,exist_ok=True);shutil.copy2(f,target)
        if os.name=="nt":
            exe=str(sys.executable)
            if any(c in exe for c in '"\r\n'):raise ValueError("Unsupported Python path.")
            exe=exe.replace("%","%%")
            launcher=('@echo off\r\nsetlocal DisableDelayedExpansion\r\n'
                      'if exist "'+exe+'" (\r\n  "'+exe+'" -B "%~dp0desktop_launcher.py" --auto\r\n  if errorlevel 1 pause\r\n  exit /b\r\n)\r\n'
                      'where py >nul 2>nul\r\nif not errorlevel 1 (\r\n  py -B "%~dp0desktop_launcher.py" --auto\r\n  if errorlevel 1 pause\r\n  exit /b\r\n)\r\n'
                      'echo Python is unavailable. Install Python and run the application again.\r\npause\r\nexit /b 1\r\n')
            (stage/"Launch-SOUIE.cmd").write_bytes(launcher.encode("utf-8"))
        else:
            launcher='#!/bin/sh\nset -eu\nAPP_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)\nexec python3 -B "$APP_DIR/desktop_launcher.py" --auto\n'
            (stage/"Launch-SOUIE.sh").write_text(launcher);(stage/"Launch-SOUIE.sh").chmod(0o755)
        (stage/".souie-install.json").write_text(json.dumps({"format":1,"version":version,"application":"SOUIE"}),encoding="utf8")
        if destination.exists() or destination.is_symlink():raise ValueError("Install destination appeared during setup.")
        stage.rename(destination)
    finally:
        if stage.exists():shutil.rmtree(stage)
    return destination

def uninstall(base,version=__version__,approved=False):
    if not approved:raise ValueError("Explicit confirmation is required.")
    base=base.absolute();versions=base/"versions";destination=versions/version
    for p in (base,versions,destination):
        if not p.exists() or linked(p) or not p.is_dir():raise ValueError("Installed version not found or storage linked.")
    marker=destination/".souie-install.json"
    if not marker.is_file() or linked(marker) or marker.stat().st_size>4096:raise ValueError("Installation marker is missing or invalid.")
    if json.loads(marker.read_text())!={"format":1,"version":version,"application":"SOUIE"}:raise ValueError("Installation marker does not match.")
    # Never remove siblings such as history or repair-backups.
    if destination.resolve().parent!=versions.resolve():raise ValueError("Install directory is outside the version folder.")
    shutil.rmtree(destination)
    return destination

def main(argv=None):
    p=argparse.ArgumentParser(description="SOUIE per-user offline source installer")
    p.add_argument("action",choices=["install","uninstall"])
    p.add_argument("--yes",action="store_true",help="Confirm removing only this installed version directory")
    p.add_argument("--base",type=Path,default=default_base(),help="Alternate user installation base")
    args=p.parse_args(argv)
    try:
        if args.action=="install":
            out=install(Path(__file__).resolve().parents[1],args.base)
            print("SOUIE source installed:",out,flush=True)
            print("Launch:",out/("Launch-SOUIE.cmd" if os.name=="nt" else "Launch-SOUIE.sh"),flush=True)
            print("Existing Python dependencies are reused; missing desktop WebView falls back to the local browser. Pillow is optional for PNG/PDF.",flush=True)
        else:
            if not args.yes:
                if input("Remove this SOUIE version directory only? History, reports and repair-backups are retained. [y/N] ").strip().lower()!="y":return 1
            out=uninstall(args.base,approved=True);print("Removed app version:",out)
        return 0
    except (OSError,ValueError,RuntimeError) as e:
        print("SOUIE setup:",str(e),file=sys.stderr)
        return 1

if __name__=="__main__":raise SystemExit(main())
