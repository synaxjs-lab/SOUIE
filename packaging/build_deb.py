"""Build an architecture-independent Debian source package without installing it."""
from pathlib import Path
import shutil
import subprocess
import tempfile
import argparse

def build(project,out):
    out=out.resolve();out.parent.mkdir(parents=True,exist_ok=True)
    if out.exists():raise ValueError("Output already exists.")
    with tempfile.TemporaryDirectory(prefix="souie-deb-") as d:
        root=Path(d)/"package";root.mkdir()
        ctl=root/"DEBIAN";ctl.mkdir()
        (ctl/"control").write_text("""Package: souie-desktop
Version: 1.0.0
Section: devel
Priority: optional
Architecture: all
Maintainer: SOUIE Project <maintainer@example.invalid>
Depends: python3 (>= 3.10)
Recommends: python3-pil
Description: SOUIE offline static verification source application
 Local static review, report export and user-approved repair workflow.
 Uses an installed system web browser when a native WebView is not available.
""")
        app=root/"usr/share/souie";app.mkdir(parents=True)
        shutil.copytree(project/"souie",app/"souie",ignore=shutil.ignore_patterns("__pycache__","*.pyc"))
        for name in ("desktop_launcher.py","souie.pyz","README.md","LICENSE","PRIVACY.md","SECURITY.md"):shutil.copy2(project/name,app/name)
        bin_=root/"usr/bin";bin_.mkdir(parents=True)
        for name,command in [("souie",'exec python3 -B /usr/share/souie/souie.pyz "$@"'),("souie-desktop",'exec python3 -B /usr/share/souie/desktop_launcher.py --auto "$@"')]:
            p=bin_/name;p.write_text("#!/bin/sh\n"+command+"\n");p.chmod(0o755)
        icons=root/"usr/share/icons/hicolor/256x256/apps";icons.mkdir(parents=True)
        shutil.copy2(project/"souie/ui/souie-brand.png",icons/"souie.png")
        apps=root/"usr/share/applications";apps.mkdir(parents=True)
        (apps/"souie.desktop").write_text("[Desktop Entry]\nType=Application\nName=SOUIE Desktop\nComment=Offline software verification\nExec=souie-desktop\nIcon=souie\nTerminal=true\nCategories=Development;Utility;\n")
        subprocess.run(["dpkg-deb","--build","--root-owner-group",str(root),str(out)],check=True)
    return out

if __name__=="__main__":
    p=argparse.ArgumentParser();p.add_argument("output",type=Path);args=p.parse_args()
    print(build(Path(__file__).resolve().parents[1],args.output))
