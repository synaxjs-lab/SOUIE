"""Inert synthetic text fixtures. These files are never executed."""
from pathlib import Path
import tempfile
from .engine import scan

FIXTURES = {
    "app.py": 'import requests\n\ndef fetch_example():\n    return requests.get("https://example.invalid", verify=False)\n',
    "ui.js": 'function show(container, content) {\n  container.innerHTML = content;\n}\n',
    "package.json": '{"name":"synthetic-fixture","private":true,"dependencies":{"fictional-package":"1.0.0"}}',
    "README.md": '# Synthetic fixture\nThese inert examples illustrate review flags, not deployable code.\n',
}
def demo_scan(progress=None,cancelled=None):
    with tempfile.TemporaryDirectory(prefix="souie-demo-") as tmp:
        root = Path(tmp)/"Synthetic demo"
        root.mkdir()
        for name, data in FIXTURES.items(): (root/name).write_text(data,encoding="utf-8")
        result = scan(root, "quick", progress, cancelled)
        result["synthetic_demo"] = True
        return result
