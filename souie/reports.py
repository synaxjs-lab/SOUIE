"""Redacted local exports, with no remote assets or scripts."""
from __future__ import annotations
import html
import base64
from importlib.resources import files
from io import BytesIO
import json
import os
from pathlib import Path
import tempfile
from textwrap import shorten

def _brand_bytes():
    try:return files("souie").joinpath("ui").joinpath("souie-brand.png").read_bytes()
    except (OSError,ModuleNotFoundError):return b""

def _score(report: dict) -> str:
    return str(report["score"]) + "/100" if report["score"] is not None else "Insufficient evidence"

def html_report(r: dict) -> str:
    e = lambda v: html.escape(str(v), quote=True)
    score = e(_score(r))
    logo=_brand_bytes()
    brand_icon=(f'<span class="brand-icon" aria-hidden="true" style="background-image:url(data:image/png;base64,{base64.b64encode(logo).decode("ascii")})"></span>' if logo else "")
    profile=r.get("frameworks",{})
    fw=[]
    for p in profile.get("profiles",[]):
        proof="".join(f'<li>{e(x["path"])} · {e(x["reason"])}</li>' for x in p["evidence"])
        items="".join(f'<article><small>{e(x["status"].upper())} · {e(x["path"])}{(":"+str(x["line"])) if x["line"] else ""}</small><h3>{e(x["check"])}</h3><p>{e(x["message"])}</p><p>{e(x["action"])}</p></article>' for x in p["observations"])
        manual="".join(f'<li><b>{e(x["check"])}</b>: {e(x["action"])}</li>' for x in p["manual"])
        fw.append(f'<h3>{e(p["name"])}</h3><ul>{proof}</ul>{items or "<p>No supported literal settings recognized.</p>"}<h4>Manual verification needed</h4><ul>{manual}</ul>')
    fw_html=(f'<h2>Framework evidence</h2><p>{e(profile.get("limitations",""))}</p><p>{profile.get("review_count",0)} review candidates · {profile.get("observed_count",0)} observed preferences · {profile.get("manual_count",0)} manual topics. {"Scope limited." if profile.get("limited") else ""}</p>'+("".join(fw) if fw else "<p>No supported declarations recognized.</p>")) if profile else ""
    sev = "".join(f'<div class="metric"><b>{e(n)}</b><small>{e(s.title())}</small></div>' for s,n in r["severity"].items())
    cats = "".join(f'<div class="cat"><span>{e(c["name"])}</span><strong>{e(str(c["score"])+"%" if c["score"] is not None else "Unverified")}</strong><div class="track"><i style="width:{int(c["score"] or 0)}%"></i></div><small>{e(c["coverage"])}% weighted coverage</small></div>' for c in r["categories"])
    def review_html(f):
        review=f.get("review")
        if not review:return ""
        return f'<p><b>Local reviewer annotation (not a scanner clearance):</b> {e(review["status"].replace("_"," "))} · {e(review["note"])}</p>'
    findings = "".join(f'<article><small>{e(f["rule_id"])} · {e(f["severity"].upper())} · {e(f["confidence"])}</small><h3>{e(f["title"])}</h3><code>{e(f["path"])}:{int(f["line"])}</code><p>{e(f["explanation"])}</p><p><b>Remediation:</b> {e(f["remediation"])}</p>{review_html(f)}</article>' for f in r["findings"]) or "<p>No matching patterns reported. This does not prove security.</p>"
    reviews=r.get("review_counts",{})
    review_summary=f'<p><small>{sum(v for k,v in reviews.items() if k!="unreviewed")} annotated findings · Review annotations do not change the score or severity totals.</small></p>' if reviews else ""
    perf=r["stats"].get("performance")
    performance=(f'<p><small>Inventory {e(perf.get("inventory_ms",0))} ms · Analysis {e(perf.get("analysis_ms",0))} ms · Reused syntax results {e(perf.get("cache_hits",0))} · Fresh cache candidates {e(perf.get("cache_misses",0))}</small></p>' if perf else "")
    peak=r["stats"].get("peak_process_mib")
    memory=f' · Peak process memory: {e(peak)} MiB (since process start)' if peak is not None else ""

    controls = "".join(f'<tr><td>{e(c["id"])}</td><td>{e(c["title"])}</td><td>{e(c["status"].replace("_"," "))}<small>{e(c.get("files_checked",0))} checked / {e(c.get("files_unchecked",0))} incomplete</small></td><td>{e(c["finding_count"])}</td></tr>' for c in r["controls"])
    limits = "".join(f"<li>{e(v)}</li>" for v in r["limitations"])
    skips = ", ".join(f"{e(k)}: {e(v)}" for k,v in r["stats"]["skipped"].items()) or "None"
    score_scope="Partial evidence score" if r.get("score_scope")=="partial_evidence" else "Assessed-control score"
    coverage_title="Weighted verification coverage" if r["stats"].get("inventory_complete",True) else "Discovered-scope coverage"
    di=r.get("diagnostics",{"entries":[],"total":0})
    diagnostic_rows="".join(f'<tr><td>{e(d["path"])}{(":"+str(int(d["line"]))) if d.get("line") else ""}</td><td>{e(d["reason"].replace("_"," "))}</td><td>{e(d["affected_controls"])}</td></tr>' for d in di["entries"])
    diagnostics_html=f'<h2>Scan diagnostics</h2><p>{e(di["total"])} analysis scope issue(s). These are not vulnerability findings.</p><table><thead><tr><th>File</th><th>Reason</th><th>Controls</th></tr></thead><tbody>{diagnostic_rows}</tbody></table>' if di["total"] else ""
    dep=r.get("dependencies",{})
    snap=dep.get("advisory_snapshot",{})
    inventory_rows="".join(f'<tr><td>{e(d["name"])}</td><td>{e(d["version"])}</td><td>{e(d["ecosystem"])}</td><td>{e(d["path"])}:{e(d["line"])}</td></tr>' for d in dep.get("packages",[]))
    matches="".join(f'<article><h3>{e(d["name"])} {e(d["version"])}</h3><p>{e(d["advisory_id"])} · {e(d["ecosystem"])} · {e(d["path"])}</p><p>Review the original advisory and a compatible updated version.</p></article>' for d in dep.get("matches",[]))
    snap_text=(f'{e(snap["records"])} records · {e(snap["range_entries_not_evaluated"])} range entries not evaluated · SHA-256 {e(snap["sha256"])}' if snap.get("loaded") else "No advisory snapshot loaded.")
    deps_html=f'<h2>Dependency review</h2><p>{e(dep.get("exact_packages",0))} exact package versions · {e(dep.get("unresolved_entries",0))} unresolved entries · {"Partial inventory" if dep.get("inventory_partial") else "Supported parsing finished"}</p><p style="overflow-wrap:anywhere">{snap_text}</p>{matches or "<p>No exact matches reported; this is not a vulnerability clearance.</p>"}<p>{e(dep.get("limitations",""))}</p><table><thead><tr><th>Package</th><th>Version</th><th>Ecosystem</th><th>Source</th></tr></thead><tbody>{inventory_rows}</tbody></table>'
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:"><title>SOUIE report</title><style>
*{{box-sizing:border-box}}body{{margin:0;background:#f0f3f8;color:#17283d;font:15px/1.55 system-ui,sans-serif}}main{{max-width:1050px;margin:auto;padding:36px 24px}}header{{display:flex;justify-content:space-between;border-bottom:1px solid #d4d9eb;padding-bottom:14px;align-items:center}}.brand{{font-weight:800;font-size:28px;letter-spacing:-2px;display:flex;align-items:center;gap:8px}}.brand-icon{{width:38px;height:38px;border-radius:8px;background-color:#0b1019;background-size:290% 290%;background-position:50% 39%;background-repeat:no-repeat;display:inline-block}}small{{color:#62708e;display:block;font-size:12px}}h1{{font-size:clamp(32px,5vw,60px);line-height:1.05;letter-spacing:-2px;margin:32px 0 15px;overflow-wrap:anywhere}}h2{{margin:32px 0 12px;letter-spacing:-.7px}}.hero{{display:grid;grid-template-columns:1fr 1fr;gap:24px;background:#151d32;color:#eef1fc;padding:26px;border-radius:12px}}.hero small{{color:#a9b3cd}}.score{{font-size:46px;font-weight:750;line-height:1.1;color:#a7a0ff}}.row{{display:grid;grid-template-columns:repeat(auto-fit,minmax(95px,1fr));gap:8px;margin-top:12px}}.metric,article,.cat{{background:#fff;border:1px solid #d4d9eb;padding:15px;border-radius:8px}}.metric b{{font-size:28px}}.cats{{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:10px}}.cat strong{{float:right}}.track{{height:6px;background:#e0e5f5;margin:10px 0}}.track i{{height:100%;display:block;background:#625cbe}}article{{margin-bottom:10px}}article h3{{margin:5px 0}}code{{word-break:break-all;color:#51509a}}table{{width:100%;border-collapse:collapse}}td,th{{text-align:left;border-bottom:1px solid #d4d9eb;padding:9px;overflow-wrap:anywhere}}footer{{border-top:1px solid #d4d9eb;padding:18px 0;margin-top:25px}}@media(max-width:550px){{.hero{{grid-template-columns:1fr}}main{{padding:16px}}}}@media print{{body{{background:white}}article,.cat{{break-inside:avoid}}}}
</style></head><body><main><header><span class="brand">{brand_icon}souie.</span><small>LOCAL VERIFICATION · {e(r['engine_version'])}</small></header><h1>{e(r['project'])}</h1><p>Static analysis report · {e(r['created_at'])}</p><div class="hero"><div><small>{score_scope}</small><div class="score">{score}</div><small>Not a guarantee of security</small></div><div><small>{coverage_title}</small><div class="score">{e(r['coverage'])}%</div><small>{e(r.get("fully_assessed_controls",r["assessed_controls"]))} fully checked · {e(r["assessed_controls"])} with evidence · {e(r["total_controls"])} total</small></div></div><div class="row">{sev}</div><p>{e(r['stats']['files_analyzed'])} files analyzed · {e(r['stats']['duration_ms'])} ms · {e(r['mode'])} mode{memory}</p>{review_summary}{performance}<p><small>Skipped: {skips}</small></p>{diagnostics_html}<h2>Control categories</h2><div class="cats">{cats}</div><h2>Prioritized review findings</h2>{findings}{fw_html}{deps_html}<h2>Control inventory</h2><table><thead><tr><th>ID</th><th>Control</th><th>Status</th><th>Flags</th></tr></thead><tbody>{controls}</tbody></table><h2>Method and limits</h2><p>Score credits only completed no-match scope; any observed flag retains the full rule-weight penalty. Unchecked scope reduces coverage. Unknown inventory, truncated findings, or fewer than three controls with completed checks results in no score. Advisory matches are separate.</p><ul>{limits}</ul><footer>SOUIE · Code is generated. Trust is verified.</footer></main></body></html>"""

def png_report(r: dict, target: Path):
    from PIL import Image, ImageDraw, ImageFont
    width, height = 1200, 1600
    im = Image.new("RGB", (width, height), "#0a101a")
    d = ImageDraw.Draw(im)
    def font(size: int, bold: bool = False):
        names = ([r"C:\Windows\Fonts\segoeuib.ttf", "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf", "DejaVuSans-Bold.ttf"] if bold else
                 [r"C:\Windows\Fonts\segoeui.ttf", "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf", "DejaVuSans.ttf"])
        for name in names:
            try: return ImageFont.truetype(name, size)
            except OSError: pass
        try:return ImageFont.load_default(size=size)
        except TypeError:return ImageFont.load_default()
    white, muted, accent, line = "#f1f4fa", "#a5b2c8", "#8cebd1", "#27384c"
    def label(x,y,t,size=24,color=white,bold=False):
        d.text((x,y), str(t), font=font(size,bold), fill=color)
    def fit(t,n=65): return shorten(str(t), width=n, placeholder="...")
    def divider(y): d.line((64,y,width-64,y),fill=line,width=2)
    logo=_brand_bytes()
    if logo:
        art=Image.open(BytesIO(logo)).convert("RGB")
        w,h=art.size
        mark=art.crop((int(w*.315),int(h*.24),int(w*.685),int(h*.61))).resize((76,76),Image.Resampling.LANCZOS)
        im.paste(mark,(64,30))
        label(155,50,"souie.",54,accent,True)
    else:label(64,50,"souie.",54,accent,True)
    label(803,76,"LOCAL STATIC REVIEW",20,muted,True)
    divider(130)
    label(64,156,fit(r["project"],36),46,white,True)
    label(64,216,r["created_at"][:10]+"  /  "+r["mode"].upper()+"  /  "+r["engine_version"],22,muted)
    d.rounded_rectangle((64,266,1136,522),radius=24,fill="#152132")
    label(98,295,"PARTIAL EVIDENCE SCORE" if r.get("score_scope")=="partial_evidence" else "ASSESSED-CONTROL SCORE",21,muted,True)
    label(98,333,str(r["score"]) if r["score"] is not None else "N/A",100,accent,True)
    label(300,410,"/ 100" if r["score"] is not None else "",30,muted)
    label(665,295,"DISCOVERED COVERAGE" if not r["stats"].get("inventory_complete",True) else "WEIGHTED COVERAGE",21,muted,True)
    label(665,345,f'{r["coverage"]}%',79,white,True)
    label(665,451,f'{r.get("fully_assessed_controls",r["assessed_controls"])}/{r["total_controls"]} fully checked',21,muted)
    label(98,470,"Static evidence only; not a security guarantee.",19,muted)
    colors={"critical":"#fa969d","high":"#fa969d","medium":"#f5cb81","low":"#b4a8ff","informational":"#a9b3cd"}
    for i,(s,n) in enumerate(r["severity"].items()):
        x=64+i*216
        d.rounded_rectangle((x,546,x+198,664),radius=14,outline=line,width=2)
        label(x+17,559,n,43,colors[s],True);label(x+17,619,s.upper(),17,muted,True)
    label(64,707,"SELECTED CONTROLS / SCORE & COVERAGE",23,muted,True)
    cats = [c for c in r["categories"] if c["score"] is not None][:8]
    if not cats: label(64,756,"No categories assessed.",24,muted)
    for i,c in enumerate(cats):
        col=i%2; row=i//2; x=64+col*548; y=754+row*86
        label(x,y,fit(c["name"],28),23,white,True)
        label(x+434,y,f'{c["score"]}%',22,muted)
        d.rounded_rectangle((x,y+39,x+482,y+49),radius=5,fill=line)
        if c["score"]: d.rounded_rectangle((x,y+39,x+int(482*c["score"]/100),y+49),radius=5,fill=accent)
        label(x,y+53,f'{c["coverage"]}% weighted coverage',16,muted)
    divider(1110); label(64,1137,"PRIORITY FINDINGS",23,muted,True)
    if not r["findings"]: label(64,1187,"No matching patterns; unverified controls remain.",24,white)
    for i,f in enumerate(r["findings"][:3]):
        y=1186+i*85
        label(64,y,f["severity"].upper(),18,colors[f["severity"]],True)
        label(220,y-3,fit(f["title"],60),23,white,True)
        label(220,y+30,fit(f'{f["path"]}:{f["line"]}',73),20,muted)
    dep=r.get("dependencies",{});snap=dep.get("advisory_snapshot",{})
    label(64,1451,f'{dep.get("exact_packages",0)} exact dependency versions · Advisory matches: {len(dep.get("matches",[])) if snap.get("loaded") else "not checked"}',19,muted)
    profile=r.get("frameworks",{})
    if profile.get("profiles"):
        label(64,1422,f'{len(profile["profiles"])} framework profiles · {profile["review_count"]} configuration review candidates (unscored)',18,muted)
    divider(1478)
    review_count=sum(v for k,v in r.get("review_counts",{}).items() if k!="unreviewed")
    label(64,1496,f'{r["stats"]["files_analyzed"]} files · {r["stats"]["duration_ms"]} ms · {review_count} annotated flags · Full details in HTML/JSON',20,muted)
    label(64,1541,"Code is generated. Trust is verified.",24,accent,True)
    if target.suffix.lower()==".pdf":
        im.save(target,format="PDF",resolution=144,title="SOUIE static review summary")
    else:im.save(target, format="PNG")

def summary_report(report: dict) -> dict:
    """Explicitly allowlisted aggregate export; no identifiers, paths, notes, dependency names or source."""
    from . import __version__
    def count(v):
        return v if type(v) is int and 0<=v<=10**9 else 0
    def pct(v):
        return v if type(v) is int and 0<=v<=100 else None
    stats=report.get("stats",{})
    scope=report.get("score_scope")
    return {
        "schema_version":"souie-summary-1",
        "engine_version":__version__,
        "synthetic_demo":report.get("synthetic_demo") is True,
        "score":pct(report.get("score")),
        "score_scope":scope if scope in ("withheld","partial_evidence","complete_supported_scope") else "withheld",
        "coverage":pct(report.get("coverage")),
        "assessed_controls":count(report.get("assessed_controls")),
        "total_controls":count(report.get("total_controls")),
        "files_analyzed":count(stats.get("files_analyzed")),
        "severity":{k:count(report.get("severity",{}).get(k)) for k in ("critical","high","medium","low","informational")},
        "inventory_complete":stats.get("inventory_complete") is True,
        "scan_complete_within_scope":stats.get("scan_complete_within_scope") is True,
        "findings_truncated":stats.get("findings_truncated") is True,
        "limitations":"Aggregate static review only, not a security certification. Counts and scores may still reveal characteristics of a project."
    }

def report_extension(fmt):
    if fmt not in {"json","html","png","pdf","summary"}:
        raise ValueError("Unsupported report format.")
    return "json" if fmt=="summary" else fmt

def export_report(report: dict, path: str | Path, fmt: str, *, replace=True) -> Path:
    target = Path(path)
    ext=report_extension(fmt)
    if target.suffix.lower() != "."+ext:
        target = target.with_suffix("."+ext)
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".souie-", suffix="."+ext, dir=target.parent)
    os.close(fd)
    try:
        p = Path(tmp)
        if fmt in {"json","summary"}:
            value=summary_report(report) if fmt=="summary" else report
            p.write_text(json.dumps(value, ensure_ascii=False, indent=2)+"\n", encoding="utf-8")
        elif fmt == "html":
            p.write_text(html_report(report), encoding="utf-8")
        else:
            png_report(report, p)
        if replace:
            os.replace(p, target)
        else:
            # Atomic create on ordinary filesystems. On a filesystem without
            # hard links, exclusive creation still refuses any existing file.
            # Keep local report permissions private on POSIX.
            try:
                os.link(p,target)
            except FileExistsError:
                raise
            except OSError:
                import shutil
                fd=os.open(target,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
                with os.fdopen(fd,"wb") as dst:
                    with p.open("rb") as src:shutil.copyfileobj(src,dst)
    finally:
        Path(tmp).unlink(missing_ok=True)
    return target
