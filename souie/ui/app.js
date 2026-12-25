"use strict";
const $ = id => document.getElementById(id);
const el = (tag, text, cls) => {const n=document.createElement(tag); if(text!==undefined)n.textContent=String(text); if(cls)n.className=cls; return n;};
let api, selected=null, report=null, busy=false, picking=false, timer=null, connecting=false, nativeDialogs=false;
let currentPage="overview",findingPage=0;
const FINDINGS_PER_PAGE=40;
let repairEdit=null, repairPreview=null, repairBusy=false, repairIndices=[], restoreId=null, pendingRecheck=null;
const navButtons=[...document.querySelectorAll("button[data-page]")];
const show=(id,yes)=>$(id).classList.toggle("hidden",!yes);
function toast(msg){$("toast").textContent=msg;show("toast",true);clearTimeout(toast.timeout);toast.timeout=setTimeout(()=>show("toast",false),5500);}
function safePct(v){return Number.isFinite(v)?Math.min(100,Math.max(0,v)):0;}
function setPage(page){
  if(page!=="overview"&&page!=="analytics"&&!report)return;
  currentPage=page;document.querySelectorAll(".page").forEach(n=>n.classList.toggle("hidden",n.id!=="page-"+page));
  navButtons.forEach(b=>b.classList.toggle("active",b.dataset.page===page));$("crumb").textContent="Workspace / "+page[0].toUpperCase()+page.slice(1);window.scrollTo(0,0);
  if(page==="repair")refreshRepairs();
  if(page==="analytics")refreshAnalytics();
}
const token=document.querySelector('meta[name="souie-session"]')?.content;
const operations=["info","choose_folder","choose_zip","select_path","start_scan","scan_status","cancel_scan","get_report","export","export_path","repair_catalogue","repair_open","repair_preview","repair_pack","repair_apply","repair_restore","repair_restore_preview","advisory_path","history_setting","cache_setting","cache_clear","workspace_reset","analytics_get","history_save","history_delete","history_clear","review_mark"];
function request(method,args,timeout){
  const controller=new AbortController();
  const alarm=timeout?setTimeout(()=>controller.abort(),timeout):null;
  return fetch("/api/"+method,{method:"POST",headers:{"Content-Type":"application/json","X-Souie-Session":token},body:JSON.stringify({args}),cache:"no-store",signal:controller.signal})
    .then(async response=>{const data=await response.json();if(!response.ok)throw new Error(data.message||"Local connection failed");return data;})
    .finally(()=>{if(alarm)clearTimeout(alarm);});
}
function enableImport(on){
  ["demo","manual-path","use-path","advisory-path","advisory-load","advisory-clear","clear-cache"].forEach(id=>$(id).disabled=!on);
  ["folder","zip"].forEach(id=>$(id).disabled=!on||!nativeDialogs);
  $("start").disabled=!on||!selected;
}
async function connect(){
  if(connecting)return;
  connecting=true;enableImport(false);show("connection-notice",false);
  $("connection").textContent="Connecting to engine";
  $("connection-pill").className="status-pill";
  $("engine-state").className="engine-state";
  $("engine-state-text").textContent="Establishing connection";
  $("engine-state-detail").textContent="Checking local session";
  if(token&&token!=="__SOUIE_SESSION_TOKEN__"){
    for(let i=0;i<4;i++){
      try{
        const info=await request("info",[],1600);
        if(!info.ok)throw new Error("Engine unavailable");
        api=Object.fromEntries(operations.map(name=>[name,(...args)=>request(name,args)]));
        nativeDialogs=Boolean(info.native_dialogs);
        $("connection").textContent="Engine online";
        $("connection-pill").classList.add("ready");
        $("engine-state").classList.add("ready");
        $("engine-state-text").textContent="Ready for analysis";
        $("engine-state-detail").textContent=info.version+(nativeDialogs?" · Desktop session":" · Browser fallback");
        $("implemented-count").textContent=info.rule_count;
        $("gap-count").textContent=info.gap_count;
        const total=info.rule_count+info.gap_count;
        $("catalogue-total").textContent=total+" controls";
        $("catalogue-fill").style.width=safePct(total?100*info.rule_count/total:0)+"%";
        $("transport-label").textContent=info.transport;
        $("path-help").textContent=nativeDialogs?"Copy the project location from File Explorer.":"Browser mode: enter the full project path.";
        enableImport(true);$("privacy-open").disabled=false;connecting=false;if(currentPage==="analytics")refreshAnalytics();return;
      }catch(e){if(i<3)await new Promise(resolve=>setTimeout(resolve,350));}
    }
  }
  api=null;connecting=false;$("privacy-open").disabled=true;
  $("connection").textContent="Engine disconnected";
  $("connection-pill").classList.add("error");
  $("engine-state").classList.add("error");
  $("engine-state-text").textContent="Connection unavailable";
  $("engine-state-detail").textContent="Restart or retry";
  show("connection-notice",true);
}
$("retry-connection").onclick=connect;
connect();
navButtons.forEach(b=>b.addEventListener("click",()=>setPage(b.dataset.page)));
document.querySelectorAll("[data-jump]").forEach(b=>b.addEventListener("click",()=>setPage(b.dataset.jump)));
$("theme-toggle").addEventListener("click",()=>document.documentElement.dataset.theme=document.documentElement.dataset.theme==="dark"?"light":"dark");
async function advisoryChange(clear){
  if(!api||busy||picking||repairBusy)return;
  if(!clear&&!$("advisory-path").value.trim()){toast("Enter the full local JSON path.");return;}
  picking=true;enableImport(false);
  try{
    const r=await api.advisory_path(clear?"":$("advisory-path").value);
    if(!r.ok){toast(r.message);return;}
    $("advisory-status").textContent=r.snapshot.loaded?r.snapshot.records+" records loaded · "+r.snapshot.exact_package_versions+" exact package versions. Applies to the next real scan.":"No snapshot loaded. Exact listed versions only; no internet requests.";
    $("advisory-path").value="";
    toast(r.snapshot.loaded?"Local advisory snapshot loaded.":"Advisory snapshot cleared.");
  }catch(e){toast("Unable to load advisory snapshot.");}
  finally{picking=false;enableImport(Boolean(api));}
}
$("advisory-load").onclick=()=>advisoryChange(false);
$("advisory-clear").onclick=()=>advisoryChange(true);
function selectResult(result){
  if(!result)return;
  if(!result.ok){
    const msg=result.message||"Unable to select project.";
    $("path-help").textContent=msg;$("path-help").classList.add("error");toast(msg);
    $("manual-path").focus();return;
  }
  selected=result;report=null;analyticsProject="";pendingRecheck=null;clearRepairEditor();
  $("project-title").textContent=result.label;
  $("project-desc").textContent=result.type==="folder"?"Local source folder selected.":"ZIP selected; archive contents will not be extracted.";
  $("selection-state").textContent="Ready to scan";$("selection-state").classList.add("selected");
  $("workflow-project").textContent="Selected";$("workflow-import").classList.add("ready");
  $("path-help").classList.remove("error");$("path-help").textContent="Project ready. Pick an analysis mode to continue.";
  $("manual-path").value="";
  navButtons.forEach(b=>{if(!["overview","analytics"].includes(b.dataset.page))b.disabled=true;});$("nav-count").textContent="";$("framework-nav-count").textContent="";
}
async function pick(method){
  if(!api||busy||picking||repairBusy)return;
  if(draftDirty()){toast("Discard or save the current repair draft first.");return;}
  picking=true;enableImport(false);
  try{
    const result=method==="select_path"?await api.select_path($("manual-path").value):await api[method]();
    selectResult(result);
  }catch(e){
    $("path-help").textContent="Selection failed. Enter the full local path or retry the engine connection.";
    $("path-help").classList.add("error");
    toast("Unable to select project. You can use a full local path.");
  }finally{picking=false;enableImport(Boolean(api));}
}
$("folder").onclick=()=>pick("choose_folder");$("zip").onclick=()=>pick("choose_zip");
$("use-path").onclick=()=>pick("select_path");
$("manual-path").onkeydown=e=>{if(e.key==="Enter"){e.preventDefault();pick("select_path");}};
async function reset(privateClear=false){
  if(!api||busy||picking||repairBusy){toast("Wait for the current operation to finish.");return;}
  if(!privateClear&&draftDirty()){toast("Discard or save the current repair draft in Repair studio first.");return;}
  picking=true;enableImport(false);$("privacy-clear").disabled=true;
  try{
    const r=await api.workspace_reset(privateClear);
    if(!r.ok){toast(r.message);return;}
    clearRepairEditor();pendingRecheck=null;report=null;selected=null;analyticsData=null;analyticsProject="";chartSelected="";
    $("project-title").textContent="No project imported";$("project-desc").textContent="Select a folder, ZIP archive, or paste its full path.";
    $("selection-state").textContent="Not selected";$("selection-state").classList.remove("selected");
    $("workflow-project").textContent="Awaiting selection";$("workflow-import").classList.remove("ready");$("manual-path").value="";
    $("manual-export-path").value="";$("find-search").value="";$("dep-search").value="";
    $("path-help").classList.remove("error");$("path-help").textContent="Copy the project location from File Explorer.";
    $("result-project").textContent="";$("result-meta").textContent="";
    ["finding-list","control-body","dep-body","framework-list","repair-history-list","restore-diff","diag-body"].forEach(id=>$(id).replaceChildren());
    show("welcome",true);show("result",false);show("running",false);show("new-project",false);show("privacy-confirm",false);
    navButtons.forEach(b=>{if(!["overview","analytics"].includes(b.dataset.page))b.disabled=true;});$("nav-count").textContent="";$("framework-nav-count").textContent="";setPage("overview");
    if(privateClear){
      $("advisory-path").value="";$("advisory-status").textContent="No snapshot loaded. Exact listed versions only; no internet requests.";
      $("keep-history").checked=false;
      // A fresh page also drops retained report elements and form state.
      if(window.location&&typeof window.location.reload==="function"){window.location.reload();return;}
      toast("Private workspace cleared. Saved local files remain.");
    }
  }catch(e){toast("Unable to clear workspace. Check the engine connection.");}
  finally{picking=false;enableImport(Boolean(api));$("privacy-clear").disabled=false;}
}
$("new-project").onclick=()=>reset(false);
$("privacy-open").onclick=()=>{if(!api||busy||picking||repairBusy){toast("Wait for the current operation to finish.");return;}show("privacy-confirm",true);};
$("privacy-cancel").onclick=()=>show("privacy-confirm",false);
$("privacy-clear").onclick=()=>reset(true);
async function start(demo){
  if(!api||busy||picking||repairBusy||(!selected&&!demo))return;
  if(draftDirty()){toast("Discard or save the current repair draft in Repair studio first.");return;}
  clearRepairEditor();busy=true;report=null;analyticsProject="";chartSelected="";navButtons.forEach(b=>{if(!["overview","analytics"].includes(b.dataset.page))b.disabled=true;});setPage("overview");
  $("progress-fill").style.width="3%";$("progress-text").textContent="Building the file inventory…";$("progress-files").textContent="";
  $("cancel").disabled=false;show("welcome",false);show("result",false);show("running",true);show("new-project",false);
  try{
    const cache=await api.cache_setting(Boolean($("keep-cache").checked));
    if(!cache.ok){failed(cache.message||"Unable to set cache preference.");return;}
    const pref=await api.history_setting(Boolean($("keep-history").checked));
    if(!pref.ok){failed(pref.message||"Unable to set scan history preference.");return;}
    const r=await api.start_scan($("mode").value,demo);
    if(!r.ok){failed(r.message);return;}
    poll();
  }catch(e){failed("Unable to start analysis.");}
}
$("clear-cache").onclick=async()=>{
  if(!api||busy)return;
  try{const r=await api.cache_clear();toast(r.ok?"Memory cache cleared. Source files and saved history are unchanged.":r.message);}
  catch(e){toast("Unable to clear cache.");}
};
function failed(msg){busy=false;clearTimeout(timer);show("running",false);show("welcome",true);show("result",false);toast(msg);}
async function poll(){
  if(!busy)return;
  try{
    const s=await api.scan_status();
    if(s.status==="running"){
      $("progress-text").textContent=s.phase==="inventory"?"Building the file inventory…":"Inspecting supported source and configuration files…";
      $("progress-files").textContent=s.total?s.current+" / "+s.total+" candidate files":"";
      $("progress-fill").style.width=(s.total?safePct(100*s.current/s.total):3)+"%";
      timer=setTimeout(poll,180);
    }else if(s.status==="complete"){
      report=await api.get_report();if(!report){failed("No report returned.");return;}
      busy=false;render();show("running",false);show("welcome",false);show("result",true);show("new-project",true);
    }else{failed(s.message||"Analysis did not complete.");}
  }catch(e){failed("Connection to the local engine was interrupted.");}
}
$("start").onclick=()=>start(false);$("demo").onclick=()=>start(true);
$("cancel").onclick=async()=>{if(!busy)return;$("cancel").disabled=true;$("progress-text").textContent="Cancelling safely…";try{const r=await api.cancel_scan();if(!r.ok)toast(r.message);}catch(e){toast("Unable to request cancellation.");$("cancel").disabled=false;}};
function badge(v){return el("span",v,"badge "+v);}
function fmtDuration(ms){return Number.isFinite(ms)?(ms<1000?ms+" ms":(ms/1000).toFixed(2)+" s"):"—";}
function fmtMemory(mib){return Number.isFinite(mib)?mib.toFixed(1)+" MiB":"—";}
function reviewLabel(v){return ({unreviewed:"Unreviewed",needs_fix:"Needs fix",reviewed:"Reviewed",likely_false_positive:"Likely false positive"})[v]||"Unreviewed";}
function renderPerf(){if(!report)return;const r=report.stats;$("perf-files").textContent=r.files_analyzed;$("perf-duration").textContent=fmtDuration(r.duration_ms);$("perf-memory").textContent=fmtMemory(r.peak_process_mib);$("perf-reviewed").textContent=Object.entries(report.review_counts||{}).filter(([k])=>k!=="unreviewed").reduce((n,[,v])=>n+v,0);}
function render(){
  $("result-label").textContent=report.synthetic_demo?"SYNTHETIC DEMO / REAL ENGINE OUTPUT":"STATIC VERIFICATION REPORT";
  $("result-project").textContent=report.project;
  $("result-meta").textContent=report.mode+" mode · "+report.stats.files_analyzed+" files analyzed · "+report.stats.duration_ms+" ms";
  $("result-alert").textContent=report.findings.length?"Review required. Findings are evidence-based review candidates, not proof of exploitability. Unverified controls remain outside the score.":"No matching patterns were reported in this limited static review. This does not establish security.";
  if(!report.stats.scan_complete_within_scope) $("result-alert").textContent+=report.score===null?" Some evidence is incomplete; score withheld. See scan diagnostics.":" Partial evidence score: skipped scope is not counted as safe. See scan diagnostics.";
  if(report.dependencies?.matches.length) $("result-alert").textContent+=" Local advisory matches require separate dependency review.";
  if(report.frameworks?.review_count) $("result-alert").textContent+=" Framework configuration observations require separate review.";
  if(pendingRecheck){
    const q=pendingRecheck;pendingRecheck=null;
    const count=report.findings.filter(f=>f.rule_id===q.rule&&f.path===q.path).length;
    const ctrl=report.controls.find(c=>c.id===q.rule);
    const message=(!ctrl||!ctrl.fully_assessed)?"Target control is unverified; outcome remains unknown.":count===0?"No matching pattern reported at that file after re-verification.":count+" matching finding(s) remain in that file.";
    $("result-alert").textContent=(q.restore?"Backup restored and rescanned. ":q.unknown?"Save response was uncertain; project rescanned. ":"Change saved and rescanned. ")+message+" Runtime safety is not established.";
    $("result-alert").classList.add("reverify-banner");
  }else{$("result-alert").classList.remove("reverify-banner");}
  $("score-label").textContent=report.score_scope==="partial_evidence"?"Partial evidence score":"Assessed-control score";
  $("score-number").textContent=report.score===null?"N/A":report.score;
  $("score-ring").style.setProperty("--angle",safePct(report.score)*3.6+"deg");
  $("score-caption").textContent=report.score===null?(!report.stats.scan_complete_within_scope?"Incomplete scan":"Insufficient evidence"):report.score_scope==="partial_evidence"?"Partial evidence":report.findings.length?"Review findings":"Limited static review";
  $("coverage-number").textContent=report.coverage+"%";$("coverage-bar").style.width=safePct(report.coverage)+"%";
  $("coverage-title").textContent=report.stats.inventory_complete?"Weighted verification coverage":"Coverage of discovered scope";
  $("coverage-label").textContent=report.fully_assessed_controls+" fully checked · "+report.assessed_controls+" with completed evidence · "+report.total_controls+" total";
  renderDiagnostics();renderPerf();
  const perf=report.stats.performance||{};
  $("runtime-inventory").textContent=fmtDuration(perf.inventory_ms);
  $("runtime-analysis").textContent=fmtDuration(perf.analysis_ms);
  $("runtime-reuse").textContent=perf.cache_hits??"—";
  $("runtime-misses").textContent=perf.cache_misses??"—";
  $("runtime-note").textContent=perf.cache_enabled?"Syntax cache uses fresh file content hashes; manifests and dependencies are reviewed again.":"Cache was off or unavailable for this scan.";
  const grid=$("severity-grid");grid.replaceChildren();
  Object.entries(report.severity).forEach(([k,v])=>{const card=el("button",undefined,"sev-card "+k);card.type="button";card.onclick=()=>{setPage("findings");$("severity-filter").value=k;$("review-filter").value="all";$("find-search").value="";renderFindings();};card.style.setProperty("--share",safePct(report.findings.length?100*v/report.findings.length:0)+"%");card.append(el("strong",v,k),el("span",k));grid.append(card);});
  const cats=$("categories");cats.replaceChildren();
  report.categories.forEach(c=>{const row=el("div",undefined,"category-row"),heading=el("div",undefined,"category-title");
    heading.append(el("span",c.name),el("span",c.score===null?"Unverified":c.score+"% / "+c.coverage+"%"));
    const track=el("div",undefined,"category-bar"+(c.score===null?" unverified":""));const fill=el("i");fill.style.width=safePct(c.score)+"%";track.append(fill);row.append(heading,track);cats.append(row);
  });
  const priority=$("priority");priority.replaceChildren();
  if(!report.findings.length)priority.append(el("p","No reported matching patterns."));
  report.findings.slice(0,5).forEach(f=>{const row=el("div",undefined,"priority-row"),body=el("div");
    body.append(el("strong",f.title),el("p",f.path+":"+f.line));row.append(badge(f.severity),body);priority.append(row);});
  const skips=Object.entries(report.stats.skipped).map(([k,v])=>k.replaceAll("_"," ")+": "+v).join(" · ");
  $("scope").textContent=report.stats.files_analyzed+" files · "+Math.round(report.stats.bytes_read/1024)+" KiB reviewed. "+(skips?"Excluded/skipped: "+skips:"No files skipped within selected inventory.");
  $("nav-count").textContent=report.findings.length;
  navButtons.forEach(b=>b.disabled=false);
  findingPage=0;$("severity-filter").value="all";$("review-filter").value="all";$("find-search").value="";renderFindings();renderControls();renderDependencies();renderFrameworks();refreshRepairs();if(currentPage==="analytics")refreshAnalytics();
}
function renderFrameworks(){
  const f=report.frameworks||{profiles:[],review_count:0,observed_count:0,manual_count:0,limited:true};
  const profiles=f.profiles||[],list=$("framework-list"),chips=$("framework-chips");
  list.replaceChildren();chips.replaceChildren();
  $("framework-nav-count").textContent=profiles.length;
  $("fw-profile-count").textContent=profiles.length;
  $("fw-review-count").textContent=f.review_count||0;
  $("fw-observed-count").textContent=f.observed_count||0;
  $("fw-manual-count").textContent=f.manual_count||0;
  $("framework-overview-note").textContent=profiles.length?(f.review_count||0)+" configuration review candidates · "+(f.manual_count||0)+" manual topics · not included in score":"No supported framework declaration was recognized; this is not evidence of absence.";
  $("framework-notice").textContent="Framework observations do not affect the static score. Recognized declarations and explicit settings do not prove deployed behavior."+(f.limited?" Some inspected scope or profile metadata was incomplete; coverage is limited.":"");
  if(!profiles.length){
    chips.append(el("span","No recognized framework","chip"));
    list.append(el("div","No supported declarations were recognized in the inspected files. Frameworks may still be present. Use Findings and Controls for the independent static review.","notice"));
    return;
  }
  for(const p of profiles){
    const chip=el("button",p.name,"framework-chip");chip.type="button";chip.onclick=()=>{setPage("frameworks");};
    chips.append(chip);
    const card=el("section",undefined,"panel framework-card");
    const heading=el("div",undefined,"framework-card-heading");heading.append(el("div",p.name,"framework-card-title"),el("span","Declaration recognized","chip"));card.append(heading);
    const evidence=el("div",undefined,"framework-evidence");
    evidence.append(el("h3","Recognition evidence"));
    for(const item of p.evidence){const r=el("div",undefined,"framework-evidence-row");r.append(el("span",item.path,"mono"),el("small",item.reason));evidence.append(r);}
    card.append(evidence);
    card.append(el("h3","Explicit configuration review"));
    if(!p.observations.length)card.append(el("p","No supported literal settings were recognized for this profile. Configuration remains unverified.","field-help"));
    for(const item of p.observations){
      const row=el("div",undefined,"framework-observation "+item.status);
      const h=el("div",undefined,"framework-observation-head");h.append(el("strong",item.check),el("span",item.status==="review"?"Review":"Observed","framework-status "+item.status));
      row.append(h,el("p",item.path+(item.line?":"+item.line:""),"mono"),el("p",item.message),el("p",item.action,"framework-action"));
      card.append(row);
    }
    const manual=el("div",undefined,"framework-manual");manual.append(el("h3","Manual verification needed"));
    for(const item of p.manual){const row=el("div",undefined,"framework-manual-row");row.append(el("strong",item.check),el("p",item.action));manual.append(row);}
    card.append(manual);list.append(card);
  }
}
function renderFindings(openIndex=-1){
  const chosen=$("severity-filter").value,reviewFilter=$("review-filter").value||"all",list=$("finding-list");list.replaceChildren();
  const query=$("find-search").value.trim().toLowerCase();
  const data=report.findings.map((f,index)=>({f,index})).filter(({f})=>(chosen==="all"||f.severity===chosen)&&(reviewFilter==="all"||(f.review?.status||"unreviewed")===reviewFilter)&&(!query||[f.title,f.path,f.rule_id,f.severity].join(" ").toLowerCase().includes(query)));
  $("finding-total").textContent=data.length+" finding"+(data.length===1?"":"s");
  const pages=Math.max(1,Math.ceil(data.length/FINDINGS_PER_PAGE));
  if(openIndex>=0){const located=data.findIndex(x=>x.index===openIndex);if(located>=0)findingPage=Math.floor(located/FINDINGS_PER_PAGE);}
  findingPage=Math.min(Math.max(0,findingPage),pages-1);
  $("finding-prev").disabled=findingPage===0;
  $("finding-next").disabled=findingPage>=pages-1;
  $("finding-page-label").textContent=data.length?(findingPage*FINDINGS_PER_PAGE+1)+"–"+Math.min(data.length,(findingPage+1)*FINDINGS_PER_PAGE)+" of "+data.length:"No results";
  show("finding-pagination",data.length>FINDINGS_PER_PAGE);
  if(!data.length){list.append(el("div","No findings for this filter. Unverified controls may still require review.","notice"));return;}
  data.slice(findingPage*FINDINGS_PER_PAGE,(findingPage+1)*FINDINGS_PER_PAGE).forEach(({f,index})=>{const details=el("details",undefined,"finding"),summary=el("summary"),label=el("div");
    label.append(el("strong",f.title),el("small",f.rule_id+" · "+f.path+":"+f.line));summary.append(badge(f.severity),label);
    if(f.review?.status&&f.review.status!=="unreviewed")summary.append(el("span",reviewLabel(f.review.status),"review-chip"));
    const body=el("div",undefined,"finding-detail");
    body.append(el("p","Evidence: "+f.confidence+" · "+f.evidence),el("h3","Why review this"),el("p",f.explanation),el("h3","Recommended remediation"),el("p",f.remediation));
    if(report.input_type==="folder"&&!report.synthetic_demo&&f.editable_source){
      const actions=el("div",undefined,"finding-repair"), button=el("button","Open in Repair Studio ↗","btn secondary");
      button.type="button";button.onclick=()=>openRepair(index);actions.append(button);body.append(actions);
    }else{body.append(el("p",report.input_type==="folder"&&!report.synthetic_demo?"This file is outside the safe editor limits or has no unchanged source mapping. Use your normal editor and rescan.":"For editing, import a real local folder instead of a ZIP or demo."));}
    body.append(makeReviewForm(f,index));
    details.append(summary,body);if(index===openIndex)details.open=true;list.append(details);});
}
$("finding-prev").onclick=()=>{if(report&&findingPage>0){findingPage--;renderFindings();}};
$("finding-next").onclick=()=>{if(report){findingPage++;renderFindings();}};
$("severity-filter").onchange=()=>{findingPage=0;if(report)renderFindings();};
$("review-filter").onchange=()=>{findingPage=0;if(report)renderFindings();};
$("find-search").oninput=()=>{findingPage=0;if(report)renderFindings();};
function makeReviewForm(f,index){
  const box=el("section",undefined,"review-form"),head=el("h3","Review disposition");
  const row=el("div",undefined,"review-inputs"),select=el("select"),note=el("input"),save=el("button","Save annotation","btn small secondary");
  const old=f.review||{status:"unreviewed",note:""};
  for(const v of ["unreviewed","needs_fix","reviewed","likely_false_positive"]){
    const opt=el("option",reviewLabel(v));opt.value=v;select.append(opt);
  }
  select.value=old.status;select.setAttribute?.("aria-label","Finding review status");
  note.type="text";note.maxLength=240;note.placeholder="Reason for your review (no secrets)";note.value=old.note;note.setAttribute?.("aria-label","Review explanation");
  save.type="button";save.onclick=async()=>{
    if(!report||!api)return;
    const scanId=report.scan_id;save.disabled=true;
    try{
      const r=await api.review_mark(scanId,index,select.value,note.value);
      if(!r.ok){toast(r.message);return;}
      if(report?.scan_id!==scanId)return;
      if(r.review.status==="unreviewed")delete report.findings[index].review;else report.findings[index].review=r.review;
      report.review_counts=r.counts;renderPerf();renderFindings(index);toast("Review annotation updated; scanner score unchanged.");
    }catch(e){toast("Could not save review annotation.");}finally{save.disabled=false;}
  };
  row.append(select,note,save);box.append(head,row,el("p","Your note is included in full HTML/JSON exports, not in saved history. Review status applies only to this scan.","privacy-note"));return box;
}

let analyticsData=null,analyticsProject="",analyticsBusy=false,historyPending=null,chartSelected="";
function option(value,text){const n=el("option",text);n.value=value;return n;}
function scanDate(value){const d=new Date(value);return Number.isNaN(d.getTime())?String(value):d.toLocaleString(undefined,{month:"short",day:"numeric",hour:"2-digit",minute:"2-digit"});}
async function refreshAnalytics(){
  if(!api)return;
  try{
    const r=await api.analytics_get();
    if(!r.ok)throw Error("Unable to load history");
    if(!report||r.current?.id!==report.scan_id){r.current=null;r.comparisons={};}
    analyticsData=r;
    show("history-warning",Boolean(r.warning));$("history-warning").textContent=r.warning||"";
    const projects=new Map();
    if(r.current)projects.set(r.current.project_key,r.current.project);
    for(const entry of r.history)if(!projects.has(entry.project_key))projects.set(entry.project_key,entry.project);
    const picker=$("analytics-project"),previous=analyticsProject;picker.replaceChildren();
    if(!projects.size){picker.append(option("","No saved or current project"));analyticsProject="";picker.disabled=true;}
    else{
      for(const [key,label] of projects)picker.append(option(key,label+(key==="demo"?" (practice)":"")));
      analyticsProject=projects.has(previous)?previous:r.current?.project_key||projects.keys().next().value;
      picker.value=analyticsProject;picker.disabled=false;
    }
    renderAnalytics();
  }catch(e){show("history-warning",true);$("history-warning").textContent="Could not load local analytics.";}
}
$("analytics-project").onchange=()=>{analyticsProject=$("analytics-project").value;chartSelected="";renderAnalytics();};
function renderAnalytics(){
  if(!analyticsData)return;
  const current=analyticsData.current?.project_key===analyticsProject?analyticsData.current:null;
  const saved=analyticsData.history.filter(x=>x.project_key===analyticsProject);
  const latest=current||saved[0];
  $("analytics-context").textContent=current?(current.demo?"Practice scan · not saved":"Current scan · "+(saved.some(x=>x.id===current.id)?"snapshot saved":"not saved")):latest?"Saved history only · run a new scan to compare or repair":"No scan yet. Start an analysis to create evidence.";
  $("history-save").disabled=!current||current.demo||analyticsBusy;
  $("history-save").textContent=saved.some(x=>x.id===current?.id)?"Update current snapshot":"Save current snapshot";
  $("history-clear").disabled=analyticsData.history.length===0||analyticsBusy;
  $("analytic-score").textContent=latest?.score??"—";
  $("analytic-scope").textContent=latest?(latest.score_scope==="partial_evidence"?"Partial evidence":latest.score===null?"Withheld":"Assessed controls"):"No scan";
  $("analytic-coverage").textContent=latest?latest.coverage+"%":"—";
  $("analytic-coverage-detail").textContent=latest?(latest.complete?"Completed supported scope":"Incomplete evidence"):"No scan";
  $("analytic-findings").textContent=latest?.findings??"—";
  const annotated=latest?Object.entries(latest.reviews).filter(([k])=>k!=="unreviewed").reduce((n,[,v])=>n+v,0):0;
  $("analytic-reviewed").textContent=latest?annotated+" annotated · "+(latest.reviews.unreviewed||0)+" unreviewed":"No scan";
  $("analytic-duration").textContent=fmtDuration(latest?.duration_ms);
  $("analytic-memory").textContent="Peak process RAM: "+fmtMemory(latest?.peak_process_mib);
  renderTrend(current,saved);renderBaseline(current,saved);renderHotspots(current);renderSaved(saved);
}
function renderTrend(current,saved){
  const list=saved.filter(x=>x.id!==current?.id);
  if(current)list.push(current);
  list.sort((a,b)=>a.order-b.order);
  const recent=list.slice(-12);
  const chart=$("trend-chart");chart.replaceChildren();
  if(!recent.length){chart.append(el("div","Run and save a real scan to build this chart.","chart-empty"));$("trend-detail").textContent="No plotted evidence.";return;}
  const latest=recent.find(x=>x.id===chartSelected)||recent[recent.length-1];chartSelected=latest.id;
  recent.forEach((r,i)=>{
    const group=el("button",undefined,"chart-column"+(r.id===chartSelected?" selected":""));group.type="button";
    group.setAttribute?.("aria-label",scanDate(r.created_at)+": score "+(r.score??"withheld")+", weighted coverage "+r.coverage+"%");
    group.title=scanDate(r.created_at)+" · Score "+(r.score??"N/A")+" · Coverage "+r.coverage+"%";
    const bars=el("div",undefined,"chart-bars"),score=el("i",undefined,"chart-bar score-series"),coverage=el("i",undefined,"chart-bar coverage-series");
    score.style.height=r.score===null?"0%":safePct(r.score)+"%";coverage.style.height=safePct(r.coverage)+"%";
    if(r.score===null)score.classList.add("missing");
    bars.append(score,coverage);group.append(bars,el("span",r.id===current?.id?"Now":String(i+1),"chart-tick"));
    group.onclick=()=>{chartSelected=r.id;renderTrend(current,saved);};
    chart.append(group);
  });
  $("trend-detail").textContent=scanDate(latest.created_at)+" · "+latest.mode+" · "+latest.version+" · Score "+(latest.score??"N/A")+" · Coverage "+latest.coverage+"% · "+latest.findings+" flags"+(latest.complete?"":" · partial evidence");
}
function renderBaseline(current,saved){
  const picker=$("baseline-select"),prior=picker.value;picker.replaceChildren();
  const available=current?saved.filter(x=>x.id!==current.id):[];
  if(!available.length){picker.append(option("","No earlier saved scan"));picker.disabled=true;}
  else{
    for(const entry of available)picker.append(option(entry.id,scanDate(entry.created_at)+" · "+entry.mode+" · "+entry.findings+" flags"));
    picker.value=available.some(x=>x.id===prior)?prior:available[0].id;picker.disabled=false;
  }
  renderComparison();
}
function renderComparison(){
  const value=$("baseline-select").value,cmp=analyticsData?.comparisons?.[value];
  $("comparison-note").textContent=cmp?.reason||"Save a real scan, then rescan the same project.";
  $("delta-new").textContent=cmp?.comparable?cmp.new:"—";
  $("delta-removed").textContent=cmp?.comparable?cmp.not_seen:"—";
  $("delta-same").textContent=cmp?.comparable?cmp.unchanged:"—";
  const d=cmp?.score_delta;
  $("delta-score").textContent=typeof d==="number"?(d>0?"+":"")+d:"—";
  if(cmp?.comparable&&!cmp.score_comparable)$("comparison-note").textContent+=" Score change unavailable because assessed scope or evidence differs.";
}
$("baseline-select").onchange=renderComparison;
function renderHotspots(current){
  const hotspots=$("hotspot-list"),reviews=$("review-breakdown");hotspots.replaceChildren();reviews.replaceChildren();
  if(!current||!report||current.id!==report.scan_id){hotspots.append(el("p","Run a current scan to inspect file locations.","field-help"));reviews.append(el("p","Open a current scan to annotate findings.","field-help"));return;}
  const byFile=new Map();
  for(const f of report.findings)byFile.set(f.path,(byFile.get(f.path)||0)+1);
  const ranked=[...byFile.entries()].sort((a,b)=>b[1]-a[1]||a[0].localeCompare(b[0])).slice(0,7);
  if(!ranked.length)hotspots.append(el("p","No reported finding locations.","field-help"));
  for(const [path,count] of ranked){
    const b=el("button",undefined,"hotspot-row");b.type="button";
    const title=el("div",undefined,"hotspot-title");title.append(el("span",path),el("strong",count));
    const bar=el("div",undefined,"hotspot-track"),fill=el("i");fill.style.width=safePct(count/ranked[0][1]*100)+"%";bar.append(fill);b.append(title,bar);
    b.onclick=()=>{setPage("findings");$("severity-filter").value="all";$("review-filter").value="all";$("find-search").value=path;renderFindings();};
    hotspots.append(b);
  }
  const counts=current.reviews;
  for(const v of ["unreviewed","needs_fix","reviewed","likely_false_positive"]){
    const b=el("button",undefined,"review-breakdown-row");b.type="button";b.append(el("span",reviewLabel(v)),el("strong",counts[v]||0));
    b.onclick=()=>{setPage("findings");$("severity-filter").value="all";$("review-filter").value=v;$("find-search").value="";renderFindings();};reviews.append(b);
  }
}
function renderSaved(saved){
  const body=$("scan-history-body");body.replaceChildren();
  if(!saved.length){const row=el("tr"),cell=el("td","No saved snapshots for this project.");cell.colSpan=6;row.append(cell);body.append(row);return;}
  for(const r of saved){
    const row=el("tr"),time=el("td");time.append(el("strong",scanDate(r.created_at)),el("small",r.version+(r.complete?"":" · partial evidence")));
    const action=el("td"),remove=el("button","Remove","text-button");remove.type="button";
    remove.onclick=()=>{historyPending={id:r.id};$("history-confirm-note").textContent="Remove this saved scan summary from "+scanDate(r.created_at)+"? Source files and repair backups are not affected.";show("history-confirm",true);};
    action.append(remove);
    row.append(time,el("td",r.score??"N/A"),el("td",r.coverage+"%"),el("td",r.findings),el("td",r.mode),action);body.append(row);
  }
}
$("history-save").onclick=async()=>{
  if(analyticsBusy||!api||!report||!analyticsData?.current||analyticsData.current.project_key!==analyticsProject)return;
  analyticsBusy=true;$("history-save").disabled=true;
  try{const r=await api.history_save(analyticsData.current.id);toast(r.ok?"Local snapshot saved.":r.message||"Unable to save history.");}catch(e){toast("Unable to save history.");}
  finally{analyticsBusy=false;await refreshAnalytics();}
};
$("history-clear").onclick=()=>{historyPending={all:true};$("history-confirm-note").textContent="Remove all saved scan summaries (all projects)? This does not remove source files, reports or repair backups.";show("history-confirm",true);};
$("history-cancel").onclick=()=>{historyPending=null;show("history-confirm",false);};
$("history-remove-confirm").onclick=async()=>{
  if(!historyPending||analyticsBusy||!api)return;
  const pending=historyPending;historyPending=null;show("history-confirm",false);analyticsBusy=true;
  try{const r=pending.all?await api.history_clear(true):await api.history_delete(pending.id);toast(r.ok?"Saved history updated.":r.message||"Unable to remove scan.");}
  catch(e){toast("Unable to remove scan.");}finally{analyticsBusy=false;await refreshAnalytics();}
};
function renderDependencies(){
  const d=report.dependencies;if(!d)return;
  $("dep-count").textContent=d.exact_packages;
  $("dep-unresolved").textContent=d.unresolved_entries;
  $("dep-matches").textContent=d.advisory_snapshot.loaded?d.matches.length+(d.matches_truncated?"+":""):"—";
  $("dep-source").textContent=d.advisory_snapshot.loaded?"Exact matches only":"No snapshot loaded";
  $("dep-snapshot").textContent=d.advisory_snapshot.loaded?"Snapshot SHA-256: "+d.advisory_snapshot.sha256+" · "+d.advisory_snapshot.records+" records · "+d.advisory_snapshot.range_entries_not_evaluated+" range entries not evaluated":"Import a local OSV snapshot on the new-analysis screen to compare exact versions.";
  $("dep-limits").textContent=d.limitations;
  $("dep-inventory-status").textContent=d.inventory_partial?"Partial / unresolved":"Supported file parsing finished";
  const list=$("dep-match-list");list.replaceChildren();
  if(!d.matches.length)list.append(el("p",d.advisory_snapshot.loaded?"No exact matches in the imported records. Not a vulnerability clearance.":"Dependency advisories have not been checked."));
  for(const m of d.matches){
    const row=el("div",undefined,"priority-row"),body=el("div");
    body.append(el("strong",m.name+" "+m.version),el("p",m.advisory_id+" · "+m.ecosystem+" · "+m.path),el("p","Review the original advisory and a compatible updated version."));
    row.append(badge("review"),body);list.append(row);
  }
  $("dep-search").value="";renderDependencyTable();
}
function renderDependencyTable(){
  if(!report?.dependencies)return;
  const query=$("dep-search").value.trim().toLowerCase();
  const rows=report.dependencies.packages.filter(p=>[p.name,p.version,p.ecosystem,p.path].join(" ").toLowerCase().includes(query));
  const body=$("dep-body");body.replaceChildren();
  for(const p of rows.slice(0,250)){
    const tr=el("tr");tr.append(el("td",p.name),el("td",p.version),el("td",p.ecosystem),el("td",p.path+":"+p.line));body.append(tr);
  }
  $("dep-results").textContent=rows.length?"Showing "+Math.min(250,rows.length)+" of "+rows.length+" matches. Full bounded inventory is in HTML and JSON.":"No exact package versions matched.";
}
$("dep-search").oninput=renderDependencyTable;
const diagnosticLabels={
  unterminated_comment:"Unclosed block comment",unterminated_string:"Unclosed quoted string",
  unterminated_template:"Unclosed template literal",unbalanced_script_delimiter:"Unbalanced delimiter or unsupported syntax",
  unclosed_script_delimiter:"Unclosed delimiter",unsupported_jsx_tag:"Unsupported JSX tag",
  unsupported_jsx_attribute:"Unsupported JSX attribute",unclosed_jsx_attribute:"Unclosed JSX attribute",
  unterminated_jsx_attribute:"Unclosed JSX attribute string",unclosed_jsx_tag:"Unclosed JSX tag",mismatched_jsx_tag:"Mismatched JSX tag",
  unclosed_jsx_element:"Unclosed JSX element",script_token_limit:"Script token limit",script_nesting_limit:"Script nesting limit",
  mixed_template_format:"Mixed template format not fully supported",python_parse_error:"Python syntax or parser error",
  entry_limit:"Inventory entry limit",file_limit:"Scan file limit",large_file:"File exceeds mode size limit",
  byte_limit:"Scan byte budget",finding_limit:"Finding output limit",rule_or_manifest_limit:"Rule or manifest analysis incomplete",
  long_line:"Line exceeds mode limit",encoding:"Unsupported text encoding",unreadable:"Could not read file",
  inventory_unreadable:"Could not inspect directory entry",uninspected_link_or_junction:"Link or junction not inspected",
  links:"Link or reparse point excluded",compression_limit:"Archive expansion limit",non_text:"Binary/non-text file",
  parser_limit:"Parser resource limit",encrypted:"Encrypted archive member"
};
function renderDiagnostics(){
  const d=report.diagnostics||{entries:[],total:0};
  show("scan-diagnostics",d.total>0||!report.stats.scan_complete_within_scope);
  $("diag-summary").textContent=d.total+" scope issue"+(d.total===1?"":"s");
  $("diag-copy").textContent=(!report.stats.inventory_complete?"Not all inventory could be discovered. ":"")+(report.stats.findings_truncated?"The finding output limit was reached. ":"")+"These are analysis limits, not security vulnerabilities. For size or file limits, try Standard mode or scan a smaller source folder."+(d.truncated?" Showing the first "+d.entries.length+" entries.":"");
  const body=$("diag-body");body.replaceChildren();
  for(const row of d.entries){
    const tr=el("tr");tr.append(el("td",row.path+(row.line?":"+row.line:"")),el("td",diagnosticLabels[row.reason]||row.reason.replaceAll("_"," ")),el("td",row.affected_controls));body.append(tr);
  }
}
function renderControls(){
  const tbody=$("control-body");tbody.replaceChildren();report.controls.forEach(c=>{
    const tr=el("tr"),name=el("td");name.append(el("strong",c.title),el("small",c.id));
    const status=el("td");status.append(el("span",c.status.replaceAll("_"," "),"badge "+(c.status==="flagged"?"medium":c.status==="unverified"||c.status==="partial"?"low":"")));
    if(c.files_checked||c.files_unchecked)status.append(el("small",c.files_checked+" checked / "+c.files_unchecked+" incomplete"+(!c.fully_assessed?" · limited":"")));
    tr.append(name,el("td",c.scope),status,el("td",c.finding_count));tbody.append(tr);
  });
  const limits=$("limitations");limits.replaceChildren();report.limitations.forEach(v=>limits.append(el("li",v)));
}
document.querySelectorAll(".export").forEach(b=>b.onclick=async()=>{
  if(!report||!api)return;b.disabled=true;
  try{const r=await api.export(b.dataset.format);if(r.ok)toast("Saved "+r.name);else if(!r.cancelled){toast(r.message||"Export failed.");if(r.manual){$("manual-format").value=b.dataset.format;$("manual-export-path").focus();}}}catch(e){toast("Unable to export the report.");}finally{b.disabled=false;}
});

$("save-path").onclick=async()=>{if(!report||!api)return;const b=$("save-path");b.disabled=true;try{
const result=await api.export_path($("manual-format").value,$("manual-export-path").value);
toast(result.ok?"Saved "+result.name:result.message||"Export failed.");
} catch(e){toast("Unable to save at that path.");} finally{b.disabled=false;}};


// Finding-linked Repair Studio. The UI never writes a source path directly.
function draftDirty(){return Boolean(repairEdit&&$("repair-source").value!==repairEdit.source);}
function clearPreview(){
  repairPreview=null;show("repair-diff-section",false);show("repair-checks",false);$("repair-diff").replaceChildren();$("repair-approve").checked=false;
  $("repair-apply").disabled=true;
}
function clearRepairEditor(){
  repairEdit=null;repairIndices=[];restoreId=null;
  $("repair-source").value="";$("editor-gutter").textContent="";clearPreview();
  show("repair-editor-area",false);show("repair-empty",true);show("restore-panel",false);
}
function syncRepairControls(){
  const dirty=draftDirty();
  $("editor-state").textContent=dirty?"Unsaved draft":"Unchanged";$("editor-state").classList.toggle("dirty",dirty);
  $("repair-source").disabled=repairBusy;
  $("use-suggestion").disabled=repairBusy||!repairEdit?.suggestion;
  $("use-pack").disabled=repairBusy||!repairEdit||dirty;
  $("repair-discard").disabled=repairBusy||!dirty;
  $("repair-preview").disabled=repairBusy||!dirty;
  $("repair-apply").disabled=repairBusy||!repairPreview||!$("repair-approve").checked;
  $("repair-open").disabled=repairBusy||repairIndices.length===0;
}
function updateGutter(){
  const source=$("repair-source").value,n=source.split("\n").length;
  $("editor-gutter").textContent=Array.from({length:Math.min(n,6000)},(_,i)=>i+1).join("\n");
  $("editor-line-info").textContent=n.toLocaleString()+" lines";
  $("editor-gutter").scrollTop=$("repair-source").scrollTop;
}
function jumpToFinding(){
  if(!repairEdit)return;
  const area=$("repair-source");const lines=area.value.split("\n");
  const line=Math.max(0,Math.min(lines.length-1,repairEdit.line-1));
  const offset=lines.slice(0,line).reduce((n,v)=>n+v.length+1,0);
  area.focus();
  if(area.setSelectionRange)area.setSelectionRange(offset,offset+lines[line].length);
  area.scrollTop=Math.max(0,line*21-80);$("editor-gutter").scrollTop=area.scrollTop;
}
$("repair-source").onscroll=()=>{$("editor-gutter").scrollTop=$("repair-source").scrollTop;};
$("repair-source").oninput=()=>{clearPreview();updateGutter();syncRepairControls();};
$("repair-jump").onclick=jumpToFinding;
$("repair-discard").onclick=()=>{if(!repairEdit||repairBusy)return;$("repair-source").value=repairEdit.source;clearPreview();updateGutter();syncRepairControls();};
$("use-suggestion").onclick=()=>{
  if(!repairEdit?.suggestion||repairBusy)return;
  if(draftDirty()){toast("Discard the current draft before using the suggested edit.");return;}
  $("repair-source").value=repairEdit.suggestion.text;clearPreview();updateGutter();syncRepairControls();jumpToFinding();
};
$("use-pack").onclick=async()=>{
  if(!repairEdit||repairBusy||draftDirty())return;
  repairBusy=true;syncRepairControls();
  try{
    const r=await api.repair_pack(repairEdit.edit_id);
    if(!r.ok){toast(r.message);return;}
    $("repair-source").value=r.text;clearPreview();updateGutter();
    $("pack-note").textContent=r.count+" reviewable change(s) composed; "+r.remaining+" mapped finding(s) not included. Preview every edit before saving.";
  }catch(e){toast("Unable to compose file suggestions.");}
  finally{repairBusy=false;syncRepairControls();}
};
$("repair-approve").onchange=syncRepairControls;
async function refreshRepairs(){
  if(!api||!report)return;
  const current=report;
  try {
    const data=await api.repair_catalogue();
    if(report!==current||!data.ok)return;
    repairIndices=data.indices;
    const queue=$("repair-queue"),prev=queue.value;queue.replaceChildren();
    if(!repairIndices.length){const opt=el("option","No editable findings");opt.value="";queue.append(opt);}
    else{
      repairIndices.forEach(index=>{const f=report.findings[index];if(!f)return;const opt=el("option",f.title+" · "+f.path+":"+f.line);opt.value=String(index);queue.append(opt);});
      if(repairEdit&&repairIndices.includes(repairEdit.index))queue.value=String(repairEdit.index);
      else if(repairIndices.includes(Number(prev))&&prev!=="")queue.value=prev;
      else queue.value=String(repairIndices[0]);
    }
    queue.disabled=repairIndices.length===0;
    $("repair-availability").textContent=report.synthetic_demo||report.input_type!=="folder"?"This scan is read-only. Import a real project folder to edit findings.":repairIndices.length+" finding(s) have a source mapping. Individual files must still pass size, encoding and unchanged-source checks.";
    const plan=$("repair-plan-files");plan.replaceChildren();
    const byFile=new Map();
    for(const index of repairIndices){const f=report.findings[index];if(!f)continue;const group=byFile.get(f.path)||[];group.push(index);byFile.set(f.path,group);}
    $("repair-plan-count").textContent=byFile.size+" editable files";
    const ranked=[...byFile.entries()].sort((a,b)=>b[1].length-a[1].length).slice(0,12);
    if(!ranked.length)plan.append(el("p","No safe editable file mappings in this scan.","field-help"));
    for(const [path,indices] of ranked){
      const row=el("button",undefined,"repair-file-row");row.type="button";row.append(el("span",path),el("strong",indices.length+" finding(s) →"));row.onclick=()=>openRepair(indices[0]);plan.append(row);
    }
    $("repair-history-warning").textContent=data.history_warning||"";
    renderHistory(data.history);syncRepairControls();
  }catch(e){toast("Unable to retrieve repair catalogue.");}
}
$("repair-open").onclick=()=>{const v=$("repair-queue").value;if(v!=="")openRepair(Number(v));};
async function openRepair(index){
  if(!api||!report||busy||repairBusy)return;
  if(draftDirty()){toast("Discard or save the existing draft before opening another finding.");return;}
  clearRepairEditor();repairBusy=true;syncRepairControls();
  try{
    const result=await api.repair_open(index);
    if(!result.ok){toast(result.message);return;}
    repairEdit={...result,index};clearPreview();
    $("repair-source").value=result.source;
    $("repair-title").textContent=result.finding.title;
    $("repair-severity").textContent=result.finding.severity;
    $("repair-severity").className="badge "+result.finding.severity;
    $("repair-location").textContent=result.path+":"+result.line;
    $("repair-explanation").textContent=result.finding.explanation;
    $("repair-guidance").textContent=result.finding.remediation;
    $("editor-path").textContent=result.path;
    $("pack-note").textContent=(result.related_count||1)+" mapped finding(s) in this file.";
    $("suggestion-note").textContent=result.suggestion?result.suggestion.description:"No reliable automatic patch for this finding. Review the guidance and edit the source manually.";
    show("repair-empty",false);show("repair-editor-area",true);setPage("repair");
    updateGutter();
  }catch(e){toast("Unable to open that source file.");}
  finally{repairBusy=false;syncRepairControls();if(repairEdit)jumpToFinding();else refreshRepairs();}
}
$("repair-preview").onclick=async()=>{
  if(!repairEdit||!draftDirty()||repairBusy)return;
  repairBusy=true;clearPreview();syncRepairControls();
  try{
    const result=await api.repair_preview(repairEdit.edit_id,$("repair-source").value);
    if(!result.ok){toast(result.message);return;}
    repairPreview=result;const diff=$("repair-diff");
    diff.replaceChildren();for(const line of result.diff){
      const cls=line.startsWith("@@")||line.startsWith("+++ ")||line.startsWith("--- ")?"diff-meta":line.startsWith("+")?"diff-add":line.startsWith("-")?"diff-remove":"";
      diff.append(el("div",line,"diff-line "+cls));
    }
    $("repair-diff-stats").textContent="+"+result.additions+" / −"+result.deletions;
    $("repair-validation").textContent=result.validation;
    const check=result.review;
    if(check){
      show("repair-checks",true);
      $("repair-check-result").textContent=check.status==="unknown"?"Target rule cannot be fully compared in this draft.":("Target rule matches in this file: "+check.before+" → "+check.after+" · "+check.status+".");
      $("repair-check-new").textContent=check.introduced.length?"New matching patterns: "+check.introduced.map(x=>x.rule_id+" "+x.title+" (+"+x.additional+")").join(" · "):"No increase in reported rule matches"+(check.incomplete?" (some checks are incomplete).":".");
      const changes=$("repair-all-changes");changes.replaceChildren();
      for(const item of check.changes||[])changes.append(el("p",item.rule_id+" · "+item.title+" · "+item.before+" → "+item.after));
      $("repair-checks").classList.toggle("check-warning",check.status==="unknown"||check.status==="increased"||check.introduced.length>0||check.incomplete);
    }
    show("repair-diff-section",true);$("repair-approve").checked=false;
    if($("repair-diff-section").scrollIntoView)$("repair-diff-section").scrollIntoView({behavior:"auto",block:"nearest"});
  }catch(e){toast("Unable to generate complete diff.");}
  finally{repairBusy=false;syncRepairControls();}
};
$("repair-apply").onclick=async()=>{
  if(!repairEdit||!repairPreview||!$("repair-approve").checked||repairBusy)return;
  const q={path:repairEdit.path,rule:repairEdit.finding.rule_id};
  repairBusy=true;syncRepairControls();
  let rescan=false;
  try{
    const result=await api.repair_apply(repairEdit.edit_id,repairPreview.preview_id,true);
    if(!result.ok){toast(result.message);return;}
    pendingRecheck=q;clearRepairEditor();rescan=true;toast(result.warning||"Change saved. Original backed up. Reverifying…");
  }catch(e){pendingRecheck={...q,unknown:true};clearRepairEditor();rescan=true;toast("Save response uncertain; reverifying current source before further edits.");}
  finally{repairBusy=false;syncRepairControls();if(rescan)start(false);}
};
function renderHistory(records){
  const list=$("repair-history-list");list.replaceChildren();
  if(!records.length){list.append(el("p","No committed repairs found for this local project."));return;}
  records.forEach(r=>{
    const row=el("div",undefined,"history-row"),body=el("div");
    body.append(el("strong",r.path+" · "+(r.restored?"Restored":"Saved")),
      el("small",r.created_at+" · "+r.rule_id),el("small","Backup: "+r.backup));
    row.append(body);
    if(!r.restored){
      const b=el("button","Restore original","btn small secondary");
      b.onclick=async()=>{
        if(repairBusy)return;if(draftDirty()){toast("Discard or save the current draft first.");return;}
        repairBusy=true;restoreId=null;show("restore-panel",true);$("restore-confirm").disabled=true;
        const diff=$("restore-diff");diff.replaceChildren();$("restore-message").textContent="Checking the original backup and current file…";
        try{
          const preview=await api.repair_restore_preview(r.id);
          if(!preview.ok){$("restore-message").textContent=preview.message;return;}
          for(const line of preview.diff){const cls=line.startsWith("@@")?"diff-meta":line.startsWith("+")?"diff-add":line.startsWith("-")?"diff-remove":"";diff.append(el("div",line,"diff-line "+cls));}
          restoreId=r;$("restore-message").textContent="Review restoration for "+r.path+". The current saved content will be replaced only if it has not changed.";
          $("restore-confirm").disabled=false;
        }catch(e){$("restore-message").textContent="Unable to verify backup restoration.";}
        finally{repairBusy=false;}
      };
      row.append(b);
    }
    list.append(row);
  });
}
$("restore-cancel").onclick=()=>{restoreId=null;show("restore-panel",false);};
$("restore-confirm").onclick=async()=>{
  if(!restoreId||repairBusy||draftDirty())return;
  const record=restoreId;repairBusy=true;$("restore-confirm").disabled=true;
  let rescan=false;
  try{
    const result=await api.repair_restore(record.id,true);
    if(!result.ok){toast(result.message);return;}
    pendingRecheck={path:record.path,rule:record.rule_id,restore:true};clearRepairEditor();rescan=true;toast(result.warning||"Backup restored. Reverifying…");
  }catch(e){pendingRecheck={path:record.path,rule:record.rule_id,unknown:true};clearRepairEditor();rescan=true;toast("Restore response uncertain. Reverifying current source.");}
  finally{repairBusy=false;$("restore-confirm").disabled=false;syncRepairControls();if(rescan)start(false);}
};

if(window.addEventListener)window.addEventListener("beforeunload",event=>{if(draftDirty()){event.preventDefault();event.returnValue="";}});

// Original interaction design: short transitions; one pointer glow per animation frame.
let motionEnabled=!(window.matchMedia?.("(prefers-reduced-motion: reduce)")?.matches);
let motionFrame=0,activeMotion=null,pendingMotion=null;
function syncMotion(){
  document.documentElement.dataset.motion=motionEnabled?"on":"off";
  $("motion-label").textContent=motionEnabled?"Motion enabled":"Motion reduced";
  $("motion-toggle").setAttribute?.("aria-pressed",String(motionEnabled));
}
$("motion-toggle").onclick=()=>{motionEnabled=!motionEnabled;syncMotion();};
syncMotion();
if(document.addEventListener&&window.requestAnimationFrame){
  document.addEventListener("pointermove",event=>{
    if(!motionEnabled||event.pointerType==="touch")return;
    const card=event.target.closest?.("[data-motion-card]");
    if(!card)return;
    pendingMotion={card,x:event.clientX,y:event.clientY};
    if(motionFrame)return;
    motionFrame=window.requestAnimationFrame(()=>{
      motionFrame=0;if(!pendingMotion||!motionEnabled)return;
      const {card,x,y}=pendingMotion;pendingMotion=null;
      if(activeMotion&&activeMotion!==card)activeMotion.classList.remove("pointer-active");
      const r=card.getBoundingClientRect();
      if(!r.width||!r.height)return;
      card.style.setProperty("--mx",safePct(100*(x-r.left)/r.width)+"%");
      card.style.setProperty("--my",safePct(100*(y-r.top)/r.height)+"%");
      card.style.setProperty("--tx",String((x-r.left-r.width/2)/Math.max(1,r.width)*12)+"px");
      card.style.setProperty("--ty",String((y-r.top-r.height/2)/Math.max(1,r.height)*10)+"px");
      card.classList.add("pointer-active");activeMotion=card;
    });
  },{passive:true});
  document.addEventListener("pointerout",e=>{
    if(activeMotion&&!activeMotion.contains(e.relatedTarget)){activeMotion.classList.remove("pointer-active");activeMotion=null;pendingMotion=null;}
  },{passive:true});
}
