// Executes the shipped frontend script against a small DOM test double and the
// actual private HTTP engine. Deliberately does not assert visual layout.
const vm=require("node:vm"), assert=require("node:assert/strict");
const [origin,project,savePath,snapshot]=process.argv.slice(2);
class Element {
  constructor(tag="div",classes="",disabled=false){
    this.tagName=tag;this._classes=new Set(classes.split(/\s+/).filter(Boolean));this.disabled=disabled;
    this.dataset={};this.value="";this.textContent="";this.children=[];this.handlers={};
    this.style={setProperty:(key,value)=>{this.style[key]=value;}};
    this.classList={add:(...v)=>v.forEach(x=>this._classes.add(x)),remove:(...v)=>v.forEach(x=>this._classes.delete(x)),contains:v=>this._classes.has(v),toggle:(v,force)=>{const n=force===undefined?!this._classes.has(v):force;if(n)this._classes.add(v);else this._classes.delete(v);return n;}};
  }
  set textContent(v){this._text=String(v);}
  get textContent(){return this._text;}
  set className(v){this._classes=new Set(String(v).split(/\s+/).filter(Boolean));}
  get className(){return [...this._classes].join(" ");}
  append(...v){this.children.push(...v);}
  replaceChildren(...v){this.children=v;}
  addEventListener(event,fn){this.handlers[event]=fn;}
  focus(){}
  setSelectionRange(start,end){this.selectionStart=start;this.selectionEnd=end;}
}
(async()=>{
 const html=await (await fetch(origin+"/")).text();
 const script=await (await fetch(origin+"/app.js")).text();
 const token=html.match(/name="souie-session" content="([^"]+)"/)[1];
 const ids=new Map();
 for(const [,tag,attrs] of html.matchAll(/<(\w+)\b([^>]*\bid="[^"]+"[^>]*)>/g)){
   const id=attrs.match(/\bid="([^"]+)"/)[1],classes=attrs.match(/\bclass="([^"]+)"/)?.[1]||"";
   const element=new Element(tag,classes,/\sdisabled(?:\s|$)/.test(attrs));element.id=id;ids.set(id,element);
 }
 const $=id=>{assert(ids.has(id),"Missing HTML element "+id);return ids.get(id);};
 $("mode").value="standard";$("severity-filter").value="all";$("manual-format").value="png";
 const nav=["overview","findings","controls","repair","reports","dependencies","analytics","frameworks"].map(page=>{let e=new Element("button");e.dataset.page=page;return e;});
 const jumps=["reports","findings"].map(jump=>{let e=new Element("button");e.dataset.jump=jump;return e;});
 const exports_=["png","html","json"].map(format=>{let e=new Element("button");e.dataset.format=format;return e;});
 const document={
   getElementById:$,
   querySelector:q=>q==='meta[name="souie-session"]'?{content:token}:null,
   querySelectorAll:q=>q==="button[data-page]"?nav:q==="[data-jump]"?jumps:q===".export"?exports_:q===".page"?[...ids.values()].filter(e=>e.classList.contains("page")):[],
   createElement:t=>new Element(t),
   documentElement:{dataset:{theme:"dark"}}
 };
 const context=vm.createContext({document,window:{scrollTo(){}},console,AbortController,setTimeout,clearTimeout,
  fetch:(path,opts={})=>fetch(origin+path,{...opts,headers:{...opts.headers,Origin:origin}})});
 vm.runInContext(script,context);
 async function until(fn,msg){for(let i=0;i<150;i++){if(fn())return;await new Promise(r=>setTimeout(r,40));}throw Error(msg)}
 await until(()=>$("connection").textContent==="Engine online","Engine failed to connect");
 assert.equal($("manual-path").disabled,false);
 $("manual-path").value=project;await $("use-path").onclick();
 assert.equal($("selection-state").textContent,"Ready to scan");
 $("advisory-path").value=snapshot;await $("advisory-load").onclick();
 assert($("advisory-status").textContent.includes("records loaded"));
 $("keep-history").checked=true;$("keep-cache").checked=true;
 await $("start").onclick();
 await until(()=>!$("result").classList.contains("hidden"),"Report did not render");
 assert($("nav-count").textContent>0);
 assert.equal($("score-label").textContent,"Partial evidence score");
 assert.equal($("diag-body").children.length,1);
 nav[7].handlers.click();
 assert.equal($("fw-profile-count").textContent,"1");
 assert.equal($("fw-review-count").textContent,"1");
 assert.equal($("fw-observed-count").textContent,"1");
 assert.equal($("framework-list").children.length,1);
 const brand=await fetch(origin+"/souie-brand.png");
 assert(brand.ok);
 assert.equal(brand.headers.get("content-type"),"image/png");
 nav[5].handlers.click();
 assert.equal($("dep-count").textContent,"1");
 assert.equal($("dep-matches").textContent,"1");
 assert.equal($("dep-body").children.length,1);
 $("dep-search").value="not-a-package";$("dep-search").oninput();
 assert.equal($("dep-body").children.length,0);
 nav[1].handlers.click();
 $("find-search").value="debug";$("find-search").oninput();
 assert.equal($("finding-list").children.length,1);
 const finding=$("finding-list").children[0];
 const review=finding.children[1].children.find(e=>e.className==="review-form");
 const [status,reason,save]=review.children[1].children;
 const score=$("score-number").textContent;
 status.value="needs_fix";reason.value="Review fixture";await save.onclick();
 assert.equal($("score-number").textContent,score);
 $("review-filter").value="needs_fix";$("review-filter").onchange();
 assert.equal($("finding-list").children.length,1);
 nav[6].handlers.click();
 await until(()=>$("analytic-reviewed").textContent.includes("1 annotated"),"Analytics review queue did not update");
 assert.equal($("scan-history-body").children.length,1);
 assert.equal($("trend-chart").children.length,1);
 await $("history-save").onclick();
 assert.equal($("history-save").textContent,"Update current snapshot");
 $("motion-toggle").onclick();
 assert.equal(document.documentElement.dataset.motion,"off");
 $("motion-toggle").onclick();
 assert.equal(document.documentElement.dataset.motion,"on");
 nav[2].handlers.click();
 assert.equal($("control-body").children.length,32);
 nav[3].handlers.click();
 await until(()=>!$("repair-open").disabled,"Repair queue did not load");
 $("repair-open").onclick();
 await until(()=>!$("repair-editor-area").classList.contains("hidden"),"Repair editor did not open");
 assert($("repair-source").value.includes("debug=True"));
 await $("use-pack").onclick();
 assert($("repair-source").value.includes("debug=False"));
 await $("repair-preview").onclick();
 assert($("repair-check-result").textContent.includes("1 → 0"));
 assert.equal($("repair-apply").disabled,true);
 $("repair-approve").checked=true;$("repair-approve").onchange();
 assert.equal($("repair-apply").disabled,false);
 await $("repair-apply").onclick();
 await until(()=>$("result-alert").textContent.startsWith("Change saved and rescanned"),"Reverification after apply did not complete");
 assert.equal($("nav-count").textContent,"0");
 assert(Number($("runtime-reuse").textContent)>=1);
 nav[6].handlers.click();
 await until(()=>$("trend-chart").children.length===2,"Repair rescan history missing");
 assert.equal($("delta-new").textContent,"—"); // fixture includes incomplete syntax; deltas withheld
 assert.equal($("dep-matches").textContent,"1");
 nav[3].handlers.click();
 await until(()=>$("repair-history-list").children.some(e=>e.className==="history-row"),"Repair history missing");
 const historyRow=$("repair-history-list").children.find(e=>e.className==="history-row");
 await historyRow.children[1].onclick();
 await $("restore-confirm").onclick();
 await until(()=>$("result-alert").textContent.startsWith("Backup restored and rescanned"),"Restore and reverify did not complete");
 assert.equal($("nav-count").textContent,"1");
 nav[4].handlers.click();
 $("manual-format").value="json";$("manual-export-path").value=savePath;
 await $("save-path").onclick();
 assert($("toast").textContent.startsWith("Saved "));
 $("theme-toggle").handlers.click();
 assert.equal(document.documentElement.dataset.theme,"light");
 await $("new-project").onclick();
 await $("demo").onclick();
 await until(()=>!$("result").classList.contains("hidden"),"Demo did not render");
 assert.equal($("score-number").textContent,"88");
 nav[6].handlers.click();
 await until(()=>$("analytics-context").textContent.includes("Practice scan"),"Practice analytics not rendered");
 assert.equal($("history-save").disabled,true);
 $("history-clear").onclick();
 assert.equal($("history-confirm").classList.contains("hidden"),false);
 await $("history-remove-confirm").onclick();
 assert.equal($("history-clear").disabled,true);
 $("privacy-open").onclick();
 assert.equal($("privacy-confirm").classList.contains("hidden"),false);
 await $("privacy-clear").onclick();
 assert.equal($("selection-state").textContent,"Not selected");
 assert.equal($("repair-source").value,"");
 const cleared=await fetch(origin+"/api/get_report",{method:"POST",headers:{"Content-Type":"application/json","Origin":origin,"X-Souie-Session":token},body:JSON.stringify({args:[]})});
 assert.equal(await cleared.json(),null);
 console.log("UI logic + real HTTP engine passed (DOM test double, not visual rendering).");
 process.exit(0);
})().catch(e=>{console.error(e);process.exit(1)});
