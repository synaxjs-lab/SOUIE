"use strict";
const fs=require("fs"),vm=require("vm"),assert=require("assert");
class Element{
  constructor(){this.children=[];this.textContent="";this.value="all";this.classList={add(){},remove(){}};}
  append(...children){this.children.push(...children);}
  replaceChildren(){this.children=[];}
}
const elements=new Map();
const document={getElementById(id){if(!elements.has(id))elements.set(id,new Element());return elements.get(id);},createElement(){return new Element();}};
const html=fs.readFileSync("mobile/report-viewer.html","utf8");
assert(html.includes("connect-src 'none'")||html.includes("default-src 'none'"));
const script=html.split("<script>")[1].split("</script>")[0];
const context=vm.createContext({document});
vm.runInContext(script,context);
const sample=JSON.parse(fs.readFileSync("examples/reports/SOUIE-demo.json","utf8"));
sample.schema_version="1.5-alpha";
sample.project="<script>inert</script>";
context.input=JSON.stringify(sample);
vm.runInContext("report=readReport(input);render()",context);
assert.equal(elements.get("project").textContent,sample.project);
context.input=JSON.stringify({...sample,coverage:101});
assert.throws(()=>vm.runInContext("readReport(input)",context));
context.input=JSON.stringify({...sample,findings:Array(1001).fill(sample.findings[0])});
assert.throws(()=>vm.runInContext("readReport(input)",context));
elements.get("clear").onclick();
assert.equal(elements.get("project").textContent,"");
assert.equal(elements.get("score").textContent,"");
assert.equal(elements.get("finding-list").children.length,0);
console.log("Offline mobile report viewer: schema, bounds, text-only rendering and clear passed.");
