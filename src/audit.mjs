#!/usr/bin/env node
const PASS="PASS", WARN="WARN", INFO="INFO";
const item=(id,label,status,detail)=>({id,label,status,detail});
const hasDirective=(csp,d)=>String(csp||"").split(";").some(p=>p.trim().toLowerCase().startsWith(d));

export async function auditUrl(input, options={}) {
  const fetchImpl=options.fetchImpl??globalThis.fetch, timeoutMs=options.timeoutMs??10000;
  let url;
  try { url=new URL(input); } catch { throw new Error("Please provide a valid URL, for example https://example.org"); }
  if (!["http:","https:"].includes(url.protocol)) throw new Error("Only http:// and https:// URLs are supported.");
  if (url.username||url.password) throw new Error("Do not include usernames or passwords in the URL.");
  if (typeof fetchImpl!=="function") throw new Error("Use a supported Node.js version with built-in fetch.");
  const controller=new AbortController(), timer=setTimeout(()=>controller.abort(),timeoutMs);
  let response;
  try {
    response=await fetchImpl(url,{method:"GET",redirect:"manual",signal:controller.signal,headers:{"user-agent":"CommunityPrivacyToolkit/0.1 (passive-check)"}});
  } catch(e) {
    if(e?.name==="AbortError"||e?.name==="TimeoutError") throw new Error("The request timed out. No report was produced.");
    throw new Error(`Could not reach the target: ${e.message}`);
  } finally { clearTimeout(timer); }
  const h=response.headers, get=n=>h.get(n), https=url.protocol==="https:", csp=get("content-security-policy")||"", checks=[];
  checks.push(item("https","HTTPS is used",https?PASS:WARN,https?"The supplied URL uses HTTPS.":"The supplied URL uses HTTP. Use HTTPS for sites handling user data."));
  const hsts=get("strict-transport-security");
  checks.push(item("hsts","HTTP Strict Transport Security",!https?INFO:hsts?PASS:WARN,!https?"HSTS is checked only for HTTPS URLs.":hsts?"The HSTS header is present.":"The HSTS header was not found."));
  checks.push(item("csp","Content Security Policy",csp?PASS:WARN,csp?"A CSP header is present; its rules were not deeply evaluated.":"No Content-Security-Policy header was found."));
  const frame=Boolean(get("x-frame-options"))||hasDirective(csp,"frame-ancestors");
  checks.push(item("clickjacking","Clickjacking protection",frame?PASS:WARN,frame?"X-Frame-Options or CSP frame-ancestors is present.":"Neither X-Frame-Options nor CSP frame-ancestors was found."));
  const nosniff=(get("x-content-type-options")||"").toLowerCase()==="nosniff";
  checks.push(item("nosniff","MIME-sniffing protection",nosniff?PASS:WARN,nosniff?"X-Content-Type-Options is nosniff.":"X-Content-Type-Options: nosniff was not found."));
  const ref=get("referrer-policy");
  checks.push(item("referrer","Referrer Policy",ref?PASS:WARN,ref?`Referrer-Policy is set to ${ref}.`:"No Referrer-Policy header was found."));
  const perm=get("permissions-policy");
  checks.push(item("permissions","Permissions Policy",perm?PASS:INFO,perm?"A Permissions-Policy header is present; directives were not evaluated.":"No Permissions-Policy header was found."));
  const cookieHeader=get("set-cookie");
  if(!cookieHeader) checks.push(item("cookies","Cookie security flags",INFO,"No Set-Cookie header was exposed in this response."));
  else {
    const parts=cookieHeader.split(/,(?=[^;,]+=)/), missing=[];
    for(const c of parts) {
      const attrs=c.split(";").slice(1).map(x=>x.trim().split("=")[0].toLowerCase());
      if(!attrs.includes("secure")) missing.push("Secure");
      if(!attrs.includes("httponly")) missing.push("HttpOnly");
      if(!attrs.includes("samesite")) missing.push("SameSite");
    }
    checks.push(item("cookies","Cookie security flags",missing.length?WARN:PASS,missing.length?`One or more observed cookies may be missing: ${[...new Set(missing)].join(", ")}.`:"Observed cookies include Secure, HttpOnly and SameSite attributes."));
  }
  const server=get("server");
  checks.push(item("server-header","Server banner disclosure",server?INFO:PASS,server?"A Server header is exposed. This alone does not prove a vulnerability.":"No Server header was exposed."));
  if(response.body?.cancel) { try { await response.body.cancel(); } catch {} }
  return {tool:"Community Privacy & Security Toolkit",version:"0.1.0",target:url.origin,checkedAt:new Date().toISOString(),httpStatus:response.status,redirected:response.status>=300&&response.status<400,checks,summary:{pass:checks.filter(x=>x.status===PASS).length,warn:checks.filter(x=>x.status===WARN).length,info:checks.filter(x=>x.status===INFO).length},limitations:["One HTTP request only; redirects are not followed.","Only response headers are checked; response content is not read or stored.","Not a penetration test, vulnerability scan, compliance certification or legal advice."]};
}
function printReport(r,json) {
  if(json) { console.log(JSON.stringify(r,null,2)); return; }
  console.log(r.tool); console.log(`Target: ${r.target}`); console.log(`HTTP status: ${r.httpStatus}${r.redirected?" (redirect not followed)":""}\n`);
  for(const c of r.checks) console.log(`[${c.status}] ${c.label}\n       ${c.detail}`);
  console.log(`\nSummary: ${r.summary.pass} pass, ${r.summary.warn} warning, ${r.summary.info} info`);
  console.log("\nThis first-check tool is not a penetration test or security certification.");
}
async function main() {
  const args=process.argv.slice(2), json=args.includes("--json"), target=args.find(x=>!x.startsWith("--"));
  if(!target) { console.error("Usage: npm run audit -- https://example.org [--json]"); process.exitCode=2; return; }
  try { const r=await auditUrl(target); printReport(r,json); if(r.summary.warn) process.exitCode=1; }
  catch(e) { console.error(`Audit failed: ${e.message}`); process.exitCode=2; }
}
if(process.argv[1]&&import.meta.url===new URL(`file://${process.argv[1]}`).href) main();
