import test from "node:test";
import assert from "node:assert/strict";
import { auditUrl } from "../src/audit.mjs";
const fakeFetch=(headers={},status=200)=>async()=>new Response(null,{status,headers});

test("rejects invalid and unsupported URLs",async()=>{
  await assert.rejects(()=>auditUrl("not-a-url"),/valid URL/);
  await assert.rejects(()=>auditUrl("file:///etc/passwd"),/Only http/);
  await assert.rejects(()=>auditUrl("https://user:pass@example.org"),/Do not include/);
});
test("recognises common security headers",async()=>{
  const r=await auditUrl("https://example.org",{fetchImpl:fakeFetch({"strict-transport-security":"max-age=31536000","content-security-policy":"default-src 'self'; frame-ancestors 'none'","x-content-type-options":"nosniff","referrer-policy":"strict-origin-when-cross-origin","permissions-policy":"camera=()","x-frame-options":"DENY"})});
  assert.equal(r.target,"https://example.org");
  assert.equal(r.checks.find(x=>x.id==="https").status,"PASS");
  assert.equal(r.checks.find(x=>x.id==="csp").status,"PASS");
});
test("warns when key headers are absent",async()=>{
  const r=await auditUrl("https://example.org",{fetchImpl:fakeFetch()});
  assert.equal(r.checks.find(x=>x.id==="hsts").status,"WARN");
  assert.equal(r.checks.find(x=>x.id==="csp").status,"WARN");
  assert.equal(r.checks.find(x=>x.id==="nosniff").status,"WARN");
});
test("does not follow redirects",async()=>{
  let seen;
  const r=await auditUrl("https://example.org",{fetchImpl:async(_u,o)=>{seen=o;return new Response(null,{status:302,headers:{location:"https://other.example"}});}});
  assert.equal(seen.redirect,"manual"); assert.equal(r.redirected,true);
});
