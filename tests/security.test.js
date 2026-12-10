import test from "node:test";
import assert from "node:assert/strict";
import {allowedOrigin,guardWrite,readBoundedJson,constantTimeEqual,takeRateLimit} from "../worker/security.js";
const env={SITE_ORIGIN:"https://orbitdesk-443.pages.dev"};
const request=(origin,method="POST",body="{}")=>new Request("https://orbitdesk-443.pages.dev/api/auth/login",{method,headers:{"Content-Type":"application/json",...(origin?{Origin:origin}:{})},body:method==="GET"?undefined:body});
test("same origin accepted; foreign origin rejected",()=>{assert.equal(allowedOrigin(request("https://orbitdesk-443.pages.dev"),env),true);assert.throws(()=>guardWrite(request("https://untrusted.example"),env),{status:403});assert.doesNotThrow(()=>guardWrite(request(null),env));});
test("JSON size and shape validation",async()=>{assert.deepEqual(await readBoundedJson(request(null),16),{});await assert.rejects(readBoundedJson(request(null,"POST","[1]"),16),{status:400});await assert.rejects(readBoundedJson(request(null,"POST",'{"a":"123456789"}'),8),{status:413});});
test("comparison",()=>{assert.equal(constantTimeEqual("abc","abc"),true);assert.equal(constantTimeEqual("abc","abd"),false);assert.equal(constantTimeEqual("abc","ab"),false);});
test("rate limit rejects excess and resets next window",async()=>{const map=new Map();const db={prepare(sql){return{bind(key,expiry,limit){return{async first(){const n=map.get(key)||0;if(n>=limit)return null;map.set(key,n+1);return {hits:n+1};},async run(){return {};}};}}}};const req=request(null);const e={DB:db};await takeRateLimit(req,e,"test",2,10000,1000);await takeRateLimit(req,e,"test",2,10000,2000);await assert.rejects(takeRateLimit(req,e,"test",2,10000,3000),{status:429});await takeRateLimit(req,e,"test",2,10000,11000);});
