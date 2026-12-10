// Shared request safeguards; IP addresses and account identifiers are not stored in clear text.
export class RequestError extends Error {
 constructor(status,message,retryAfter=0){super(message);this.status=status;this.retryAfter=retryAfter;}
}
export function allowedOrigin(request,env){
 const origin=request.headers.get("Origin");
 if(!origin)return true;
 const allowed=[new URL(request.url).origin,...String(env.SITE_ORIGIN||"").split(",").map(x=>x.trim()).filter(Boolean)];
 return allowed.includes(origin);
}
export function guardWrite(request,env){
 if(["GET","HEAD","OPTIONS"].includes(request.method))return;
 if(!allowedOrigin(request,env)||(!request.headers.get("Origin")&&request.headers.get("Sec-Fetch-Site")==="cross-site"))throw new RequestError(403,"Request origin not allowed.");
}
export async function readBoundedJson(request,max){
 const contentType=request.headers.get("Content-Type")||"";
 if(!/^application\/json(?:\s*;|$)/i.test(contentType))throw new RequestError(415,"Expected JSON.");
 if(Number(request.headers.get("Content-Length")||0)>max)throw new RequestError(413,"Request is too large.");
 if(!request.body)throw new RequestError(400,"Invalid JSON.");
 const reader=request.body.getReader();const parts=[];let size=0;
 try{while(true){const {done,value}=await reader.read();if(done)break;size+=value.byteLength;if(size>max){await reader.cancel();throw new RequestError(413,"Request is too large.");}parts.push(value);}}finally{reader.releaseLock();}
 const bytes=new Uint8Array(size);let offset=0;for(const part of parts){bytes.set(part,offset);offset+=part.length;}
 try{const result=JSON.parse(new TextDecoder().decode(bytes));if(!result||typeof result!=="object"||Array.isArray(result))throw Error();return result;}catch{throw new RequestError(400,"Invalid JSON.");}
}
export function constantTimeEqual(a,b){if(typeof a!=="string"||typeof b!=="string"||a.length!==b.length)return false;let diff=0;for(let i=0;i<a.length;i++)diff|=a.charCodeAt(i)^b.charCodeAt(i);return diff===0;}
export async function takeRateLimit(request,env,scope,limit,windowMs,now=Date.now()){
 const ip=request.headers.get("CF-Connecting-IP")||"unknown";
 const bucket=Math.floor(now/windowMs);const expires=(bucket+1)*windowMs;
 const digest=await crypto.subtle.digest("SHA-256",new TextEncoder().encode(scope+"\n"+ip+"\n"+bucket));
 const key=Array.from(new Uint8Array(digest),x=>x.toString(16).padStart(2,"0")).join("");
 const row=await env.DB.prepare("INSERT INTO request_rate_limits (bucket_key,hits,expires_at) VALUES (?,1,?) ON CONFLICT(bucket_key) DO UPDATE SET hits=hits+1 WHERE hits<? RETURNING hits").bind(key,expires,limit).first();
 if(!row)throw new RequestError(429,"Too many requests. Try again later.",Math.max(1,Math.ceil((expires-now)/1000)));
 // Opportunistic bounded cleanup; never delete an active bucket.
 if(Math.random()<0.02)await env.DB.prepare("DELETE FROM request_rate_limits WHERE bucket_key IN (SELECT bucket_key FROM request_rate_limits WHERE expires_at<=? LIMIT 200)").bind(now).run();
}

export function isWebUrl(value,httpsOnly=false){if(typeof value!=="string"||value.length>2048||!/^(https?):\/\//i.test(value)||/[\r\n\t]/.test(value))return false;try{const url=new URL(value);return !!url.hostname&&!url.username&&!url.password&&(httpsOnly?url.protocol==="https:":["http:","https:"].includes(url.protocol));}catch{return false;}}
