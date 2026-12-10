import { allowedOrigin, guardWrite, readBoundedJson, constantTimeEqual, takeRateLimit, RequestError, isWebUrl } from "./security.js";
const json = (data, status = 200, headers = {}) => new Response(JSON.stringify(data), { status, headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store", "x-content-type-options":"nosniff", "referrer-policy":"no-referrer", ...headers } });
const corsHeaders = (request, env) => {
  const origin = request.headers.get("Origin");
  if (!origin || !allowedOrigin(request,env)) return {};
  return { "access-control-allow-origin": origin, "access-control-allow-credentials": "true", "vary": "Origin" };
};
const enc = new TextEncoder();
const toB64 = bytes => btoa(String.fromCharCode(...new Uint8Array(bytes)));
const fromB64 = value => Uint8Array.from(atob(value), c => c.charCodeAt(0));
const random = n => { const b = crypto.getRandomValues(new Uint8Array(n)); return toB64(b).replace(/\+/g,"-").replace(/\//g,"_").replace(/=+$/,""); };
async function hashPassword(password, salt) {
  const key = await crypto.subtle.importKey("raw", enc.encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits({ name:"PBKDF2", salt, iterations:100000, hash:"SHA-256" }, key, 256);
  return toB64(bits);
}
async function passwordRecord(password) { const salt=crypto.getRandomValues(new Uint8Array(16)); return { salt:toB64(salt), hash:await hashPassword(password,salt) }; }
function cookie(name,value,maxAge) { return `${name}=${value}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${maxAge}`; }
function getCookie(request,name) { return (request.headers.get("Cookie")||"").split(";").map(v=>v.trim()).find(v=>v.startsWith(name+"="))?.slice(name.length+1); }
async function currentUser(request,env) {
  const token=getCookie(request,"od_session"); if(!/^[A-Za-z0-9_-]{43}$/.test(token||"")) return null;
  const session=await env.DB.prepare("SELECT user_id, expires_at FROM user_sessions WHERE token_hash = ? AND expires_at > ?").bind(await sha(token),Date.now()).first();
  if(!session) return null;
  const user=await env.DB.prepare("SELECT id,email,display_name,role,plan FROM users WHERE id=? AND status='active'").bind(session.user_id).first();
  if(user) {
   try {
    const expiry=await env.DB.prepare("SELECT plan_expires_at FROM users WHERE id=?").bind(user.id).first();
    if(expiry?.plan_expires_at && Number(expiry.plan_expires_at)<=Date.now()) {
     await env.DB.prepare("UPDATE users SET plan='free',plan_expires_at=NULL,updated_at=? WHERE id=?").bind(Date.now(),user.id).run();
     user.plan="free";
    }
   } catch(expiryError) { /* Migration may not be applied yet; preserve normal sign-in until it is. */ }
  }
  if(user) { try { const master=await env.DB.prepare("SELECT 1 AS enabled FROM master_admins WHERE user_id=?").bind(user.id).first(); user.is_master_admin=!!master; } catch(masterError) { user.is_master_admin=false; } }
  return user;
}
async function resolveWorkspace(request,env,user) {
 const requested=String(request.headers.get("X-Workspace-ID")||"").trim();
 if(requested) return await env.DB.prepare("SELECT w.id,w.name,wm.role FROM workspaces w JOIN workspace_members wm ON wm.workspace_id=w.id WHERE w.id=? AND wm.user_id=?").bind(requested,user.id).first();
 return await env.DB.prepare("SELECT w.id,w.name,wm.role FROM workspaces w JOIN workspace_members wm ON wm.workspace_id=w.id WHERE wm.user_id=? ORDER BY w.created_at ASC LIMIT 1").bind(user.id).first();
}
async function sha(value) { return toB64(await crypto.subtle.digest("SHA-256",enc.encode(value))); }
async function hmacSha256Base64(secret,message) {
 const key=await crypto.subtle.importKey("raw",enc.encode(secret),{name:"HMAC",hash:"SHA-256"},false,["sign"]);
 return toB64(await crypto.subtle.sign("HMAC",key,enc.encode(message)));
}
async function sha256Base64(value) { return toB64(await crypto.subtle.digest("SHA-256",enc.encode(value))); }
async function verifyDokuSignature(request,rawBody,secret,expectedClientId) {
 const clientId=request.headers.get("Client-Id")||"";
 const requestId=request.headers.get("Request-Id")||"";
 const timestamp=request.headers.get("Request-Timestamp")||"";
 const signature=request.headers.get("Signature")||"";
 const digest=await sha256Base64(rawBody);
 if(!clientId||clientId!==expectedClientId||!requestId||!timestamp||!signature) return false;
 const target=new URL(request.url).pathname;
 const component="Client-Id:"+clientId+"\nRequest-Id:"+requestId+"\nRequest-Timestamp:"+timestamp+"\nRequest-Target:"+target+"\nDigest:"+digest;
 const expected="HMACSHA256="+await hmacSha256Base64(secret,component);
 if(signature.length!==expected.length) return false;
 let diff=0; for(let i=0;i<signature.length;i++) diff|=signature.charCodeAt(i)^expected.charCodeAt(i);
 return diff===0;
}

async function isToolEnabled(env,key) { const row=await env.DB.prepare("SELECT enabled FROM tool_settings WHERE tool_key=?").bind(key).first(); return !row || Number(row.enabled)!==0; }
async function readSetting(env,key,fallback="") { const row=await env.DB.prepare("SELECT setting_value FROM system_settings WHERE setting_key=?").bind(key).first(); return row?.setting_value ?? fallback; }
function validEmail(email) { return typeof email==="string" && email.length<=254 && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email); }
export default {
 async fetch(request,env) {
  const url=new URL(request.url); const headers=corsHeaders(request,env);
  if(request.method==="OPTIONS") return new Response(null,{status:allowedOrigin(request,env)?204:403,headers:{...headers,"access-control-allow-methods":"GET,POST,PUT,DELETE,OPTIONS","access-control-allow-headers":"Content-Type, X-Workspace-ID"}});
  try {
   if(url.pathname.startsWith("/api/")) guardWrite(request,env);
   // PayPal one-time checkout: USD pricing, 30 days of access after verified capture.
   if(url.pathname==="/api/paypal/create-order" && request.method==="POST") {
    const user=await currentUser(request,env);
    if(!user) return json({error:"Please sign in to continue."},401,headers);
    const clientId=env.PAYPAL_CLIENT_ID,clientSecret=env.PAYPAL_CLIENT_SECRET;
    const paypalEnv=String(env.PAYPAL_ENV||"sandbox").toLowerCase();
    if(!clientId||!clientSecret||!["sandbox","live"].includes(paypalEnv)) return json({error:"PayPal checkout is not configured."},503,headers);
    const body=await request.json().catch(()=>({}));
    const planId=String(body.planId||"");
    const prices={premium:"4.99",business:"11.99"};
    if(!Object.prototype.hasOwnProperty.call(prices,planId)) return json({error:"Choose a valid paid plan."},400,headers);
    if(user.plan===planId) return json({error:"You already have this plan."},409,headers);
    const plan=await env.DB.prepare("SELECT id,name,active FROM plans WHERE id=?").bind(planId).first();
    if(!plan||Number(plan.active)!==1) return json({error:"This plan is currently unavailable."},400,headers);
    const apiBase=paypalEnv==="live"?"https://api-m.paypal.com":"https://api-m.sandbox.paypal.com";
    const credentials=btoa(clientId+":"+clientSecret);
    const tokenResponse=await fetch(apiBase+"/v1/oauth2/token",{method:"POST",headers:{Authorization:"Basic "+credentials,"Content-Type":"application/x-www-form-urlencoded"},body:"grant_type=client_credentials"});
    if(!tokenResponse.ok) { console.error("PayPal OAuth failed",tokenResponse.status); return json({error:"Could not authenticate with PayPal."},502,headers); }
    const tokenData=await tokenResponse.json();
    if(!tokenData.access_token) return json({error:"PayPal did not return an access token."},502,headers);
    const internalId=crypto.randomUUID(),now=Date.now(),invoice="ODP-"+Date.now()+"-"+random(5).replace(/[-_]/g,"").slice(0,6).toUpperCase();
    const amount=prices[planId];
    await env.DB.prepare("INSERT INTO paypal_payment_orders (id,user_id,plan_id,invoice_number,amount_usd,status,created_at,updated_at) VALUES (?,?,?,?,?,'creating',?,?)")
     .bind(internalId,user.id,planId,invoice,amount,now,now).run();
    const siteOrigin=String(env.SITE_ORIGIN||new URL(request.url).origin).split(",")[0].trim();
    const orderPayload={
     intent:"CAPTURE",
     purchase_units:[{reference_id:planId,custom_id:internalId,invoice_id:invoice,description:"OrbitDesk "+plan.name+" plan - 30 days",amount:{currency_code:"USD",value:amount}}],
     payment_source:{paypal:{experience_context:{brand_name:"OrbitDesk",user_action:"PAY_NOW",shipping_preference:"NO_SHIPPING",return_url:siteOrigin+"/?paypal=success",cancel_url:siteOrigin+"/?paypal=cancel"}}}
    };
    const createResponse=await fetch(apiBase+"/v2/checkout/orders",{method:"POST",headers:{Authorization:"Bearer "+tokenData.access_token,"Content-Type":"application/json","Prefer":"return=representation"},body:JSON.stringify(orderPayload)});
    const orderData=await createResponse.json().catch(()=>null);
    const approvalUrl=orderData?.links?.find(x=>x.rel==="approve"||x.rel==="payer-action")?.href;
    if(!createResponse.ok||!orderData?.id||!approvalUrl||!/^https:\/\//i.test(approvalUrl)) {
     console.error("PayPal order creation failed",createResponse.status,JSON.stringify(orderData).slice(0,1000));
     await env.DB.prepare("UPDATE paypal_payment_orders SET status='failed',updated_at=? WHERE id=?").bind(Date.now(),internalId).run();
     return json({error:"PayPal could not create the checkout session."},502,headers);
    }
    await env.DB.prepare("UPDATE paypal_payment_orders SET paypal_order_id=?,status='pending',updated_at=? WHERE id=?").bind(orderData.id,Date.now(),internalId).run();
    return json({ok:true,approvalUrl,orderId:orderData.id,amountUsd:amount},200,headers);
   }
   if(url.pathname==="/api/paypal/capture-order" && request.method==="POST") {
    const user=await currentUser(request,env);
    if(!user) return json({error:"Please sign in to continue."},401,headers);
    const clientId=env.PAYPAL_CLIENT_ID,clientSecret=env.PAYPAL_CLIENT_SECRET;
    const paypalEnv=String(env.PAYPAL_ENV||"sandbox").toLowerCase();
    if(!clientId||!clientSecret||!["sandbox","live"].includes(paypalEnv)) return json({error:"PayPal checkout is not configured."},503,headers);
    const body=await request.json().catch(()=>({}));
    const paypalOrderId=String(body.orderId||"").slice(0,80);
    if(!paypalOrderId) return json({error:"Missing PayPal order ID."},400,headers);
    const order=await env.DB.prepare("SELECT id,user_id,plan_id,invoice_number,amount_usd,status FROM paypal_payment_orders WHERE paypal_order_id=? AND user_id=?").bind(paypalOrderId,user.id).first();
    if(!order) return json({error:"PayPal order was not found."},404,headers);
    if(order.status==="paid") return json({ok:true,paid:true,plan:order.plan_id},200,headers);
    const apiBase=paypalEnv==="live"?"https://api-m.paypal.com":"https://api-m.sandbox.paypal.com";
    const tokenResponse=await fetch(apiBase+"/v1/oauth2/token",{method:"POST",headers:{Authorization:"Basic "+btoa(clientId+":"+clientSecret),"Content-Type":"application/x-www-form-urlencoded"},body:"grant_type=client_credentials"});
    if(!tokenResponse.ok) return json({error:"Could not authenticate with PayPal."},502,headers);
    const tokenData=await tokenResponse.json();
    const captureResponse=await fetch(apiBase+"/v2/checkout/orders/"+encodeURIComponent(paypalOrderId)+"/capture",{method:"POST",headers:{Authorization:"Bearer "+tokenData.access_token,"Content-Type":"application/json","Prefer":"return=representation"},body:"{}"});
    const captureData=await captureResponse.json().catch(()=>null);
    if(!captureResponse.ok && captureData?.status!=="COMPLETED") {
     console.error("PayPal capture failed",captureResponse.status,JSON.stringify(captureData).slice(0,1000));
     return json({error:"PayPal payment could not be captured. Please contact support if you were charged."},502,headers);
    }
    const purchase=captureData?.purchase_units?.[0];
    const capture=purchase?.payments?.captures?.[0];
    if(captureData?.status!=="COMPLETED"||capture?.status!=="COMPLETED"||purchase?.custom_id!==order.id||capture?.amount?.currency_code!=="USD"||String(capture?.amount?.value)!==String(order.amount_usd)) {
     console.error("PayPal capture verification mismatch",JSON.stringify(captureData).slice(0,1000));
     return json({error:"PayPal payment details could not be verified."},400,headers);
    }
    const now=Date.now();
    const saved=await env.DB.prepare("UPDATE paypal_payment_orders SET status='paid',paypal_capture_id=?,paid_at=?,updated_at=? WHERE id=? AND status<>'paid'").bind(String(capture.id||""),now,now,order.id).run();
    if(saved.meta?.changes) {
     const current=await env.DB.prepare("SELECT plan_expires_at FROM users WHERE id=?").bind(user.id).first();
     const start=Math.max(now,Number(current?.plan_expires_at||0));
     await env.DB.prepare("UPDATE users SET plan=?,plan_expires_at=?,updated_at=? WHERE id=?").bind(order.plan_id,start+30*24*60*60*1000,now,user.id).run();
    }
    return json({ok:true,paid:true,plan:order.plan_id},200,headers);
   }
   // PayPal subscription webhook. Verify every notification with PayPal before recording it.
   if(url.pathname==="/api/paypal/webhook" && request.method==="GET") {
    return json({ok:true,service:"OrbitDesk PayPal webhook",method:"POST"});
   }
   if(url.pathname==="/api/paypal/webhook" && request.method==="POST") {
    const clientId=env.PAYPAL_CLIENT_ID;
    const clientSecret=env.PAYPAL_CLIENT_SECRET;
    const webhookId=env.PAYPAL_WEBHOOK_ID;
    const paypalEnv=String(env.PAYPAL_ENV||"sandbox").toLowerCase();
    if(!clientId||!clientSecret||!webhookId||!["sandbox","live"].includes(paypalEnv)) {
     console.error("PayPal webhook configuration is incomplete.");
     return json({error:"PayPal webhook is not configured."},503);
    }
    const event=await request.json().catch(()=>null);
    if(!event||typeof event!=="object"||!event.id||!event.event_type) return json({error:"Invalid webhook event."},400);
    const transmissionId=request.headers.get("PAYPAL-TRANSMISSION-ID");
    const transmissionTime=request.headers.get("PAYPAL-TRANSMISSION-TIME");
    const transmissionSig=request.headers.get("PAYPAL-TRANSMISSION-SIG");
    const certUrl=request.headers.get("PAYPAL-CERT-URL");
    const authAlgo=request.headers.get("PAYPAL-AUTH-ALGO");
    if(!transmissionId||!transmissionTime||!transmissionSig||!certUrl||!authAlgo) return json({error:"Missing PayPal signature headers."},400);
    const apiBase=paypalEnv==="live"?"https://api-m.paypal.com":"https://api-m.sandbox.paypal.com";
    const credentials=btoa(clientId+":"+clientSecret);
    const tokenResponse=await fetch(apiBase+"/v1/oauth2/token",{
     method:"POST",
     headers:{Authorization:"Basic "+credentials,"Content-Type":"application/x-www-form-urlencoded"},
     body:"grant_type=client_credentials"
    });
    if(!tokenResponse.ok) {
     console.error("PayPal OAuth token request failed:",tokenResponse.status);
     return json({error:"Could not authenticate with PayPal."},502);
    }
    const tokenData=await tokenResponse.json();
    if(!tokenData.access_token) return json({error:"PayPal did not return an access token."},502);
    const verifyResponse=await fetch(apiBase+"/v1/notifications/verify-webhook-signature",{
     method:"POST",
     headers:{Authorization:"Bearer "+tokenData.access_token,"Content-Type":"application/json"},
     body:JSON.stringify({
      auth_algo:authAlgo,
      cert_url:certUrl,
      transmission_id:transmissionId,
      transmission_sig:transmissionSig,
      transmission_time:transmissionTime,
      webhook_id:webhookId,
      webhook_event:event
     })
    });
    if(!verifyResponse.ok) {
     console.error("PayPal webhook verification request failed:",verifyResponse.status);
     return json({error:"PayPal signature verification failed."},502);
    }
    const verification=await verifyResponse.json();
    if(verification.verification_status!=="SUCCESS") return json({error:"Invalid PayPal webhook signature."},401);
    const resource=event.resource&&typeof event.resource==="object"?event.resource:{};
    if(event.event_type==="PAYMENT.CAPTURE.COMPLETED" && String(resource.status||"").toUpperCase()==="COMPLETED") {
     const relatedOrderId=String(resource?.supplementary_data?.related_ids?.order_id||"");
     if(relatedOrderId) {
      const paymentOrder=await env.DB.prepare("SELECT id,user_id,plan_id,amount_usd,status FROM paypal_payment_orders WHERE paypal_order_id=?").bind(relatedOrderId).first();
      const captureAmount=resource?.amount;
      if(paymentOrder && captureAmount?.currency_code==="USD" && String(captureAmount?.value)===String(paymentOrder.amount_usd)) {
       const paidAt=Date.now();
       const paid=await env.DB.prepare("UPDATE paypal_payment_orders SET status='paid',paypal_capture_id=?,paid_at=?,updated_at=? WHERE id=? AND status<>'paid'").bind(String(resource.id||""),paidAt,paidAt,paymentOrder.id).run();
       if(paid.meta?.changes) {
        const current=await env.DB.prepare("SELECT plan_expires_at FROM users WHERE id=?").bind(paymentOrder.user_id).first();
        const start=Math.max(paidAt,Number(current?.plan_expires_at||0));
        await env.DB.prepare("UPDATE users SET plan=?,plan_expires_at=?,updated_at=? WHERE id=?").bind(paymentOrder.plan_id,start+30*24*60*60*1000,paidAt,paymentOrder.user_id).run();
       }
      }
     }
    }
    try {
     const saved=await env.DB.prepare("INSERT OR IGNORE INTO paypal_webhook_events (event_id,event_type,resource_id,resource_status,event_create_time,received_at) VALUES (?,?,?,?,?,?)")
      .bind(String(event.id),String(event.event_type).slice(0,120),String(resource.id||"").slice(0,180),String(resource.status||"").slice(0,80),String(event.create_time||"").slice(0,80),Date.now()).run();
     return json({ok:true,verified:true,duplicate:!saved.meta?.changes},200);
    } catch(dbError) {
     console.error("Could not persist verified PayPal webhook event:",dbError);
     return json({error:"Verified event could not be saved. Retry later."},500);
    }
   }

   if(url.pathname==="/api/doku/create-checkout" && request.method==="POST") {
    const user=await currentUser(request,env);
    if(!user) return json({error:"Please sign in to continue."},401,headers);
    const clientId=env.DOKU_CLIENT_ID,secret=env.DOKU_SECRET_KEY;
    const dokuEnv=String(env.DOKU_ENV||"sandbox").toLowerCase();
    if(!clientId||!secret||!["sandbox","live"].includes(dokuEnv)) return json({error:"DOKU checkout is not configured."},503,headers);
    const body=await request.json().catch(()=>({}));
    const planId=String(body.planId||"");
    if(!["premium","business"].includes(planId)) return json({error:"Choose a valid paid plan."},400,headers);
    if(user.plan===planId) return json({error:"You already have this plan."},409,headers);
    const plan=await env.DB.prepare("SELECT id,name,monthly_price_cents,active FROM plans WHERE id=?").bind(planId).first();
    if(!plan||Number(plan.active)!==1||!Number.isInteger(Number(plan.monthly_price_cents))||Number(plan.monthly_price_cents)<=0) return json({error:"This plan is currently unavailable."},400,headers);
    const invoice="OD"+Date.now().toString()+random(5).replace(/[-_]/g,"").toUpperCase().slice(0,6);
    const now=Date.now();
    await env.DB.prepare("INSERT INTO doku_payment_orders (id,user_id,plan_id,invoice_number,amount_idr,status,created_at,updated_at) VALUES (?,?,?,?,?,'creating',?,?)")
     .bind(crypto.randomUUID(),user.id,planId,invoice,Number(plan.monthly_price_cents),now,now).run();
    const apiPath="/checkout/v1/payment";
    const apiBase=dokuEnv==="live"?"https://api.doku.com":"https://api-sandbox.doku.com";
    const requestId=crypto.randomUUID();
    const timestamp=new Date().toISOString().replace(/\.\d{3}Z$/,"Z");
    const siteOrigin=String(env.SITE_ORIGIN||new URL(request.url).origin).split(",")[0].trim();
    const payload={
     order:{amount:Number(plan.monthly_price_cents),invoice_number:invoice,currency:"IDR",callback_url:siteOrigin+"/?payment=return",callback_url_result:siteOrigin+"/?payment=return",language:"EN",auto_redirect:true},
     payment:{payment_due_date:30,type:"SALE",payment_method_types:["QRIS"]},
     customer:{id:user.id.slice(0,32),name:String(user.display_name||"OrbitDesk user").slice(0,60),email:user.email}
    };
    const rawBody=JSON.stringify(payload);
    const digest=await sha256Base64(rawBody);
    const component="Client-Id:"+clientId+"\nRequest-Id:"+requestId+"\nRequest-Timestamp:"+timestamp+"\nRequest-Target:"+apiPath+"\nDigest:"+digest;
    const signature="HMACSHA256="+await hmacSha256Base64(secret,component);
    let dokuResponse;
    try {
     const response=await fetch(apiBase+apiPath,{method:"POST",headers:{"Content-Type":"application/json","Client-Id":clientId,"Request-Id":requestId,"Request-Timestamp":timestamp,"Request-Target":apiPath,"Digest":digest,"Signature":signature},body:rawBody});
     dokuResponse=await response.json().catch(()=>null);
     if(!response.ok) {
      console.error("DOKU checkout creation failed",response.status,JSON.stringify(dokuResponse).slice(0,1200));
      await env.DB.prepare("UPDATE doku_payment_orders SET status='failed',updated_at=? WHERE invoice_number=?").bind(Date.now(),invoice).run();
      return json({error:"DOKU could not create the checkout session. Check your Sandbox API credentials and merchant QRIS activation."},502,headers);
     }
    } catch(dokuError) {
     console.error("DOKU checkout network error",dokuError);
     await env.DB.prepare("UPDATE doku_payment_orders SET status='failed',updated_at=? WHERE invoice_number=?").bind(Date.now(),invoice).run();
     return json({error:"Could not connect to DOKU. Please try again."},502,headers);
    }
    const paymentUrl=dokuResponse?.response?.payment?.url||dokuResponse?.payment?.url||"";
    if(!paymentUrl||!/^https:\/\//i.test(paymentUrl)) {
     console.error("DOKU response did not contain a valid checkout URL",JSON.stringify(dokuResponse).slice(0,1200));
     await env.DB.prepare("UPDATE doku_payment_orders SET status='failed',updated_at=? WHERE invoice_number=?").bind(Date.now(),invoice).run();
     return json({error:"DOKU did not return a valid checkout URL."},502,headers);
    }
    await env.DB.prepare("UPDATE doku_payment_orders SET status='pending',checkout_url=?,doku_request_id=?,updated_at=? WHERE invoice_number=?")
     .bind(paymentUrl,requestId,Date.now(),invoice).run();
    return json({ok:true,checkoutUrl:paymentUrl,invoiceNumber:invoice,amount:Number(plan.monthly_price_cents)},200,headers);
   }
   if(url.pathname==="/api/doku/webhook" && request.method==="GET") return json({ok:true,service:"OrbitDesk DOKU webhook",method:"POST"});
   if(url.pathname==="/api/doku/webhook" && request.method==="POST") {
    const clientId=env.DOKU_CLIENT_ID,secret=env.DOKU_SECRET_KEY;
    if(!clientId||!secret) return json({error:"DOKU webhook is not configured."},503);
    const rawBody=await request.text();
    if(rawBody.length>65536) return json({error:"Notification payload too large."},413);
    if(!(await verifyDokuSignature(request,rawBody,secret,clientId))) return json({error:"Invalid DOKU notification signature."},401);
    const requestId=request.headers.get("Request-Id")||"";
    const event=JSON.parse(rawBody);
    const invoice=String(event?.order?.invoice_number||"");
    const transactionStatus=String(event?.transaction?.status||"").toUpperCase();
    if(!invoice||!transactionStatus) return json({error:"Invalid DOKU notification payload."},400);
    const existingEvent=await env.DB.prepare("SELECT request_id FROM doku_webhook_events WHERE request_id=?").bind(requestId).first();
    if(existingEvent) return json({ok:true,duplicate:true});
    const order=await env.DB.prepare("SELECT id,user_id,plan_id,amount_idr,status FROM doku_payment_orders WHERE invoice_number=?").bind(invoice).first();
    if(!order) return json({error:"Payment order not found."},404);
    const notifiedAmount=Number(event?.order?.amount);
    if(!Number.isFinite(notifiedAmount)||notifiedAmount!==Number(order.amount_idr)) return json({error:"Payment amount mismatch."},400);
    await env.DB.prepare("INSERT OR IGNORE INTO doku_webhook_events (request_id,invoice_number,transaction_status,received_at) VALUES (?,?,?,?)")
     .bind(requestId,invoice,transactionStatus,Date.now()).run();
    if(transactionStatus==="SUCCESS" && order.status!=="paid") {
     const now=Date.now();
     const paid=await env.DB.prepare("UPDATE doku_payment_orders SET status='paid',paid_at=?,updated_at=? WHERE id=? AND status<>'paid'").bind(now,now,order.id).run();
     if(paid.meta?.changes) {
      const current=await env.DB.prepare("SELECT plan_expires_at FROM users WHERE id=?").bind(order.user_id).first();
      const start=Math.max(now,Number(current?.plan_expires_at||0));
      const expiresAt=start+30*24*60*60*1000;
      await env.DB.prepare("UPDATE users SET plan=?,plan_expires_at=?,updated_at=? WHERE id=?").bind(order.plan_id,expiresAt,now,order.user_id).run();
     }
    }
    return json({ok:true,verified:true,status:transactionStatus});
   }
   if(url.pathname==="/api/health" && request.method==="GET") return json({ok:true,service:"OrbitDesk API",version:"2.0.0"});
   if(url.pathname==="/api/health/db" && request.method==="GET") {
    try {
     await env.DB.prepare("SELECT id FROM users LIMIT 1").first();
     await env.DB.prepare("SELECT id,icon FROM bio_links LIMIT 1").first();
     await env.DB.prepare("SELECT bucket_key FROM request_rate_limits LIMIT 1").first();
     return json({ok:true,database:"connected"});
    } catch(dbError) {
     console.error("OrbitDesk D1 diagnostic",dbError);
     return json({ok:false,database:"unavailable"},500);
    }
   }
   if(url.pathname==="/api/auth/register" && request.method==="POST") {
    if((await readSetting(env,"allow_registration","true"))!=="true") return json({error:"New registrations are temporarily disabled."},403,headers);
    await takeRateLimit(request,env,"register",8,3600000);
    const body=await readBoundedJson(request,8192); const email=String(body.email||"").trim().toLowerCase(); const displayName=String(body.displayName||"").trim(); const password=String(body.password||"");
    if(!validEmail(email)) return json({error:"Enter a valid email address."},400,headers);
    if(displayName.length<2||displayName.length>60) return json({error:"Name must be between 2 and 60 characters."},400,headers);
    if(password.length<10||password.length>128) return json({error:"Password must be between 10 and 128 characters."},400,headers);
    const existing=await env.DB.prepare("SELECT id FROM users WHERE email=?").bind(email).first();
    if(existing) return json({error:"An account with this email already exists."},409,headers);
    const id=crypto.randomUUID(); const record=await passwordRecord(password);const now=Date.now(),workspaceId=crypto.randomUUID(),token=random(32);
    await env.DB.batch([
      env.DB.prepare("INSERT INTO users (id,email,display_name,password_hash,password_salt,role,plan,status,created_at) VALUES (?,?,?,?,?,'user','free','active',?)").bind(id,email,displayName,record.hash,record.salt,now),
      env.DB.prepare("INSERT INTO workspaces (id,owner_user_id,name,slug,created_at) VALUES (?,?,?,?,?)").bind(workspaceId,id,(displayName.slice(0,50)+" Workspace").slice(0,60),"ws-"+workspaceId.replace(/-/g,""),now),
      env.DB.prepare("INSERT INTO workspace_members (workspace_id,user_id,role,created_at) VALUES (?,?,?,?)").bind(workspaceId,id,"owner",now),
      env.DB.prepare("INSERT INTO user_sessions (id,user_id,token_hash,expires_at,created_at) VALUES (?,?,?,?,?)").bind(crypto.randomUUID(),id,await sha(token),now+2592000000,now)
    ]);
    return json({user:{id,email,displayName,role:"user",plan:"free"}},201,{...headers,"set-cookie":cookie("od_session",token,2592000)});
   }
   if(url.pathname==="/api/auth/login" && request.method==="POST") {
    await takeRateLimit(request,env,"login",30,900000);
    const body=await readBoundedJson(request,8192); const email=String(body.email||"").trim().toLowerCase(); const password=String(body.password||"");
    if(!validEmail(email)||!password||password.length>128) return json({error:"Invalid email or password."},400,headers);
    await takeRateLimit(request,env,"login-account:"+email,10,900000);
    const user=await env.DB.prepare("SELECT id,email,display_name,password_hash,password_salt,role,plan,status FROM users WHERE email=?").bind(email).first();
    if(!user||user.status!=="active") return json({error:"Invalid email or password."},401,headers);
    const candidate=await hashPassword(password,fromB64(user.password_salt));
    if(!constantTimeEqual(candidate,user.password_hash)) return json({error:"Invalid email or password."},401,headers);
    const token=random(32); await env.DB.prepare("INSERT INTO user_sessions (id,user_id,token_hash,expires_at,created_at) VALUES (?,?,?,?,?)").bind(crypto.randomUUID(),user.id,await sha(token),Date.now()+2592000000,Date.now()).run();
    const master=await env.DB.prepare("SELECT 1 AS enabled FROM master_admins WHERE user_id=?").bind(user.id).first(); return json({user:{id:user.id,email:user.email,displayName:user.display_name,role:user.role,plan:user.plan,is_master_admin:!!master}},200,{...headers,"set-cookie":cookie("od_session",token,2592000)});
   }
   if(url.pathname==="/api/auth/me" && request.method==="GET") {
    const user=await currentUser(request,env); if(!user) return json({error:"Not signed in."},401,headers);
    return json({user:{id:user.id,email:user.email,displayName:user.display_name,role:user.role,plan:user.plan,is_master_admin:!!user.is_master_admin}},200,headers);
   }
   if(url.pathname==="/api/auth/logout" && request.method==="POST") {
    const token=getCookie(request,"od_session"); if(token) await env.DB.prepare("DELETE FROM user_sessions WHERE token_hash=?").bind(await sha(token)).run();
    return json({ok:true},200,{...headers,"set-cookie":cookie("od_session","",0)});
   }


   if(url.pathname==="/api/account/profile" && request.method==="GET") {
    const user=await currentUser(request,env); if(!user) return json({error:"Not signed in."},401,headers);
    const profile=await env.DB.prepare("SELECT display_name FROM users WHERE id=?").bind(user.id).first();
    return json({profile},200,headers);
   }
   if(url.pathname==="/api/account/profile" && request.method==="PUT") {
    const user=await currentUser(request,env); if(!user) return json({error:"Not signed in."},401,headers);
    const body=await readBoundedJson(request,262144); const displayName=String(body.displayName||"").trim();
    if(displayName.length<2||displayName.length>60) return json({error:"Name must be between 2 and 60 characters."},400,headers);
    await env.DB.prepare("UPDATE users SET display_name=? WHERE id=?").bind(displayName,user.id).run();
    return json({ok:true,profile:{display_name:displayName}},200,headers);
   }
   if(url.pathname==="/api/account/password" && request.method==="POST") {
    const user=await currentUser(request,env); if(!user) return json({error:"Not signed in."},401,headers);
    await takeRateLimit(request,env,"password:"+user.id,8,900000);
    const body=await readBoundedJson(request,8192); const currentPassword=String(body.currentPassword||""); const newPassword=String(body.newPassword||"");
    if(currentPassword.length>128)return json({error:"Current password is incorrect."},401,headers);
    if(newPassword.length<10||newPassword.length>128) return json({error:"New password must be between 10 and 128 characters."},400,headers);
    const record=await env.DB.prepare("SELECT password_hash,password_salt FROM users WHERE id=?").bind(user.id).first();
    if(!record||!constantTimeEqual(await hashPassword(currentPassword,fromB64(record.password_salt)),record.password_hash)) return json({error:"Current password is incorrect."},401,headers);
    const next=await passwordRecord(newPassword);
    const token=getCookie(request,"od_session");
    await env.DB.batch([env.DB.prepare("UPDATE users SET password_hash=?,password_salt=? WHERE id=?").bind(next.hash,next.salt,user.id),env.DB.prepare("DELETE FROM user_sessions WHERE user_id=? AND token_hash<>?").bind(user.id,await sha(token||""))]);
    return json({ok:true},200,headers);
   }

   if(url.pathname==="/api/plans" && request.method==="GET") {
    const rows=await env.DB.prepare("SELECT id,name,monthly_price_cents,limits_json,active FROM plans WHERE active=1 ORDER BY monthly_price_cents ASC").all();
    return json({plans:rows.results||[]},200,headers);
   }
   if(url.pathname==="/api/public/config" && request.method==="GET") {
    const [tools,maintenance,maintenanceMessage,announcementEnabled,announcementMessage]=await Promise.all([
     env.DB.prepare("SELECT tool_key,enabled FROM tool_settings").all(),
     readSetting(env,"maintenance_mode","false"),
     readSetting(env,"maintenance_message",""),
     readSetting(env,"announcement_enabled","false"),
     readSetting(env,"announcement_message","")
    ]);
    return json({tools:Object.fromEntries((tools.results||[]).map(x=>[x.tool_key,Number(x.enabled)===1])),maintenance:maintenance==="true",maintenanceMessage,announcement:announcementEnabled==="true"?announcementMessage:""},200,headers);
   }
   
   if(url.pathname==="/api/workspaces" && request.method==="GET") {
    const user=await currentUser(request,env); if(!user) return json({error:"Please sign in to continue."},401,headers);
    const [rows,plan,override]=await Promise.all([
     env.DB.prepare("SELECT w.id,w.name,w.slug,w.owner_user_id,w.created_at,wm.role,(SELECT COUNT(*) FROM workspace_members x WHERE x.workspace_id=w.id) AS member_count FROM workspace_members wm JOIN workspaces w ON w.id=wm.workspace_id WHERE wm.user_id=? ORDER BY w.created_at ASC").bind(user.id).all(),
     env.DB.prepare("SELECT limits_json FROM plans WHERE id=?").bind(user.plan).first(),
     env.DB.prepare("SELECT limits_json FROM user_limit_overrides WHERE user_id=?").bind(user.id).first()
    ]);
    let limits={}; try{limits={...(JSON.parse(plan?.limits_json||"{}")),...(JSON.parse(override?.limits_json||"{}"))};}catch{}
    const workspaces=rows.results||[];
    return json({workspaces,workspaceLimit:Number(limits.workspaces??1),count:workspaces.length,activeWorkspaceId:workspaces[0]?.id||null},200,headers);
   }
   if(url.pathname==="/api/workspaces" && request.method==="POST") {
    const user=await currentUser(request,env); if(!user) return json({error:"Please sign in to continue."},401,headers);
    const body=await request.json().catch(()=>({})); const name=String(body.name||"").trim();
    if(name.length<2||name.length>60) return json({error:"Workspace name must be 2–60 characters."},400,headers);
    const [plan,override,count]=await Promise.all([
     env.DB.prepare("SELECT limits_json FROM plans WHERE id=?").bind(user.plan).first(),
     env.DB.prepare("SELECT limits_json FROM user_limit_overrides WHERE user_id=?").bind(user.id).first(),
     env.DB.prepare("SELECT COUNT(*) AS total FROM workspace_members WHERE user_id=?").bind(user.id).first()
    ]);
    let limits={}; try{limits={...(JSON.parse(plan?.limits_json||"{}")),...(JSON.parse(override?.limits_json||"{}"))};}catch{}
    const limit=Number(limits.workspaces??1);
    if(limit!==-1&&Number(count?.total||0)>=limit) return json({error:"You have reached your workspace limit. Upgrade your plan to add more."},403,headers);
    const id=crypto.randomUUID(),slug="ws-"+random(8).toLowerCase().replace(/[^a-z0-9]/g,"").slice(0,10),now=Date.now();
    await env.DB.batch([
     env.DB.prepare("INSERT INTO workspaces (id,owner_user_id,name,slug,created_at) VALUES (?,?,?,?,?)").bind(id,user.id,name,slug,now),
     env.DB.prepare("INSERT INTO workspace_members (workspace_id,user_id,role,created_at) VALUES (?,?,?,?)").bind(id,user.id,"owner",now)
    ]);
    return json({ok:true,workspace:{id,name,slug,owner_user_id:user.id,role:"owner",created_at:now}},201,headers);
   }

   // Admin Control Center — every route is protected by the signed-in admin role.
   if(url.pathname.startsWith("/api/admin")) {
    const admin=await currentUser(request,env);
    if(!admin) return json({error:"Please sign in to continue."},401,headers);
    if(admin.role!=="admin") return json({error:"Admin access required."},403,headers);
    const audit=async(action,targetType=null,targetId=null,metadata=null)=>env.DB.prepare("INSERT INTO audit_logs (id,actor_user_id,action,target_type,target_id,metadata_json,created_at) VALUES (?,?,?,?,?,?,?)").bind(crypto.randomUUID(),admin.id,action,targetType,targetId,metadata?JSON.stringify(metadata):null,Date.now()).run();

     if(url.pathname==="/api/admin/workspaces" && request.method==="GET") {
      if(!admin.is_master_admin) return json({error:"Master Admin access required."},403,headers);
      const targetId=(url.searchParams.get("userId")||"").trim();
      if(!targetId) return json({error:"A userId is required."},400,headers);
      const target=await env.DB.prepare("SELECT id,email,display_name,plan,status FROM users WHERE id=?").bind(targetId).first();
      if(!target) return json({error:"User not found."},404,headers);
      const rows=await env.DB.prepare("SELECT w.id,w.name,w.slug,w.created_at,wm.role,(SELECT COUNT(*) FROM workspace_members m WHERE m.workspace_id=w.id) AS member_count FROM workspaces w JOIN workspace_members wm ON wm.workspace_id=w.id WHERE wm.user_id=? ORDER BY w.created_at").bind(targetId).all();
      return json({user:target,workspaces:rows.results||[]},200,headers);
     }
     if(url.pathname==="/api/admin/workspaces" && request.method==="POST") {
      if(!admin.is_master_admin) return json({error:"Master Admin access required."},403,headers);
      const body=await request.json().catch(()=>({})); const targetId=String(body.userId||"").trim(); const name=String(body.name||"").trim();
      if(!targetId||name.length<2||name.length>60) return json({error:"Choose a user and enter a workspace name (2–60 characters)."},400,headers);
      const target=await env.DB.prepare("SELECT id FROM users WHERE id=?").bind(targetId).first();
      if(!target) return json({error:"User not found."},404,headers);
      const id=crypto.randomUUID(),slug="ws-"+random(8).toLowerCase().replace(/[^a-z0-9]/g,"").slice(0,10),now=Date.now();
      await env.DB.batch([
       env.DB.prepare("INSERT INTO workspaces (id,owner_user_id,name,slug,created_at) VALUES (?,?,?,?,?)").bind(id,targetId,name,slug,now),
       env.DB.prepare("INSERT INTO workspace_members (workspace_id,user_id,role,created_at) VALUES (?,?,?,?)").bind(id,targetId,"owner",now)
      ]);
      await audit("workspace.created_for_user","workspace",id,{userId:targetId,name,createdByMasterAdmin:true});
      return json({ok:true,workspace:{id,name,slug,owner_user_id:targetId,created_at:now}},201,headers);
     }
     const inspectMatch=url.pathname.match(new RegExp("^/api/admin/users/([a-f0-9-]+)/inspect$","i"));
     if(inspectMatch && request.method==="GET") {
      if(!admin.is_master_admin) return json({error:"Master Admin access required."},403,headers);
      const targetId=inspectMatch[1];
      const target=await env.DB.prepare("SELECT id,email,display_name,role,plan,status,created_at FROM users WHERE id=?").bind(targetId).first();
      if(!target) return json({error:"User not found."},404,headers);
      const [workspaces,pages,bio,products,stores,forms,formSubmissions,invoices,analytics]=await Promise.all([
       env.DB.prepare("SELECT w.id,w.name,w.slug,w.created_at,wm.role FROM workspaces w JOIN workspace_members wm ON wm.workspace_id=w.id WHERE wm.user_id=? ORDER BY w.created_at").bind(targetId).all(),
       env.DB.prepare("SELECT id,title,slug,description,destination_url,status,workspace_id,created_at FROM pages WHERE user_id=? AND status!='deleted' ORDER BY created_at DESC LIMIT 100").bind(targetId).all(),
       env.DB.prepare("SELECT id,username,display_name,bio,avatar_url,theme,workspace_id,created_at FROM bio_profiles WHERE user_id=?").bind(targetId).all(),
       env.DB.prepare("SELECT id,name,description,price_cents,currency,category,image_url,status,bio_enabled,store_enabled,workspace_id,created_at FROM products WHERE user_id=? ORDER BY created_at DESC LIMIT 100").bind(targetId).all(),
       env.DB.prepare("SELECT id,slug,store_name,description,logo_url,theme,enabled,workspace_id,created_at FROM product_stores WHERE user_id=?").bind(targetId).all(),
       env.DB.prepare("SELECT id,title,description,slug,fields_json,status,workspace_id,created_at,(SELECT COUNT(*) FROM form_submissions s WHERE s.form_id=forms.id) AS submission_count FROM forms WHERE user_id=? ORDER BY created_at DESC LIMIT 100").bind(targetId).all(),
       env.DB.prepare("SELECT s.id,s.form_id,f.title AS form_title,s.answers_json,s.submitted_at FROM form_submissions s JOIN forms f ON f.id=s.form_id WHERE f.user_id=? ORDER BY s.submitted_at DESC LIMIT 300").bind(targetId).all(),
       env.DB.prepare("SELECT id,invoice_number,customer_name,customer_email,currency,total_cents,status,workspace_id,created_at FROM invoices WHERE user_id=? ORDER BY created_at DESC LIMIT 100").bind(targetId).all(),
       env.DB.prepare("SELECT event_type,resource_type,COUNT(*) AS total,MAX(created_at) AS last_seen FROM analytics_events WHERE user_id=? GROUP BY event_type,resource_type ORDER BY total DESC LIMIT 20").bind(targetId).all()
      ]);
      const bioProfiles=await Promise.all((bio.results||[]).map(async profile=>{const links=await env.DB.prepare("SELECT id,title,url,icon,description,thumbnail_url,is_active,clicks,position FROM bio_links WHERE profile_id=? ORDER BY position").bind(profile.id).all();return {...profile,links:links.results||[]};}));
      await audit("user.content_inspected","user",targetId,{sections:["workspaces","pages","bio","products","stores","forms","invoices","analytics"],readOnly:true});
      return json({user:target,workspaces:workspaces.results||[],pages:pages.results||[],bio:bioProfiles,products:products.results||[],stores:stores.results||[],forms:forms.results||[],formSubmissions:formSubmissions.results||[],invoices:invoices.results||[],analytics:analytics.results||[]},200,headers);
     }

    if(url.pathname==="/api/admin/overview" && request.method==="GET") {
     const [users,active,suspended,banned,premium,plans,usage,recent]=await Promise.all([
      env.DB.prepare("SELECT COUNT(*) AS total FROM users").first(),
      env.DB.prepare("SELECT COUNT(*) AS total FROM users WHERE status='active'").first(),
      env.DB.prepare("SELECT COUNT(*) AS total FROM users WHERE status='suspended'").first(),
      env.DB.prepare("SELECT COUNT(*) AS total FROM users WHERE status='banned'").first(),
      env.DB.prepare("SELECT COUNT(*) AS total FROM users WHERE plan IN ('premium','business')").first(),
      env.DB.prepare("SELECT id,name,monthly_price_cents,limits_json,active FROM plans ORDER BY monthly_price_cents ASC").all(),
      env.DB.prepare("SELECT metric,SUM(quantity) AS total FROM usage_counters GROUP BY metric ORDER BY total DESC LIMIT 8").all(),
      env.DB.prepare("SELECT id,email,display_name,role,plan,status,created_at FROM users ORDER BY created_at DESC LIMIT 8").all()
     ]);
     return json({stats:{users:users.total||0,active:active.total||0,suspended:suspended.total||0,banned:banned.total||0,premium:premium.total||0},plans:plans.results||[],usage:usage.results||[],recent:recent.results||[]},200,headers);
    }
    if(url.pathname==="/api/admin/users" && request.method==="GET") {
     const q=(url.searchParams.get("q")||"").trim().slice(0,100);
     const status=url.searchParams.get("status")||"";
     const plan=url.searchParams.get("plan")||"";
     const rows=await env.DB.prepare("SELECT u.id,u.email,u.display_name,u.role,u.plan,u.status,u.created_at,o.limits_json AS limit_overrides FROM users u LEFT JOIN user_limit_overrides o ON o.user_id=u.id WHERE (?='' OR u.email LIKE ? OR u.display_name LIKE ?) AND (?='' OR u.status=?) AND (?='' OR u.plan=?) ORDER BY u.created_at DESC LIMIT 100")
      .bind(q,q?"%"+q+"%":"",q?"%"+q+"%":"",status,status,plan,plan).all();
     return json({users:rows.results||[]},200,headers);
    }
    const userMatch=url.pathname.match(/^\/api\/admin\/users\/([a-f0-9-]+)$/i);
    if(userMatch && request.method==="PATCH") {
     const targetId=userMatch[1];
     if(targetId===admin.id) return json({error:"You cannot change your own admin account here."},400,headers);
     const target=await env.DB.prepare("SELECT id,role,plan,status FROM users WHERE id=?").bind(targetId).first();
     if(!target) return json({error:"User not found."},404,headers);
     const protectedOwner=await env.DB.prepare("SELECT 1 AS enabled FROM master_admins WHERE user_id=?").bind(targetId).first().catch(()=>null);
     if(protectedOwner && !admin.is_master_admin) return json({error:"Only the master admin can manage this account."},403,headers);
     const body=await readBoundedJson(request,262144);
     const nextStatus=body.status===undefined?target.status:String(body.status);
     const nextPlan=body.plan===undefined?target.plan:String(body.plan);
     if(!["active","suspended","banned"].includes(nextStatus)) return json({error:"Invalid account status."},400,headers);
     const validPlan=await env.DB.prepare("SELECT id FROM plans WHERE id=? AND active=1").bind(nextPlan).first();
     if(!validPlan) return json({error:"Select an active plan."},400,headers);
     await env.DB.prepare("UPDATE users SET status=?,plan=?,updated_at=? WHERE id=?").bind(nextStatus,nextPlan,Date.now(),targetId).run();
     if(body.limits!==undefined) {
      if(body.limits===null) await env.DB.prepare("DELETE FROM user_limit_overrides WHERE user_id=?").bind(targetId).run();
      else {
       if(!body.limits||typeof body.limits!=="object"||Array.isArray(body.limits)) return json({error:"Limits must be a JSON object."},400,headers);
       const clean={};
       for(const [key,value] of Object.entries(body.limits)) {
        if(!/^[a-z_]{2,40}$/.test(key)||!Number.isInteger(value)||value < -1||value>100000000) return json({error:"Each limit must be an integer from -1 to 100000000."},400,headers);
        clean[key]=value;
       }
       await env.DB.prepare("INSERT INTO user_limit_overrides (user_id,limits_json,updated_by,updated_at) VALUES (?,?,?,?) ON CONFLICT(user_id) DO UPDATE SET limits_json=excluded.limits_json,updated_by=excluded.updated_by,updated_at=excluded.updated_at").bind(targetId,JSON.stringify(clean),admin.id,Date.now()).run();
      }
     }
     await audit("user.updated","user",targetId,{status:nextStatus,plan:nextPlan,limitsChanged:body.limits!==undefined});
     return json({ok:true},200,headers);
    }
    if(url.pathname==="/api/admin/plans" && request.method==="GET") {
     const rows=await env.DB.prepare("SELECT id,name,monthly_price_cents,limits_json,active FROM plans ORDER BY monthly_price_cents ASC").all();
     return json({plans:rows.results||[]},200,headers);
    }
    const planMatch=url.pathname.match(/^\/api\/admin\/plans\/([a-z]+)$/i);
    if(planMatch && request.method==="PATCH") {
     const plan=await env.DB.prepare("SELECT id FROM plans WHERE id=?").bind(planMatch[1]).first();
     if(!plan) return json({error:"Plan not found."},404,headers);
     const body=await readBoundedJson(request,262144);
     if(body.name!==undefined && (typeof body.name!=="string"||body.name.trim().length<2||body.name.length>40)) return json({error:"Plan name must be 2–40 characters."},400,headers);
     if(body.monthly_price_cents!==undefined && (!Number.isInteger(body.monthly_price_cents)||body.monthly_price_cents<0||body.monthly_price_cents>100000000)) return json({error:"Invalid plan price."},400,headers);
     if(body.limits!==undefined && (!body.limits||typeof body.limits!=="object"||Array.isArray(body.limits)||Object.values(body.limits).some(v=>!Number.isInteger(v)||v < -1||v>100000000))) return json({error:"Plan limits must be integer values."},400,headers);
     if(body.active!==undefined && typeof body.active!=="boolean") return json({error:"Active must be true or false."},400,headers);
     const current=await env.DB.prepare("SELECT name,monthly_price_cents,limits_json,active FROM plans WHERE id=?").bind(planMatch[1]).first();
     await env.DB.prepare("UPDATE plans SET name=?,monthly_price_cents=?,limits_json=?,active=? WHERE id=?").bind(body.name===undefined?current.name:body.name.trim(),body.monthly_price_cents===undefined?current.monthly_price_cents:body.monthly_price_cents,body.limits===undefined?current.limits_json:JSON.stringify(body.limits),body.active===undefined?current.active:(body.active?1:0),planMatch[1]).run();
     await audit("plan.updated","plan",planMatch[1],body);
     return json({ok:true},200,headers);
    }
    if(url.pathname==="/api/admin/tools" && request.method==="GET") {
     const rows=await env.DB.prepare("SELECT tool_key,name,description,enabled,updated_at FROM tool_settings ORDER BY name").all();
     return json({tools:rows.results||[]},200,headers);
    }
    const toolMatch=url.pathname.match(/^\/api\/admin\/tools\/([a-z_]+)$/);
    if(toolMatch && request.method==="PATCH") {
     const body=await readBoundedJson(request,262144);
     if(typeof body.enabled!=="boolean") return json({error:"enabled must be true or false."},400,headers);
     const result=await env.DB.prepare("UPDATE tool_settings SET enabled=?,updated_by=?,updated_at=? WHERE tool_key=?").bind(body.enabled?1:0,admin.id,Date.now(),toolMatch[1]).run();
     if(!result.meta?.changes) return json({error:"Tool not found."},404,headers);
     await audit("tool.toggled","tool",toolMatch[1],{enabled:body.enabled});
     return json({ok:true},200,headers);
    }
    if(url.pathname==="/api/admin/settings" && request.method==="GET") {
     const rows=await env.DB.prepare("SELECT setting_key,setting_value,updated_at FROM system_settings ORDER BY setting_key").all();
     return json({settings:rows.results||[]},200,headers);
    }
    if(url.pathname==="/api/admin/settings" && request.method==="PUT") {
     const body=await readBoundedJson(request,262144);
     const allowed=["maintenance_mode","maintenance_message","allow_registration","announcement_enabled","announcement_message"];
     for(const key of allowed) if(body[key]!==undefined) {
      const value=String(body[key]);
      if(value.length>1000) return json({error:"A setting value is too long."},400,headers);
      await env.DB.prepare("INSERT INTO system_settings (setting_key,setting_value,updated_by,updated_at) VALUES (?,?,?,?) ON CONFLICT(setting_key) DO UPDATE SET setting_value=excluded.setting_value,updated_by=excluded.updated_by,updated_at=excluded.updated_at").bind(key,value,admin.id,Date.now()).run();
     }
     await audit("settings.updated","system",null,{keys:Object.keys(body).filter(k=>allowed.includes(k))});
     return json({ok:true},200,headers);
    }
    if(url.pathname==="/api/admin/audit" && request.method==="GET") {
     const rows=await env.DB.prepare("SELECT a.id,a.action,a.target_type,a.target_id,a.metadata_json,a.created_at,u.email AS actor_email FROM audit_logs a LEFT JOIN users u ON u.id=a.actor_user_id ORDER BY a.created_at DESC LIMIT 100").all();
     return json({logs:rows.results||[]},200,headers);
    }
    if(url.pathname==="/api/admin/announcements" && request.method==="GET") {
     const rows=await env.DB.prepare("SELECT id,title,message,is_active,created_at FROM announcements ORDER BY created_at DESC LIMIT 50").all();
     return json({announcements:rows.results||[]},200,headers);
    }
    if(url.pathname==="/api/admin/announcements" && request.method==="POST") {
     const body=await readBoundedJson(request,262144); const title=String(body.title||"").trim(); const message=String(body.message||"").trim();
     if(title.length<3||title.length>100||message.length<3||message.length>1000) return json({error:"Title must be 3–100 characters and message 3–1000 characters."},400,headers);
     const id=crypto.randomUUID();
     await env.DB.prepare("INSERT INTO announcements (id,title,message,is_active,created_by,created_at) VALUES (?,?,?,1,?,?)").bind(id,title,message,admin.id,Date.now()).run();
     await env.DB.prepare("INSERT INTO system_settings (setting_key,setting_value,updated_by,updated_at) VALUES ('announcement_enabled','true',?,?) ON CONFLICT(setting_key) DO UPDATE SET setting_value='true',updated_by=excluded.updated_by,updated_at=excluded.updated_at").bind(admin.id,Date.now()).run();
     await env.DB.prepare("INSERT INTO system_settings (setting_key,setting_value,updated_by,updated_at) VALUES ('announcement_message',?,?,?) ON CONFLICT(setting_key) DO UPDATE SET setting_value=excluded.setting_value,updated_by=excluded.updated_by,updated_at=excluded.updated_at").bind(title+": "+message,admin.id,Date.now()).run();
     await audit("announcement.created","announcement",id,{title});
     return json({ok:true,id},201,headers);
    }
    return json({error:"Admin endpoint not found."},404,headers);
   }

   const maintenanceMode=(await readSetting(env,"maintenance_mode","false"))==="true";
   const isAuthPath=url.pathname.startsWith("/api/auth/")||url.pathname.startsWith("/api/health");
   if(maintenanceMode&&!isAuthPath&&!url.pathname.startsWith("/api/admin")) {
    const visitor=await currentUser(request,env);
    if(visitor?.role!=="admin") return json({error:await readSetting(env,"maintenance_message","OrbitDesk is undergoing scheduled maintenance.")},503,headers);
   }
   const publicPageMatch=url.pathname.match(/^\/p\/([a-z0-9-]+)$/i);
   if(publicPageMatch && request.method==="GET") {
    if(!(await isToolEnabled(env,"pages"))) return new Response("This tool is temporarily unavailable.",{status:503,headers:{"content-type":"text/plain; charset=utf-8"}});
    const page=await env.DB.prepare("SELECT id,user_id,workspace_id,destination_url FROM pages WHERE slug=? AND status='active'").bind(publicPageMatch[1]).first();
    if(!page) return new Response("Page not found.",{status:404,headers:{"content-type":"text/plain; charset=utf-8"}});
    if(request.method==="GET"){
     try {
      const referrer=request.headers.get("Referer")?new URL(request.headers.get("Referer")).hostname:"";
      await env.DB.prepare("INSERT INTO analytics_events (id,user_id,workspace_id,event_type,resource_type,resource_id,country,referrer,created_at) VALUES (?,?,?,?,?,?,?,?,?)").bind(crypto.randomUUID(),page.user_id,page.workspace_id,"page_click","page",page.id,request.cf?.country||"Unknown",referrer,Date.now()).run();
     } catch(trackingError) { console.error("Analytics tracking failed",trackingError); }
    }
    return Response.redirect(page.destination_url,302);
   }
   if(url.pathname==="/api/analytics" && request.method==="GET") {
    if(!(await isToolEnabled(env,"analytics"))) return json({error:"Analytics is temporarily disabled."},503,headers);
    const user=await currentUser(request,env);if(!user)return json({error:"Please sign in to continue."},401,headers);
    const workspace=await resolveWorkspace(request,env,user);if(!workspace)return json({error:"Workspace not found or access denied."},403,headers);
    const requested=Number(url.searchParams.get("days")||30);const days=[7,30,90].includes(requested)?requested:30;const since=Date.now()-days*86400000;
    const summary=await env.DB.prepare("SELECT COUNT(CASE WHEN event_type='page_click' THEN 1 END) AS page_clicks,COUNT(CASE WHEN event_type='bio_view' THEN 1 END) AS bio_views,COUNT(CASE WHEN event_type='bio_click' THEN 1 END) AS bio_clicks,COUNT(*) AS total_events FROM analytics_events WHERE user_id=? AND workspace_id=? AND created_at>=?").bind(user.id,workspace.id,since).first();
    const timeline=await env.DB.prepare("SELECT date(created_at/1000,'unixepoch') AS day,COUNT(CASE WHEN event_type='page_click' THEN 1 END) AS page_clicks,COUNT(CASE WHEN event_type='bio_view' THEN 1 END) AS bio_views,COUNT(CASE WHEN event_type='bio_click' THEN 1 END) AS bio_clicks FROM analytics_events WHERE user_id=? AND workspace_id=? AND created_at>=? GROUP BY day ORDER BY day ASC").bind(user.id,workspace.id,since).all();
    const topPages=await env.DB.prepare("SELECT p.id,p.title,p.slug,COUNT(e.id) AS clicks FROM analytics_events e JOIN pages p ON p.id=e.resource_id WHERE e.user_id=? AND e.workspace_id=? AND e.event_type='page_click' AND e.created_at>=? GROUP BY p.id ORDER BY clicks DESC LIMIT 8").bind(user.id,workspace.id,since).all();
    const topBioLinks=await env.DB.prepare("SELECT l.id,l.title,b.username,COUNT(e.id) AS clicks FROM analytics_events e JOIN bio_links l ON l.id=e.resource_id JOIN bio_profiles b ON b.id=l.profile_id WHERE e.user_id=? AND e.workspace_id=? AND e.event_type='bio_click' AND e.created_at>=? GROUP BY l.id ORDER BY clicks DESC LIMIT 8").bind(user.id,workspace.id,since).all();
    const countries=await env.DB.prepare("SELECT country,COUNT(*) AS events FROM analytics_events WHERE user_id=? AND workspace_id=? AND created_at>=? GROUP BY country ORDER BY events DESC LIMIT 8").bind(user.id,workspace.id,since).all();
    const referrers=await env.DB.prepare("SELECT CASE WHEN referrer='' THEN 'Direct' ELSE referrer END AS source,COUNT(*) AS events FROM analytics_events WHERE user_id=? AND workspace_id=? AND created_at>=? GROUP BY source ORDER BY events DESC LIMIT 8").bind(user.id,workspace.id,since).all();
    return json({days,summary:summary||{page_clicks:0,bio_views:0,bio_clicks:0,total_events:0},timeline:timeline.results||[],top_pages:topPages.results||[],top_bio_links:topBioLinks.results||[],countries:countries.results||[],referrers:referrers.results||[]},200,headers);
   }
   if(url.pathname==="/api/pages" && request.method==="GET") {
    if(!(await isToolEnabled(env,"pages"))) return json({error:"My Pages is temporarily disabled."},503,headers);
    const user=await currentUser(request,env); if(!user) return json({error:"Please sign in to continue."},401,headers);
    const workspace=await resolveWorkspace(request,env,user);if(!workspace)return json({error:"Workspace not found or access denied."},403,headers);
    const result=await env.DB.prepare("SELECT id,title,slug,description,destination_url,status,created_at,updated_at FROM pages WHERE user_id=? AND workspace_id=? AND status!='deleted' ORDER BY created_at DESC").bind(user.id,workspace.id).all();
    const plan=await env.DB.prepare("SELECT limits_json FROM plans WHERE id=?").bind(user.plan).first();
    const override=await env.DB.prepare("SELECT limits_json FROM user_limit_overrides WHERE user_id=?").bind(user.id).first();
    let baseLimits={pages:5};let customLimits={};
    try{baseLimits=JSON.parse(plan?.limits_json||'{"pages":5}')}catch{}
    try{customLimits=JSON.parse(override?.limits_json||"{}")}catch{}
    const pageLimit={...baseLimits,...customLimits}.pages??5;
    return json({pages:result.results||[],pageLimit},200,headers);
   }
   if(url.pathname==="/api/pages" && request.method==="POST") {
    if(!(await isToolEnabled(env,"pages"))) return json({error:"My Pages is temporarily disabled."},503,headers);
    const user=await currentUser(request,env); if(!user) return json({error:"Please sign in to continue."},401,headers);
    const workspace=await resolveWorkspace(request,env,user);if(!workspace)return json({error:"Workspace not found or access denied."},403,headers);
    const body=await readBoundedJson(request,262144); const title=String(body.title||"").trim(); const description=String(body.description||"").trim(); const destination=String(body.destinationUrl||"").trim();
    if(title.length<2||title.length>80) return json({error:"Page title must be between 2 and 80 characters."},400,headers);
    if(!isWebUrl(destination)) return json({error:"Enter a valid destination URL starting with http:// or https://."},400,headers);
    const count=await env.DB.prepare("SELECT COUNT(*) AS total FROM pages WHERE user_id=? AND workspace_id=? AND status!='deleted'").bind(user.id,workspace.id).first();
    const plan=await env.DB.prepare("SELECT limits_json FROM plans WHERE id=?").bind(user.plan).first();
    const override=await env.DB.prepare("SELECT limits_json FROM user_limit_overrides WHERE user_id=?").bind(user.id).first();
    const baseLimits=JSON.parse(plan?.limits_json||'{"pages":5}');
    const customLimits=JSON.parse(override?.limits_json||"{}");
    const limit={...baseLimits,...customLimits}.pages??5;
    if(limit!==-1 && Number(count?.total||0)>=limit) return json({error:`Your plan allows ${limit} My Pages. Upgrade your plan for a higher limit.`},403,headers);
    const id=crypto.randomUUID(); const requestedSlug=String(body.slug||"").trim().toLowerCase(); const slug=requestedSlug||random(6).toLowerCase().replace(/[^a-z0-9]/g,"").slice(0,8);
    if(!/^[a-z0-9](?:[a-z0-9-]{1,38}[a-z0-9])$/.test(slug)) return json({error:"Custom link must be 3–40 characters and use only letters, numbers and single hyphens."},400,headers);
    const slugExists=await env.DB.prepare("SELECT id FROM pages WHERE slug=?").bind(slug).first();
    if(slugExists) return json({error:"That short link is already taken. Choose another one."},409,headers);
    await env.DB.prepare("INSERT INTO pages (id,user_id,workspace_id,title,slug,description,destination_url,status,created_at,updated_at) VALUES (?,?,?,?,?,?,?,'active',?,?)").bind(id,user.id,workspace.id,title,slug,description,destination,Date.now(),Date.now()).run();
    return json({page:{id,title,slug,description,destination_url:destination,status:"active",created_at:Date.now()}},201,headers);
   }
   const pageMatch=url.pathname.match(/^\/api\/pages\/([a-f0-9-]+)$/i);
   if(pageMatch && ["PUT","DELETE"].includes(request.method)) {
    if(!(await isToolEnabled(env,"pages"))) return json({error:"My Pages is temporarily disabled."},503,headers);
    const user=await currentUser(request,env); if(!user) return json({error:"Please sign in to continue."},401,headers);
    const workspace=await resolveWorkspace(request,env,user);if(!workspace)return json({error:"Workspace not found or access denied."},403,headers);
    const page=await env.DB.prepare("SELECT id FROM pages WHERE id=? AND user_id=? AND workspace_id=? AND status!='deleted'").bind(pageMatch[1],user.id,workspace.id).first();
    if(!page) return json({error:"Page not found."},404,headers);
    if(request.method==="DELETE") {
     await env.DB.prepare("UPDATE pages SET status='deleted',updated_at=? WHERE id=? AND user_id=? AND workspace_id=?").bind(Date.now(),page.id,user.id,workspace.id).run();
     return json({ok:true},200,headers);
    }
    const body=await readBoundedJson(request,262144); const title=String(body.title||"").trim(); const description=String(body.description||"").trim(); const destination=String(body.destinationUrl||"").trim(); const slug=String(body.slug||"").trim().toLowerCase();
    if(title.length<2||title.length>80) return json({error:"Page title must be between 2 and 80 characters."},400,headers);
    if(!/^[a-z0-9](?:[a-z0-9-]{1,38}[a-z0-9])$/.test(slug)) return json({error:"Custom link must be 3–40 characters and use only letters, numbers and single hyphens."},400,headers);
    if(!isWebUrl(destination)) return json({error:"Enter a valid destination URL starting with http:// or https://."},400,headers);
    const slugExists=await env.DB.prepare("SELECT id FROM pages WHERE slug=? AND id!=?").bind(slug,page.id).first();
    if(slugExists) return json({error:"That short link is already taken. Choose another one."},409,headers);
    await env.DB.prepare("UPDATE pages SET title=?,slug=?,description=?,destination_url=?,updated_at=? WHERE id=? AND user_id=? AND workspace_id=?").bind(title,slug,description,destination,Date.now(),page.id,user.id,workspace.id).run();
    return json({ok:true},200,headers);
   }
       if(url.pathname==="/api/invoices" && request.method==="GET") {
     if(!(await isToolEnabled(env,"invoices"))) return json({error:"Invoices is temporarily disabled."},503,headers);
     const user=await currentUser(request,env);if(!user)return json({error:"Please sign in to continue."},401,headers);
     const workspace=await resolveWorkspace(request,env,user);if(!workspace)return json({error:"Workspace not found or access denied."},403,headers);
     const rows=await env.DB.prepare("SELECT id,invoice_number,public_token,customer_name,customer_email,customer_address,issue_date,due_date,currency,tax_rate,subtotal_cents,tax_cents,total_cents,notes,status,created_at,updated_at FROM invoices WHERE user_id=? AND workspace_id=? ORDER BY created_at DESC LIMIT 200").bind(user.id,workspace.id).all();
     const invoices=await Promise.all((rows.results||[]).map(async invoice=>{const items=await env.DB.prepare("SELECT id,description,quantity,unit_price_cents,line_total_cents,position FROM invoice_items WHERE invoice_id=? ORDER BY position").bind(invoice.id).all();return {...invoice,items:items.results||[]};}));
     return json({invoices},200,headers);
    }
    if(url.pathname==="/api/invoices" && request.method==="POST") {
     if(!(await isToolEnabled(env,"invoices"))) return json({error:"Invoices is temporarily disabled."},503,headers);
     const user=await currentUser(request,env);if(!user)return json({error:"Please sign in to continue."},401,headers);
     const workspace=await resolveWorkspace(request,env,user);if(!workspace)return json({error:"Workspace not found or access denied."},403,headers);
     const body=await readBoundedJson(request,262144);const invoiceNumber=String(body.invoice_number||"").trim().slice(0,40);const customerName=String(body.customer_name||"").trim();const customerEmail=String(body.customer_email||"").trim();const customerAddress=String(body.customer_address||"").trim();const issueDate=String(body.issue_date||"");const dueDate=String(body.due_date||"");const currency=String(body.currency||"USD").toUpperCase();const taxRate=Number(body.tax_rate||0);const notes=String(body.notes||"").trim();const status=String(body.status||"draft");const items=Array.isArray(body.items)?body.items:[];
     if(invoiceNumber.length<2||customerName.length<2||customerName.length>120||customerEmail.length>254||(customerEmail&&!validEmail(customerEmail))||customerAddress.length>1000||notes.length>2000)return json({error:"Check the invoice number and customer details."},400,headers);
     if(!/^\d{4}-\d{2}-\d{2}$/.test(issueDate)||(dueDate&&!/^\d{4}-\d{2}-\d{2}$/.test(dueDate)))return json({error:"Enter valid invoice and due dates."},400,headers);
     if(!["USD","MYR","IDR","SGD","EUR","GBP"].includes(currency)||!Number.isFinite(taxRate)||taxRate<0||taxRate>100||items.length<1||items.length>50||!["draft","sent","paid","overdue","cancelled"].includes(status))return json({error:"Add 1–50 valid items and check currency, tax and status."},400,headers);
     let subtotal=0;const cleanItems=[];for(const item of items){const description=String(item.description||"").trim(),quantity=Number(item.quantity),unitPrice=Number(item.unit_price_cents);if(!description||description.length>180||!Number.isFinite(quantity)||quantity<=0||quantity>100000||!Number.isInteger(unitPrice)||unitPrice<0||unitPrice>100000000000)return json({error:"Each item needs a description, positive quantity and valid unit price."},400,headers);const line=Math.round(quantity*unitPrice);subtotal+=line;cleanItems.push({description,quantity,unitPrice,line});}
     if(subtotal>1000000000000)return json({error:"Invoice total is too large."},400,headers);
     const tax=Math.round(subtotal*taxRate/100),total=subtotal+tax;const duplicate=await env.DB.prepare("SELECT id FROM invoices WHERE user_id=? AND workspace_id=? AND invoice_number=? COLLATE NOCASE").bind(user.id,workspace.id,invoiceNumber).first();if(duplicate)return json({error:"That invoice number already exists."},409,headers);
     const count=await env.DB.prepare("SELECT COUNT(*) AS total FROM invoices WHERE user_id=? AND workspace_id=?").bind(user.id,workspace.id).first();const plan=await env.DB.prepare("SELECT limits_json FROM plans WHERE id=?").bind(user.plan).first();let limit=user.plan==="business"?-1:user.plan==="premium"?50:5;try{limit=JSON.parse(plan?.limits_json||"{}").invoices??limit;}catch{}if(limit!==-1&&Number(count?.total||0)>=limit)return json({error:"You have reached your invoice limit for this plan."},403,headers);
     const id=crypto.randomUUID(),token=crypto.randomUUID(),now=Date.now();
     const statements=[env.DB.prepare("INSERT INTO invoices (id,user_id,workspace_id,invoice_number,public_token,customer_name,customer_email,customer_address,issue_date,due_date,currency,tax_rate,subtotal_cents,tax_cents,total_cents,notes,status,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)").bind(id,user.id,workspace.id,invoiceNumber,token,customerName,customerEmail,customerAddress,issueDate,dueDate,currency,taxRate,subtotal,tax,total,notes,status,now,now),...cleanItems.map((item,index)=>env.DB.prepare("INSERT INTO invoice_items (id,invoice_id,description,quantity,unit_price_cents,line_total_cents,position) VALUES (?,?,?,?,?,?,?)").bind(crypto.randomUUID(),id,item.description,item.quantity,item.unitPrice,item.line,index))];
     await env.DB.batch(statements);return json({ok:true,id,public_token:token},201,headers);
    }
    const invoiceMatch=url.pathname.match(/^\/api\/invoices\/([a-f0-9-]+)$/i);
    if(invoiceMatch&&["PUT","DELETE"].includes(request.method)){
     if(!(await isToolEnabled(env,"invoices")))return json({error:"Invoices is temporarily disabled."},503,headers);
     const user=await currentUser(request,env);if(!user)return json({error:"Please sign in to continue."},401,headers);
     const workspace=await resolveWorkspace(request,env,user);if(!workspace)return json({error:"Workspace not found or access denied."},403,headers);
     const invoice=await env.DB.prepare("SELECT id FROM invoices WHERE id=? AND user_id=? AND workspace_id=?").bind(invoiceMatch[1],user.id,workspace.id).first();if(!invoice)return json({error:"Invoice not found."},404,headers);
     if(request.method==="DELETE"){await env.DB.prepare("DELETE FROM invoices WHERE id=? AND user_id=? AND workspace_id=?").bind(invoice.id,user.id,workspace.id).run();return json({ok:true},200,headers);}
     const body=await readBoundedJson(request,262144);const invoiceNumber=String(body.invoice_number||"").trim().slice(0,40);const customerName=String(body.customer_name||"").trim();const customerEmail=String(body.customer_email||"").trim();const customerAddress=String(body.customer_address||"").trim();const issueDate=String(body.issue_date||"");const dueDate=String(body.due_date||"");const currency=String(body.currency||"USD").toUpperCase();const taxRate=Number(body.tax_rate||0);const notes=String(body.notes||"").trim();const status=String(body.status||"draft");const items=Array.isArray(body.items)?body.items:[];
     if(invoiceNumber.length<2||customerName.length<2||customerName.length>120||customerEmail.length>254||(customerEmail&&!validEmail(customerEmail))||customerAddress.length>1000||notes.length>2000||!/^\d{4}-\d{2}-\d{2}$/.test(issueDate)||(dueDate&&!/^\d{4}-\d{2}-\d{2}$/.test(dueDate))||!["USD","MYR","IDR","SGD","EUR","GBP"].includes(currency)||!Number.isFinite(taxRate)||taxRate<0||taxRate>100||items.length<1||items.length>50||!["draft","sent","paid","overdue","cancelled"].includes(status))return json({error:"Check invoice details and add 1–50 valid items."},400,headers);
     let subtotal=0;const cleanItems=[];for(const item of items){const description=String(item.description||"").trim(),quantity=Number(item.quantity),unitPrice=Number(item.unit_price_cents);if(!description||description.length>180||!Number.isFinite(quantity)||quantity<=0||quantity>100000||!Number.isInteger(unitPrice)||unitPrice<0||unitPrice>100000000000)return json({error:"Check each item description, quantity and price."},400,headers);const line=Math.round(quantity*unitPrice);subtotal+=line;cleanItems.push({description,quantity,unitPrice,line});}
     const duplicate=await env.DB.prepare("SELECT id FROM invoices WHERE user_id=? AND workspace_id=? AND invoice_number=? COLLATE NOCASE AND id!=?").bind(user.id,workspace.id,invoiceNumber,invoice.id).first();if(duplicate)return json({error:"That invoice number already exists."},409,headers);
     const tax=Math.round(subtotal*taxRate/100),total=subtotal+tax,now=Date.now();
     const statements=[env.DB.prepare("UPDATE invoices SET invoice_number=?,customer_name=?,customer_email=?,customer_address=?,issue_date=?,due_date=?,currency=?,tax_rate=?,subtotal_cents=?,tax_cents=?,total_cents=?,notes=?,status=?,updated_at=? WHERE id=? AND user_id=? AND workspace_id=?").bind(invoiceNumber,customerName,customerEmail,customerAddress,issueDate,dueDate,currency,taxRate,subtotal,tax,total,notes,status,now,invoice.id,user.id,workspace.id),env.DB.prepare("DELETE FROM invoice_items WHERE invoice_id=?").bind(invoice.id),...cleanItems.map((item,index)=>env.DB.prepare("INSERT INTO invoice_items (id,invoice_id,description,quantity,unit_price_cents,line_total_cents,position) VALUES (?,?,?,?,?,?,?)").bind(crypto.randomUUID(),invoice.id,item.description,item.quantity,item.unitPrice,item.line,index))];
     await env.DB.batch(statements);return json({ok:true},200,headers);
    }
if(url.pathname==="/api/forms" && request.method==="GET") {
    if(!(await isToolEnabled(env,"forms"))) return json({error:"Forms is temporarily disabled."},503,headers);
    const user=await currentUser(request,env); if(!user) return json({error:"Please sign in to continue."},401,headers);
    const workspace=await resolveWorkspace(request,env,user);if(!workspace)return json({error:"Workspace not found or access denied."},403,headers);
    const rows=await env.DB.prepare("SELECT f.id,f.title,f.description,f.slug,f.fields_json,f.status,f.created_at,f.updated_at,(SELECT COUNT(*) FROM form_submissions s WHERE s.form_id=f.id) AS submission_count FROM forms f WHERE f.user_id=? AND f.workspace_id=? ORDER BY f.created_at DESC").bind(user.id,workspace.id).all();
    return json({forms:rows.results||[]},200,headers);
   }
   if(url.pathname==="/api/forms" && request.method==="POST") {
    if(!(await isToolEnabled(env,"forms"))) return json({error:"Forms is temporarily disabled."},503,headers);
    const user=await currentUser(request,env); if(!user) return json({error:"Please sign in to continue."},401,headers);
    const workspace=await resolveWorkspace(request,env,user);if(!workspace)return json({error:"Workspace not found or access denied."},403,headers);
    const body=await readBoundedJson(request,262144); const title=String(body.title||"").trim(); const description=String(body.description||"").trim(); const slug=String(body.slug||"").trim().toLowerCase(); const fields=Array.isArray(body.fields)?body.fields:[]; const status=String(body.status||"draft");
    if(title.length<2||title.length>100||description.length>500) return json({error:"Form title must be 2–100 characters and description up to 500 characters."},400,headers);
    if(!/^[a-z0-9][a-z0-9-]{2,39}$/.test(slug)) return json({error:"Form URL must be 3–40 characters using letters, numbers and hyphens."},400,headers);
    if(fields.length>30||!["draft","published","closed"].includes(status)||(status==="published"&&fields.length===0)) return json({error:"Add at least one question before publishing. Forms can have up to 30 questions."},400,headers);
    for(const field of fields){if(!field||typeof field!=="object"||!String(field.label||"").trim()||String(field.label).length>120||!["text","email","textarea","select","checkbox"].includes(field.type)||((field.type==="select")&&(!Array.isArray(field.options)||field.options.length<1||field.options.length>20)))return json({error:"Check your questions. Each question needs a label and valid field type/options."},400,headers);}
    const count=await env.DB.prepare("SELECT COUNT(*) AS total FROM forms WHERE user_id=? AND workspace_id=?").bind(user.id,workspace.id).first();
    const plan=await env.DB.prepare("SELECT limits_json FROM plans WHERE id=?").bind(user.plan).first();
    let limit=2;try{limit=JSON.parse(plan?.limits_json||'{"forms":2}').forms??2;}catch{}
    if(limit!==-1&&Number(count?.total||0)>=limit)return json({error:"You have reached your form limit for this plan."},403,headers);
    const conflict=await env.DB.prepare("SELECT id FROM forms WHERE slug=? COLLATE NOCASE").bind(slug).first();if(conflict)return json({error:"That form URL is already taken."},409,headers);
    const id=crypto.randomUUID(),now=Date.now();
    await env.DB.prepare("INSERT INTO forms (id,user_id,workspace_id,title,description,slug,fields_json,status,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?,?,?)").bind(id,user.id,workspace.id,title,description,slug,JSON.stringify(fields),status,now,now).run();
    return json({ok:true,id},201,headers);
   }
   const formMatch=url.pathname.match(/^\/api\/forms\/([a-f0-9-]+)(?:\/(submissions))?$/i);
   if(formMatch) {
    if(!(await isToolEnabled(env,"forms"))) return json({error:"Forms is temporarily disabled."},503,headers);
    const user=await currentUser(request,env);if(!user)return json({error:"Please sign in to continue."},401,headers);
    const workspace=await resolveWorkspace(request,env,user);if(!workspace)return json({error:"Workspace not found or access denied."},403,headers);
    const form=await env.DB.prepare("SELECT id FROM forms WHERE id=? AND user_id=? AND workspace_id=?").bind(formMatch[1],user.id,workspace.id).first();if(!form)return json({error:"Form not found."},404,headers);
    if(formMatch[2]&&request.method==="GET"){
     const rows=await env.DB.prepare("SELECT id,answers_json,submitted_at FROM form_submissions WHERE form_id=? ORDER BY submitted_at DESC LIMIT 500").bind(form.id).all();
     return json({submissions:(rows.results||[]).map(row=>({...row,answers:JSON.parse(row.answers_json||"{}")}))},200,headers);
    }
    if(!formMatch[2]&&request.method==="PUT"){
     const body=await readBoundedJson(request,262144);const title=String(body.title||"").trim();const description=String(body.description||"").trim();const slug=String(body.slug||"").trim().toLowerCase();const fields=Array.isArray(body.fields)?body.fields:[];const status=String(body.status||"draft");
     if(title.length<2||title.length>100||description.length>500||!/^[a-z0-9][a-z0-9-]{2,39}$/.test(slug)||fields.length>30||!["draft","published","closed"].includes(status)||(status==="published"&&fields.length===0))return json({error:"Add at least one question before publishing and check your form details."},400,headers);
     for(const field of fields){if(!field||!String(field.label||"").trim()||String(field.label).length>120||!["text","email","textarea","select","checkbox"].includes(field.type)||field.type==="select"&&(!Array.isArray(field.options)||field.options.length<1||field.options.length>20))return json({error:"Check your questions and options."},400,headers);}
     const conflict=await env.DB.prepare("SELECT id FROM forms WHERE slug=? COLLATE NOCASE AND id!=?").bind(slug,form.id).first();if(conflict)return json({error:"That form URL is already taken."},409,headers);
     await env.DB.prepare("UPDATE forms SET title=?,description=?,slug=?,fields_json=?,status=?,updated_at=? WHERE id=? AND user_id=? AND workspace_id=?").bind(title,description,slug,JSON.stringify(fields),status,Date.now(),form.id,user.id,workspace.id).run();
     return json({ok:true},200,headers);
    }
    if(!formMatch[2]&&request.method==="DELETE"){await env.DB.prepare("DELETE FROM forms WHERE id=? AND user_id=? AND workspace_id=?").bind(form.id,user.id,workspace.id).run();return json({ok:true},200,headers);}
   }
   if(url.pathname.match(/^\/api\/public\/forms\/[a-z0-9-]+\/submissions$/i)&&request.method==="POST"){
    const slug=url.pathname.split("/")[4].toLowerCase();
    if(!/^[a-z0-9][a-z0-9-]{2,39}$/.test(slug))return json({error:"Form not found."},404,headers);
    await takeRateLimit(request,env,"form-global",60,600000);
    const form=await env.DB.prepare("SELECT id,fields_json FROM forms WHERE slug=? COLLATE NOCASE AND status='published'").bind(slug).first();
    if(!form)return json({error:"This form is not accepting responses."},404,headers);
    await takeRateLimit(request,env,"form:"+form.id,12,600000);
    const body=await readBoundedJson(request,32768);const answers=body?.answers;
    if(!answers||typeof answers!=="object"||Array.isArray(answers)||JSON.stringify(answers).length>20000)return json({error:"Invalid form response."},400,headers);
    const fields=JSON.parse(form.fields_json||"[]");
    for(const field of fields){const value=answers[field.id];const textValue=field.type==="checkbox"?(value===true?"yes":""):(Array.isArray(value)?value.join(","):String(value??"").trim());if(field.required&&!textValue)return json({error:"Please complete: "+field.label},400,headers);if(textValue.length>4000)return json({error:"One of your answers is too long."},400,headers);if(field.type==="email"&&textValue&&!validEmail(textValue))return json({error:"Enter a valid email address for "+field.label},400,headers);if(field.type==="select"&&textValue&&!field.options.includes(textValue))return json({error:"Invalid option for "+field.label},400,headers);}
    const clean=Object.create(null);
    for(const field of fields){const value=answers[field.id];if(field.type==="checkbox"){if(value!==undefined&&typeof value!=="boolean")return json({error:"Invalid checkbox response."},400,headers);clean[field.id]=value===true;}else{if(value!==undefined&&value!==null&&typeof value!=="string")return json({error:"Invalid answer format."},400,headers);clean[field.id]=String(value??"").trim();}}
    await env.DB.prepare("INSERT INTO form_submissions (id,form_id,answers_json,submitted_at) VALUES (?,?,?,?)").bind(crypto.randomUUID(),form.id,JSON.stringify(clean),Date.now()).run();
    return json({ok:true,message:"Your response has been submitted."},201,headers);
   }
   if(url.pathname==="/api/products" && request.method==="GET") {
    if(!(await isToolEnabled(env,"products"))) return json({error:"Products is temporarily disabled."},503,headers);
    const user=await currentUser(request,env); if(!user) return json({error:"Please sign in to continue."},401,headers);
    const workspace=await resolveWorkspace(request,env,user);if(!workspace)return json({error:"Workspace not found or access denied."},403,headers);
    const rows=await env.DB.prepare("SELECT id,name,description,price_cents,currency,category,image_url,status,bio_enabled,store_enabled,created_at,updated_at FROM products WHERE user_id=? AND workspace_id=? ORDER BY created_at DESC").bind(user.id,workspace.id).all();
    return json({products:rows.results||[]},200,headers);
   }
   if(url.pathname==="/api/products" && request.method==="POST") {
    if(!(await isToolEnabled(env,"products"))) return json({error:"Products is temporarily disabled."},503,headers);
    const user=await currentUser(request,env); if(!user) return json({error:"Please sign in to continue."},401,headers);
    const workspace=await resolveWorkspace(request,env,user);if(!workspace)return json({error:"Workspace not found or access denied."},403,headers);
    const body=await readBoundedJson(request,262144); const name=String(body.name||"").trim(); const description=String(body.description||"").trim(); const category=String(body.category||"").trim(); const imageUrl=String(body.image_url||"").trim(); const currency=String(body.currency||"USD").toUpperCase(); const price=Number(body.price_cents); const status=String(body.status||"active");
    if(name.length<2||name.length>120) return json({error:"Product name must be 2–120 characters."},400,headers);
    if(description.length>2000||category.length>60) return json({error:"Description or category is too long."},400,headers);
    if(!Number.isInteger(price)||price<0||price>100000000000) return json({error:"Enter a valid product price."},400,headers);
    if(!["USD","MYR","IDR","SGD","EUR","GBP"].includes(currency)) return json({error:"Unsupported currency."},400,headers);
    if(imageUrl && (!isWebUrl(imageUrl,true))) return json({error:"Product image must be a valid HTTPS URL."},400,headers);
    if(!["active","draft","archived"].includes(status)) return json({error:"Invalid product status."},400,headers);
    const count=await env.DB.prepare("SELECT COUNT(*) AS total FROM products WHERE user_id=? AND workspace_id=?").bind(user.id,workspace.id).first();
    const plan=await env.DB.prepare("SELECT limits_json FROM plans WHERE id=?").bind(user.plan).first();
    const override=await env.DB.prepare("SELECT limits_json FROM user_limit_overrides WHERE user_id=?").bind(user.id).first();
    const baseLimits=JSON.parse(plan?.limits_json||'{"products":10}'); const customLimits=JSON.parse(override?.limits_json||"{}"); const limit={...baseLimits,...customLimits}.products??10;
    if(limit!==-1 && Number(count?.total||0)>=limit) return json({error:"You have reached your product limit for this plan."},403,headers);
    const id=crypto.randomUUID(); const now=Date.now();
    await env.DB.prepare("INSERT INTO products (id,user_id,workspace_id,name,description,price_cents,currency,category,image_url,status,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)").bind(id,user.id,workspace.id,name,description,price,currency,category,imageUrl,status,now,now).run();
    return json({ok:true,id},201,headers);
   }
   const productMatch=url.pathname.match(/^\/api\/products\/([a-f0-9-]+)$/i);
   if(productMatch && ["PUT","DELETE"].includes(request.method)) {
    if(!(await isToolEnabled(env,"products"))) return json({error:"Products is temporarily disabled."},503,headers);
    const user=await currentUser(request,env); if(!user) return json({error:"Please sign in to continue."},401,headers);
    const workspace=await resolveWorkspace(request,env,user);if(!workspace)return json({error:"Workspace not found or access denied."},403,headers);
    const product=await env.DB.prepare("SELECT id FROM products WHERE id=? AND user_id=? AND workspace_id=?").bind(productMatch[1],user.id,workspace.id).first();
    if(!product) return json({error:"Product not found."},404,headers);
    if(request.method==="DELETE") { await env.DB.prepare("DELETE FROM products WHERE id=? AND user_id=? AND workspace_id=?").bind(product.id,user.id,workspace.id).run(); return json({ok:true},200,headers); }
    const body=await readBoundedJson(request,262144); const name=String(body.name||"").trim(); const description=String(body.description||"").trim(); const category=String(body.category||"").trim(); const imageUrl=String(body.image_url||"").trim(); const currency=String(body.currency||"USD").toUpperCase(); const price=Number(body.price_cents); const status=String(body.status||"active");
    if(name.length<2||name.length>120||description.length>2000||category.length>60) return json({error:"Check product name, description and category."},400,headers);
    if(!Number.isInteger(price)||price<0||price>100000000000) return json({error:"Enter a valid product price."},400,headers);
    if(!["USD","MYR","IDR","SGD","EUR","GBP"].includes(currency)) return json({error:"Unsupported currency."},400,headers);
    if(imageUrl && (!isWebUrl(imageUrl,true))) return json({error:"Product image must be a valid HTTPS URL."},400,headers);
    if(!["active","draft","archived"].includes(status)) return json({error:"Invalid product status."},400,headers);
    await env.DB.prepare("UPDATE products SET name=?,description=?,price_cents=?,currency=?,category=?,image_url=?,status=?,bio_enabled=?,store_enabled=?,updated_at=? WHERE id=? AND user_id=? AND workspace_id=?").bind(name,description,price,currency,category,imageUrl,status,body.bio_enabled?1:0,body.store_enabled?1:0,Date.now(),product.id,user.id,workspace.id).run();
    return json({ok:true},200,headers);
   }
   if(url.pathname==="/api/product-store" && request.method==="GET") {
    if(!(await isToolEnabled(env,"products"))) return json({error:"Products is temporarily disabled."},503,headers);
    const user=await currentUser(request,env); if(!user) return json({error:"Please sign in to continue."},401,headers);
    const store=await env.DB.prepare("SELECT slug,store_name,description,logo_url,theme,enabled FROM product_stores WHERE user_id=?").bind(user.id).first();
    return json({store:store||null},200,headers);
   }
   if(url.pathname==="/api/product-store" && request.method==="PUT") {
    if(!(await isToolEnabled(env,"products"))) return json({error:"Products is temporarily disabled."},503,headers);
    const user=await currentUser(request,env); if(!user) return json({error:"Please sign in to continue."},401,headers);
    const body=await readBoundedJson(request,262144); const slug=String(body.slug||"").trim().toLowerCase(); const storeName=String(body.store_name||"").trim(); const description=String(body.description||"").trim(); const logoUrl=String(body.logo_url||"").trim(); const theme=["midnight","light","rose"].includes(body.theme)?body.theme:"midnight";
    if(!/^[a-z0-9][a-z0-9-]{2,29}$/.test(slug)) return json({error:"Store URL must be 3–30 characters using letters, numbers and hyphens."},400,headers);
    if(storeName.length<2||storeName.length>60||description.length>240) return json({error:"Store name must be 2–60 characters and description up to 240 characters."},400,headers);
    if(logoUrl && (!isWebUrl(logoUrl,true))) return json({error:"Logo must be a valid HTTPS URL."},400,headers);
    const conflict=await env.DB.prepare("SELECT user_id FROM product_stores WHERE slug=? COLLATE NOCASE").bind(slug).first();
    if(conflict&&conflict.user_id!==user.id) return json({error:"That store URL is already taken."},409,headers);
    const id=crypto.randomUUID(),now=Date.now();
    await env.DB.prepare("INSERT INTO product_stores (id,user_id,slug,store_name,description,logo_url,theme,enabled,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?,?,?) ON CONFLICT(user_id) DO UPDATE SET slug=excluded.slug,store_name=excluded.store_name,description=excluded.description,logo_url=excluded.logo_url,theme=excluded.theme,enabled=excluded.enabled,updated_at=excluded.updated_at")
     .bind(id,user.id,slug,storeName,description,logoUrl,theme,body.enabled?1:0,now,now).run();
    return json({ok:true,store:{slug,store_name:storeName,description,logo_url:logoUrl,theme,enabled:body.enabled?1:0}},200,headers);
   }
   if(url.pathname==="/api/bio" && request.method==="GET") {
    if(!(await isToolEnabled(env,"bio_pages"))) return json({error:"Bio Pages is temporarily disabled."},503,headers);
    const user=await currentUser(request,env); if(!user) return json({error:"Please sign in to continue."},401,headers);
    const profile=await env.DB.prepare("SELECT id,username,display_name,bio,avatar_url,theme FROM bio_profiles WHERE user_id=?").bind(user.id).first();
    if(!profile) return json({profile:null,links:[]},200,headers);
    const links=await env.DB.prepare("SELECT l.id,l.title,l.url,l.icon,l.description,l.thumbnail_url,l.position,l.is_active,(SELECT COUNT(*) FROM analytics_events e WHERE e.resource_type='bio_link' AND e.resource_id=l.id AND e.event_type='bio_click' AND e.user_id=?) AS clicks FROM bio_links l WHERE l.profile_id=? ORDER BY l.position ASC").bind(user.id,profile.id).all();
    return json({profile,links:links.results||[]},200,headers);
   }
   if(url.pathname==="/api/bio" && request.method==="PUT") {
    if(!(await isToolEnabled(env,"bio_pages"))) return json({error:"Bio Pages is temporarily disabled."},503,headers);
    const user=await currentUser(request,env); if(!user) return json({error:"Please sign in to continue."},401,headers);
    const body=await readBoundedJson(request,262144); const username=String(body.username||"").trim().toLowerCase();
    const displayName=String(body.displayName||"").trim(); const bio=String(body.bio||"").trim();
    const avatarUrl=String(body.avatarUrl||"").trim(); const theme=["midnight","light","rose","aurora","cyber","matcha","sunset","mono"].includes(body.theme)?body.theme:"midnight";
    const links=Array.isArray(body.links)?body.links:[];
    if(!/^[a-z0-9_]{3,24}$/.test(username)||["admin","api","login","register","settings","p","bio"].includes(username)) return json({error:"Username must be 3–24 characters (letters, numbers, underscore)."},400,headers);
    if(displayName.length<2||displayName.length>60) return json({error:"Display name must be 2–60 characters."},400,headers);
    if(bio.length>160) return json({error:"Bio must be 160 characters or less."},400,headers);
    if(avatarUrl && (!isWebUrl(avatarUrl))) return json({error:"Avatar must be a valid image URL."},400,headers);
    if(links.length>20) return json({error:"You can add up to 20 links and section blocks in total."},400,headers);
    const validatedLinks=[];
    for(const item of links){
      const title=String(item?.title||"").trim(); const linkUrl=String(item?.url||"").trim();
      const description=String(item?.description||"").trim(); const thumbnail=String(item?.thumbnail_url||"").trim();
      if(item?.icon==="section"){if(!title||title.length>60||description.length>120)return json({error:"Section title is required (maximum 60 characters)."},400,headers);validatedLinks.push({id:String(item?.id||""),title,url:"",icon:"section",description,thumbnail:"",active:item?.is_active===0||item?.is_active===false?0:1});continue;}
      let validLink=false, validThumbnail=!thumbnail;
      try{const u=new URL(linkUrl);validLink=isWebUrl(linkUrl);}catch{}
      if(thumbnail){try{const u=new URL(thumbnail);validThumbnail=isWebUrl(thumbnail,true);}catch{}}
      if(!title||title.length>60||!validLink||linkUrl.length>2048) return json({error:"Each link needs a title and a valid http(s) URL."},400,headers);
      if(description.length>120) return json({error:"Link descriptions must be 120 characters or less."},400,headers);
      if(!validThumbnail||thumbnail.length>2048) return json({error:"Thumbnail must be a valid HTTPS image URL."},400,headers);
      validatedLinks.push({id:String(item?.id||""),title,url:linkUrl,icon:String(item?.icon||"link").slice(0,24),description,thumbnail,active:item?.is_active===0||item?.is_active===false?0:item?.is_active===1||item?.is_active===true?1:null});
    }
    const existing=await env.DB.prepare("SELECT id,workspace_id FROM bio_profiles WHERE user_id=?").bind(user.id).first();
    const defaultWorkspace=await env.DB.prepare("SELECT id FROM workspaces WHERE owner_user_id=? ORDER BY created_at ASC LIMIT 1").bind(user.id).first();
    const profileWorkspace=existing?.workspace_id||defaultWorkspace?.id||null;
    const conflict=await env.DB.prepare("SELECT id,user_id FROM bio_profiles WHERE username=? COLLATE NOCASE").bind(username).first();
    if(conflict && conflict.user_id!==user.id) return json({error:"That username is already taken."},409,headers);
    const now=Date.now(); const profileId=existing?.id||crypto.randomUUID();
    const oldLinks=existing?((await env.DB.prepare("SELECT id,title,url,is_active,icon FROM bio_links WHERE profile_id=? ORDER BY position").bind(profileId).all()).results||[]):[];
    const available=new Map(oldLinks.map(row=>[row.id,row]));
    const statements=[env.DB.prepare("INSERT INTO bio_profiles (id,user_id,username,display_name,bio,avatar_url,theme,created_at,updated_at,workspace_id) VALUES (?,?,?,?,?,?,?,?,?,?) ON CONFLICT(user_id) DO UPDATE SET username=excluded.username,display_name=excluded.display_name,bio=excluded.bio,avatar_url=excluded.avatar_url,theme=excluded.theme,updated_at=excluded.updated_at,workspace_id=COALESCE(bio_profiles.workspace_id,excluded.workspace_id)").bind(profileId,user.id,username,displayName,bio,avatarUrl,theme,now,now,profileWorkspace)];
    for(let i=0;i<validatedLinks.length;i++){
      const item=validatedLinks[i];
      const match=available.get(item.id)||(!item.id?[...available.values()].find(row=>row.title===item.title&&row.url===item.url):null);
      if(match && (match.icon==="section")!==(item.icon==="section")) return json({error:"Cannot change a saved link into a section or vice versa."},400,headers);
      if(match){
        available.delete(match.id);
        statements.push(env.DB.prepare("UPDATE bio_links SET title=?,url=?,icon=?,description=?,thumbnail_url=?,position=?,is_active=? WHERE id=? AND profile_id=?").bind(item.title,item.url,item.icon,item.description,item.thumbnail,i,item.active??match.is_active,match.id,profileId));
      }else{
        statements.push(env.DB.prepare("INSERT INTO bio_links (id,profile_id,title,url,icon,description,thumbnail_url,position,is_active,created_at) VALUES (?,?,?,?,?,?,?,?,?,?)").bind(crypto.randomUUID(),profileId,item.title,item.url,item.icon,item.description,item.thumbnail,i,item.active??1,now));
      }
    }
    for(const id of available.keys()) statements.push(env.DB.prepare("DELETE FROM bio_links WHERE id=? AND profile_id=?").bind(id,profileId));
    await env.DB.batch(statements);
    return json({ok:true,username},200,headers);
   }
   if(url.pathname.startsWith("/api/")) return json({error:"API endpoint not found."},404,headers);
   return env.ASSETS.fetch(request);
  } catch(error) {
   if(error instanceof RequestError)return json({error:error.message},error.status,{...headers,...(error.retryAfter?{"retry-after":String(error.retryAfter)}:{})});
   console.error("OrbitDesk API error",error);
   return json({error:"Something went wrong. Please try again."},500,headers);
  }
 }
};
