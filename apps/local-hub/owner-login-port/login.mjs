// Optional direct-TLS login only. No listeners, registration, enrollment, grants or filesystem I/O.
import { randomBytes } from 'node:crypto';
import { performance } from 'node:perf_hooks';
import { TLSSocket } from 'node:tls';
import {readerPage,readerScript} from './reader-ui.mjs';
import { loginPage, joinedLoginPage, loginScript } from './ui.mjs';

const route='/owner/login', pre='__Host-hub-login-attempt', post='__Host-hub-owner-session';
const code=()=>randomBytes(32).toString('base64url');
const token=x=>typeof x==='string'&&/^[A-Za-z0-9_-]{43}$/u.test(x);
const cookie=(name,value,age)=>name+'='+value+'; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age='+age;
function getCookie(raw,name) {
  if(typeof raw!=='string'||raw.length>8192)return;
  const found=raw.split(';').map(s=>s.trim()).filter(s=>s.startsWith(name+'='));
  const value=found.length===1&&found[0].slice(name.length+1);
  return token(value)?value:undefined;
}
const reply=(res,n,text='',type='application/json',cookies,retryAfter)=>res.writeHead(n,{
 'content-type':type,'cache-control':'no-store','referrer-policy':'no-referrer','x-content-type-options':'nosniff',
 'content-security-policy':"default-src 'none'; script-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
 ...(cookies?{'set-cookie':cookies}:{}),...(retryAfter?{'retry-after':String(retryAfter)}:{})
}).end(text);
async function body(req) {
  if(req.headers['content-type']!=='application/json')throw Error();
  let size=0;const chunks=[];
  for await(const c of req){size+=c.length;if(size>24576)throw Error();chunks.push(c);}
  return JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(Buffer.concat(chunks)));
}
// No runtime flag constructs either adapter. Cookie mode requires an exclusive hostname;
// the tab-bound reader uses no ambient credential even when another port shares the host.
// Both need an independently protected exact TLS listener and pinned identity service.
export const createOwnerLoginPort=options=>createPort(options,false);
export const createTabBoundOwnerLoginPort=options=>createPort(options,true);
function createPort({origin,signal,elapsed=()=>performance.now()}={},tabBound) {
 function proof(req,name){
   if(!tabBound)return getCookie(req.headers.cookie,name);
   const raw=req.rawHeaders??[];
   let count=0;for(let i=0;i<raw.length;i+=2)if(raw[i].toLowerCase()==='authorization')count++;
   const value=req.headers.authorization;
   if(count!==1||typeof value!=='string'||!/^Bearer [A-Za-z0-9_-]{43}$/u.test(value))return;
   return value.slice(7);
 }
 const u=typeof origin==='string'?URL.parse(origin):null;
 if(!u||u.protocol!=='https:'||u.origin!==origin||!(signal instanceof globalThis.AbortSignal)||signal.aborted||typeof elapsed!=='function')throw TypeError('Direct protected owner origin required');
 let services, mountSignal, pending, active, closed=false,last=0;
 const live=()=>!closed&&services&&!signal.aborted&&!mountSignal?.aborted;
 function tick(){const t=elapsed();if(!Number.isFinite(t)||t<last){close();throw Error();}return last=t;}
 function close(){if(closed)return;closed=true;const api=services;services=undefined;for(const item of [pending,active])if(item){try{api?.logout(item.ctx);}catch{/* no access returned after teardown */}}
   pending=undefined;active=undefined;signal.removeEventListener('abort',close);mountSignal?.removeEventListener('abort',close);}
 signal.addEventListener('abort',close,{once:true});
 function direct(req){return req?.socket instanceof TLSSocket&&req.socket.encrypted===true&&req.socket.servername===u.hostname&&req.headers?.host===u.host;}
 function current(rec){return !!(rec&&live()&&tick()<rec.until);}
 // Browser identity only. Not proof of a logged-in owner and never registration consent.
 function verifyIngress(ctx){if(!live())return;const r=[pending,active].find(x=>x&&x.ctx===ctx);
   return current(r)?{origin,browser:r.browser}:undefined;}
 // Private resolver for existing ownerSelf, which rechecks the pinned passkey, counter version
 // and actual session on EVERY request. Never expose this method/result over HTTP.
 function resolveOwnerRequest(req){if(!direct(req)||!current(active)||proof(req,post)!==active.cookie)return;
   return {origin,context:active.ctx,sessionId:active.sessionId};}
 function mount(owner,until){if(services||closed||signal.aborted||!(until instanceof globalThis.AbortSignal)||until.aborted||owner?.origin!==origin||
   !['begin','finish','logout'].every(k=>typeof owner[k]==='function'))throw TypeError('Protected owner callbacks required');
   services=owner;mountSignal=until;until.addEventListener('abort',close,{once:true});return close;}
 async function serve(req,res,template){
   try{
     if(!live()||!direct(req))return reply(res,404);
     const p=req.url;if(!(tabBound&&p==='/owner/console')&&![route,route+'/ui.js',route+'/options',route+'/finish',route+'/logout'].includes(p))return reply(res,404);
     if(p===route||p===route+'/ui.js'||(tabBound&&p==='/owner/console')){if(req.method!=='GET')return reply(res,405);
       return p!==route+'/ui.js'?reply(res,200,tabBound?readerPage:template,'text/html; charset=utf-8'):reply(res,200,tabBound?readerScript:loginScript,'text/javascript; charset=utf-8');}
     if(req.method!=='POST')return reply(res,405);
     if(req.headers.origin!==origin||(req.headers['sec-fetch-site']&&req.headers['sec-fetch-site']!=='same-origin'))return reply(res,403);
     const input=await body(req);if(!live()||req.aborted||res.destroyed)return reply(res,403);
     if(p===route+'/options'){
       if(!input||typeof input!=='object'||Array.isArray(input)||Object.keys(input).length!==0)return reply(res,400);
       if(current(pending)){
         const delay=proof(req,pre)===pending.cookie?Math.max(1,Math.ceil((pending.until-tick())/1000)):120;
         return reply(res,409,'','application/json',undefined,delay);
       }if(pending){services.logout(pending.ctx);pending=undefined;}
       const r={ctx:Object.freeze({}),browser:Object.freeze({}),cookie:code(),until:tick()+120000,finishing:false};pending=r;
       const challenge=services.begin(r.ctx);if(!challenge||pending!==r||!current(r)){pending=undefined;return reply(res,403);}
       if(tabBound)return reply(res,200,JSON.stringify({...challenge,attemptProof:r.cookie}));
       return reply(res,200,JSON.stringify(challenge),'application/json',[cookie(pre,r.cookie,120)]);
     }
     if(p===route+'/logout'){
       if(!input||typeof input!=='object'||Array.isArray(input)||Object.keys(input).length!==0)return reply(res,400);
       const accepted=resolveOwnerRequest(req);if(!accepted)return reply(res,403);
       services.logout(accepted.context);active=undefined;if(tabBound)return reply(res,204);return reply(res,204,'','application/json',[cookie(post,'',0)]);
     }
     const r=pending;if(!current(r)||r.finishing||proof(req,pre)!==r.cookie)return reply(res,403);
     r.finishing=true;let sessionId;
     try{sessionId=await services.finish(r.ctx,input);
       if(!token(sessionId)||pending!==r||!current(r)||req.aborted||res.destroyed)return reply(res,403);
       const next={ctx:r.ctx,browser:r.browser,cookie:code(),sessionId,until:tick()+600000};
       active=next;if(tabBound)return reply(res,200,JSON.stringify({sessionProof:next.cookie}));return reply(res,204,'','application/json',[cookie(pre,'',0),cookie(post,next.cookie,600)]);
     } finally {if(pending===r)pending=undefined;}
   }catch{if(!res.destroyed&&!res.headersSent)return reply(res,403);}
 }
 const handle=(req,res)=>serve(req,res,loginPage);
 // Selected by the composition that actually mounted /owner/runner-approval. No URL input or redirect.
 const handleJoined=(req,res)=>serve(req,res,joinedLoginPage);
 return Object.freeze({mount,handle,handleJoined,verifyIngress,resolveOwnerRequest,close});
}
