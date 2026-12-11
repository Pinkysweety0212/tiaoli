import {getStore} from '@edgeone/pages-blob';
import {randomBytes,createHash,timingSafeEqual} from 'node:crypto';
const db=()=>getStore({name:'tiaoli',consistency:'strong'});
const hash=s=>createHash('sha256').update(s).digest('hex');
const equal=(a,b)=>timingSafeEqual(Buffer.from(hash(a)),Buffer.from(hash(b)));
const empty={store:{},extraNames:[],revision:0};
export async function onRequest({request}) {
 const origin=request.headers.get('origin');
 const headers={'Content-Type':'application/json','Cache-Control':'no-store','Access-Control-Allow-Origin':'https://pinkysweety0212.github.io','Access-Control-Allow-Methods':'GET,POST,PUT,OPTIONS','Access-Control-Allow-Headers':'Content-Type,Authorization'};
 const out=(v,status=200)=>new Response(JSON.stringify(v),{status,headers});
 if(request.method==='OPTIONS')return new Response(null,{status:204,headers});
 const path=new URL(request.url).pathname.split('/').pop(), method=request.method;
 try {
 const storage=db(), read=key=>storage.get(key,{type:'json',consistency:'strong'});
 const token=(request.headers.get('authorization')||'').replace(/^Bearer /,'');
 const sessionKey='session/'+hash(token);
 const admin=async()=>!!token&&((await read(sessionKey))?.expires||0)>Date.now();
 if(path==='state'&&method==='GET')return out((await read('state'))||empty);
 if(path==='session'&&method==='GET')return out({admin:await admin()});
 if(path==='login'&&method==='POST'){
 const b=await request.json(), secret=process.env.ADMIN_PASSWORD;
 if(!secret)return out({error:'管理员尚未配置'},503);
 const ip=request.headers.get('x-forwarded-for')||'unknown', key='attempt/'+hash(ip);
 const old=await read(key), attempts=old?.until>Date.now()?old.count:0;
 if(attempts>=8)return out({error:'尝试次数过多，请稍后再试'},429);
 if(b.username!=='桃'||typeof b.password!=='string'||!equal(b.password,secret)){
 await storage.setJSON(key,{count:attempts+1,until:Date.now()+900000});return out({error:'账号或密码错误'},401);}
 await storage.delete(key);
 const t=randomBytes(32).toString('hex');await storage.setJSON('session/'+hash(t),{expires:Date.now()+86400000});return out({token:t});
 }
 if(path==='logout'&&method==='POST'){if(token)await storage.delete(sessionKey);return out({ok:true});}
 if(path==='state'&&method==='PUT'){
 if(!await admin())return out({error:'请先登录'},401);
 const b=await request.json(), current=(await read('state'))||empty;
 if(b.revision!==current.revision)return out({error:'记录已更新，请刷新'},409);
 if(!b.store||typeof b.store!=='object'||Array.isArray(b.store)||!Array.isArray(b.extraNames))return out({error:'数据格式错误'},400);
 const next={store:b.store,extraNames:b.extraNames,revision:current.revision+1};
 await storage.setJSON('backup',current);await storage.setJSON('state',next);return out({revision:next.revision});
 }
 return out({error:'未找到接口'},404);
 }catch(e){return out({error:'服务器暂时不可用'},500);}
}
