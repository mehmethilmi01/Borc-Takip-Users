import {getUser,json,body} from '../../_lib/auth.js';
import {normAnswer,hashAnswer} from '../../_lib/recovery.js';
export async function onRequestGet({request,env}){
  const u=await getUser(request,env);if(!u)return json({error:'Oturum geçersiz.'},401);
  const r=await env.DB.prepare('SELECT sec_question FROM users WHERE id=?').bind(u.id).first();
  return json({hasQuestion:!!r?.sec_question,question:r?.sec_question||null});
}
export async function onRequestPost({request,env}){
  const u=await getUser(request,env);if(!u)return json({error:'Oturum geçersiz.'},401);
  const x=await body(request);
  const q=String(x?.question||'').trim();const a=normAnswer(x?.answer);const w=x?.wrap;
  if(q.length<3||q.length>120)return json({error:'Soru 3-120 karakter olmalı.'},400);
  if(a.length<2||a.length>120)return json({error:'Cevap 2-120 karakter olmalı.'},400);
  if(!w||typeof w.salt!=='string'||typeof w.iv!=='string'||typeof w.cipher!=='string')return json({error:'Geçersiz anahtar paketi.'},400);
  const h=await hashAnswer(a);
  await env.DB.prepare('UPDATE users SET sec_question=?,sec_answer=?,sec_wrap=?,sec_fails=0,sec_locked_until=NULL WHERE id=?').bind(q,h,JSON.stringify(w),u.id).run();
  return json({ok:true});
}
