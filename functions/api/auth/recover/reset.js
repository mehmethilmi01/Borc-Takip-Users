import {hashPassword,signToken,json,body} from '../../../_lib/auth.js';
import {normAnswer} from '../../../_lib/recovery.js';
export async function onRequestPost({request,env}){
  const x=await body(request);const username=String(x?.username||'').trim().toLowerCase();const a=normAnswer(x?.answer);const np=String(x?.newPassword||'');
  if(np.length<8||np.length>128)return json({error:'Yeni şifre 8-128 karakter olmalı.'},400);
  const r=await env.DB.prepare('SELECT id,username,sec_answer,backup_salt,token_ver FROM users WHERE username_norm=?').bind(username).first();
  if(!r||!r.sec_answer)return json({error:'Güvenlik sorusu tanımlı değil.'},404);
  if(r.sec_answer!==a)return json({error:'Cevap hatalı.'},401);
  const p=await hashPassword(np);const ver=(r.token_ver||0)+1;
  await env.DB.prepare('UPDATE users SET password_salt=?,password_hash=?,token_ver=?,must_change=0 WHERE id=?').bind(p.salt,p.hash,ver,r.id).run();
  const token=await signToken({sub:r.id,ver,exp:Math.floor(Date.now()/1000)+60*60*24*30},env.AUTH_SECRET);
  return json({token,user:{id:r.id,username:r.username,backupSalt:r.backup_salt}});
}
