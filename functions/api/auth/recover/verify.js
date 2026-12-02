import {json,body} from '../../../_lib/auth.js';
import {normAnswer} from '../../../_lib/recovery.js';
export async function onRequestPost({request,env}){
  const x=await body(request);const username=String(x?.username||'').trim().toLowerCase();const a=normAnswer(x?.answer);
  const r=await env.DB.prepare('SELECT sec_answer,sec_wrap,backup_salt FROM users WHERE username_norm=?').bind(username).first();
  if(!r||!r.sec_answer)return json({error:'Güvenlik sorusu tanımlı değil.'},404);
  if(r.sec_answer!==a)return json({error:'Cevap hatalı.'},401);
  return json({wrap:JSON.parse(r.sec_wrap),backupSalt:r.backup_salt});
}
