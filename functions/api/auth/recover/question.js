import {json,body} from '../../../_lib/auth.js';
export async function onRequestPost({request,env}){
  const x=await body(request);const username=String(x?.username||'').trim().toLowerCase();
  if(!username)return json({error:'Kullanıcı adı gerekli.'},400);
  const r=await env.DB.prepare('SELECT sec_question FROM users WHERE username_norm=?').bind(username).first();
  if(!r||!r.sec_question)return json({error:'Bu hesap için güvenlik sorusu tanımlı değil.'},404);
  return json({question:r.sec_question});
}
