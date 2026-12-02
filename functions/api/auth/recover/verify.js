import {json,body} from '../../../_lib/auth.js';
import {normAnswer,hashAnswer,checkAnswer,isLegacy} from '../../../_lib/recovery.js';

const MAX_FAILS = 5;     // bu kadar hatalı denemeden sonra kilitle
const LOCK_MINUTES = 15;

export async function onRequestPost({request,env}){
  const x=await body(request);
  const username=String(x?.username||'').trim().toLowerCase();
  const a=normAnswer(x?.answer);
  // Kullanıcı yok / soru yok / cevap yanlış: aynı yanıt (kullanıcı adı sızmasın)
  const fail=()=>json({error:'Kullanıcı adı veya cevap hatalı.'},401);

  const r=await env.DB.prepare('SELECT sec_answer,sec_wrap,backup_salt,sec_fails,sec_locked_until FROM users WHERE username_norm=?').bind(username).first();
  if(!r||!r.sec_answer)return fail();

  if(r.sec_locked_until && Date.parse(r.sec_locked_until) > Date.now())
    return json({error:'Çok fazla hatalı deneme. Lütfen '+LOCK_MINUTES+' dakika sonra tekrar deneyin.'},429);

  const ok=await checkAnswer(a, r.sec_answer);
  if(!ok){
    const fails=(r.sec_fails||0)+1;
    const lock=fails>=MAX_FAILS ? new Date(Date.now()+LOCK_MINUTES*60000).toISOString() : null;
    await env.DB.prepare('UPDATE users SET sec_fails=?,sec_locked_until=? WHERE username_norm=?')
      .bind(fails>=MAX_FAILS?0:fails, lock, username).run();
    return fail();
  }

  // Başarılı: sayaçları sıfırla; eski düz metin kayıt varsa hash'e yükselt
  const upgraded = isLegacy(r.sec_answer) ? await hashAnswer(a) : r.sec_answer;
  await env.DB.prepare('UPDATE users SET sec_fails=0,sec_locked_until=NULL,sec_answer=? WHERE username_norm=?')
    .bind(upgraded, username).run();

  return json({wrap:JSON.parse(r.sec_wrap),backupSalt:r.backup_salt});
}
