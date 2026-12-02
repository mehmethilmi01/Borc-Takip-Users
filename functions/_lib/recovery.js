export const normAnswer = (a) => String(a || '').trim().replace(/\s+/g, ' ').toLowerCase();

const enc = new TextEncoder();
const ITER = 100000; // Cloudflare Workers PBKDF2 üst sınırı
const b64 = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf)));
const unb64 = (s) => Uint8Array.from(atob(s), c => c.charCodeAt(0));

async function derive(answer, salt, iter) {
  const key = await crypto.subtle.importKey('raw', enc.encode(answer), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits({name: 'PBKDF2', salt, iterations: iter, hash: 'SHA-256'}, key, 256);
  return new Uint8Array(bits);
}

// Cevabı tuzlayıp hash'ler. Çıktı: pbkdf2$<iter>$<salt>$<hash>
export async function hashAnswer(answer) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const h = await derive(normAnswer(answer), salt, ITER);
  return `pbkdf2$${ITER}$${b64(salt)}$${b64(h)}`;
}

// Eski kayıtlar düz metin olabilir; bu durumda true döner.
export const isLegacy = (stored) => !String(stored || '').startsWith('pbkdf2$');

// Cevabı saklı değerle karşılaştırır (sabit zamanlı karşılaştırma).
export async function checkAnswer(answer, stored) {
  const a = normAnswer(answer);
  if (!stored) return false;
  if (isLegacy(stored)) return stored === a;
  const [, iterS, saltB64, hashB64] = stored.split('$');
  const iter = parseInt(iterS, 10);
  if (!iter || !saltB64 || !hashB64) return false;
  const h = await derive(a, unb64(saltB64), iter);
  const expect = unb64(hashB64);
  if (h.length !== expect.length) return false;
  let diff = 0;
  for (let i = 0; i < h.length; i++) diff |= h[i] ^ expect[i];
  return diff === 0;
}
