// Servis çalışanı: önce sunucudan en güncel hali alınır; internet yoksa ya da
// yavaşsa telefonda kayıtlı kopya açılır. Kayıtlı kopya sürüm değişince silinmez.
const VER = '8.26';
const CACHE = 'butce-k2';
const WAIT = 4000;
const ROOT = new URL('./', self.location).href;
const SHELL = [ROOT, ROOT + 'manifest.json', ROOT + 'icon-192.png', ROOT + 'icon-512.png'];

// Cloudflare Pages /index.html adresini / adresine yönlendirir. Sayfa açılışında
// yönlendirilmiş cevap kullanılırsa Chrome ERR_FAILED verir; bu yüzden sayfa
// isteklerini hep temiz adrese (/) çevirir, cevabı da yönlendirmesiz veririz.
const pageKey = url => {
  const u = new URL(url);
  u.search = ''; u.hash = '';
  u.pathname = u.pathname.replace(/index\.html$/, '');
  return u.href;
};
const clean = async res =>
  res.redirected
    ? new Response(await res.blob(), { status: res.status, statusText: res.statusText, headers: res.headers })
    : res;

self.addEventListener('install', e => {
  e.waitUntil(
    caches.open(CACHE)
      .then(c => Promise.all(SHELL.map(u =>
        fetch(u, { cache: 'no-store' }).then(clean).then(r => (r.ok ? c.put(u, r) : null)).catch(() => null))))
      .then(() => self.skipWaiting())
  );
});

self.addEventListener('activate', e => {
  e.waitUntil(
    caches.open(CACHE).then(c => c.keys())
      .then(ks => (ks.length ? caches.keys() : []))
      .then(keys => Promise.all(keys.filter(k => k !== CACHE).map(k => caches.delete(k))))
      .then(() => self.clients.claim())
  );
});

const offline = () => new Response(
  '<!doctype html><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1"><title>Borç Takip</title><body style="font-family:sans-serif;text-align:center;padding:48px 20px"><h2>Bağlantı yok</h2><p>Uygulama dosyası henüz telefonda kayıtlı değil. İnternete bağlanıp tekrar dene.</p><button onclick="location.reload()" style="padding:10px 18px;font-size:16px">Yenile</button>',
  { status: 503, headers: { 'Content-Type': 'text/html; charset=utf-8' } });

async function find(key, nav) {
  let m = await caches.match(key, { ignoreSearch: true });
  if (!m && nav) m = await caches.match(ROOT);
  return m ? clean(m) : m;
}

async function handle(req) {
  const nav = req.mode === 'navigate';
  const key = nav ? pageKey(req.url) : req.url;
  const net = fetch(nav ? key : req, { cache: 'no-store' }).then(clean).then(res => {
    if (res.ok) {
      const copy = res.clone();
      caches.open(CACHE).then(c => c.put(key, copy)).catch(() => {});
    }
    return res;
  });
  net.catch(() => {});
  try {
    const res = await Promise.race([net, new Promise((_, no) => setTimeout(() => no(new Error('timeout')), WAIT))]);
    if (res.ok) return res;
    return (await find(key, nav)) || res;
  } catch (err) {
    const hit = await find(key, nav);
    if (hit) return hit;
    return net.catch(() => (nav ? offline() : Response.error()));
  }
}

self.addEventListener('fetch', e => {
  const req = e.request;
  if (req.method !== 'GET') return;
  if (new URL(req.url).origin !== location.origin) return;
  e.respondWith(handle(req));
});
