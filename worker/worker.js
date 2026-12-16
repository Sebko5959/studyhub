/*
 * Schul-Hub Worker
 *
 * Bindings / Variablen (alle optional außer SYNC):
 *   SYNC            KV-Namespace für Sync-Daten und Push-Abos (Pflicht)
 *   ALLOWED_ORIGIN  Komma-getrennte Liste erlaubter Origins, z. B. "https://meine-seite.example".
 *                   Leer = jede Seite darf den Worker aufrufen ("*"). Bei lokal geöffneter
 *                   HTML-Datei ist der Origin "null" -> dann "null" in die Liste aufnehmen.
 *   ALLOW_LEGACY    "1" = alte, selbst getippte Sync-Codes (16-128 Zeichen) weiter akzeptieren.
 *                   Leer/anders = nur das erzeugte Format xxxxx-xxxxx-xxxxx-xxxxx.
 *   RL              Rate-Limiting-Binding (Workers Rate Limiting API). Wenn vorhanden, wird
 *                   pro IP für /sync, /cal, /page und /push begrenzt.
 *   SUP_URL         Supplierplan für die Standardroute "/" (Standard: Abendgymnasium Linz).
 *
 * Push bei Änderungen im Supplierplan (optional):
 *   VAPID_PUBLIC    öffentlicher Schlüssel (base64url, 65 Byte)      -> erzeugen mit: node tools/vapid-keys.mjs
 *   VAPID_PRIVATE   privater Schlüssel als JWK-JSON (als Secret anlegen)
 *   VAPID_SUBJECT   Kontakt für die Push-Dienste, z. B. "mailto:du@beispiel.at"
 *   Cron-Trigger    z. B. alle 15 Minuten: crons = ["*\/15 * * * *"] (siehe wrangler.toml)
 *
 * Datenschutz: Sync-Daten kommen vom Hub bereits verschlüsselt an (AES-GCM, Schlüssel aus dem
 * Sync-Code). Für Push werden nur Push-Adresse, Fachkürzel und die Supplierplan-Adresse gespeichert.
 */

const MAX_SYNC = 6e6;     // Zeichen pro Sync-Datensatz (Dateien werden vom Client nicht mitgeschickt)
const MAX_ICS = 2e6;      // Bytes pro Kalender
const MAX_PAGE = 3e6;     // Bytes pro Supplierplan-Seite
const MAX_HOPS = 3;       // erlaubte Weiterleitungen beim Abruf
const MAX_REQ = 8192;     // Bytes für kleine POST-Bodys (/cal, /page, /push)
const MAX_URLS = 10;      // höchstens so viele verschiedene Supplierplan-Seiten prüft der Zeitplan-Job
const DEFAULT_SUP = 'https://www.abendgym.at/termine/supplierplan/';

// Format des vom Client erzeugten Codes (Alphabet ohne i, l, o, 0, 1)
const CODE_RE = /^[a-hjkmnp-z2-9]{5}(-[a-hjkmnp-z2-9]{5}){3}$/;

function allowedOrigins(env) {
  return (env.ALLOWED_ORIGIN || '').split(',').map(s => s.trim()).filter(Boolean);
}

function corsHeaders(req, env) {
  const h = {
    'Access-Control-Allow-Methods': 'GET,PUT,POST,OPTIONS',
    'Access-Control-Allow-Headers': 'X-Sync-Key,Content-Type',
    'Access-Control-Max-Age': '86400'
  };
  const list = allowedOrigins(env);
  if (!list.length) {
    h['Access-Control-Allow-Origin'] = '*';
  } else {
    h['Vary'] = 'Origin';
    const o = req.headers.get('Origin');
    if (o && list.includes(o)) h['Access-Control-Allow-Origin'] = o;
  }
  return h;
}

// nur öffentliche https-Adressen auf Standardport, keine IPs/localhost/interne Namen
function okUrl(s) {
  if (typeof s !== 'string' || s.length > 2048) return null;
  let u;
  try { u = new URL(s); } catch (e) { return null; }
  if (u.protocol !== 'https:' || u.username || u.password) return null;
  if (u.port && u.port !== '443') return null;
  const h = u.hostname.toLowerCase();
  if (!h.includes('.') || h === 'localhost' || h.endsWith('.local') || h.endsWith('.internal')) return null;
  if (/^[\d.]+$/.test(h) || h.includes(':') || h.startsWith('[')) return null;
  return u;
}

function okCode(code, env) {
  if (CODE_RE.test(code)) return true;
  return env.ALLOW_LEGACY === '1' && code.length >= 16 && code.length <= 128;
}

// Antwort mit hartem Byte-Limit lesen (bricht ab, statt erst alles zu laden)
async function readLimited(res, max) {
  const cl = +(res.headers.get('Content-Length') || 0);
  if (cl > max) return null;
  if (!res.body) return '';
  const reader = res.body.getReader();
  const chunks = [];
  let n = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    n += value.byteLength;
    if (n > max) { await reader.cancel(); return null; }
    chunks.push(value);
  }
  const all = new Uint8Array(n);
  let o = 0;
  for (const c of chunks) { all.set(c, o); o += c.byteLength; }
  return new TextDecoder().decode(all);
}

// Adresse holen; jede Weiterleitung wird erneut mit okUrl geprüft
async function fetchSafe(start, accept, cacheTtl = 0) {
  const signal = AbortSignal.timeout(8000); // gilt für alle Hops zusammen
  let u = start;
  for (let hop = 0; hop <= MAX_HOPS; hop++) {
    const r = await fetch(u.href, {
      redirect: 'manual',
      signal,
      headers: { 'Accept': accept, 'User-Agent': 'Schul-Hub/1.1' },
      cf: cacheTtl ? { cacheTtl, cacheEverything: true } : { cacheTtl: 0 }
    });
    if (r.status >= 300 && r.status < 400) {
      const loc = r.headers.get('Location');
      let next = null;
      try { next = loc ? okUrl(new URL(loc, u).href) : null; } catch (e) { /* ungültig */ }
      if (!next) return { error: 'Weiterleitung nicht erlaubt', status: 502 };
      u = next;
      continue;
    }
    return { res: r };
  }
  return { error: 'zu viele Weiterleitungen', status: 502 };
}
const fetchCal = u => fetchSafe(u, 'text/calendar, text/plain;q=0.8, */*;q=0.5');

async function limited(req, env) {
  if (!env.RL) return false;
  try {
    const { success } = await env.RL.limit({ key: req.headers.get('CF-Connecting-IP') || 'unbekannt' });
    return !success;
  } catch (e) {
    return false; // Rate-Limiter-Ausfall soll den Dienst nicht lahmlegen
  }
}

async function readJson(req) {
  if (+(req.headers.get('Content-Length') || 0) > MAX_REQ) return null;
  const t = await req.text();
  if (t.length > MAX_REQ) return null;
  try { return JSON.parse(t); } catch (e) { return null; }
}

const sha = async s => [...new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(s)))]
  .map(b => b.toString(16).padStart(2, '0')).join('');

/* ===================== Supplierplan lesen ===================== */
// Der folgende Block ist wortgleich mit dem Hub (index.html) und wird vom Test verglichen.
const iso = d => d.getFullYear() + '-' + String(d.getMonth() + 1).padStart(2, '0') + '-' + String(d.getDate()).padStart(2, '0');
/* PARSER-START – dieser Block wird unverändert auch im Worker und im Test (test/parse.test.mjs) verwendet. Er braucht nur iso(). */
const WD=/^(mo|di|mi|do|fr|sa|so|montag|dienstag|mittwoch|donnerstag|freitag)\.?$/i;
const CW={entfall:'E',entfällt:'E',entfaellt:'E',supplierung:'S',verlegung:'V',verschoben:'V',tausch:'T',raumänderung:'R',raumaenderung:'R',schularbeit:'SA'};
const TK=/(\d{1,2})\.(\d{1,2})\.?(\d{4})?(?!\d)|([A-Za-zÄÖÜäöü][\wäöüÄÖÜ]{0,9})[ \t]*\(([A-Za-zÄÖÜäöü][A-Za-zÄÖÜäöü\/,]{1,11})\)|\b(SA|S|E|V|T|R)\b(?:[ \t]*\(([^)]*)\))?|\b(Entfällt|Entfaellt|Entfall|Supplierung|Verlegung|Verschoben|Tausch|Raumänderung|Raumaenderung|Schularbeit)\b|([1-9](?!\d)\.?(?:\s*[+\-–,]\s*[1-9](?!\d)\.?)*)|(\S+)/g;
const ENT={amp:'&',lt:'<',gt:'>',quot:'"',apos:"'",nbsp:' ',ndash:'–',mdash:'—',hellip:'…',raquo:'»',laquo:'«',bdquo:'„',ldquo:'“',rdquo:'”',lsquo:'‘',rsquo:'’',auml:'ä',ouml:'ö',uuml:'ü',Auml:'Ä',Ouml:'Ö',Uuml:'Ü',szlig:'ß',shy:''};
/* HTML → Text ohne DOM: Zellenenden werden Tabs, Zeilen- und Absatzenden Zeilenumbrüche */
function htmlText(h){return String(h).replace(/<head[\s\S]*?<\/head>|<script[\s\S]*?<\/script>|<style[\s\S]*?<\/style>|<!--[\s\S]*?-->/gi,' ').replace(/\s+/g,' ')
.replace(/<\/(td|th)>/gi,'\t').replace(/<\/(tr|p|div|li|h\d|table)>|<br\s*\/?>/gi,'\n').replace(/<[^>]*>/g,'')
.replace(/&(#x[0-9a-f]+|#\d+|[a-z]+);/gi,(m,e)=>{if(e[0]=='#'){const n=e[1].toLowerCase()=='x'?parseInt(e.slice(2),16):+e.slice(1);try{return String.fromCodePoint(n)}catch(x){return m}}return ENT[e]??m}).replace(/\u00a0/g,' ')}
function mkDate(d,m,y){const now=new Date();let Y=y?+y:now.getFullYear();if(!y){const t=new Date(Y,m-1,d);if(t-now>180*864e5)Y--;else if(now-t>180*864e5)Y++}return iso(new Date(Y,m-1,d))}
function unitsOf(s){const o=[];s.replace(/(\d)\.?\s*[-–]\s*(\d)/g,(a,x,y)=>{for(let i=+x;i<=+y;i++)o.push(i);return ' '});(s.match(/\d/g)||[]).forEach(x=>o.push(+x));return [...new Set(o)].sort()}
/* Liest JEDES Format: HTML, Tabellen-Kopie, Markdown, reiner Text, auch ganze Seiten */
function parseAny(raw){let t=String(raw||'').replace(/\u00a0/g,' ').replace(/\|/g,'\t');
if(/<[a-z!][^>]*>/i.test(t))t=htmlText(t);
/* „(auch gültig am 12.11. und 19.11.)“ → Marker, damit die Daten darin nicht als neue Zeile gelten */
t=t.replace(/\(\s*auch\s+gültig\s+am\s+([^)]*)\)/gi,(a,b)=>' ALSO{'+(b.match(/\d{1,2}\.\d{1,2}\./g)||[]).join(',')+'} ');
const rows=[];let d=null,u=[],mod=null,last=null,lr=null,m,pe=0;TK.lastIndex=0;
while((m=TK.exec(t))){if(t.slice(pe,m.index).includes('\n'))last=null;pe=TK.lastIndex;/* Raum nur aus derselben Tabellenzeile */
if(m[4]&&/^(SA|S|E|V|T|R)$/.test(m[4])){m[6]=m[4];m[7]=m[5];m[4]=undefined}
if(m[10]&&/^ALSO\{/.test(m[10])){if(lr)(m[10].match(/\d{1,2}\.\d{1,2}\./g)||[]).forEach(s=>{const p=s.split('.');rows.push({...lr,d:mkDate(+p[0],+p[1])})});last=null}
else if(m[1]){d=mkDate(+m[1],+m[2],m[3]);u=[];mod=null;last=null;lr=null}
else if(m[4]){mod={c:m[4],t:(m[5]||'').trim()};last=null;lr=null}
else if((m[6]||m[8])&&mod&&d){last={d,u,c:mod.c,t:mod.t,x:m[6]||CW[m[8].toLowerCase()],n:(m[7]||'').trim(),r:''};rows.push(last);lr=last;mod=null;u=[]}
else if(m[9]){u=[...new Set([...u,...unitsOf(m[9])])];last=null}
else if(m[10]&&last&&!WD.test(m[10])&&/^[\wÄÖÜäöü.\-\/]{1,10}$/.test(m[10])){last.r=m[10];last=null}
else last=null}
const seen=new Set();return rows.filter(r=>{const k=JSON.stringify(r);return seen.has(k)?0:seen.add(k)})}
const parseSup=parseAny;
/* PARSER-END */

async function loadPlan(url) {
  const out = await fetchSafe(url, 'text/html, */*;q=0.5', 300);
  if (out.error) throw new Error(out.error);
  if (!out.res.ok) throw new Error('HTTP ' + out.res.status);
  const h = await readLimited(out.res, MAX_PAGE);
  if (h === null) throw new Error('Seite zu groß');
  return h;
}

/* ===================== Linz Linien (Haltestellen und Abfahrten) ===================== */
const EFA = 'https://www.linzag.at/static/';
async function efa(path, ttl) {
  const r = await fetch(EFA + path, { headers: { 'Accept': 'application/json', 'User-Agent': 'Schul-Hub/1.1' }, signal: AbortSignal.timeout(8000), cf: { cacheTtl: ttl, cacheEverything: true } });
  if (!r.ok) throw new Error('HTTP ' + r.status);
  const t = await readLimited(r, 2e6);
  if (t === null) throw new Error('Antwort zu groß');
  return JSON.parse(t);
}
async function findStops(q) {
  const j = await efa('XML_STOPFINDER_REQUEST?locationServerActive=1&outputFormat=rapidJSON&type_sf=any&name_sf=' + encodeURIComponent(q), 3600);
  return (j.locations || []).filter(l => l.type === 'stop').slice(0, 8).map(l => ({ id: l.id, name: l.name }));
}
async function departures(stop, date, time) {
  const j = await efa('XML_DM_REQUEST?locationServerActive=1&type_dm=any&mode=direct&outputFormat=rapidJSON&useRealtime=1&limit=60&name_dm=' + encodeURIComponent(stop) +
    '&itdDateDayMonthYear=' + date + '&itdTime=' + time, 30);
  return (j.stopEvents || []).map(e => {
    const t = e.transportation || {};
    return { t: e.departureTimePlanned, e: e.departureTimeEstimated || '', line: t.number || t.disassembledName || '', dest: (t.destination || {}).name || '', type: (t.product || {}).name || '', pf: ((e.location || {}).properties || {}).platform || '' };
  });
}

// Adressen, Haltestellen und Orte in Linz (für das Ziel)
async function findPlaces(q) {
  const j = await efa('XML_STOPFINDER_REQUEST?locationServerActive=1&outputFormat=rapidJSON&type_sf=any&name_sf=' + encodeURIComponent(q), 3600);
  return (j.locations || []).filter(l => ['stop', 'singlehouse', 'street', 'poi', 'address'].includes(l.type)).slice(0, 8).map(l => ({ id: l.id, name: l.name, type: l.type }));
}
// Verbindungen von A nach B ab einer Uhrzeit
async function trips(from, to, date, time) {
  const j = await efa('XML_TRIP_REQUEST2?locationServerActive=1&outputFormat=rapidJSON&itdTripDateTimeDepArr=dep&calcNumberOfTrips=4&useRealtime=1&type_origin=any&name_origin=' + encodeURIComponent(from) +
    '&type_destination=any&name_destination=' + encodeURIComponent(to) + '&itdDateDayMonthYear=' + date + '&itdTime=' + time, 30);
  return (j.journeys || []).slice(0, 4).map(J => (J.legs || []).map(l => {
    const t = l.transportation || {}, p = t.product || {}, walk = p.class >= 99 || !t.number && !t.name;
    return { walk, line: t.number || '', type: p.name || '', dir: (t.destination || {}).name || '', from: (l.origin || {}).name || '', to: (l.destination || {}).name || '',
      dep: (l.origin || {}).departureTimePlanned || '', depE: (l.origin || {}).departureTimeEstimated || '', arr: (l.destination || {}).arrivalTimePlanned || '', arrE: (l.destination || {}).arrivalTimeEstimated || '', min: Math.round((l.duration || 0) / 60) };
  }));
}

/* ===================== Fristen aus dem Schulkalender ===================== */
const AG_CAL = 'https://calendar.google.com/calendar/ical/5349026305dd0ae20c6372a79100a9b0605c90c42acba6a1c5a75fe1a4e43727%40group.calendar.google.com/public/basic.ics';
const FRIST_RE = /frist|notenschluss|modulbuch|abmeld|10-h-regel|anmeldeschluss/i;
const viDate = d => new Intl.DateTimeFormat('en-CA', { timeZone: 'Europe/Vienna', year: 'numeric', month: '2-digit', day: '2-digit' }).format(d);
const viHour = d => +new Intl.DateTimeFormat('en-GB', { timeZone: 'Europe/Vienna', hour: '2-digit', hourCycle: 'h23' }).format(d);
function icsEvents(txt) {
  const out = [];
  for (const b of txt.replace(/\r?\n[ \t]/g, '').split('BEGIN:VEVENT').slice(1)) {
    const st = (b.match(/^DTSTART[^:\n]*:(\S+)/m) || [])[1], n = (b.match(/^SUMMARY[^:\n]*:(.*)$/m) || [])[1];
    if (!st || !n || /^STATUS:CANCELLED/m.test(b)) continue;
    const m = st.match(/^(\d{4})(\d\d)(\d\d)(?:T(\d\d)(\d\d)(\d\d)?(Z)?)?/);
    if (!m) continue;
    const d = m[7] ? viDate(new Date(Date.UTC(+m[1], m[2] - 1, +m[3], +m[4], +m[5]))) : m[1] + '-' + m[2] + '-' + m[3];
    out.push({ d, n: n.replace(/\\([,;\\])/g, '$1').replace(/\\n/gi, ' ').trim() });
  }
  return out;
}
// einmal pro Tag ab 9 Uhr: Fristen in 1 und 3 Tagen an alle Abos melden
async function checkDeadlines(env) {
  if (!pushReady(env)) return 'keine Push-Schlüssel';
  const now = new Date();
  if (viHour(now) < 9) return 'noch zu früh';
  const today = viDate(now), key = 'dl_' + today;
  if (await env.SYNC.get(key)) return 'heute schon erledigt';
  const out = await fetchSafe(new URL(AG_CAL), 'text/calendar, */*;q=0.5', 3600);
  if (out.error || !out.res.ok) return 'Kalender nicht erreichbar';
  const txt = await readLimited(out.res, MAX_ICS);
  if (!txt || !txt.includes('BEGIN:VCALENDAR')) return 'kein Kalender';
  await env.SYNC.put(key, '1', { expirationTtl: 3 * 86400 });
  const add = n => { const p = today.split('-'); return new Date(Date.UTC(+p[0], p[1] - 1, +p[2] + n)).toISOString().slice(0, 10); };
  const d1 = add(1), d3 = add(3), seen = new Set();
  const hits = icsEvents(txt).filter(e => FRIST_RE.test(e.n) && (e.d === d1 || e.d === d3) && !seen.has(e.d + e.n) && seen.add(e.d + e.n));
  if (!hits.length) return 'keine Fristen';
  const when = e => e.d === d1 ? 'Morgen' : 'In 3 Tagen';
  const msg = { title: hits.length === 1 ? 'Frist ' + when(hits[0]).toLowerCase() : hits.length + ' Fristen stehen an', body: hits.slice(0, 4).map(e => when(e) + ': ' + e.n).join('\n'), tag: 'frist-' + today, url: './' };
  let sent = 0;
  for (const s of await listSubs(env)) {
    try {
      const st = await sendPush(s.sub, msg, env);
      if (st === 404 || st === 410) await env.SYNC.delete(s.k); else sent++;
    } catch (e) { /* einzelnes Abo überspringen */ }
  }
  return hits.length + ' Fristen, ' + sent + ' Meldungen';
}

/* ===================== Web Push (RFC 8291 + VAPID, RFC 8292) ===================== */
const te = new TextEncoder();
const b64u = u => btoa(String.fromCharCode(...new Uint8Array(u))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const unb64u = s => Uint8Array.from(atob(String(s).replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - String(s).length % 4) % 4)), c => c.charCodeAt(0));
const cat = (...a) => { const n = a.reduce((x, y) => x + y.length, 0), o = new Uint8Array(n); let i = 0; for (const x of a) { o.set(x, i); i += x.length; } return o; };
async function hmac(key, data) {
  const k = await crypto.subtle.importKey('raw', key, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return new Uint8Array(await crypto.subtle.sign('HMAC', k, data));
}

// Nutzlast für ein Abo verschlüsseln (Content-Encoding: aes128gcm)
async function encryptPush(keys, payload, salt = crypto.getRandomValues(new Uint8Array(16)), asPair = null) {
  const uaPub = unb64u(keys.p256dh), auth = unb64u(keys.auth);
  if (uaPub.length !== 65 || auth.length !== 16) throw new Error('ungültige Push-Schlüssel');
  const as = asPair || await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
  const asPub = new Uint8Array(await crypto.subtle.exportKey('raw', as.publicKey));
  const ua = await crypto.subtle.importKey('raw', uaPub, { name: 'ECDH', namedCurve: 'P-256' }, false, []);
  const shared = new Uint8Array(await crypto.subtle.deriveBits({ name: 'ECDH', public: ua }, as.privateKey, 256));
  const prkKey = await hmac(auth, shared);
  const ikm = await hmac(prkKey, cat(te.encode('WebPush: info\0'), uaPub, asPub, new Uint8Array([1])));
  const prk = await hmac(salt, ikm);
  const cek = (await hmac(prk, cat(te.encode('Content-Encoding: aes128gcm\0'), new Uint8Array([1])))).slice(0, 16);
  const nonce = (await hmac(prk, cat(te.encode('Content-Encoding: nonce\0'), new Uint8Array([1])))).slice(0, 12);
  const key = await crypto.subtle.importKey('raw', cek, 'AES-GCM', false, ['encrypt']);
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv: nonce }, key, cat(te.encode(payload), new Uint8Array([2]))));
  const rs = new Uint8Array([0, 0, 16, 0]); // Datensatzgröße 4096
  return cat(salt, rs, new Uint8Array([asPub.length]), asPub, ct);
}

// VAPID-Token (JWT, ES256) für den Push-Dienst
async function vapidAuth(endpoint, env) {
  const jwk = JSON.parse(env.VAPID_PRIVATE);
  const key = await crypto.subtle.importKey('jwk', { kty: 'EC', crv: 'P-256', d: jwk.d, x: jwk.x, y: jwk.y, ext: true }, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']);
  const enc = o => b64u(te.encode(JSON.stringify(o)));
  const head = enc({ typ: 'JWT', alg: 'ES256' });
  const body = enc({ aud: new URL(endpoint).origin, exp: Math.floor(Date.now() / 1000) + 12 * 3600, sub: env.VAPID_SUBJECT || 'mailto:schul-hub@example.com' });
  const sig = await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, key, te.encode(head + '.' + body));
  return 'vapid t=' + head + '.' + body + '.' + b64u(sig) + ', k=' + env.VAPID_PUBLIC;
}

// Gibt den HTTP-Status zurück; 404/410 heißt: Abo existiert nicht mehr
async function sendPush(sub, msg, env) {
  const body = await encryptPush(sub.keys, JSON.stringify(msg));
  const r = await fetch(sub.endpoint, {
    method: 'POST',
    headers: { 'Authorization': await vapidAuth(sub.endpoint, env), 'Content-Encoding': 'aes128gcm', 'Content-Type': 'application/octet-stream', 'TTL': '86400', 'Urgency': 'normal' },
    body
  });
  return r.status;
}

const pushReady = env => !!(env.VAPID_PUBLIC && env.VAPID_PRIVATE);

function okSub(s) {
  if (!s || typeof s !== 'object' || !s.keys) return null;
  const ep = okUrl(s.endpoint);
  if (!ep) return null;
  try { if (unb64u(s.keys.p256dh).length !== 65 || unb64u(s.keys.auth).length !== 16) return null; } catch (e) { return null; }
  return { endpoint: ep.href, keys: { p256dh: String(s.keys.p256dh), auth: String(s.keys.auth) } };
}

/* ===================== Änderungen erkennen und melden ===================== */
const KIND = { E: 'Entfall', S: 'Supplierung', V: 'Verschoben', T: 'Tausch', R: 'Raumänderung', SA: 'Schularbeit' };
const DAYS = ['So', 'Mo', 'Di', 'Mi', 'Do', 'Fr', 'Sa'];
const rowKey = r => [r.d, r.c, (r.u || []).join('+'), r.x, r.n, r.r].join('|');
function rowText(r) {
  const d = new Date(r.d + 'T12:00:00Z'), u = r.u || [];
  const eh = u.length ? (u.length > 1 ? u[0] + '.–' + u[u.length - 1] + '.' : u[0] + '.') + ' EH' : '';
  return r.c + ' · ' + DAYS[d.getUTCDay()] + ' ' + d.getUTCDate() + '.' + (d.getUTCMonth() + 1) + '.' + (eh ? ' · ' + eh : '') + ': ' + (KIND[r.x] || r.x) + (r.n ? ' (' + r.n + ')' : '') + (r.r ? ' · Raum ' + r.r : '');
}
function message(rows) {
  const title = rows.length === 1 ? (KIND[rows[0].x] || 'Änderung') + ' in ' + rows[0].c : rows.length + ' neue Änderungen im Supplierplan';
  const lines = rows.slice(0, 4).map(rowText);
  if (rows.length > 4) lines.push('und ' + (rows.length - 4) + ' weitere');
  return { title, body: lines.join('\n'), tag: 'sup-' + rows[0].d + '-' + rows[0].c, url: './' };
}

async function listSubs(env) {
  const out = [];
  let cursor;
  do {
    const l = await env.SYNC.list({ prefix: 'p_', cursor });
    for (const k of l.keys) {
      const v = await env.SYNC.get(k.name);
      if (v) { try { out.push({ k: k.name, ...JSON.parse(v) }); } catch (e) { /* kaputter Eintrag */ } }
    }
    cursor = l.list_complete ? null : l.cursor;
  } while (cursor);
  return out;
}

// Zeitplan-Job: Pläne laden, neue Einträge mit dem letzten Stand vergleichen, betroffene Abos benachrichtigen
async function checkPlans(env) {
  if (!pushReady(env)) return { skipped: 'keine Push-Schlüssel' };
  const subs = await listSubs(env), byUrl = new Map(), report = {};
  for (const s of subs) { if (!byUrl.has(s.url)) byUrl.set(s.url, []); byUrl.get(s.url).push(s); }
  for (const [url, list] of [...byUrl].slice(0, MAX_URLS)) {
    const u = okUrl(url);
    if (!u) continue;
    let rows;
    try { rows = parseAny(await loadPlan(u)); } catch (e) { report[url] = 'Fehler: ' + e.message; continue; }
    if (!rows.length) { report[url] = 'keine Einträge erkannt'; continue; } // leere Seite nie als Stand übernehmen
    const today = iso(new Date());
    rows = rows.filter(r => r.d >= today);
    const stKey = 'sl_' + await sha(url), prevRaw = await env.SYNC.get(stKey);
    const cur = rows.map(rowKey), prev = prevRaw ? new Set(JSON.parse(prevRaw)) : null;
    if (JSON.stringify(cur) !== prevRaw) await env.SYNC.put(stKey, JSON.stringify(cur));
    if (!prev) { report[url] = 'Ausgangsstand gespeichert'; continue; } // erster Lauf: nichts melden
    const fresh = rows.filter(r => !prev.has(rowKey(r)));
    let sent = 0;
    for (const s of list) {
      // Abo-Einträge: "E3" (nur Modul) oder "E3|SCH" (Modul und Lehrer), damit gleichnamige Gruppen anderer Lehrer nicht melden
      const want = (s.codes || []).map(c => { const [m, t] = String(c).toUpperCase().split('|'); return { m: m.trim(), t: (t || '').split(/[\/,;+\s]+/).filter(Boolean) }; });
      const mine = fresh.filter(r => { const rc = String(r.c).toUpperCase(), rt = String(r.t || '').toUpperCase().split(/[\/,;+\s]+/).filter(Boolean);
        return want.some(w => w.m === rc && (!w.t.length || !rt.length || w.t.some(x => rt.includes(x)))); });
      if (!mine.length) continue;
      try {
        const st = await sendPush(s.sub, message(mine), env);
        if (st === 404 || st === 410) await env.SYNC.delete(s.k); else sent++;
      } catch (e) { /* einzelnes Abo überspringen */ }
    }
    report[url] = fresh.length + ' neu, ' + sent + ' Meldungen';
  }
  return report;
}

export default {
  async fetch(req, env, ctx) {
    const H = corsHeaders(req, env);
    const txt = (body, status = 200, extra = {}) => new Response(body, { status, headers: { ...H, ...extra } });
    const u = new URL(req.url);

    if (req.method === 'OPTIONS') return new Response(null, { status: 204, headers: H });

    // Browser-Anfragen von nicht erlaubten Origins gar nicht erst bearbeiten
    const list = allowedOrigins(env);
    const origin = req.headers.get('Origin');
    if (list.length && origin && !list.includes(origin)) return txt('Origin nicht erlaubt', 403);

    // Sync-Speicher (Inhalt kommt vom Hub verschlüsselt an)
    if (u.pathname === '/sync') {
      if (req.method !== 'GET' && req.method !== 'PUT') return txt('', 405);
      const code = req.headers.get('X-Sync-Key') || '';
      if (!okCode(code, env)) return txt('Code ungültig', 400);
      if (await limited(req, env)) return txt('Zu viele Anfragen', 429, { 'Retry-After': '60' });
      const key = 's_' + await sha(code);
      if (req.method === 'GET') {
        const v = await env.SYNC.get(key);
        return v
          ? txt(v, 200, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' })
          : txt('', 404, { 'Cache-Control': 'no-store' });
      }
      // PUT
      const len = +(req.headers.get('Content-Length') || 0);
      if (len > MAX_SYNC) return txt('zu groß', 413);
      const b = await req.text();
      if (b.length > MAX_SYNC) return txt('zu groß', 413);
      let j;
      try { j = JSON.parse(b); } catch (e) { return txt('kein JSON', 400); }
      if (!j || typeof j !== 'object' || Array.isArray(j) || typeof j._ts !== 'number') return txt('ungültige Daten', 400);
      await env.SYNC.put(key, b);
      return txt('ok');
    }

    // Kalender (iCal) über den eigenen Worker laden.
    // Die (geheime) Kalender-Adresse kommt per POST-Body, nicht im Query-String.
    if (u.pathname === '/cal') {
      if (req.method !== 'POST') return txt('', 405);
      if (await limited(req, env)) return txt('Zu viele Anfragen', 429, { 'Retry-After': '60' });
      const j = await readJson(req);
      const t = okUrl(j && j.url);
      if (!t) return txt('ungültige Adresse', 400);
      try {
        const out = await fetchCal(t);
        if (out.error) return txt(out.error, out.status);
        const r = out.res;
        if (!r.ok) return txt('Kalender nicht erreichbar (HTTP ' + r.status + ')', 502);
        const body = await readLimited(r, MAX_ICS);
        if (body === null) return txt('Kalender zu groß', 413);
        if (!body.includes('BEGIN:VCALENDAR')) return txt('kein iCal', 422);
        return txt(body, 200, { 'Content-Type': 'text/calendar;charset=utf-8', 'Cache-Control': 'no-store' });
      } catch (e) {
        return txt('Kalender nicht erreichbar', 502);
      }
    }

    // Supplierplan einer beliebigen Schule (statt öffentlicher Proxys), 5 Minuten zwischengespeichert
    if (u.pathname === '/page') {
      if (req.method !== 'POST') return txt('', 405);
      if (await limited(req, env)) return txt('Zu viele Anfragen', 429, { 'Retry-After': '60' });
      const j = await readJson(req);
      const t = okUrl(j && j.url);
      if (!t) return txt('ungültige Adresse', 400);
      try {
        return txt(await loadPlan(t), 200, { 'Content-Type': 'text/html;charset=utf-8', 'Cache-Control': 'no-store' });
      } catch (e) {
        return txt('Seite nicht erreichbar (' + e.message + ')', 502);
      }
    }

    // Push: Schlüssel abholen, Abo anlegen/aktualisieren, abmelden, Testmeldung
    if (u.pathname.startsWith('/push/')) {
      if (!pushReady(env)) return txt('Push ist im Worker nicht eingerichtet (VAPID-Schlüssel fehlen).', 503);
      if (u.pathname === '/push/key' && req.method === 'GET') return txt(env.VAPID_PUBLIC, 200, { 'Content-Type': 'text/plain', 'Cache-Control': 'no-store' });
      if (req.method !== 'POST') return txt('', 405);
      if (await limited(req, env)) return txt('Zu viele Anfragen', 429, { 'Retry-After': '60' });
      const j = await readJson(req);
      if (!j) return txt('kein JSON', 400);
      if (u.pathname === '/push/sub') {
        const sub = okSub(j.sub), url = okUrl(j.url);
        const codes = Array.isArray(j.codes) ? [...new Set(j.codes.map(c => String(c).trim().slice(0, 40)).filter(Boolean))].slice(0, 60) : [];
        if (!sub || !url || !codes.length) return txt('ungültiges Abo', 400);
        await env.SYNC.put('p_' + await sha(sub.endpoint), JSON.stringify({ sub, codes, url: url.href, ts: Date.now() }));
        return txt('ok');
      }
      const ep = okUrl(j.endpoint);
      if (!ep) return txt('ungültige Adresse', 400);
      const k = 'p_' + await sha(ep.href);
      if (u.pathname === '/push/unsub') { await env.SYNC.delete(k); return txt('ok'); }
      if (u.pathname === '/push/test') {
        const v = await env.SYNC.get(k);
        if (!v) return txt('Abo unbekannt', 404); // nur an bestehende Abos, kein offenes Weiterleiten
        const st = await sendPush(JSON.parse(v).sub, { title: 'Schul-Hub', body: 'Test: Benachrichtigungen funktionieren.', tag: 'test', url: './' }, env);
        if (st === 404 || st === 410) { await env.SYNC.delete(k); return txt('Abo abgelaufen', 410); }
        return txt(st < 300 ? 'ok' : 'Push-Dienst antwortet mit HTTP ' + st, st < 300 ? 200 : 502);
      }
      return txt('nicht gefunden', 404);
    }

    // Linz Linien: Haltestellen suchen
    if (u.pathname === '/stops' && req.method === 'GET') {
      if (await limited(req, env)) return txt('Zu viele Anfragen', 429, { 'Retry-After': '60' });
      const q = (u.searchParams.get('q') || '').trim();
      if (q.length < 2 || q.length > 60) return txt('ungültige Suche', 400);
      try { return txt(JSON.stringify(await findStops(q)), 200, { 'Content-Type': 'application/json' }); }
      catch (e) { return txt('Linz AG nicht erreichbar', 502); }
    }

    // Linz Linien: Abfahrten ab einer Haltestelle zu einer Uhrzeit (Echtzeit, 30 Sekunden zwischengespeichert)
    if (u.pathname === '/dep') {
      if (req.method !== 'POST') return txt('', 405);
      if (await limited(req, env)) return txt('Zu viele Anfragen', 429, { 'Retry-After': '60' });
      const j = await readJson(req);
      if (!j || !/^[\w:.\-]{3,40}$/.test(j.stop || '') || !/^\d\d\.\d\d\.\d{4}$/.test(j.date || '') || !/^\d{4}$/.test(j.time || '')) return txt('ungültige Anfrage', 400);
      try { return txt(JSON.stringify(await departures(j.stop, j.date, j.time)), 200, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' }); }
      catch (e) { return txt('Linz AG nicht erreichbar', 502); }
    }

    // Linz Linien: Ziel suchen (Adresse, Haltestelle oder Ort)
    if (u.pathname === '/places' && req.method === 'GET') {
      if (await limited(req, env)) return txt('Zu viele Anfragen', 429, { 'Retry-After': '60' });
      const q = (u.searchParams.get('q') || '').trim();
      if (q.length < 2 || q.length > 80) return txt('ungültige Suche', 400);
      try { return txt(JSON.stringify(await findPlaces(q)), 200, { 'Content-Type': 'application/json' }); }
      catch (e) { return txt('Linz AG nicht erreichbar', 502); }
    }

    // Linz Linien: Verbindungen von der Haltestelle zum Ziel
    if (u.pathname === '/trip') {
      if (req.method !== 'POST') return txt('', 405);
      if (await limited(req, env)) return txt('Zu viele Anfragen', 429, { 'Retry-After': '60' });
      const j = await readJson(req);
      const okId = v => typeof v === 'string' && v.length >= 3 && v.length <= 400 && !/[\u0000-\u001f]/.test(v);
      if (!j || !okId(j.from) || !okId(j.to) || !/^\d\d\.\d\d\.\d{4}$/.test(j.date || '') || !/^\d{4}$/.test(j.time || '')) return txt('ungültige Anfrage', 400);
      try { return txt(JSON.stringify(await trips(j.from, j.to, j.date, j.time)), 200, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' }); }
      catch (e) { return txt('Linz AG nicht erreichbar', 502); }
    }

    // Supplierplan der eigenen Schule (5 Minuten zwischengespeichert)
    if (u.pathname === '/' && (req.method === 'GET' || req.method === 'HEAD')) {
      try {
        return txt(await loadPlan(okUrl(env.SUP_URL || DEFAULT_SUP)), 200, { 'Content-Type': 'text/html;charset=utf-8' });
      } catch (e) {
        return txt('Schulseite nicht erreichbar', 502);
      }
    }
    return txt('nicht gefunden', 404);
  },

  // Cron-Trigger (wrangler.toml): prüft die Supplierpläne und die Fristen und verschickt Meldungen
  async scheduled(event, env, ctx) {
    ctx.waitUntil(Promise.all([checkPlans(env), checkDeadlines(env).catch(() => null)]));
  }
};
