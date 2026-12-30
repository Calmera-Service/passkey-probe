import { anlegen, oeffnen, INHALT } from './krypto.js';
import { STAND } from './stand.js';

const $ = (id) => document.getElementById(id);
const zufall = (n) => crypto.getRandomValues(new Uint8Array(n));
const vomStartbildschirm = () => (matchMedia('(display-mode: standalone)').matches || navigator.standalone === true ? 'ja' : 'nein');
const gesteuert = () => (navigator.serviceWorker?.controller ? 'ja' : 'nein');
const netz = () => (navigator.onLine ? 'an' : 'aus');
const start = `Netz=${netz()} vom Startbildschirm=${vomStartbildschirm()} aus Vorrat=${gesteuert()}`;

// --- Speicher (IndexedDB): Passkey-Kennung, Salz, verpackter Schluessel, Paket, Protokoll
const db = new Promise((ok, fehler) => {
  const a = indexedDB.open('probe', 1);
  a.onupgradeneeded = () => a.result.createObjectStore('s');
  a.onsuccess = () => ok(a.result);
  a.onerror = () => fehler(a.error);
});
async function speicher(modus, tun) {
  const t = (await db).transaction('s', modus);
  const anfrage = tun(t.objectStore('s'));
  return new Promise((ok, fehler) => { t.oncomplete = () => ok(anfrage.result); t.onabort = t.onerror = () => fehler(t.error); });
}
const lies = (k) => speicher('readonly', (s) => s.get(k));
const schreib = (k, v) => speicher('readwrite', (s) => s.put(v, k));

const merk = {};

// --- Protokoll
let kette = Promise.resolve();
function notiz(zeile) {
  kette = kette.then(async () => {
    const alt = (await lies('log')) ?? [];
    alt.push(`${new Date().toISOString()} ${zeile}`);
    await schreib('log', alt);
    await zeige();
  });
  return kette;
}
async function zeige() {
  const kopf = [
    `Browser: ${navigator.userAgent}`,
    `Stand der Seite: ${STAND}`,
    `Offline-Vorrat bereit: ${gesteuert()}`,
  ];
  $('protokoll').textContent = [...kopf, ...((await lies('log')) ?? [])].join('\n');
}

// --- Passkey
function merkmale(authData) {
  const f = new Uint8Array(authData)[32];
  return `Nutzerprüfung=${f & 4 ? 'ja' : 'nein'} sicherbar=${f & 8 ? 'ja' : 'nein'} synchronisiert=${f & 16 ? 'ja' : 'nein'}`;
}

// Kennung des Passwortspeichers (AAGUID): steht in den Anmeldedaten ab Byte 37
const speicherKennung = (authData) => [...new Uint8Array(authData).slice(37, 53)].map((b) => b.toString(16).padStart(2, '0')).join('');

async function passkeyAnlegen() {
  const salz = zufall(32);
  const c = await navigator.credentials.create({ publicKey: {
    rp: { name: 'Passkey-Probe' },
    user: { id: zufall(16), name: 'probe', displayName: 'Probe' },
    challenge: zufall(32),
    pubKeyCredParams: [{ type: 'public-key', alg: -7 }, { type: 'public-key', alg: -257 }],
    hints: ['client-device'],
    authenticatorSelection: { authenticatorAttachment: 'platform', residentKey: 'required', userVerification: 'required' },
    extensions: { prf: { eval: { first: salz } } },
  } });
  const id = new Uint8Array(c.rawId);
  const wege = c.response.getTransports?.() ?? [];
  await speicher('readwrite', (s) => { s.delete('paket'); s.put(salz, 'salz'); s.put(wege, 'wege'); return s.put(id, 'id'); });
  Object.assign(merk, { id, salz, wege, paket: undefined });
  const prf = c.getClientExtensionResults().prf;
  await notiz(`1 Passkey angelegt: prf.enabled=${prf?.enabled ?? 'fehlt'}; ${merkmale(c.response.getAuthenticatorData())}; Ort=${c.authenticatorAttachment ?? 'unbekannt'}; Wege=${wege.join('+') || 'keine'}; Speicher=${speicherKennung(c.response.getAuthenticatorData())}`);
}

async function entsperren() {
  const { id, salz, wege } = merk;
  if (!id) throw new Error('erst Schritt 1');
  const seit = performance.now();
  const c = await navigator.credentials.get({ publicKey: {
    challenge: zufall(32),
    allowCredentials: [{ type: 'public-key', id, ...(wege?.length ? { transports: wege } : {}) }],
    hints: ['client-device'],
    userVerification: 'required',
    extensions: { prf: { eval: { first: salz } } },
  } }).catch((e) => { throw new Error(`${e.name} nach ${Math.round(performance.now() - seit)} ms: ${e.message}`); });
  const ergebnis = c.getClientExtensionResults().prf?.results?.first;
  const info = merkmale(c.response.authenticatorData);
  if (!ergebnis) throw new Error(`kein PRF-Ergebnis (${info})`);
  return { prf: new Uint8Array(ergebnis), info };
}

async function paketAnlegen() {
  const { prf, info } = await entsperren();
  merk.paket = { ...(await anlegen(prf)), erstellt: new Date().toISOString() };
  await schreib('paket', merk.paket);
  await notiz(`2 Paket angelegt: ${info}`);
}

async function paketOeffnen(gegenprobe) {
  const p = merk.paket;
  if (!p) throw new Error('erst Schritt 2');
  const { prf, info } = await entsperren();
  const lage = `Netz=${netz()}; vom Startbildschirm=${vomStartbildschirm()}; Seitenstart: ${start}; ${info}; Paket vom ${p.erstellt}`;
  // auch die Gegenprobe oeffnet zuerst richtig, sonst waere jedes Scheitern ein "erfuellt"
  const r = await oeffnen(prf, p);
  if (gegenprobe) {
    const falsch = prf.slice();
    falsch[0] ^= 1;
    let art = 'kein Fehler';
    try { await oeffnen(falsch, p); } catch (e) { art = e.name; }
    await notiz(`4 Gegenprobe ${art === 'OperationError' ? 'erfüllt' : 'NICHT erfüllt'}: richtiges Ergebnis öffnet, falsches: ${art}; ${lage}`);
    return;
  }
  $('inhalt').textContent = r.inhalt;
  await notiz(`3 geöffnet: Inhalt gleich=${r.inhalt === INHALT ? 'ja' : 'nein'} exportierbar=${r.exportierbar ? 'ja' : 'nein'}; ${lage}`);
}

function knopf(id, tun) {
  $(id).addEventListener('click', async () => {
    $('inhalt').textContent = '';
    try { await tun(); } catch (e) { await notiz(`${id} FEHLER: ${e.name}: ${e.message}`); }
  });
}
// Angabe zur Abfrage immer neu erfassen, nie aus einem früheren Durchgang übernehmen
knopf('eintragen', async () => {
  const art = $('abfrage').value;
  if (!art) return;
  $('abfrage').selectedIndex = 0;
  await notiz(`Abfrage beim letzten Schritt: ${art}`);
});
knopf('anlegen', passkeyAnlegen);
knopf('paket', paketAnlegen);
knopf('oeffnen', () => paketOeffnen(false));
knopf('gegenprobe', () => paketOeffnen(true));
knopf('kopieren', async () => {
  await navigator.clipboard.writeText($('protokoll').textContent);
  $('inhalt').textContent = 'Ergebnis ist kopiert.';
});

if (navigator.serviceWorker) {
  navigator.serviceWorker.addEventListener('controllerchange', zeige);
  navigator.serviceWorker.register('sw.js').catch((e) => notiz(`Offline-Vorrat FEHLER: ${e.message}`));
}
for (const k of ['id', 'salz', 'wege', 'paket']) merk[k] = await lies(k);
await notiz(`Seitenstart (Stand ${STAND}): ${start}`);
for (const b of document.querySelectorAll('button')) b.disabled = false;
document.body.dataset.bereit = 'ja';
