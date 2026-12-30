// PRF-Ergebnis -> HKDF -> AES-GCM-Schluessel, der den privaten P-256-Schluessel verpackt.
import { CompactEncrypt } from './jose/jwe/compact/encrypt.js';
import { compactDecrypt } from './jose/jwe/compact/decrypt.js';

export const INHALT = 'Erfundener Probeinhalt mit Umlauten äöü';
const EC = { name: 'ECDH', namedCurve: 'P-256' };
const text = new TextEncoder();

async function huellschluessel(prf) {
  const roh = await crypto.subtle.importKey('raw', prf, 'HKDF', false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt: text.encode('passkey-probe'), info: text.encode('wrap v1') },
    roh, { name: 'AES-GCM', length: 256 }, false, ['wrapKey', 'unwrapKey']);
}

export async function anlegen(prf) {
  // nur waehrend des Verpackens exportierbar; gespeichert wird ausschliesslich die verpackte Form
  const paar = await crypto.subtle.generateKey(EC, true, ['deriveBits']);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const verpackt = new Uint8Array(await crypto.subtle.wrapKey('pkcs8', paar.privateKey, await huellschluessel(prf), { name: 'AES-GCM', iv }));
  const paket = await new CompactEncrypt(text.encode(INHALT))
    .setProtectedHeader({ alg: 'ECDH-ES', enc: 'A256GCM' })
    .encrypt(paar.publicKey);
  return { iv, verpackt, paket };
}

export async function oeffnen(prf, { iv, verpackt, paket }) {
  const privat = await crypto.subtle.unwrapKey('pkcs8', verpackt, await huellschluessel(prf), { name: 'AES-GCM', iv }, EC, false, ['deriveBits']);
  const { plaintext } = await compactDecrypt(paket, privat);
  return { inhalt: new TextDecoder().decode(plaintext), exportierbar: privat.extractable };
}
