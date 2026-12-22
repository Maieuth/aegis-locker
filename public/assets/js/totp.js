/**
 * Aegis · par Artémis Security
 * Moteur 2FA TOTP conforme RFC 6238 & Base32 RFC 4648 — 100 % Web Crypto API.
 * Prend en charge un secret Base32 brut OU une URI complète `otpauth://totp/...`.
 */
(function (global) {
  'use strict';

  const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

  function base32ToBytes(input) {
    const clean = String(input || '')
      .toUpperCase()
      .replace(/=+$/g, '')
      .replace(/[^A-Z2-7]/g, '');

    if (clean.length < 8) {
      throw new Error('Secret TOTP Base32 trop court ou invalide.');
    }

    let bits = '';
    for (let i = 0; i < clean.length; i += 1) {
      const val = BASE32_ALPHABET.indexOf(clean[i]);
      if (val === -1) continue;
      bits += val.toString(2).padStart(5, '0');
    }

    const byteLength = Math.floor(bits.length / 8);
    const bytes = new Uint8Array(byteLength);
    for (let i = 0; i < byteLength; i += 1) {
      bytes[i] = parseInt(bits.slice(i * 8, i * 8 + 8), 2);
    }
    return bytes;
  }

  /**
   * Extrait les paramètres TOTP depuis un secret Base32 ou une URI `otpauth://totp/...`.
   */
  function parseSecretInput(rawInput) {
    const trimmed = String(rawInput || '').trim();
    if (!trimmed) return null;

    if (trimmed.toLowerCase().startsWith('otpauth://')) {
      let url;
      try {
        url = new URL(trimmed);
      } catch (_err) {
        throw new Error('URI otpauth:// invalide.');
      }
      const secret = url.searchParams.get('secret') || '';
      const digits = Number(url.searchParams.get('digits')) || 6;
      const period = Number(url.searchParams.get('period')) || 30;
      const algoParam = (url.searchParams.get('algorithm') || 'SHA1').toUpperCase();
      const hashMap = { SHA1: 'SHA-1', 'SHA-1': 'SHA-1', SHA256: 'SHA-256', 'SHA-256': 'SHA-256', SHA512: 'SHA-512', 'SHA-512': 'SHA-512' };
      return {
        secret,
        digits: digits === 8 ? 8 : 6,
        period: period >= 15 && period <= 120 ? period : 30,
        hash: hashMap[algoParam] || 'SHA-1',
      };
    }

    return {
      secret: trimmed,
      digits: 6,
      period: 30,
      hash: 'SHA-1',
    };
  }

  function isValidSecret(rawInput) {
    try {
      const parsed = parseSecretInput(rawInput);
      if (!parsed || !parsed.secret) return false;
      const bytes = base32ToBytes(parsed.secret);
      return bytes.length >= 5;
    } catch (_err) {
      return false;
    }
  }

  /**
   * Génère un code TOTP à partir d'un secret Base32 ou d'une URI otpauth://.
   * @param {string} rawInput
   * @param {number} [timestampMs=Date.now()]
   * @returns {Promise<{ code: string, formatted: string, remainingSeconds: number, period: number }>}
   */
  async function generateCode(rawInput, timestampMs = Date.now()) {
    const parsed = parseSecretInput(rawInput);
    if (!parsed) {
      throw new Error('Aucun secret TOTP fourni.');
    }

    const keyBytes = base32ToBytes(parsed.secret);
    const epochSeconds = Math.floor(timestampMs / 1000);
    const counter = Math.floor(epochSeconds / parsed.period);
    const remainingSeconds = parsed.period - (epochSeconds % parsed.period);

    // Compteur 64 bits big-endian
    const counterBuf = new ArrayBuffer(8);
    const view = new DataView(counterBuf);
    view.setUint32(0, Math.floor(counter / 0x100000000), false);
    view.setUint32(4, counter >>> 0, false);

    const hmacKey = await global.crypto.subtle.importKey(
      'raw',
      keyBytes,
      { name: 'HMAC', hash: { name: parsed.hash } },
      false,
      ['sign']
    );

    const sigBuf = await global.crypto.subtle.sign('HMAC', hmacKey, counterBuf);
    const hmac = new Uint8Array(sigBuf);

    // Dynamic Truncation (RFC 4226 §5.4)
    const offset = hmac[hmac.length - 1] & 0x0f;
    const binary =
      ((hmac[offset] & 0x7f) << 24) |
      ((hmac[offset + 1] & 0xff) << 16) |
      ((hmac[offset + 2] & 0xff) << 8) |
      (hmac[offset + 3] & 0xff);

    const mod = 10 ** parsed.digits;
    const code = String(binary % mod).padStart(parsed.digits, '0');
    const mid = Math.floor(parsed.digits / 2);
    const formatted = `${code.slice(0, mid)} ${code.slice(mid)}`;

    return {
      code,
      formatted,
      remainingSeconds,
      period: parsed.period,
    };
  }

  /**
   * Génère un code TOTP à partir d'octets bruts (utile pour les vecteurs officiels RFC 6238).
   */
  async function generateCodeFromRawBytes(keyBytes, timestampSeconds, period = 30, digits = 6, hash = 'SHA-1') {
    const counter = Math.floor(timestampSeconds / period);
    const counterBuf = new ArrayBuffer(8);
    const view = new DataView(counterBuf);
    view.setUint32(0, Math.floor(counter / 0x100000000), false);
    view.setUint32(4, counter >>> 0, false);

    const hmacKey = await global.crypto.subtle.importKey(
      'raw',
      keyBytes,
      { name: 'HMAC', hash: { name: hash } },
      false,
      ['sign']
    );
    const hmac = new Uint8Array(await global.crypto.subtle.sign('HMAC', hmacKey, counterBuf));
    const offset = hmac[hmac.length - 1] & 0x0f;
    const binary =
      ((hmac[offset] & 0x7f) << 24) |
      ((hmac[offset + 1] & 0xff) << 16) |
      ((hmac[offset + 2] & 0xff) << 8) |
      (hmac[offset + 3] & 0xff);
    return String(binary % (10 ** digits)).padStart(digits, '0');
  }

  global.AegisTOTP = Object.freeze({
    base32ToBytes,
    parseSecretInput,
    isValidSecret,
    generateCode,
    generateCodeFromRawBytes,
  });
})(typeof window !== 'undefined' ? window : globalThis);
