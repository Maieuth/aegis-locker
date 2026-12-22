/**
 * Aegis · par Artémis Security (Extension MV3)
 * Moteur 2FA TOTP conforme RFC 6238 — 100 % Web Crypto API.
 */
(function (global) {
  'use strict';

  const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

  function base32ToBytes(input) {
    const clean = String(input || '')
      .toUpperCase()
      .replace(/=+$/g, '')
      .replace(/[^A-Z2-7]/g, '');
    if (clean.length < 8) throw new Error('Secret TOTP invalide.');
    let bits = '';
    for (let i = 0; i < clean.length; i += 1) {
      const val = BASE32_ALPHABET.indexOf(clean[i]);
      if (val !== -1) bits += val.toString(2).padStart(5, '0');
    }
    const bytes = new Uint8Array(Math.floor(bits.length / 8));
    for (let i = 0; i < bytes.length; i += 1) {
      bytes[i] = parseInt(bits.slice(i * 8, i * 8 + 8), 2);
    }
    return bytes;
  }

  function parseSecretInput(rawInput) {
    const trimmed = String(rawInput || '').trim();
    if (!trimmed) return null;
    if (trimmed.toLowerCase().startsWith('otpauth://')) {
      const url = new URL(trimmed);
      const algo = (url.searchParams.get('algorithm') || 'SHA1').toUpperCase();
      const hashMap = { SHA1: 'SHA-1', 'SHA-1': 'SHA-1', SHA256: 'SHA-256', 'SHA-256': 'SHA-256', SHA512: 'SHA-512', 'SHA-512': 'SHA-512' };
      return {
        secret: url.searchParams.get('secret') || '',
        digits: Number(url.searchParams.get('digits')) === 8 ? 8 : 6,
        period: Math.max(15, Math.min(120, Number(url.searchParams.get('period')) || 30)),
        hash: hashMap[algo] || 'SHA-1',
      };
    }
    return { secret: trimmed, digits: 6, period: 30, hash: 'SHA-1' };
  }

  function isValidSecret(rawInput) {
    try {
      const p = parseSecretInput(rawInput);
      return Boolean(p && p.secret && base32ToBytes(p.secret).length >= 5);
    } catch (_err) {
      return false;
    }
  }

  async function generateCode(rawInput, timestampMs = Date.now()) {
    const parsed = parseSecretInput(rawInput);
    if (!parsed) throw new Error('Secret TOTP absent.');
    const keyBytes = base32ToBytes(parsed.secret);
    const epochSeconds = Math.floor(timestampMs / 1000);
    const counter = Math.floor(epochSeconds / parsed.period);
    const remainingSeconds = parsed.period - (epochSeconds % parsed.period);

    const buf = new ArrayBuffer(8);
    const view = new DataView(buf);
    view.setUint32(0, Math.floor(counter / 0x100000000), false);
    view.setUint32(4, counter >>> 0, false);

    const hmacKey = await global.crypto.subtle.importKey(
      'raw',
      keyBytes,
      { name: 'HMAC', hash: { name: parsed.hash } },
      false,
      ['sign']
    );
    const hmac = new Uint8Array(await global.crypto.subtle.sign('HMAC', hmacKey, buf));
    const offset = hmac[hmac.length - 1] & 0x0f;
    const binary =
      ((hmac[offset] & 0x7f) << 24) |
      ((hmac[offset + 1] & 0xff) << 16) |
      ((hmac[offset + 2] & 0xff) << 8) |
      (hmac[offset + 3] & 0xff);
    const code = String(binary % (10 ** parsed.digits)).padStart(parsed.digits, '0');
    const mid = Math.floor(parsed.digits / 2);
    return {
      code,
      formatted: `${code.slice(0, mid)} ${code.slice(mid)}`,
      remainingSeconds,
      period: parsed.period,
    };
  }

  global.AegisTOTP = Object.freeze({ isValidSecret, generateCode });
})(typeof window !== 'undefined' ? window : globalThis);
