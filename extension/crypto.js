/**
 * Aegis · par Artémis Security (Extension Manifest V3)
 * Module cryptographique client (Zero-Knowledge) basé sur Web Crypto API.
 * 100 % compatible avec le format d'enveloppe de l'application web (public/assets/js/crypto.js).
 */
(function (global) {
  'use strict';

  const encoder = new TextEncoder();
  const decoder = new TextDecoder();

  const DEFAULTS = Object.freeze({
    format: 'aegis-vault',
    version: 1,
    kdfAlgorithm: 'PBKDF2',
    kdfHash: 'SHA-256',
    kdfIterations: 310000,
    saltBytes: 16,
    ivBytes: 12,
    keyBits: 256,
    tagLength: 128,
  });

  const CHARSETS = Object.freeze({
    lowercase: 'abcdefghijklmnopqrstuvwxyz',
    uppercase: 'ABCDEFGHIJKLMNOPQRSTUVWXYZ',
    digits: '0123456789',
    symbols: '!@#$%^&*()-_=+[]{}|;:,.?/~',
    ambiguous: /[Il1O0o`'"\\]/g,
  });

  function isAvailable() {
    return (
      typeof global.crypto !== 'undefined' &&
      typeof global.crypto.getRandomValues === 'function' &&
      typeof global.crypto.subtle !== 'undefined'
    );
  }

  function assertAvailable() {
    if (!isAvailable()) {
      throw new Error('Web Crypto API indisponible dans ce navigateur.');
    }
  }

  function randomBytes(length) {
    assertAvailable();
    const bytes = new Uint8Array(length);
    global.crypto.getRandomValues(bytes);
    return bytes;
  }

  function generateUUID() {
    assertAvailable();
    if (typeof global.crypto.randomUUID === 'function') {
      return global.crypto.randomUUID();
    }
    const bytes = randomBytes(16);
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    const hex = Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
    return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
  }

  function bytesToBase64(bytes) {
    const view = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
    const chunkSize = 0x8000;
    const parts = [];
    for (let i = 0; i < view.length; i += chunkSize) {
      parts.push(String.fromCharCode.apply(null, view.subarray(i, i + chunkSize)));
    }
    return btoa(parts.join(''));
  }

  function base64ToBytes(base64) {
    const binary = atob(base64);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i += 1) {
      bytes[i] = binary.charCodeAt(i);
    }
    return bytes;
  }

  function buildAAD(format, version) {
    return encoder.encode(`${format}:v${version}`);
  }

  async function deriveKey(
    masterPassword,
    saltBytes,
    iterations = DEFAULTS.kdfIterations,
    extractable = false
  ) {
    assertAvailable();
    if (typeof masterPassword !== 'string' || masterPassword.length === 0) {
      throw new Error('Le mot de passe maître ne peut pas être vide.');
    }

    const keyMaterial = await global.crypto.subtle.importKey(
      'raw',
      encoder.encode(masterPassword),
      { name: 'PBKDF2' },
      false,
      ['deriveKey']
    );

    return global.crypto.subtle.deriveKey(
      {
        name: 'PBKDF2',
        salt: saltBytes,
        iterations,
        hash: DEFAULTS.kdfHash,
      },
      keyMaterial,
      {
        name: 'AES-GCM',
        length: DEFAULTS.keyBits,
      },
      Boolean(extractable),
      ['encrypt', 'decrypt']
    );
  }

  async function deriveAuthKey(masterPassword, email, iterations = 100000) {
    assertAvailable();
    const normalizedEmail = String(email || '').trim().toLowerCase();
    if (!masterPassword || !normalizedEmail) {
      throw new Error('E-mail et mot de passe maître requis.');
    }
    const keyMaterial = await global.crypto.subtle.importKey(
      'raw',
      encoder.encode(masterPassword),
      { name: 'PBKDF2' },
      false,
      ['deriveBits']
    );
    const bits = await global.crypto.subtle.deriveBits(
      {
        name: 'PBKDF2',
        salt: encoder.encode(`aegis-auth:${normalizedEmail}`),
        iterations,
        hash: DEFAULTS.kdfHash,
      },
      keyMaterial,
      256
    );
    return bytesToBase64(new Uint8Array(bits));
  }

  async function exportRawKeyBase64(cryptoKey) {
    const raw = await global.crypto.subtle.exportKey('raw', cryptoKey);
    return bytesToBase64(new Uint8Array(raw));
  }

  async function importRawKeyBase64(rawKeyB64) {
    const bytes = base64ToBytes(rawKeyB64);
    return global.crypto.subtle.importKey(
      'raw',
      bytes,
      { name: 'AES-GCM', length: DEFAULTS.keyBits },
      true,
      ['encrypt', 'decrypt']
    );
  }

  function validateEnvelope(envelope) {
    if (!envelope || typeof envelope !== 'object') return false;
    if (envelope.format !== DEFAULTS.format || envelope.version !== DEFAULTS.version) return false;
    if (!envelope.kdf || envelope.kdf.algorithm !== DEFAULTS.kdfAlgorithm || envelope.kdf.hash !== DEFAULTS.kdfHash) {
      return false;
    }
    if (!Number.isInteger(envelope.kdf.iterations) || envelope.kdf.iterations < 10000 || typeof envelope.kdf.salt !== 'string') {
      return false;
    }
    if (!envelope.cipher || envelope.cipher.algorithm !== 'AES-GCM' || typeof envelope.cipher.iv !== 'string') {
      return false;
    }
    if (typeof envelope.ciphertext !== 'string' || envelope.ciphertext.length < 16) return false;
    return true;
  }

  async function encryptWithKey(data, cryptoKey, kdfMeta) {
    assertAvailable();
    const iv = randomBytes(DEFAULTS.ivBytes);
    const plaintext = encoder.encode(JSON.stringify(data));
    const aad = buildAAD(DEFAULTS.format, DEFAULTS.version);

    const encryptedBuffer = await global.crypto.subtle.encrypt(
      {
        name: 'AES-GCM',
        iv,
        additionalData: aad,
        tagLength: DEFAULTS.tagLength,
      },
      cryptoKey,
      plaintext
    );

    return {
      format: DEFAULTS.format,
      version: DEFAULTS.version,
      kdf: {
        algorithm: DEFAULTS.kdfAlgorithm,
        hash: DEFAULTS.kdfHash,
        iterations: kdfMeta.iterations,
        salt: kdfMeta.saltB64,
      },
      cipher: {
        algorithm: 'AES-GCM',
        iv: bytesToBase64(iv),
        tagLength: DEFAULTS.tagLength,
      },
      ciphertext: bytesToBase64(new Uint8Array(encryptedBuffer)),
      updatedAt: new Date().toISOString(),
    };
  }

  async function decryptWithKey(envelope, cryptoKey) {
    assertAvailable();
    if (!validateEnvelope(envelope)) {
      throw new Error('Format d’enveloppe Aegis invalide ou corrompu.');
    }
    const iv = base64ToBytes(envelope.cipher.iv);
    const ciphertext = base64ToBytes(envelope.ciphertext);
    const aad = buildAAD(envelope.format, envelope.version);

    try {
      const decryptedBuffer = await global.crypto.subtle.decrypt(
        {
          name: 'AES-GCM',
          iv,
          additionalData: aad,
          tagLength: envelope.cipher.tagLength || DEFAULTS.tagLength,
        },
        cryptoKey,
        ciphertext
      );
      return JSON.parse(decoder.decode(decryptedBuffer));
    } catch (_err) {
      throw new Error('Mot de passe maître incorrect ou enveloppe altérée.');
    }
  }

  async function encryptJSON(data, masterPassword, options = {}) {
    const iterations = options.iterations || DEFAULTS.kdfIterations;
    const salt = randomBytes(DEFAULTS.saltBytes);
    const saltB64 = bytesToBase64(salt);
    const key = await deriveKey(masterPassword, salt, iterations, Boolean(options.extractable));
    const envelope = await encryptWithKey(data, key, { saltB64, iterations });
    return { envelope, key, saltB64, iterations };
  }

  async function decryptJSON(envelope, masterPassword, options = {}) {
    if (!validateEnvelope(envelope)) {
      throw new Error('Format d’enveloppe Aegis invalide ou corrompu.');
    }
    const saltBytes = base64ToBytes(envelope.kdf.salt);
    const iterations = envelope.kdf.iterations;
    const key = await deriveKey(masterPassword, saltBytes, iterations, Boolean(options.extractable));
    const data = await decryptWithKey(envelope, key);
    return { data, key, saltB64: envelope.kdf.salt, iterations };
  }

  function randomInt(maxExclusive) {
    const limit = Math.floor(0x100000000 / maxExclusive) * maxExclusive;
    const buf = new Uint32Array(1);
    let value;
    do {
      global.crypto.getRandomValues(buf);
      value = buf[0];
    } while (value >= limit);
    return value % maxExclusive;
  }

  function generatePassword(options = {}) {
    const config = {
      length: Math.max(8, Math.min(64, Number(options.length) || 20)),
      lowercase: options.lowercase !== false,
      uppercase: options.uppercase !== false,
      digits: options.digits !== false,
      symbols: options.symbols !== false,
      excludeAmbiguous: Boolean(options.excludeAmbiguous),
    };

    const activePools = [];
    ['lowercase', 'uppercase', 'digits', 'symbols'].forEach((k) => {
      if (!config[k]) return;
      let pool = CHARSETS[k];
      if (config.excludeAmbiguous) pool = pool.replace(CHARSETS.ambiguous, '');
      if (pool.length > 0) activePools.push(pool);
    });

    if (activePools.length === 0) {
      throw new Error('Sélectionnez au moins un jeu de caractères.');
    }

    const fullPool = activePools.join('');
    const chars = activePools.map((pool) => pool[randomInt(pool.length)]);
    while (chars.length < config.length) {
      chars.push(fullPool[randomInt(fullPool.length)]);
    }
    for (let i = chars.length - 1; i > 0; i -= 1) {
      const j = randomInt(i + 1);
      [chars[i], chars[j]] = [chars[j], chars[i]];
    }
    return chars.join('');
  }

  function evaluatePasswordStrength(password) {
    if (!password) {
      return { score: 0, entropyBits: 0, label: 'Vide', level: 'weak' };
    }
    let poolSize = 0;
    if (/[a-z]/.test(password)) poolSize += 26;
    if (/[A-Z]/.test(password)) poolSize += 26;
    if (/[0-9]/.test(password)) poolSize += 10;
    if (/[^a-zA-Z0-9]/.test(password)) poolSize += 32;
    const entropyBits = Math.max(0, Math.round(password.length * Math.log2(poolSize || 1)));

    if (password.length < 8 || entropyBits < 36) return { score: 1, entropyBits, label: 'Faible', level: 'weak' };
    if (entropyBits < 56) return { score: 2, entropyBits, label: 'Modéré', level: 'fair' };
    if (entropyBits < 80) return { score: 3, entropyBits, label: 'Fort', level: 'good' };
    return { score: 4, entropyBits, label: 'Robuste', level: 'strong' };
  }

  global.AegisCrypto = Object.freeze({
    DEFAULTS,
    isAvailable,
    randomBytes,
    generateUUID,
    bytesToBase64,
    base64ToBytes,
    deriveKey,
    deriveAuthKey,
    exportRawKeyBase64,
    importRawKeyBase64,
    validateEnvelope,
    encryptWithKey,
    decryptWithKey,
    encryptJSON,
    decryptJSON,
    generatePassword,
    evaluatePasswordStrength,
  });
})(typeof window !== 'undefined' ? window : globalThis);
