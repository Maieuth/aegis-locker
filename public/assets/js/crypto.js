/**
 * Aegis · par Artémis Security
 * Module cryptographique client (Zero-Knowledge) basé sur Web Crypto API.
 *
 * Primitives utilisées :
 * - Dérivation de clé : PBKDF2-HMAC-SHA256 (310 000 itérations par défaut, sel 128 bits)
 * - Chiffrement authentifié : AES-256-GCM (IV aléatoire 96 bits par écriture, tag 128 bits, AAD liée au format)
 * - Générateur aléatoire : CSPRNG natif (crypto.getRandomValues) avec tirage sans biais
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

  // Liste française 128 mots (7 bits d'entropie/mot) pour phrases de passe Diceware mémorisables
  const FR_WORDLIST = Object.freeze([
    'acier', 'aegis', 'aigle', 'albatros', 'alpin', 'ambre', 'ancre', 'apogee',
    'archipel', 'ardoise', 'argent', 'armure', 'artemis', 'astre', 'atlas', 'aurore',
    'azur', 'balise', 'bastion', 'beffroi', 'beryl', 'boussole', 'braise', 'brume',
    'canyon', 'capteur', 'caravelle', 'cascade', 'cedre', 'chenal', 'chrome', 'citadelle',
    'clarte', 'cobalt', 'comete', 'compas', 'corail', 'cosmos', 'crater', 'cristal',
    'cyclone', 'delta', 'diamant', 'donjon', 'dune', 'eclipse', 'ecran', 'emeraude',
    'enclume', 'enigme', 'equinoxe', 'escorte', 'etoile', 'falaise', 'faucon', 'flamme',
    'fjord', 'forgeron', 'forteresse', 'foudre', 'fregate', 'galaxie', 'gardien', 'glacier',
    'granit', 'gravite', 'griffe', 'harmonie', 'helice', 'horizon', 'ivoire', 'jade',
    'jaspe', 'krypton', 'lagune', 'lanterne', 'laser', 'legende', 'lueur', 'lyre',
    'magma', 'marbre', 'marine', 'mercure', 'meteore', 'mirage', 'mistral', 'monolithe',
    'nebuleuse', 'niveau', 'nord', 'nuage', 'oasis', 'obsidienne', 'ocean', 'olympe',
    'ombre', 'opale', 'orbite', 'orion', 'palais', 'panthere', 'phare', 'phenix',
    'pierre', 'pilote', 'pirate', 'planete', 'platine', 'polaire', 'portail', 'prisme',
    'pulsar', 'quartz', 'radar', 'rayon', 'rempart', 'riviere', 'rocher', 'rubis',
    'saphir', 'saturne', 'sentinelle', 'signal', 'silex', 'solaire', 'sommet', 'zenith',
  ]);

  /**
   * Vérifie la disponibilité de Web Crypto API dans le contexte courant.
   */
  function isAvailable() {
    return (
      typeof global.crypto !== 'undefined' &&
      typeof global.crypto.getRandomValues === 'function' &&
      typeof global.crypto.subtle !== 'undefined'
    );
  }

  function assertAvailable() {
    if (!isAvailable()) {
      throw new Error(
        'Web Crypto API indisponible. Ouvrez Aegis via http://localhost ou HTTPS dans un navigateur moderne.'
      );
    }
  }

  /**
   * Génère un tableau d'octets cryptographiquement aléatoires.
   * @param {number} length
   * @returns {Uint8Array}
   */
  function randomBytes(length) {
    assertAvailable();
    if (!Number.isInteger(length) || length <= 0) {
      throw new Error('La taille demandée pour les octets aléatoires est invalide.');
    }
    const bytes = new Uint8Array(length);
    global.crypto.getRandomValues(bytes);
    return bytes;
  }

  /**
   * Génère un identifiant unique UUID v4.
   * @returns {string}
   */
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

  /**
   * Convertit un Uint8Array en Base64 de manière sûre pour les grands buffers.
   * @param {Uint8Array} bytes
   * @returns {string}
   */
  function bytesToBase64(bytes) {
    const view = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
    const chunkSize = 0x8000;
    const parts = [];
    for (let i = 0; i < view.length; i += chunkSize) {
      const slice = view.subarray(i, i + chunkSize);
      parts.push(String.fromCharCode.apply(null, slice));
    }
    return btoa(parts.join(''));
  }

  /**
   * Convertit une chaîne Base64 en Uint8Array.
   * @param {string} base64
   * @returns {Uint8Array}
   */
  function base64ToBytes(base64) {
    if (typeof base64 !== 'string') {
      throw new Error('Chaîne Base64 invalide.');
    }
    const binary = atob(base64);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i += 1) {
      bytes[i] = binary.charCodeAt(i);
    }
    return bytes;
  }

  /**
   * Construit les données authentifiées additionnelles (AAD) liées à l'enveloppe.
   * @param {string} format
   * @param {number} version
   * @returns {Uint8Array}
   */
  function buildAAD(format, version) {
    return encoder.encode(`${format}:v${version}`);
  }

  /**
   * Dérive une clé AES-256-GCM non extractible à partir du mot de passe maître et du sel.
   * @param {string} masterPassword
   * @param {Uint8Array} saltBytes
   * @param {number} [iterations=310000]
   * @returns {Promise<CryptoKey>}
   */
  async function deriveKey(masterPassword, saltBytes, iterations = DEFAULTS.kdfIterations) {
    assertAvailable();
    if (typeof masterPassword !== 'string' || masterPassword.length === 0) {
      throw new Error('Le mot de passe maître ne peut pas être vide.');
    }
    if (!(saltBytes instanceof Uint8Array) || saltBytes.length < 16) {
      throw new Error('Le sel cryptographique doit contenir au moins 16 octets.');
    }
    if (!Number.isInteger(iterations) || iterations < 10000) {
      throw new Error('Le nombre d’itérations PBKDF2 est insuffisant.');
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
      false,
      ['encrypt', 'decrypt']
    );
  }

  /**
   * Valide la structure d'une enveloppe chiffrée Aegis.
   * @param {unknown} envelope
   * @returns {boolean}
   */
  function validateEnvelope(envelope) {
    if (!envelope || typeof envelope !== 'object') {
      return false;
    }
    const env = envelope;
    if (env.format !== DEFAULTS.format || env.version !== DEFAULTS.version) {
      return false;
    }
    if (!env.kdf || typeof env.kdf !== 'object') {
      return false;
    }
    if (
      env.kdf.algorithm !== DEFAULTS.kdfAlgorithm ||
      env.kdf.hash !== DEFAULTS.kdfHash ||
      !Number.isInteger(env.kdf.iterations) ||
      env.kdf.iterations < 10000 ||
      typeof env.kdf.salt !== 'string' ||
      env.kdf.salt.length < 16
    ) {
      return false;
    }
    if (!env.cipher || typeof env.cipher !== 'object') {
      return false;
    }
    if (
      env.cipher.algorithm !== 'AES-GCM' ||
      typeof env.cipher.iv !== 'string' ||
      env.cipher.iv.length < 12 ||
      env.cipher.tagLength !== DEFAULTS.tagLength
    ) {
      return false;
    }
    if (typeof env.ciphertext !== 'string' || env.ciphertext.length < 16) {
      return false;
    }
    return true;
  }

  /**
   * Chiffre un objet JSON avec une clé AES-256-GCM déjà dérivée (nouvel IV 96 bits à chaque appel).
   * @param {unknown} data
   * @param {CryptoKey} cryptoKey
   * @param {{ saltB64: string, iterations: number }} kdfMeta
   * @returns {Promise<object>}
   */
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

  /**
   * Déchiffre une enveloppe Aegis avec une clé AES-256-GCM déjà dérivée.
   * @param {object} envelope
   * @param {CryptoKey} cryptoKey
   * @returns {Promise<any>}
   */
  async function decryptWithKey(envelope, cryptoKey) {
    assertAvailable();
    if (!validateEnvelope(envelope)) {
      throw new Error('Format d’enveloppe Aegis invalide ou corrompu.');
    }

    const iv = base64ToBytes(envelope.cipher.iv);
    if (iv.length !== DEFAULTS.ivBytes) {
      throw new Error('Vecteur d’initialisation (IV) de taille non conforme.');
    }

    const ciphertext = base64ToBytes(envelope.ciphertext);
    const aad = buildAAD(envelope.format, envelope.version);

    try {
      const decryptedBuffer = await global.crypto.subtle.decrypt(
        {
          name: 'AES-GCM',
          iv,
          additionalData: aad,
          tagLength: envelope.cipher.tagLength,
        },
        cryptoKey,
        ciphertext
      );
      return JSON.parse(decoder.decode(decryptedBuffer));
    } catch (_err) {
      throw new Error(
        'Déchiffrement impossible : mot de passe maître incorrect ou enveloppe altérée.'
      );
    }
  }

  /**
   * Chiffre un objet JSON à partir d'un mot de passe maître (génère un nouveau sel + IV).
   * @param {unknown} data
   * @param {string} masterPassword
   * @param {{ iterations?: number }} [options]
   * @returns {Promise<{ envelope: object, key: CryptoKey, saltB64: string, iterations: number }>}
   */
  async function encryptJSON(data, masterPassword, options = {}) {
    const iterations = options.iterations || DEFAULTS.kdfIterations;
    const salt = randomBytes(DEFAULTS.saltBytes);
    const saltB64 = bytesToBase64(salt);
    const key = await deriveKey(masterPassword, salt, iterations);
    const envelope = await encryptWithKey(data, key, { saltB64, iterations });
    return { envelope, key, saltB64, iterations };
  }

  /**
   * Déchiffre une enveloppe Aegis à partir du mot de passe maître.
   * @param {object} envelope
   * @param {string} masterPassword
   * @returns {Promise<{ data: any, key: CryptoKey, saltB64: string, iterations: number }>}
   */
  async function decryptJSON(envelope, masterPassword) {
    if (!validateEnvelope(envelope)) {
      throw new Error('Format d’enveloppe Aegis invalide ou corrompu.');
    }
    const saltBytes = base64ToBytes(envelope.kdf.salt);
    const iterations = envelope.kdf.iterations;
    const key = await deriveKey(masterPassword, saltBytes, iterations);
    const data = await decryptWithKey(envelope, key);
    return { data, key, saltB64: envelope.kdf.salt, iterations };
  }

  /**
   * Dérive une clé d'authentification serveur séparée par domaine (PBKDF2-HMAC-SHA256)
   * afin de ne jamais transmettre le mot de passe maître brut ni la clé du coffre.
   * @param {string} masterPassword
   * @param {string} email
   * @param {number} [iterations=100000]
   * @returns {Promise<string>}
   */
  async function deriveAuthKey(masterPassword, email, iterations = 100000) {
    assertAvailable();
    if (typeof masterPassword !== 'string' || masterPassword.length === 0) {
      throw new Error('Le mot de passe maître ne peut pas être vide.');
    }
    const normalizedEmail = String(email || '').trim().toLowerCase();
    if (!normalizedEmail) {
      throw new Error('L’adresse e-mail est requise pour dériver la clé d’authentification.');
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

  /**
   * Calcule l'empreinte SHA-256 hexadécimale d'une chaîne ou d'un Uint8Array.
   * @param {string | Uint8Array} input
   * @returns {Promise<string>}
   */
  async function sha256Hex(input) {
    assertAvailable();
    const bytes = typeof input === 'string' ? encoder.encode(input) : new Uint8Array(input);
    const digest = await global.crypto.subtle.digest('SHA-256', bytes);
    return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, '0')).join('');
  }

  /**
   * Calcule l'empreinte SHA-1 hexadécimale (uniquement pour k-Anonymity HIBP, jamais pour du stockage).
   */
  async function sha1Hex(input) {
    assertAvailable();
    const bytes = typeof input === 'string' ? encoder.encode(input) : new Uint8Array(input);
    const digest = await global.crypto.subtle.digest('SHA-1', bytes);
    return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, '0')).join('').toUpperCase();
  }

  /**
   * Vérifie si un mot de passe apparaît dans une fuite connue (Have I Been Pwned k-Anonymity).
   * Seuls les 5 premiers caractères du hash SHA-1 quittent le navigateur ; la comparaison est locale.
   */
  async function checkPwnedPassword(password) {
    if (!password) return { pwned: false, count: 0 };
    const fullHash = await sha1Hex(password);
    const prefix = fullHash.slice(0, 5);
    const suffix = fullHash.slice(5);

    const res = await fetch(`https://api.pwnedpasswords.com/range/${prefix}`, {
      headers: { 'Add-Padding': 'true' },
    });
    if (!res.ok) {
      throw new Error(`Service HIBP indisponible (HTTP ${res.status}).`);
    }
    const text = await res.text();
    const lines = text.split(/\r?\n/);
    for (const line of lines) {
      const [hashSuffix, countStr] = line.split(':');
      if (hashSuffix && hashSuffix.trim().toUpperCase() === suffix) {
        const count = parseInt(countStr, 10) || 0;
        if (count > 0) {
          return { pwned: true, count };
        }
      }
    }
    return { pwned: false, count: 0 };
  }

  /* ==========================================================================
     Cryptographie Hybride d'Équipe (RSA-OAEP-2048 + AES-256-GCM) & Aegis Drop
     ========================================================================== */

  function bytesToBase64Url(bytes) {
    return bytesToBase64(bytes).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
  }

  function base64UrlToBytes(str) {
    const pad = str.length % 4 === 0 ? '' : '='.repeat(4 - (str.length % 4));
    return base64ToBytes(str.replace(/-/g, '+').replace(/_/g, '/') + pad);
  }

  async function generateRsaKeyPair() {
    assertAvailable();
    const kp = await global.crypto.subtle.generateKey(
      {
        name: 'RSA-OAEP',
        modulusLength: 2048,
        publicExponent: new Uint8Array([1, 0, 1]),
        hash: 'SHA-256',
      },
      true,
      ['encrypt', 'decrypt']
    );
    const pubSpki = await global.crypto.subtle.exportKey('spki', kp.publicKey);
    const privPkcs8 = await global.crypto.subtle.exportKey('pkcs8', kp.privateKey);
    return {
      publicKeySpkiB64: bytesToBase64(new Uint8Array(pubSpki)),
      privateKeyPkcs8B64: bytesToBase64(new Uint8Array(privPkcs8)),
    };
  }

  async function generateRawAesKey() {
    assertAvailable();
    return global.crypto.subtle.generateKey(
      { name: 'AES-GCM', length: 256 },
      true,
      ['encrypt', 'decrypt']
    );
  }

  async function wrapTeamKeyForPublicKey(teamAesKey, publicKeySpkiB64) {
    assertAvailable();
    const rawAes = await global.crypto.subtle.exportKey('raw', teamAesKey);
    const pubKey = await global.crypto.subtle.importKey(
      'spki',
      base64ToBytes(publicKeySpkiB64),
      { name: 'RSA-OAEP', hash: 'SHA-256' },
      false,
      ['encrypt']
    );
    const encrypted = await global.crypto.subtle.encrypt({ name: 'RSA-OAEP' }, pubKey, rawAes);
    return bytesToBase64(new Uint8Array(encrypted));
  }

  async function unwrapTeamKeyWithPrivateKey(wrappedKeyB64, privateKeyPkcs8B64) {
    assertAvailable();
    const privKey = await global.crypto.subtle.importKey(
      'pkcs8',
      base64ToBytes(privateKeyPkcs8B64),
      { name: 'RSA-OAEP', hash: 'SHA-256' },
      false,
      ['decrypt']
    );
    const rawAes = await global.crypto.subtle.decrypt(
      { name: 'RSA-OAEP' },
      privKey,
      base64ToBytes(wrappedKeyB64)
    );
    return global.crypto.subtle.importKey(
      'raw',
      rawAes,
      { name: 'AES-GCM', length: 256 },
      true,
      ['encrypt', 'decrypt']
    );
  }

  async function encryptRawWithAesKey(data, aesKey, aadLabel = 'aegis-team-v1') {
    assertAvailable();
    const iv = randomBytes(DEFAULTS.ivBytes);
    const encrypted = await global.crypto.subtle.encrypt(
      {
        name: 'AES-GCM',
        iv,
        additionalData: encoder.encode(aadLabel),
        tagLength: DEFAULTS.tagLength,
      },
      aesKey,
      encoder.encode(JSON.stringify(data))
    );
    return {
      ivB64: bytesToBase64(iv),
      ciphertextB64: bytesToBase64(new Uint8Array(encrypted)),
    };
  }

  async function decryptRawWithAesKey(ivB64, ciphertextB64, aesKey, aadLabel = 'aegis-team-v1') {
    assertAvailable();
    const decrypted = await global.crypto.subtle.decrypt(
      {
        name: 'AES-GCM',
        iv: base64ToBytes(ivB64),
        additionalData: encoder.encode(aadLabel),
        tagLength: DEFAULTS.tagLength,
      },
      aesKey,
      base64ToBytes(ciphertextB64)
    );
    return JSON.parse(decoder.decode(decrypted));
  }

  /**
   * Chiffrement éphémère Aegis Drop : génère une clé AES-256 aléatoire retournée en Base64url (pour #fragment).
   */
  async function encryptEphemeral(payloadObj) {
    const key = await generateRawAesKey();
    const rawKey = new Uint8Array(await global.crypto.subtle.exportKey('raw', key));
    const { ivB64, ciphertextB64 } = await encryptRawWithAesKey(payloadObj, key, 'aegis-drop-v1');
    return {
      keyB64Url: bytesToBase64Url(rawKey),
      iv: ivB64,
      ciphertext: ciphertextB64,
    };
  }

  async function decryptEphemeral(ivB64, ciphertextB64, keyB64Url) {
    const key = await global.crypto.subtle.importKey(
      'raw',
      base64UrlToBytes(keyB64Url),
      { name: 'AES-GCM', length: 256 },
      false,
      ['decrypt']
    );
    return decryptRawWithAesKey(ivB64, ciphertextB64, key, 'aegis-drop-v1');
  }

  /**
   * Génère une phrase de passe Diceware française via CSPRNG natif.
   */
  function generatePassphrase(options = {}) {
    const wordCount = Math.max(3, Math.min(10, Number(options.wordCount) || 5));
    const separator = typeof options.separator === 'string' ? options.separator : '-';
    const capitalize = Boolean(options.capitalize);
    const includeNumber = options.includeNumber !== false;

    const words = [];
    for (let i = 0; i < wordCount; i += 1) {
      let w = FR_WORDLIST[randomInt(FR_WORDLIST.length)];
      if (capitalize) {
        w = w.charAt(0).toUpperCase() + w.slice(1);
      }
      words.push(w);
    }

    if (includeNumber) {
      words.push(String(randomInt(90) + 10));
    }

    const phrase = words.join(separator);
    const entropyBits = Math.round(wordCount * Math.log2(FR_WORDLIST.length) + (includeNumber ? Math.log2(90) : 0));
    return { passphrase: phrase, entropyBits };
  }

  /**
   * Tire un entier uniforme dans [0, maxExclusive[ via rejection sampling sans biais modulo.
   * @param {number} maxExclusive
   * @returns {number}
   */
  function randomInt(maxExclusive) {
    assertAvailable();
    if (!Number.isInteger(maxExclusive) || maxExclusive <= 0 || maxExclusive > 0xffffffff) {
      throw new Error('Borne aléatoire invalide.');
    }
    const limit = Math.floor(0x100000000 / maxExclusive) * maxExclusive;
    const buf = new Uint32Array(1);
    let value;
    do {
      global.crypto.getRandomValues(buf);
      value = buf[0];
    } while (value >= limit);
    return value % maxExclusive;
  }

  /**
   * Génère un mot de passe robuste via CSPRNG natif.
   * Garantit au moins un caractère de chaque classe activée puis mélange via Fisher-Yates.
   * @param {object} [options]
   * @returns {string}
   */
  function generatePassword(options = {}) {
    const config = {
      length: Math.max(8, Math.min(128, Number(options.length) || 20)),
      lowercase: options.lowercase !== false,
      uppercase: options.uppercase !== false,
      digits: options.digits !== false,
      symbols: options.symbols !== false,
      excludeAmbiguous: Boolean(options.excludeAmbiguous),
    };

    const activePools = [];
    ['lowercase', 'uppercase', 'digits', 'symbols'].forEach((key) => {
      if (!config[key]) return;
      let pool = CHARSETS[key];
      if (config.excludeAmbiguous) {
        pool = pool.replace(CHARSETS.ambiguous, '');
      }
      if (pool.length > 0) {
        activePools.push(pool);
      }
    });

    if (activePools.length === 0) {
      throw new Error('Sélectionnez au moins un jeu de caractères pour générer un mot de passe.');
    }

    const fullPool = activePools.join('');
    const chars = [];

    // Assure la présence d'au moins un caractère par jeu activé
    activePools.forEach((pool) => {
      chars.push(pool[randomInt(pool.length)]);
    });

    while (chars.length < config.length) {
      chars.push(fullPool[randomInt(fullPool.length)]);
    }

    // Mélange cryptographique de Fisher-Yates
    for (let i = chars.length - 1; i > 0; i -= 1) {
      const j = randomInt(i + 1);
      const tmp = chars[i];
      chars[i] = chars[j];
      chars[j] = tmp;
    }

    return chars.join('');
  }

  /**
   * Estime la robustesse et l'entropie (en bits) d'un mot de passe.
   * @param {string} password
   * @returns {{ score: number, entropyBits: number, label: string, level: string, advice: string }}
   */
  function evaluatePasswordStrength(password) {
    if (!password || typeof password !== 'string') {
      return {
        score: 0,
        entropyBits: 0,
        label: 'Vide',
        level: 'weak',
        advice: 'Saisissez un mot de passe ou utilisez le générateur cryptographique.',
      };
    }

    let poolSize = 0;
    if (/[a-z]/.test(password)) poolSize += 26;
    if (/[A-Z]/.test(password)) poolSize += 26;
    if (/[0-9]/.test(password)) poolSize += 10;
    if (/[^a-zA-Z0-9]/.test(password)) poolSize += 32;

    const rawEntropy = poolSize > 0 ? password.length * Math.log2(poolSize) : 0;

    // Pénalités simples pour motifs répétitifs évidents
    let penalty = 0;
    if (/(.)\1{2,}/.test(password)) penalty += 10;
    if (/^(1234|abcd|qwerty|azerty|password|admin)/i.test(password)) penalty += 25;

    const entropyBits = Math.max(0, Math.round(rawEntropy - penalty));

    if (password.length < 8 || entropyBits < 36) {
      return {
        score: 1,
        entropyBits,
        label: 'Faible',
        level: 'weak',
        advice: 'Allongez le mot de passe (14+ caractères) et variez les types de caractères.',
      };
    }
    if (entropyBits < 56) {
      return {
        score: 2,
        entropyBits,
        label: 'Modéré',
        level: 'fair',
        advice: 'Ajoutez des symboles ou augmentez la longueur pour un niveau défensif.',
      };
    }
    if (entropyBits < 80) {
      return {
        score: 3,
        entropyBits,
        label: 'Fort',
        level: 'good',
        advice: 'Bonne résistance contre les attaques par force brute hors-ligne.',
      };
    }
    return {
      score: 4,
      entropyBits,
      label: 'Robuste',
      level: 'strong',
      advice: 'Entropie élevée conforme aux recommandations défensives Artémis Security.',
    };
  }

  const AegisCrypto = Object.freeze({
    DEFAULTS,
    isAvailable,
    randomBytes,
    generateUUID,
    bytesToBase64,
    base64ToBytes,
    deriveKey,
    deriveAuthKey,
    validateEnvelope,
    encryptWithKey,
    decryptWithKey,
    encryptJSON,
    decryptJSON,
    sha256Hex,
    sha1Hex,
    checkPwnedPassword,
    generateRsaKeyPair,
    generateRawAesKey,
    wrapTeamKeyForPublicKey,
    unwrapTeamKeyWithPrivateKey,
    encryptRawWithAesKey,
    decryptRawWithAesKey,
    encryptEphemeral,
    decryptEphemeral,
    generatePassword,
    generatePassphrase,
    evaluatePasswordStrength,
  });

  global.AegisCrypto = AegisCrypto;
})(typeof window !== 'undefined' ? window : globalThis);
