/**
 * Aegis · par Artémis Security
 * Gestionnaire du coffre-fort local (Zero-Knowledge).
 *
 * - Les secrets déchiffrés et la clé AES dérivée résident uniquement en mémoire vive.
 * - Seule l'enveloppe chiffrée AES-256-GCM est persistée dans localStorage.
 * - Chaque écriture génère un nouvel IV aléatoire de 96 bits.
 */
(function (global) {
  'use strict';

  const STORAGE_KEY = 'aegis_locker_vault_v1';
  const SETTINGS_KEY = 'aegis_locker_prefs_v1';

  const CATEGORIES = Object.freeze({
    identifiant: { id: 'identifiant', label: 'Identifiant web' },
    cle_api: { id: 'cle_api', label: 'Clé API / Jeton' },
    acces_infra: { id: 'acces_infra', label: 'Accès infrastructure' },
    certificat: { id: 'certificat', label: 'Certificat / Clé' },
    note_securisee: { id: 'note_securisee', label: 'Note sécurisée' },
  });

  // État sensible conservé uniquement dans la closure (jamais sérialisé en clair)
  let sessionKey = null;
  let sessionKdfMeta = null;
  let sessionVault = null;

  // État de synchronisation serveur (aucun secret stocké ici)
  let syncState = {
    connected: false,
    user: null,
    serverRevision: null,
    lastSyncAt: null,
    auditLogs: [],
  };

  async function apiRequest(path, options = {}) {
    const res = await fetch(path, {
      credentials: 'same-origin',
      headers: {
        Accept: 'application/json',
        ...(options.body ? { 'Content-Type': 'application/json' } : {}),
        ...(options.headers || {}),
      },
      ...options,
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      const err = new Error(data.message || `Erreur serveur (HTTP ${res.status}).`);
      err.status = res.status;
      err.payload = data;
      throw err;
    }
    return data;
  }

  function getCrypto() {
    if (!global.AegisCrypto) {
      throw new Error('Le module AegisCrypto n’est pas chargé.');
    }
    return global.AegisCrypto;
  }

  function readRawEnvelope() {
    const raw = global.localStorage.getItem(STORAGE_KEY);
    if (!raw) return null;
    try {
      const parsed = JSON.parse(raw);
      return getCrypto().validateEnvelope(parsed) ? parsed : null;
    } catch (_err) {
      return null;
    }
  }

  function writeRawEnvelope(envelope) {
    global.localStorage.setItem(STORAGE_KEY, JSON.stringify(envelope));
  }

  function assertUnlocked() {
    if (!sessionKey || !sessionVault || !sessionKdfMeta) {
      throw new Error('Le coffre est verrouillé. Veuillez vous authentifier.');
    }
  }

  function normalizeEntryInput(input, existing = null) {
    const now = new Date().toISOString();
    const category = CATEGORIES[input.category] ? input.category : 'identifiant';

    const rawTags = Array.isArray(input.tags)
      ? input.tags
      : String(input.tags || '')
          .split(',')
          .map((t) => t.trim())
          .filter(Boolean);

    const uniqueTags = Array.from(new Set(rawTags)).slice(0, 8);

    const title = String(input.title || '').trim();
    if (!title) {
      throw new Error('Le titre du secret est obligatoire.');
    }

    return {
      id: existing ? existing.id : getCrypto().generateUUID(),
      title,
      category,
      username: String(input.username || '').trim(),
      secret: String(input.secret || ''),
      totpSecret: String(input.totpSecret || '').trim(),
      url: String(input.url || '').trim(),
      tags: uniqueTags,
      notes: String(input.notes || '').trim(),
      favorite: Boolean(input.favorite),
      createdAt: existing ? existing.createdAt : now,
      updatedAt: now,
    };
  }

  async function persistSessionVault() {
    assertUnlocked();
    sessionVault.updatedAt = new Date().toISOString();
    sessionVault.revision = (Number(sessionVault.revision) || 0) + 1;
    const envelope = await getCrypto().encryptWithKey(sessionVault, sessionKey, sessionKdfMeta);
    writeRawEnvelope(envelope);
    if (syncState.connected) {
      try {
        await pushVaultToServer({ envelope, force: false });
      } catch (_err) {
        // La sauvegarde locale reste intacte même si la sync réseau échoue momentanément
      }
    }
    return envelope;
  }

  /**
   * Indique si une enveloppe chiffrée existe localement.
   */
  function hasVault() {
    return readRawEnvelope() !== null;
  }

  /**
   * Indique si le coffre est actuellement déverrouillé en mémoire.
   */
  function isUnlocked() {
    return Boolean(sessionKey && sessionVault);
  }

  /**
   * Retourne les métadonnées publiques (non secrètes) de l'enveloppe stockée.
   */
  async function getMetadata() {
    const envelope = readRawEnvelope();
    if (!envelope) return null;
    const fingerprint = await getCrypto().sha256Hex(JSON.stringify(envelope));
    return {
      format: envelope.format,
      version: envelope.version,
      cipher: `${envelope.cipher.algorithm} (${envelope.cipher.tagLength} bits)`,
      kdf: `${envelope.kdf.algorithm}-${envelope.kdf.hash}`,
      iterations: envelope.kdf.iterations,
      updatedAt: envelope.updatedAt || null,
      fingerprint,
      sizeBytes: new Blob([JSON.stringify(envelope)]).size,
    };
  }

  /**
   * Initialise un nouveau coffre chiffré.
   * @param {string} masterPassword
   * @param {string} [vaultName='Coffre principal']
   */
  async function createVault(masterPassword, vaultName = 'Coffre principal') {
    if (typeof masterPassword !== 'string' || masterPassword.length < 8) {
      throw new Error('Le mot de passe maître doit contenir au moins 8 caractères.');
    }

    const now = new Date().toISOString();
    const initialData = {
      vaultId: getCrypto().generateUUID(),
      name: String(vaultName || 'Coffre principal').trim() || 'Coffre principal',
      createdAt: now,
      updatedAt: now,
      revision: 1,
      entries: [],
    };

    const { envelope, key, saltB64, iterations } = await getCrypto().encryptJSON(
      initialData,
      masterPassword
    );

    writeRawEnvelope(envelope);
    sessionKey = key;
    sessionKdfMeta = { saltB64, iterations };
    sessionVault = initialData;

    return getVaultInfo();
  }

  /**
   * Déverrouille le coffre local à l'aide du mot de passe maître.
   * @param {string} masterPassword
   */
  async function unlock(masterPassword) {
    const envelope = readRawEnvelope();
    if (!envelope) {
      throw new Error('Aucun coffre local trouvé. Initialisez-en un ou importez une sauvegarde.');
    }

    const { data, key, saltB64, iterations } = await getCrypto().decryptJSON(
      envelope,
      masterPassword
    );

    if (!data || !Array.isArray(data.entries)) {
      throw new Error('Structure interne du coffre non reconnue.');
    }

    sessionKey = key;
    sessionKdfMeta = { saltB64, iterations };
    sessionVault = data;

    return getVaultInfo();
  }

  /**
   * Verrouille immédiatement le coffre et libère les secrets de la mémoire.
   */
  function lock() {
    if (sessionVault && Array.isArray(sessionVault.entries)) {
      sessionVault.entries.forEach((entry) => {
        entry.secret = '';
        entry.notes = '';
      });
      sessionVault.entries.length = 0;
    }
    sessionKey = null;
    sessionKdfMeta = null;
    sessionVault = null;
  }

  function getVaultInfo() {
    assertUnlocked();
    return {
      vaultId: sessionVault.vaultId,
      name: sessionVault.name,
      createdAt: sessionVault.createdAt,
      updatedAt: sessionVault.updatedAt,
      revision: sessionVault.revision || 1,
      totalEntries: sessionVault.entries.length,
    };
  }

  /**
   * Liste les entrées filtrées (retourne des copies défensives).
   */
  function listEntries(filters = {}) {
    assertUnlocked();
    const query = String(filters.query || '').trim().toLowerCase();
    const category = filters.category || 'all';
    const onlyFavorites = Boolean(filters.onlyFavorites);

    return sessionVault.entries
      .filter((entry) => {
        if (onlyFavorites && !entry.favorite) return false;
        if (category !== 'all' && category !== 'favorites' && entry.category !== category) {
          return false;
        }
        if (category === 'favorites' && !entry.favorite) return false;
        if (!query) return true;

        const haystack = [
          entry.title,
          entry.username,
          entry.url,
          entry.notes,
          ...(entry.tags || []),
        ]
          .join(' ')
          .toLowerCase();

        return haystack.includes(query);
      })
      .map((entry) => ({ ...entry, tags: [...(entry.tags || [])] }))
      .sort((a, b) => {
        if (a.favorite !== b.favorite) return a.favorite ? -1 : 1;
        return new Date(b.updatedAt).getTime() - new Date(a.updatedAt).getTime();
      });
  }

  function getEntry(id) {
    assertUnlocked();
    const found = sessionVault.entries.find((item) => item.id === id);
    return found ? { ...found, tags: [...(found.tags || [])] } : null;
  }

  async function addEntry(input) {
    assertUnlocked();
    const entry = normalizeEntryInput(input);
    sessionVault.entries.unshift(entry);
    await persistSessionVault();
    return { ...entry, tags: [...entry.tags] };
  }

  async function bulkAddEntries(inputs) {
    assertUnlocked();
    if (!Array.isArray(inputs) || inputs.length === 0) return 0;
    let added = 0;
    for (const item of inputs) {
      if (!item || !String(item.title || '').trim()) continue;
      sessionVault.entries.unshift(normalizeEntryInput(item));
      added += 1;
    }
    if (added > 0) {
      await persistSessionVault();
    }
    return added;
  }

  async function updateEntry(id, patch) {
    assertUnlocked();
    const index = sessionVault.entries.findIndex((item) => item.id === id);
    if (index === -1) {
      throw new Error('Entrée introuvable dans le coffre.');
    }
    const existing = sessionVault.entries[index];
    const updated = normalizeEntryInput({ ...existing, ...patch }, existing);
    sessionVault.entries[index] = updated;
    await persistSessionVault();
    return { ...updated, tags: [...updated.tags] };
  }

  async function deleteEntry(id) {
    assertUnlocked();
    const before = sessionVault.entries.length;
    sessionVault.entries = sessionVault.entries.filter((item) => item.id !== id);
    if (sessionVault.entries.length === before) {
      throw new Error('Entrée introuvable dans le coffre.');
    }
    await persistSessionVault();
    return true;
  }

  async function toggleFavorite(id) {
    assertUnlocked();
    const existing = sessionVault.entries.find((item) => item.id === id);
    if (!existing) {
      throw new Error('Entrée introuvable dans le coffre.');
    }
    return updateEntry(id, { favorite: !existing.favorite });
  }

  /**
   * Analyse la posture de sécurité des secrets stockés (audit local uniquement).
   */
  async function auditSecurity() {
    assertUnlocked();
    const cryptoApi = getCrypto();
    const entries = sessionVault.entries;

    const weakEntries = [];
    const staleEntries = [];
    const hashGroups = new Map();
    const nowMs = Date.now();
    const staleThresholdMs = 180 * 24 * 60 * 60 * 1000;

    let totalScorePoints = 0;
    let secretCount = 0;

    for (const entry of entries) {
      const ageMs = nowMs - new Date(entry.updatedAt || entry.createdAt).getTime();
      if (ageMs > staleThresholdMs) {
        staleEntries.push({ id: entry.id, title: entry.title, updatedAt: entry.updatedAt });
      }

      if (entry.secret && entry.category !== 'note_securisee') {
        secretCount += 1;
        const evalResult = cryptoApi.evaluatePasswordStrength(entry.secret);
        totalScorePoints += (evalResult.score / 4) * 100;

        if (evalResult.score <= 2) {
          weakEntries.push({
            id: entry.id,
            title: entry.title,
            label: evalResult.label,
            entropyBits: evalResult.entropyBits,
          });
        }

        const hash = await cryptoApi.sha256Hex(entry.secret);
        const list = hashGroups.get(hash) || [];
        list.push({ id: entry.id, title: entry.title });
        hashGroups.set(hash, list);
      }
    }

    const reusedGroups = [];
    let reusedCount = 0;
    hashGroups.forEach((group) => {
      if (group.length > 1) {
        reusedGroups.push(group);
        reusedCount += group.length;
      }
    });

    let globalScore = 100;
    if (secretCount > 0) {
      const avgStrength = totalScorePoints / secretCount;
      const reusePenalty = Math.min(30, reusedGroups.length * 12);
      const stalePenalty = Math.min(15, staleEntries.length * 3);
      globalScore = Math.max(0, Math.round(avgStrength - reusePenalty - stalePenalty));
    }

    const totpCount = entries.filter((e) => Boolean(e.totpSecret && String(e.totpSecret).trim())).length;

    return {
      totalEntries: entries.length,
      secretCount,
      totpCount,
      favoritesCount: entries.filter((e) => e.favorite).length,
      weakEntries,
      reusedGroups,
      reusedCount,
      staleEntries,
      globalScore,
    };
  }

  /**
   * Effectue une rotation complète du mot de passe maître (nouveau sel + nouvelle clé + nouvel IV).
   */
  async function changeMasterPassword(currentPassword, newPassword) {
    assertUnlocked();
    if (typeof newPassword !== 'string' || newPassword.length < 8) {
      throw new Error('Le nouveau mot de passe maître doit contenir au moins 8 caractères.');
    }

    const envelope = readRawEnvelope();
    if (!envelope) {
      throw new Error('Enveloppe chiffrée introuvable.');
    }

    // Vérifie le mot de passe actuel avant rotation
    await getCrypto().decryptJSON(envelope, currentPassword);

    sessionVault.updatedAt = new Date().toISOString();
    sessionVault.revision = (Number(sessionVault.revision) || 0) + 1;

    const rotated = await getCrypto().encryptJSON(sessionVault, newPassword);
    writeRawEnvelope(rotated.envelope);

    sessionKey = rotated.key;
    sessionKdfMeta = { saltB64: rotated.saltB64, iterations: rotated.iterations };

    if (syncState.connected && syncState.user && syncState.user.email) {
      const currentAuthKey = await getCrypto().deriveAuthKey(currentPassword, syncState.user.email);
      const newAuthKey = await getCrypto().deriveAuthKey(newPassword, syncState.user.email);
      await apiRequest('./api/auth.php?action=rotate_auth', {
        method: 'POST',
        body: JSON.stringify({
          current_auth_key: currentAuthKey,
          new_auth_key: newAuthKey,
          new_kdf_salt_b64: rotated.saltB64,
          envelope: rotated.envelope,
        }),
      });
      await checkServerSession();
    }

    return getVaultInfo();
  }

  /* ==========================================================================
     Synchronisation Serveur Zero-Knowledge (MySQL / PHP)
     ========================================================================== */

  function getSyncState() {
    return {
      connected: syncState.connected,
      user: syncState.user ? { ...syncState.user } : null,
      serverRevision: syncState.serverRevision,
      lastSyncAt: syncState.lastSyncAt,
      auditLogs: [...(syncState.auditLogs || [])],
    };
  }

  async function checkServerSession() {
    try {
      const data = await apiRequest('./api/auth.php?action=me', { method: 'GET' });
      syncState.connected = true;
      syncState.user = data.user || null;
      syncState.serverRevision = data.vault_meta ? Number(data.vault_meta.revision) : null;
      syncState.lastSyncAt = data.vault_meta ? data.vault_meta.updated_at : null;
      syncState.auditLogs = Array.isArray(data.audit_logs) ? data.audit_logs : [];
      return getSyncState();
    } catch (_err) {
      syncState.connected = false;
      syncState.user = null;
      syncState.serverRevision = null;
      syncState.auditLogs = [];
      return getSyncState();
    }
  }

  async function registerServerAccount({ email, displayName, masterPassword }) {
    const cleanEmail = String(email || '').trim().toLowerCase();
    if (!cleanEmail) throw new Error('Adresse e-mail requise.');
    if (!masterPassword || masterPassword.length < 8) {
      throw new Error('Mot de passe maître requis (8 caractères min.).');
    }

    const envelope = readRawEnvelope();
    const saltB64 = envelope
      ? envelope.kdf.salt
      : getCrypto().bytesToBase64(getCrypto().randomBytes(16));
    const iterations = envelope ? envelope.kdf.iterations : getCrypto().DEFAULTS.kdfIterations;
    const authKey = await getCrypto().deriveAuthKey(masterPassword, cleanEmail);

    const payload = {
      email: cleanEmail,
      display_name: String(displayName || '').trim(),
      auth_key: authKey,
      kdf_salt_b64: saltB64,
      kdf_iterations: iterations,
      vault_name: sessionVault ? sessionVault.name : 'Coffre principal',
      envelope: envelope || null,
    };

    const data = await apiRequest('./api/auth.php?action=register', {
      method: 'POST',
      body: JSON.stringify(payload),
    });

    syncState.connected = true;
    syncState.user = data.user;
    syncState.serverRevision = envelope ? 1 : null;
    syncState.lastSyncAt = new Date().toISOString();
    await checkServerSession();
    return getSyncState();
  }

  async function loginServerAccount({ email, masterPassword, pullAndUnlock = false }) {
    const cleanEmail = String(email || '').trim().toLowerCase();
    if (!cleanEmail || !masterPassword) {
      throw new Error('Renseignez votre adresse e-mail et votre mot de passe maître.');
    }

    const authKey = await getCrypto().deriveAuthKey(masterPassword, cleanEmail);
    const data = await apiRequest('./api/auth.php?action=login', {
      method: 'POST',
      body: JSON.stringify({ email: cleanEmail, auth_key: authKey }),
    });

    if (data.status === 'mfa_required') {
      return {
        mfaRequired: true,
        mfaTicket: data.mfa_ticket,
        email: cleanEmail,
        sync: getSyncState(),
        pulled: false,
      };
    }

    syncState.connected = true;
    syncState.user = data.user;
    await checkServerSession();

    if (pullAndUnlock) {
      const pulled = await pullVaultFromServer(masterPassword);
      return { mfaRequired: false, sync: getSyncState(), pulled };
    }
    return { mfaRequired: false, sync: getSyncState(), pulled: false };
  }

  async function verifyServerMfa({ mfaTicket, code, masterPassword = null, pullAndUnlock = false }) {
    const data = await apiRequest('./api/auth.php?action=verify_mfa', {
      method: 'POST',
      body: JSON.stringify({ mfa_ticket: mfaTicket, code }),
    });
    syncState.connected = true;
    syncState.user = data.user;
    await checkServerSession();

    if (pullAndUnlock && masterPassword) {
      const pulled = await pullVaultFromServer(masterPassword);
      return { sync: getSyncState(), pulled };
    }
    return { sync: getSyncState(), pulled: false };
  }

  /* ==========================================================================
     2FA TOTP du compte serveur (NIS2 MFA)
     ========================================================================== */

  async function getMfaStatus() {
    return apiRequest('./api/totp_account.php?action=status', { method: 'GET' });
  }

  async function setupMfa() {
    return apiRequest('./api/totp_account.php?action=setup', { method: 'POST', body: '{}' });
  }

  async function confirmMfa(code) {
    return apiRequest('./api/totp_account.php?action=confirm', {
      method: 'POST',
      body: JSON.stringify({ code }),
    });
  }

  async function disableMfa(code) {
    return apiRequest('./api/totp_account.php?action=disable', {
      method: 'POST',
      body: JSON.stringify({ code }),
    });
  }

  /* ==========================================================================
     Coffres partagés d'équipe Zero-Knowledge (RSA-OAEP-2048 + AES-256-GCM)
     ========================================================================== */

  let cachedTeamState = {
    hasKeypair: false,
    publicKeySpkiB64: null,
    privateKeyPkcs8B64: null,
    teams: [],
  };

  async function fetchTeams() {
    assertUnlocked();
    const data = await apiRequest('./api/teams.php?action=list', { method: 'GET' });
    cachedTeamState.hasKeypair = Boolean(data.has_keypair);
    cachedTeamState.publicKeySpkiB64 = data.public_key_spki_b64 || null;
    cachedTeamState.privateKeyPkcs8B64 = null;

    if (cachedTeamState.hasKeypair && data.enc_private_key_json) {
      const privPayload = await getCrypto().decryptWithKey(data.enc_private_key_json, sessionKey);
      cachedTeamState.privateKeyPkcs8B64 = privPayload.privateKeyPkcs8B64;
    }

    const decodedTeams = [];
    for (const team of data.teams || []) {
      let teamKey = null;
      let entries = [];
      if (cachedTeamState.privateKeyPkcs8B64 && team.wrapped_team_key_b64) {
        try {
          teamKey = await getCrypto().unwrapTeamKeyWithPrivateKey(
            team.wrapped_team_key_b64,
            cachedTeamState.privateKeyPkcs8B64
          );
          if (team.iv_b64 && team.encrypted_blob) {
            const plain = await getCrypto().decryptRawWithAesKey(team.iv_b64, team.encrypted_blob, teamKey);
            entries = Array.isArray(plain.entries) ? plain.entries : [];
          }
        } catch (_err) {
          entries = [];
        }
      }
      decodedTeams.push({ ...team, _teamKey: teamKey, entries });
    }

    cachedTeamState.teams = decodedTeams;
    return {
      hasKeypair: cachedTeamState.hasKeypair,
      teams: decodedTeams.map((t) => ({
        id: t.id,
        name: t.name,
        role: t.role,
        revision: t.revision,
        updated_at: t.updated_at,
        members: t.members,
        entries: t.entries,
      })),
    };
  }

  async function initializeTeamKeypair() {
    assertUnlocked();
    const kp = await getCrypto().generateRsaKeyPair();
    const encPriv = await getCrypto().encryptWithKey(
      { privateKeyPkcs8B64: kp.privateKeyPkcs8B64 },
      sessionKey,
      sessionKdfMeta
    );
    await apiRequest('./api/teams.php?action=publish_keys', {
      method: 'POST',
      body: JSON.stringify({
        public_key_spki_b64: kp.publicKeySpkiB64,
        enc_private_key: encPriv,
      }),
    });
    return fetchTeams();
  }

  async function createSharedTeam(name) {
    assertUnlocked();
    if (!cachedTeamState.publicKeySpkiB64) {
      throw new Error('Activez d’abord votre paire de clés RSA-OAEP d’équipe.');
    }
    const teamKey = await getCrypto().generateRawAesKey();
    const wrapped = await getCrypto().wrapTeamKeyForPublicKey(teamKey, cachedTeamState.publicKeySpkiB64);
    const enc = await getCrypto().encryptRawWithAesKey({ entries: [] }, teamKey);
    await apiRequest('./api/teams.php?action=create', {
      method: 'POST',
      body: JSON.stringify({
        name,
        wrapped_team_key_b64: wrapped,
        iv_b64: enc.ivB64,
        encrypted_blob: enc.ciphertextB64,
      }),
    });
    return fetchTeams();
  }

  async function addTeamMember(teamId, email, role = 'editor') {
    assertUnlocked();
    const team = cachedTeamState.teams.find((t) => t.id === teamId);
    if (!team || !team._teamKey) {
      throw new Error('Clé d’équipe indisponible en mémoire.');
    }
    const pubData = await apiRequest(
      `./api/teams.php?action=pubkey&email=${encodeURIComponent(email.trim().toLowerCase())}`,
      { method: 'GET' }
    );
    const wrappedForMember = await getCrypto().wrapTeamKeyForPublicKey(
      team._teamKey,
      pubData.public_key_spki_b64
    );
    await apiRequest('./api/teams.php?action=add_member', {
      method: 'POST',
      body: JSON.stringify({
        team_id: teamId,
        user_id: pubData.user_id,
        role,
        wrapped_team_key_b64: wrappedForMember,
      }),
    });
    return fetchTeams();
  }

  async function revokeTeamMember(teamId, userId) {
    await apiRequest('./api/teams.php?action=revoke_member', {
      method: 'POST',
      body: JSON.stringify({ team_id: teamId, user_id: userId }),
    });
    return fetchTeams();
  }

  async function addTeamSecret(teamId, entryInput) {
    assertUnlocked();
    const team = cachedTeamState.teams.find((t) => t.id === teamId);
    if (!team || !team._teamKey) {
      throw new Error('Coffre d’équipe introuvable.');
    }
    const entry = normalizeEntryInput(entryInput);
    const nextEntries = [entry, ...(team.entries || [])];
    const enc = await getCrypto().encryptRawWithAesKey({ entries: nextEntries }, team._teamKey);
    await apiRequest('./api/teams.php?action=sync_vault', {
      method: 'PUT',
      body: JSON.stringify({
        team_id: teamId,
        iv_b64: enc.ivB64,
        encrypted_blob: enc.ciphertextB64,
      }),
    });
    return fetchTeams();
  }

  async function deleteTeamSecret(teamId, entryId) {
    assertUnlocked();
    const team = cachedTeamState.teams.find((t) => t.id === teamId);
    if (!team || !team._teamKey) {
      throw new Error('Coffre d’équipe introuvable.');
    }
    const nextEntries = (team.entries || []).filter((e) => e.id !== entryId);
    const enc = await getCrypto().encryptRawWithAesKey({ entries: nextEntries }, team._teamKey);
    await apiRequest('./api/teams.php?action=sync_vault', {
      method: 'PUT',
      body: JSON.stringify({
        team_id: teamId,
        iv_b64: enc.ivB64,
        encrypted_blob: enc.ciphertextB64,
      }),
    });
    return fetchTeams();
  }

  async function logoutServerAccount() {
    try {
      await apiRequest('./api/auth.php?action=logout', { method: 'POST', body: '{}' });
    } finally {
      syncState = {
        connected: false,
        user: null,
        serverRevision: null,
        lastSyncAt: null,
        auditLogs: [],
      };
    }
    return getSyncState();
  }

  async function pushVaultToServer(options = {}) {
    const envelope = options.envelope || readRawEnvelope();
    if (!envelope) {
      throw new Error('Aucun coffre local chiffré à synchroniser.');
    }
    const body = {
      name: sessionVault ? sessionVault.name : 'Coffre principal',
      envelope,
      expected_revision: syncState.serverRevision,
      force: Boolean(options.force),
    };
    const data = await apiRequest('./api/vault.php', {
      method: 'PUT',
      body: JSON.stringify(body),
    });
    syncState.serverRevision = Number(data.revision);
    syncState.lastSyncAt = data.updated_at || new Date().toISOString();
    return data;
  }

  async function pullVaultFromServer(masterPassword = null) {
    const data = await apiRequest('./api/vault.php', { method: 'GET' });
    if (!data.has_vault || !data.vault || !getCrypto().validateEnvelope(data.vault.envelope)) {
      return false;
    }
    writeRawEnvelope(data.vault.envelope);
    syncState.serverRevision = Number(data.vault.revision);
    syncState.lastSyncAt = data.vault.updated_at;
    if (masterPassword) {
      await unlock(masterPassword);
    }
    return true;
  }

  /**
   * Exporte l'enveloppe chiffrée (jamais de données en clair).
   */
  function exportEncryptedBackup() {
    const envelope = readRawEnvelope();
    if (!envelope) {
      throw new Error('Aucun coffre chiffré à exporter.');
    }
    const dateStamp = new Date().toISOString().slice(0, 10);
    return {
      filename: `aegis-backup-${dateStamp}.aegis.json`,
      content: JSON.stringify(envelope, null, 2),
    };
  }

  /**
   * Importe une enveloppe chiffrée .aegis.json validée et verrouille la session.
   * @param {string} jsonText
   */
  function importEncryptedBackup(jsonText) {
    let parsed;
    try {
      parsed = JSON.parse(jsonText);
    } catch (_err) {
      throw new Error('Le fichier sélectionné n’est pas un JSON valide.');
    }
    if (!getCrypto().validateEnvelope(parsed)) {
      throw new Error('Le fichier ne correspond pas à une enveloppe chiffrée Aegis valide.');
    }
    lock();
    writeRawEnvelope(parsed);
    return true;
  }

  /**
   * Purge définitivement le coffre local.
   */
  function destroyVault() {
    lock();
    global.localStorage.removeItem(STORAGE_KEY);
  }

  /**
   * Lit / sauvegarde les préférences non sensibles (ex. délai de verrouillage auto).
   */
  function getPreferences() {
    try {
      const saved = JSON.parse(global.localStorage.getItem(SETTINGS_KEY) || '{}');
      return {
        autoLockMinutes: Math.max(1, Math.min(60, Number(saved.autoLockMinutes) || 5)),
        clipboardClearSeconds: Math.max(
          0,
          Math.min(120, Number(saved.clipboardClearSeconds ?? 30))
        ),
      };
    } catch (_err) {
      return { autoLockMinutes: 5, clipboardClearSeconds: 30 };
    }
  }

  function savePreferences(prefs) {
    const current = getPreferences();
    const next = {
      autoLockMinutes: Math.max(
        1,
        Math.min(60, Number(prefs.autoLockMinutes ?? current.autoLockMinutes) || 5)
      ),
      clipboardClearSeconds: Math.max(
        0,
        Math.min(120, Number(prefs.clipboardClearSeconds ?? current.clipboardClearSeconds))
      ),
    };
    global.localStorage.setItem(SETTINGS_KEY, JSON.stringify(next));
    return next;
  }

  const AegisVault = Object.freeze({
    CATEGORIES,
    hasVault,
    isUnlocked,
    getMetadata,
    createVault,
    unlock,
    lock,
    getVaultInfo,
    listEntries,
    getEntry,
    addEntry,
    bulkAddEntries,
    updateEntry,
    deleteEntry,
    toggleFavorite,
    auditSecurity,
    changeMasterPassword,
    exportEncryptedBackup,
    importEncryptedBackup,
    destroyVault,
    getPreferences,
    savePreferences,
    getSyncState,
    checkServerSession,
    registerServerAccount,
    loginServerAccount,
    verifyServerMfa,
    logoutServerAccount,
    pushVaultToServer,
    pullVaultFromServer,
    getMfaStatus,
    setupMfa,
    confirmMfa,
    disableMfa,
    fetchTeams,
    initializeTeamKeypair,
    createSharedTeam,
    addTeamMember,
    revokeTeamMember,
    addTeamSecret,
    deleteTeamSecret,
  });

  global.AegisVault = AegisVault;
})(typeof window !== 'undefined' ? window : globalThis);
