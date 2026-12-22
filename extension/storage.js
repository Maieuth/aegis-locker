/**
 * Aegis · par Artémis Security (Extension Manifest V3)
 * Gestionnaire de stockage du coffre pour extension navigateur :
 * - chrome.storage.local   : stocke UNIQUEMENT l'enveloppe chiffrée AES-256-GCM (format .aegis.json).
 * - chrome.storage.session : conserve la session active en RAM uniquement (jamais sur disque,
 *   purgée à la fermeture du navigateur, sur verrouillage manuel ou via l'alarme d'inactivité).
 */
(function (global) {
  'use strict';

  const VAULT_STORAGE_KEY = 'aegis_ext_vault_v1';
  const SESSION_STORAGE_KEY = 'aegis_ext_session_v1';
  const PREFS_STORAGE_KEY = 'aegis_ext_prefs_v1';
  const SERVER_SESSION_KEY = 'aegis_ext_server_v1';
  const DEFAULT_SERVER_URL = 'http://localhost/aegis-locker/public/';

  const CATEGORIES = Object.freeze({
    identifiant: 'Identifiant web',
    cle_api: 'Clé API / Jeton',
    acces_infra: 'Accès infrastructure',
    certificat: 'Certificat / Clé',
    note_securisee: 'Note sécurisée',
  });

  let activeVault = null;
  let activeKey = null;
  let activeKdfMeta = null;

  function getCrypto() {
    return global.AegisCrypto;
  }

  async function localGet(key) {
    const res = await chrome.storage.local.get(key);
    return res ? res[key] : undefined;
  }

  async function localSet(key, value) {
    await chrome.storage.local.set({ [key]: value });
  }

  async function localRemove(key) {
    await chrome.storage.local.remove(key);
  }

  async function sessionGet(key) {
    if (!chrome.storage || !chrome.storage.session) return undefined;
    const res = await chrome.storage.session.get(key);
    return res ? res[key] : undefined;
  }

  async function sessionSet(key, value) {
    if (!chrome.storage || !chrome.storage.session) return;
    await chrome.storage.session.set({ [key]: value });
  }

  async function notifyBackground(message) {
    try {
      await chrome.runtime.sendMessage(message);
    } catch (_err) {
      // Service worker potentiellement en cours de réveil
    }
  }

  function normalizeServerUrl(url) {
    const raw = String(url || '').trim();
    if (!raw) return DEFAULT_SERVER_URL;
    try {
      const parsed = new URL(raw);
      if (parsed.protocol !== 'https:' && parsed.hostname !== 'localhost' && parsed.hostname !== '127.0.0.1') {
        throw new Error('Utilisez HTTPS pour tout serveur distant (HTTP toléré uniquement sur localhost).');
      }
      return parsed.href.replace(/\/+$/, '') + '/';
    } catch (err) {
      throw new Error(err.message || 'URL de serveur Aegis invalide.');
    }
  }

  async function getPreferences() {
    const saved = (await localGet(PREFS_STORAGE_KEY)) || {};
    return {
      autoLockMinutes: Math.max(1, Math.min(60, Number(saved.autoLockMinutes) || 5)),
      serverUrl: saved.serverUrl || DEFAULT_SERVER_URL,
    };
  }

  async function savePreferences(prefs) {
    const current = await getPreferences();
    const next = {
      autoLockMinutes: Math.max(
        1,
        Math.min(60, Number(prefs.autoLockMinutes ?? current.autoLockMinutes) || 5)
      ),
      serverUrl:
        prefs.serverUrl !== undefined
          ? normalizeServerUrl(prefs.serverUrl)
          : current.serverUrl,
    };
    await localSet(PREFS_STORAGE_KEY, next);
    if (isUnlocked()) {
      await notifyBackground({ type: 'AEGIS_SCHEDULE_AUTOLOCK', minutes: next.autoLockMinutes });
    }
    return next;
  }

  async function getServerSession() {
    return (await sessionGet(SERVER_SESSION_KEY)) || null;
  }

  async function serverApi(endpoint, options = {}) {
    const prefs = await getPreferences();
    const srvSession = await getServerSession();
    const headers = {
      Accept: 'application/json',
      ...(options.body ? { 'Content-Type': 'application/json' } : {}),
      ...(srvSession && srvSession.token ? { Authorization: `Bearer ${srvSession.token}` } : {}),
      ...(options.headers || {}),
    };
    const res = await fetch(prefs.serverUrl + endpoint, {
      ...options,
      headers,
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      throw new Error(data.message || `Erreur serveur Aegis (HTTP ${res.status}).`);
    }
    return data;
  }

  async function serverLoginAndPull(email, masterPassword) {
    const cleanEmail = String(email || '').trim().toLowerCase();
    if (!cleanEmail || !masterPassword) {
      throw new Error('E-mail et mot de passe maître requis.');
    }
    const authKey = await getCrypto().deriveAuthKey(masterPassword, cleanEmail);
    const loginRes = await serverApi('api/auth.php?action=login', {
      method: 'POST',
      body: JSON.stringify({ email: cleanEmail, auth_key: authKey }),
    });

    await sessionSet(SERVER_SESSION_KEY, {
      email: loginRes.user.email,
      token: loginRes.session.token,
      revision: null,
    });

    const vaultRes = await serverApi('api/vault.php', { method: 'GET' });
    if (vaultRes.has_vault && vaultRes.vault && getCrypto().validateEnvelope(vaultRes.vault.envelope)) {
      await localSet(VAULT_STORAGE_KEY, vaultRes.vault.envelope);
      await sessionSet(SERVER_SESSION_KEY, {
        email: loginRes.user.email,
        token: loginRes.session.token,
        revision: Number(vaultRes.vault.revision),
      });
      await unlock(masterPassword);
      return { email: loginRes.user.email, pulled: true, revision: vaultRes.vault.revision };
    }
    return { email: loginRes.user.email, pulled: false, revision: null };
  }

  async function serverPush() {
    const envelope = await localGet(VAULT_STORAGE_KEY);
    if (!getCrypto().validateEnvelope(envelope)) {
      throw new Error('Aucun coffre local chiffré à envoyer.');
    }
    const srvSession = await getServerSession();
    if (!srvSession || !srvSession.token) {
      throw new Error('Connectez-vous d’abord au serveur Aegis.');
    }
    const res = await serverApi('api/vault.php', {
      method: 'PUT',
      body: JSON.stringify({
        name: activeVault ? activeVault.name : 'Coffre Aegis',
        envelope,
        expected_revision: srvSession.revision,
      }),
    });
    await sessionSet(SERVER_SESSION_KEY, {
      ...srvSession,
      revision: Number(res.revision),
    });
    return res;
  }

  async function serverLogout() {
    try {
      await serverApi('api/auth.php?action=logout', { method: 'POST', body: '{}' });
    } catch (_err) {
      // Ignorer si hors-ligne
    }
    if (chrome.storage && chrome.storage.session) {
      await chrome.storage.session.remove(SERVER_SESSION_KEY);
    }
  }

  async function syncRamSession() {
    if (!activeVault || !activeKey || !activeKdfMeta) return;
    const rawKeyB64 = await getCrypto().exportRawKeyBase64(activeKey);
    await sessionSet(SESSION_STORAGE_KEY, {
      vault: activeVault,
      rawKeyB64,
      kdfMeta: activeKdfMeta,
    });
    const prefs = await getPreferences();
    await notifyBackground({ type: 'AEGIS_SCHEDULE_AUTOLOCK', minutes: prefs.autoLockMinutes });
  }

  /**
   * Restaure une session déjà déverrouillée en RAM (lors de la réouverture de la popup).
   */
  async function restoreSession() {
    const saved = await sessionGet(SESSION_STORAGE_KEY);
    if (!saved || !saved.vault || !saved.rawKeyB64 || !saved.kdfMeta) {
      return false;
    }
    try {
      activeKey = await getCrypto().importRawKeyBase64(saved.rawKeyB64);
      activeVault = saved.vault;
      activeKdfMeta = saved.kdfMeta;
      const prefs = await getPreferences();
      await notifyBackground({ type: 'AEGIS_SCHEDULE_AUTOLOCK', minutes: prefs.autoLockMinutes });
      return true;
    } catch (_err) {
      await lock();
      return false;
    }
  }

  async function hasVault() {
    const env = await localGet(VAULT_STORAGE_KEY);
    return getCrypto().validateEnvelope(env);
  }

  function isUnlocked() {
    return Boolean(activeVault && activeKey && activeKdfMeta);
  }

  async function createVault(masterPassword, name = 'Coffre Aegis') {
    if (typeof masterPassword !== 'string' || masterPassword.length < 8) {
      throw new Error('Le mot de passe maître doit contenir au moins 8 caractères.');
    }
    const now = new Date().toISOString();
    const data = {
      vaultId: getCrypto().generateUUID(),
      name: String(name || 'Coffre Aegis').trim(),
      createdAt: now,
      updatedAt: now,
      revision: 1,
      entries: [],
    };
    const { envelope, key, saltB64, iterations } = await getCrypto().encryptJSON(
      data,
      masterPassword,
      { extractable: true }
    );
    await localSet(VAULT_STORAGE_KEY, envelope);
    activeVault = data;
    activeKey = key;
    activeKdfMeta = { saltB64, iterations };
    await syncRamSession();
    return data;
  }

  async function unlock(masterPassword) {
    const envelope = await localGet(VAULT_STORAGE_KEY);
    if (!getCrypto().validateEnvelope(envelope)) {
      throw new Error('Aucun coffre chiffré trouvé dans l’extension.');
    }
    const { data, key, saltB64, iterations } = await getCrypto().decryptJSON(
      envelope,
      masterPassword,
      { extractable: true }
    );
    activeVault = data;
    activeKey = key;
    activeKdfMeta = { saltB64, iterations };
    await syncRamSession();
    return data;
  }

  async function lock() {
    activeVault = null;
    activeKey = null;
    activeKdfMeta = null;
    await notifyBackground({ type: 'AEGIS_LOCK_NOW' });
  }

  async function persistVault() {
    if (!isUnlocked()) throw new Error('Coffre verrouillé.');
    activeVault.updatedAt = new Date().toISOString();
    activeVault.revision = (Number(activeVault.revision) || 0) + 1;
    const envelope = await getCrypto().encryptWithKey(activeVault, activeKey, activeKdfMeta);
    await localSet(VAULT_STORAGE_KEY, envelope);
    await syncRamSession();
  }

  function extractHostname(urlStr) {
    if (!urlStr) return '';
    try {
      const normalized = /^https?:\/\//i.test(urlStr) ? urlStr : `https://${urlStr}`;
      return new URL(normalized).hostname.toLowerCase().replace(/^www\./, '');
    } catch (_err) {
      return '';
    }
  }

  function listEntries(query = '', currentHostname = '') {
    if (!isUnlocked()) return [];
    const q = String(query || '').trim().toLowerCase();
    const host = String(currentHostname || '').toLowerCase().replace(/^www\./, '');

    return activeVault.entries
      .filter((entry) => {
        if (!q) return true;
        const text = [entry.title, entry.username, entry.url, ...(entry.tags || [])]
          .join(' ')
          .toLowerCase();
        return text.includes(q);
      })
      .map((entry) => {
        const entryHost = extractHostname(entry.url);
        const matchesSite = Boolean(host && entryHost && (entryHost === host || host.endsWith(`.${entryHost}`)));
        return { ...entry, matchesSite };
      })
      .sort((a, b) => {
        if (a.matchesSite !== b.matchesSite) return a.matchesSite ? -1 : 1;
        if (Boolean(a.favorite) !== Boolean(b.favorite)) return a.favorite ? -1 : 1;
        return new Date(b.updatedAt || 0).getTime() - new Date(a.updatedAt || 0).getTime();
      });
  }

  async function addEntry(input) {
    if (!isUnlocked()) throw new Error('Coffre verrouillé.');
    const title = String(input.title || '').trim();
    if (!title) throw new Error('Le titre est obligatoire.');
    const now = new Date().toISOString();
    const entry = {
      id: getCrypto().generateUUID(),
      title,
      category: CATEGORIES[input.category] ? input.category : 'identifiant',
      username: String(input.username || '').trim(),
      secret: String(input.secret || ''),
      totpSecret: String(input.totpSecret || '').trim(),
      url: String(input.url || '').trim(),
      tags: [],
      notes: String(input.notes || '').trim(),
      favorite: false,
      createdAt: now,
      updatedAt: now,
    };
    activeVault.entries.unshift(entry);
    await persistVault();
    return entry;
  }

  async function deleteEntry(id) {
    if (!isUnlocked()) throw new Error('Coffre verrouillé.');
    activeVault.entries = activeVault.entries.filter((e) => e.id !== id);
    await persistVault();
  }

  async function exportEncryptedBackup() {
    const envelope = await localGet(VAULT_STORAGE_KEY);
    if (!getCrypto().validateEnvelope(envelope)) {
      throw new Error('Aucun coffre à exporter.');
    }
    const dateStamp = new Date().toISOString().slice(0, 10);
    return {
      filename: `aegis-extension-${dateStamp}.aegis.json`,
      content: JSON.stringify(envelope, null, 2),
    };
  }

  async function importEncryptedBackup(jsonText) {
    let parsed;
    try {
      parsed = JSON.parse(jsonText);
    } catch (_err) {
      throw new Error('Fichier JSON invalide.');
    }
    if (!getCrypto().validateEnvelope(parsed)) {
      throw new Error('Ce fichier n’est pas une enveloppe chiffrée Aegis valide.');
    }
    await lock();
    await localSet(VAULT_STORAGE_KEY, parsed);
    return true;
  }

  async function destroyVault() {
    await lock();
    await localRemove(VAULT_STORAGE_KEY);
  }

  global.AegisExtVault = Object.freeze({
    CATEGORIES,
    restoreSession,
    hasVault,
    isUnlocked,
    createVault,
    unlock,
    lock,
    listEntries,
    addEntry,
    deleteEntry,
    exportEncryptedBackup,
    importEncryptedBackup,
    destroyVault,
    getPreferences,
    savePreferences,
    getServerSession,
    serverLoginAndPull,
    serverPush,
    serverLogout,
  });
})(window);
