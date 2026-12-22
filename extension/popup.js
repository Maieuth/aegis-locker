/**
 * Aegis · par Artémis Security (Extension Manifest V3)
 * Contrôleur de la popup : déverrouillage, recherche, autofill défensif, générateur et sync .aegis.json.
 */
(function () {
  'use strict';

  const CryptoAPI = window.AegisCrypto;
  const TotpAPI = window.AegisTOTP;
  const VaultAPI = window.AegisExtVault;
  const $ = (id) => document.getElementById(id);

  const state = {
    activeTabId: null,
    activeUrl: '',
    activeTitle: '',
    activeHostname: '',
    serverUrl: 'http://localhost/aegis-locker/public/',
    search: '',
    lastGenerated: '',
  };

  /**
   * Demande dynamiquement la permission d'hôte optionnelle (https://<domaine>/*)
   * SANS aucun `await` préalable afin de préserver le geste utilisateur (MV3).
   */
  function requestHttpsOriginPermissionSync(rawUrl) {
    try {
      const parsed = new URL(String(rawUrl || '').trim());
      if (parsed.protocol !== 'https:') {
        return Promise.resolve(true);
      }
      if (!chrome.permissions || typeof chrome.permissions.request !== 'function') {
        return Promise.resolve(true);
      }
      return chrome.permissions.request({ origins: [`${parsed.origin}/*`] });
    } catch (_err) {
      return Promise.resolve(false);
    }
  }

  function escapeHtml(val) {
    return String(val ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  let bannerTimer = null;
  function showBanner(msg, type = 'ok') {
    const el = $('status-banner');
    el.textContent = msg;
    el.dataset.type = type;
    el.classList.remove('hidden');
    if (bannerTimer) clearTimeout(bannerTimer);
    bannerTimer = setTimeout(() => el.classList.add('hidden'), 3200);
  }

  function showError(id, msg) {
    const el = $(id);
    if (!msg) {
      el.textContent = '';
      el.classList.add('hidden');
      return;
    }
    el.textContent = msg;
    el.classList.remove('hidden');
  }

  async function detectActiveTab() {
    try {
      const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
      if (!tab || !tab.url) return;
      const parsed = new URL(tab.url);
      if (parsed.protocol === 'http:' || parsed.protocol === 'https:') {
        state.activeTabId = tab.id;
        state.activeUrl = parsed.origin + parsed.pathname;
        state.activeTitle = tab.title || parsed.hostname;
        state.activeHostname = parsed.hostname;
        $('active-site-label').textContent = `Site actif : ${parsed.hostname}`;
      } else {
        $('active-site-label').textContent = 'Onglet interne du navigateur';
      }
    } catch (_err) {
      $('active-site-label').textContent = 'Onglet actif indisponible';
    }
  }

  /**
   * Injection défensive sur action explicite de l'utilisateur :
   * vérifie le hostname courant avant de renseigner identifiant & mot de passe.
   */
  async function autofillActiveTab(entry) {
    if (!state.activeTabId || !state.activeHostname) {
      showBanner('Aucun site web remplissable sur cet onglet.', 'error');
      return;
    }

    try {
      const results = await chrome.scripting.executeScript({
        target: { tabId: state.activeTabId },
        args: [entry.username || '', entry.secret || '', state.activeHostname],
        func: (username, password, expectedHost) => {
          if (window.location.hostname !== expectedHost) {
            return { ok: false, reason: 'Domaine modifié entre-temps.' };
          }

          const isVisible = (el) => {
            if (!el || el.disabled || el.readOnly) return false;
            const style = window.getComputedStyle(el);
            return style.display !== 'none' && style.visibility !== 'hidden' && el.offsetParent !== null;
          };

          const setNativeValue = (input, value) => {
            const proto = Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype, 'value');
            if (proto && proto.set) {
              proto.set.call(input, value);
            } else {
              input.value = value;
            }
            input.dispatchEvent(new Event('input', { bubbles: true }));
            input.dispatchEvent(new Event('change', { bubbles: true }));
          };

          const pwInputs = Array.from(document.querySelectorAll('input[type="password"]')).filter(isVisible);
          const targetPw = pwInputs[0] || null;
          const scope = (targetPw && targetPw.form) || document;

          let targetUser = null;
          if (username) {
            const candidates = Array.from(
              scope.querySelectorAll(
                'input[type="email"], input[type="text"], input[autocomplete="username"], input:not([type])'
              )
            ).filter((el) => isVisible(el) && el !== targetPw);
            targetUser = candidates[0] || null;
          }

          if (!targetPw && !targetUser) {
            return { ok: false, reason: 'Aucun champ de connexion visible sur cette page.' };
          }

          if (targetUser && username) setNativeValue(targetUser, username);
          if (targetPw && password) setNativeValue(targetPw, password);
          return { ok: true };
        },
      });

      const outcome = results && results[0] ? results[0].result : null;
      if (outcome && outcome.ok) {
        showBanner(`Identifiants remplis sur ${state.activeHostname}.`, 'ok');
      } else {
        showBanner((outcome && outcome.reason) || 'Aucun champ détecté sur cette page.', 'error');
      }
    } catch (_err) {
      showBanner('Impossible d’injecter sur cette page protégée.', 'error');
    }
  }

  async function copyText(text, label) {
    if (!text) {
      showBanner('Champ vide.', 'error');
      return;
    }
    try {
      await navigator.clipboard.writeText(text);
      showBanner(`${label} copié dans le presse-papiers.`, 'ok');
    } catch (_err) {
      showBanner('Copie refusée par le navigateur.', 'error');
    }
  }

  function renderEntries() {
    const container = $('entries-list');
    const items = VaultAPI.listEntries(state.search, state.activeHostname);

    if (items.length === 0) {
      container.innerHTML = `
        <div class="empty-box">
          ${state.search ? 'Aucun secret correspondant.' : 'Coffre vide. Cliquez sur « + Nouveau » ou importez un fichier .aegis.json.'}
        </div>
      `;
      return;
    }

    container.innerHTML = items
      .map((entry) => {
        const canFill = Boolean(state.activeTabId && state.activeHostname);
        return `
          <article class="entry-item ${entry.matchesSite ? 'is-match' : ''}" data-id="${escapeHtml(entry.id)}">
            <div class="entry-head">
              <div>
                <div class="entry-name">${escapeHtml(entry.title)}</div>
                <div class="entry-sub">${escapeHtml(entry.username || entry.url || '—')}</div>
              </div>
              ${entry.matchesSite ? '<span class="match-badge">Site actif</span>' : ''}
            </div>
            <div class="entry-btns">
              ${
                canFill
                  ? '<button type="button" class="btn btn-primary btn-xs" data-act="fill">Remplir</button>'
                  : ''
              }
              ${
                entry.username
                  ? '<button type="button" class="btn btn-secondary btn-xs" data-act="copy-user">Copier ID</button>'
                  : ''
              }
              <button type="button" class="btn btn-secondary btn-xs" data-act="copy-secret">Copier MDP</button>
              ${
                entry.totpSecret
                  ? '<button type="button" class="btn btn-secondary btn-xs" data-act="copy-totp">Copier 2FA</button>'
                  : ''
              }
              <button type="button" class="btn btn-danger btn-xs" data-act="delete">Suppr.</button>
            </div>
          </article>
        `;
      })
      .join('');
  }

  function runGenerator() {
    const len = Number($('gen-len').value) || 22;
    $('gen-len-val').textContent = String(len);
    try {
      const pw = CryptoAPI.generatePassword({
        length: len,
        uppercase: $('gen-upper').checked,
        lowercase: $('gen-lower').checked,
        digits: $('gen-digits').checked,
        symbols: $('gen-symbols').checked,
      });
      state.lastGenerated = pw;
      $('gen-value').textContent = pw;
      const ev = CryptoAPI.evaluatePasswordStrength(pw);
      $('gen-meta').textContent = `Robustesse : ${ev.label} (${ev.entropyBits} bits)`;
    } catch (err) {
      $('gen-value').textContent = 'Activez au moins un jeu.';
      $('gen-meta').textContent = err.message;
    }
  }

  function switchTab(name, focusTab = false) {
    document.querySelectorAll('.tab').forEach((btn) => {
      const active = btn.dataset.tab === name;
      btn.classList.toggle('is-active', active);
      btn.setAttribute('aria-selected', String(active));
      btn.tabIndex = active ? 0 : -1;
      if (active && focusTab) btn.focus();
    });
    ['secrets', 'generator', 'settings'].forEach((panel) => {
      $(`panel-${panel}`).classList.toggle('hidden', panel !== name);
    });
  }

  async function renderView() {
    const unlocked = VaultAPI.isUnlocked();
    const exists = await VaultAPI.hasVault();
    const prefs = await VaultAPI.getPreferences();
    state.serverUrl = prefs.serverUrl;

    $('view-init').classList.toggle('hidden', unlocked || exists);
    $('view-unlock').classList.toggle('hidden', unlocked || !exists);
    $('view-vault').classList.toggle('hidden', !unlocked);
    $('btn-lock').classList.toggle('hidden', !unlocked);

    if (unlocked) {
      $('pref-minutes').value = String(prefs.autoLockMinutes);
      if ($('pref-server-url')) $('pref-server-url').value = prefs.serverUrl;
      await renderServerSyncStatus();
      renderEntries();
      if (!state.lastGenerated) runGenerator();
    } else if (exists) {
      $('unlock-pw').value = '';
      $('unlock-pw').focus();
    }
  }

  async function renderServerSyncStatus() {
    const badge = $('ext-sync-badge');
    const form = $('form-ext-sync');
    const actions = $('ext-sync-actions');
    const userEl = $('ext-sync-user');
    if (!badge || !form || !actions) return;

    const srv = await VaultAPI.getServerSession();
    if (srv && srv.token) {
      badge.textContent = srv.revision ? `Sync v${srv.revision}` : 'Connecté';
      form.classList.add('hidden');
      actions.classList.remove('hidden');
      if (userEl) userEl.textContent = `Compte : ${srv.email}`;
    } else {
      badge.textContent = 'Local';
      actions.classList.add('hidden');
      form.classList.remove('hidden');
    }
  }

  function triggerImport() {
    const input = $('file-import');
    input.value = '';
    input.click();
  }

  function bindEvents() {
    // Création du coffre
    $('form-init').addEventListener('submit', async (e) => {
      e.preventDefault();
      showError('init-error', '');
      const pw = $('init-pw').value;
      const confirmPw = $('init-pw-confirm').value;
      if (pw.length < 8) {
        showError('init-error', 'Minimum 8 caractères requis.');
        return;
      }
      if (pw !== confirmPw) {
        showError('init-error', 'Les mots de passe ne correspondent pas.');
        return;
      }
      const btn = $('btn-init');
      btn.disabled = true;
      btn.textContent = 'Chiffrement PBKDF2…';
      try {
        await VaultAPI.createVault(pw);
        showBanner('Coffre Aegis initialisé.', 'ok');
        await renderView();
      } catch (err) {
        showError('init-error', err.message);
      } finally {
        btn.disabled = false;
        btn.textContent = 'Créer et chiffrer le coffre';
      }
    });

    // Déverrouillage
    $('form-unlock').addEventListener('submit', async (e) => {
      e.preventDefault();
      showError('unlock-error', '');
      const pw = $('unlock-pw').value;
      if (!pw) {
        showError('unlock-error', 'Saisissez votre mot de passe maître.');
        return;
      }
      const btn = $('btn-unlock');
      btn.disabled = true;
      btn.textContent = 'Déchiffrement…';
      try {
        await VaultAPI.unlock(pw);
        showBanner('Coffre déverrouillé.', 'ok');
        await renderView();
      } catch (err) {
        showError('unlock-error', err.message);
      } finally {
        btn.disabled = false;
        btn.textContent = 'Déverrouiller';
      }
    });

    // Verrouillage
    $('btn-lock').addEventListener('click', async () => {
      await VaultAPI.lock();
      showBanner('Coffre verrouillé.', 'ok');
      await renderView();
    });

    // Onglets (clic + flèches clavier)
    const tabBtns = Array.from(document.querySelectorAll('.tab'));
    tabBtns.forEach((btn, idx) => {
      btn.addEventListener('click', () => switchTab(btn.dataset.tab));
      btn.addEventListener('keydown', (e) => {
        if (e.key === 'ArrowRight' || e.key === 'ArrowLeft') {
          e.preventDefault();
          const nextIdx = e.key === 'ArrowRight'
            ? (idx + 1) % tabBtns.length
            : (idx - 1 + tabBtns.length) % tabBtns.length;
          switchTab(tabBtns[nextIdx].dataset.tab, true);
        }
      });
    });

    // Recherche
    $('search-input').addEventListener('input', (e) => {
      state.search = e.target.value;
      renderEntries();
    });

    // Ajout rapide (pré-rempli avec l'onglet actif)
    $('btn-toggle-add').addEventListener('click', () => {
      const drawer = $('form-add-entry');
      const willOpen = drawer.classList.contains('hidden');
      drawer.classList.toggle('hidden', !willOpen);
      if (willOpen) {
        showError('add-error', '');
        $('add-title').value = state.activeHostname || '';
        $('add-url').value = state.activeUrl || '';
        $('add-user').value = '';
        $('add-secret').value = '';
        if ($('add-totp')) $('add-totp').value = '';
        $('add-title').focus();
      }
    });

    $('btn-cancel-add').addEventListener('click', () => {
      $('form-add-entry').classList.add('hidden');
    });

    $('btn-add-gen').addEventListener('click', () => {
      $('add-secret').value = CryptoAPI.generatePassword({ length: 22 });
    });

    $('form-add-entry').addEventListener('submit', async (e) => {
      e.preventDefault();
      showError('add-error', '');
      try {
        await VaultAPI.addEntry({
          title: $('add-title').value,
          username: $('add-user').value,
          secret: $('add-secret').value,
          totpSecret: $('add-totp') ? $('add-totp').value.trim() : '',
          url: $('add-url').value,
        });
        $('form-add-entry').classList.add('hidden');
        showBanner('Secret chiffré et enregistré.', 'ok');
        renderEntries();
      } catch (err) {
        showError('add-error', err.message);
      }
    });

    // Actions sur les cartes
    $('entries-list').addEventListener('click', async (e) => {
      const btn = e.target.closest('[data-act]');
      if (!btn) return;
      const card = btn.closest('[data-id]');
      if (!card) return;
      const id = card.dataset.id;
      const entry = VaultAPI.listEntries('', state.activeHostname).find((item) => item.id === id);
      if (!entry) return;

      const act = btn.dataset.act;
      if (act === 'fill') {
        await autofillActiveTab(entry);
      } else if (act === 'copy-user') {
        await copyText(entry.username, 'Identifiant');
      } else if (act === 'copy-secret') {
        await copyText(entry.secret, 'Secret');
      } else if (act === 'copy-totp') {
        if (!TotpAPI || !entry.totpSecret) return;
        try {
          const t = await TotpAPI.generateCode(entry.totpSecret);
          await copyText(t.code, `Code 2FA (${t.formatted} · ${t.remainingSeconds}s)`);
        } catch (_err) {
          showBanner('Clé TOTP invalide.', 'error');
        }
      } else if (act === 'delete') {
        if (!window.confirm(`Supprimer « ${entry.title} » ?`)) return;
        await VaultAPI.deleteEntry(id);
        showBanner('Secret supprimé.', 'ok');
        renderEntries();
      }
    });

    // Générateur
    ['gen-len', 'gen-upper', 'gen-lower', 'gen-digits', 'gen-symbols'].forEach((id) => {
      $(id).addEventListener('input', runGenerator);
      $(id).addEventListener('change', runGenerator);
    });
    $('btn-gen-refresh').addEventListener('click', runGenerator);
    $('btn-gen-copy').addEventListener('click', () => copyText(state.lastGenerated, 'Mot de passe'));

    // Préférences & Sync (demande de permission HTTPS lancée AVANT tout await)
    $('form-prefs').addEventListener('submit', async (e) => {
      e.preventDefault();
      const rawUrl = $('pref-server-url') ? $('pref-server-url').value.trim() : state.serverUrl;
      const permPromise = requestHttpsOriginPermissionSync(rawUrl);
      try {
        const granted = await permPromise;
        if (!granted) {
          showBanner('Autorisation d’accès refusée pour ce serveur HTTPS.', 'error');
          return;
        }
        const prefs = await VaultAPI.savePreferences({
          autoLockMinutes: $('pref-minutes').value,
          serverUrl: rawUrl,
        });
        state.serverUrl = prefs.serverUrl;
        if ($('pref-server-url')) $('pref-server-url').value = prefs.serverUrl;
        showBanner(`Options enregistrées (${prefs.autoLockMinutes} min).`, 'ok');
      } catch (err) {
        showBanner(err.message, 'error');
      }
    });

    const syncForm = $('form-ext-sync');
    if (syncForm) {
      syncForm.addEventListener('submit', async (e) => {
        e.preventDefault();
        const permPromise = requestHttpsOriginPermissionSync(state.serverUrl);
        const btn = $('btn-ext-sync-login');
        btn.disabled = true;
        btn.textContent = 'Synchronisation…';
        try {
          const granted = await permPromise;
          if (!granted) {
            throw new Error('Autorisez l’accès au serveur HTTPS pour synchroniser votre coffre.');
          }
          const res = await VaultAPI.serverLoginAndPull(
            $('ext-sync-email').value.trim(),
            $('ext-sync-pw').value
          );
          syncForm.reset();
          showBanner(
            res.pulled
              ? `Coffre synchronisé (v${res.revision}) pour ${res.email}.`
              : `Connecté (${res.email}) · aucun coffre distant encore envoyé.`,
            'ok'
          );
          await renderView();
        } catch (err) {
          showBanner(err.message, 'error');
        } finally {
          btn.disabled = false;
          btn.textContent = 'Connecter & récupérer le coffre';
        }
      });
    }

    const syncPushBtn = $('btn-ext-sync-push');
    if (syncPushBtn) {
      syncPushBtn.addEventListener('click', async () => {
        const permPromise = requestHttpsOriginPermissionSync(state.serverUrl);
        syncPushBtn.disabled = true;
        try {
          const granted = await permPromise;
          if (!granted) throw new Error('Autorisation d’accès serveur HTTPS refusée.');
          const res = await VaultAPI.serverPush();
          await renderServerSyncStatus();
          showBanner(`Coffre envoyé vers le serveur (v${res.revision}).`, 'ok');
        } catch (err) {
          showBanner(err.message, 'error');
        } finally {
          syncPushBtn.disabled = false;
        }
      });
    }

    const syncLogoutBtn = $('btn-ext-sync-logout');
    if (syncLogoutBtn) {
      syncLogoutBtn.addEventListener('click', async () => {
        await VaultAPI.serverLogout();
        await renderServerSyncStatus();
        showBanner('Session serveur déconnectée.', 'ok');
      });
    }

    $('btn-export').addEventListener('click', async () => {
      try {
        const backup = await VaultAPI.exportEncryptedBackup();
        const blob = new Blob([backup.content], { type: 'application/json;charset=utf-8' });
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = backup.filename;
        document.body.appendChild(a);
        a.click();
        a.remove();
        URL.revokeObjectURL(url);
        showBanner(`Sauvegarde exportée (${backup.filename}).`, 'ok');
      } catch (err) {
        showBanner(err.message, 'error');
      }
    });

    $('btn-import-init').addEventListener('click', triggerImport);
    $('btn-import-unlock').addEventListener('click', triggerImport);
    $('btn-import').addEventListener('click', triggerImport);

    $('file-import').addEventListener('change', async (e) => {
      const file = e.target.files && e.target.files[0];
      if (!file) return;
      try {
        const text = await file.text();
        await VaultAPI.importEncryptedBackup(text);
        showBanner('Sauvegarde importée. Déverrouillez avec son mot de passe maître.', 'ok');
        await renderView();
      } catch (err) {
        showBanner(err.message, 'error');
      }
    });

    $('btn-open-webapp').addEventListener('click', async () => {
      const prefs = await VaultAPI.getPreferences();
      chrome.tabs.create({ url: `${prefs.serverUrl}vault.html` });
    });

    const handleDestroy = async () => {
      if (!window.confirm('Purger définitivement le coffre stocké dans cette extension ?')) return;
      await VaultAPI.destroyVault();
      showBanner('Coffre de l’extension purgé.', 'ok');
      await renderView();
    };
    $('btn-reset-unlock').addEventListener('click', handleDestroy);
    $('btn-destroy').addEventListener('click', handleDestroy);
  }

  document.addEventListener('DOMContentLoaded', async () => {
    bindEvents();
    await detectActiveTab();
    await VaultAPI.restoreSession();
    await renderView();
  });
})();
