/**
 * Aegis · par Artémis Security
 * Contrôleur d'interface principal (coffre-fort, générateur CSPRNG, audit et diagnostic WAMP).
 */
(function (global) {
  'use strict';

  const CryptoAPI = global.AegisCrypto;
  const TotpAPI = global.AegisTOTP;
  const ImporterAPI = global.AegisImporters;
  const VaultAPI = global.AegisVault;

  const state = {
    activeTab: 'vault',
    searchQuery: '',
    activeCategory: 'all',
    revealedIds: new Set(),
    autoLockTimer: null,
    clipboardTimer: null,
    totpTimer: null,
    lastGeneratedPassword: '',
    lastGeneratedPassphrase: '',
    lastFocusedBeforeModal: null,
    healthData: null,
  };

  const $ = (id) => document.getElementById(id);

  /* ==========================================================================
     Utilitaires d'affichage & sécurité DOM
     ========================================================================== */

  function escapeHtml(value) {
    return String(value ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function formatDate(isoString) {
    if (!isoString) return '—';
    const d = new Date(isoString);
    if (Number.isNaN(d.getTime())) return '—';
    return new Intl.DateTimeFormat('fr-FR', {
      dateStyle: 'short',
      timeStyle: 'short',
    }).format(d);
  }

  function formatBytes(bytes) {
    if (!Number.isFinite(bytes)) return '—';
    if (bytes < 1024) return `${bytes} o`;
    return `${(bytes / 1024).toFixed(1)} Ko`;
  }

  function isSafeHttpUrl(url) {
    return /^https?:\/\/[^\s]+$/i.test(String(url || '').trim());
  }

  function showInlineError(el, message) {
    if (!el) return;
    if (!message) {
      el.textContent = '';
      el.classList.add('hidden');
      return;
    }
    el.textContent = message;
    el.classList.remove('hidden');
  }

  function showToast(message, type = 'success') {
    const container = $('toast-container');
    if (!container) return;
    const toast = document.createElement('div');
    toast.className = 'toast';
    toast.dataset.type = type;
    toast.textContent = message;
    container.appendChild(toast);
    global.setTimeout(() => {
      toast.remove();
    }, 3600);
  }

  async function copyToClipboard(text, isSensitive = false) {
    if (!text) {
      showToast('Aucun contenu à copier.', 'info');
      return;
    }

    try {
      if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
        await navigator.clipboard.writeText(text);
      } else {
        const tmp = document.createElement('textarea');
        tmp.value = text;
        tmp.className = 'sr-only';
        document.body.appendChild(tmp);
        tmp.select();
        document.execCommand('copy');
        tmp.remove();
      }

      if (isSensitive) {
        const prefs = VaultAPI.getPreferences();
        if (state.clipboardTimer) {
          global.clearTimeout(state.clipboardTimer);
        }
        if (prefs.clipboardClearSeconds > 0) {
          showToast(
            `Secret copié · effacement automatique prévu dans ${prefs.clipboardClearSeconds} s.`,
            'success'
          );
          state.clipboardTimer = global.setTimeout(async () => {
            try {
              if (document.hasFocus() && navigator.clipboard && navigator.clipboard.writeText) {
                await navigator.clipboard.writeText('');
                showToast('Presse-papiers effacé automatiquement.', 'info');
              }
            } catch (_err) {
              // Ignorer si l'onglet n'a plus le focus
            }
          }, prefs.clipboardClearSeconds * 1000);
        } else {
          showToast('Secret copié dans le presse-papiers.', 'success');
        }
      } else {
        showToast('Copié dans le presse-papiers.', 'success');
      }
    } catch (_err) {
      showToast('Impossible d’accéder au presse-papiers dans ce contexte.', 'error');
    }
  }

  function updateStrengthUI(password, fillEl, labelEl, bitsEl, adviceEl) {
    const evalResult = CryptoAPI.evaluatePasswordStrength(password);
    fillEl.dataset.score = String(evalResult.score);
    fillEl.dataset.level = evalResult.level;
    labelEl.textContent = `Robustesse : ${evalResult.label}`;
    bitsEl.textContent = `${evalResult.entropyBits} bits`;
    if (adviceEl) {
      adviceEl.textContent = evalResult.advice;
    }
  }

  function bindPasswordToggle(inputEl, btnEl) {
    if (!inputEl || !btnEl) return;
    btnEl.addEventListener('click', () => {
      const hidden = inputEl.type === 'password';
      inputEl.type = hidden ? 'text' : 'password';
      btnEl.textContent = hidden ? 'Masquer' : 'Afficher';
    });
  }

  /* ==========================================================================
     Diagnostic API WAMP (public/api/health.php)
     ========================================================================== */

  async function refreshHealthStatus() {
    const pill = $('api-status-pill');
    const text = $('api-status-text');
    const tbody = $('health-table-body');

    try {
      const res = await fetch('./api/health.php', {
        method: 'GET',
        cache: 'no-store',
        headers: { Accept: 'application/json' },
      });

      if (!res.ok) {
        throw new Error(`HTTP ${res.status}`);
      }

      const data = await res.json();
      state.healthData = data;

      if (data.status === 'ok') {
        pill.dataset.state = 'ok';
        text.textContent = `API WAMP active · PHP ${data.runtime.php_version}`;
      } else {
        pill.dataset.state = 'offline';
        text.textContent = `API dégradée · PHP ${data.runtime.php_version}`;
      }

      if (tbody) {
        const reqExts = Object.entries(data.extensions.required || {})
          .map(([k, v]) => `${k}: ${v ? 'OK' : 'MANQUANTE'}`)
          .join(' · ');
        const optExts = Object.entries(data.extensions.optional || {})
          .map(([k, v]) => `${k}: ${v ? 'OK' : 'absente'}`)
          .join(' · ');

        const dbStatus = data.database.connected
          ? data.database.schema_installed
            ? `Connectée (${data.database.tables_count} tables · Sync MySQL active)`
            : 'Connectée mais schéma SQL non importé (lancez scripts/init-db.php)'
          : 'Hors-ligne (mode coffre local autonome actif)';

        tbody.innerHTML = `
          <tr><th>Statut global</th><td>${escapeHtml(String(data.status).toUpperCase())} (${escapeHtml(data.service)} v${escapeHtml(data.version || '2.0.0')})</td></tr>
          <tr><th>Environnement PHP</th><td>PHP ${escapeHtml(data.runtime.php_version)} (${escapeHtml(data.runtime.sapi)} · ${escapeHtml(data.runtime.os_family)})</td></tr>
          <tr><th>Extensions requises</th><td>${escapeHtml(reqExts)}</td></tr>
          <tr><th>Extensions optionnelles</th><td>${escapeHtml(optExts)}</td></tr>
          <tr><th>Contexte sécurisé</th><td>${data.security.secure_context_ready ? 'Conforme (localhost / HTTPS)' : 'Attention : HTTP distant'}</td></tr>
          <tr><th>Base MySQL / MariaDB</th><td>${escapeHtml(dbStatus)}</td></tr>
          <tr><th>Horodatage serveur</th><td>${escapeHtml(formatDate(data.timestamp))}</td></tr>
        `;
      }
    } catch (_err) {
      state.healthData = null;
      pill.dataset.state = 'offline';
      text.textContent = 'Mode local autonome';
      if (tbody) {
        tbody.innerHTML = `
          <tr><th>Statut API</th><td>Injoignable (mode autonome navigateur actif)</td></tr>
          <tr><th>URL attendue sous WAMP</th><td>http://localhost/aegis-locker/public/api/health.php</td></tr>
          <tr><th>Chiffrement client</th><td>Opérationnel localement via Web Crypto API</td></tr>
        `;
      }
    }
  }

  /* ==========================================================================
     Verrouillage automatique par inactivité
     ========================================================================== */

  function resetAutoLockTimer() {
    if (state.autoLockTimer) {
      global.clearTimeout(state.autoLockTimer);
      state.autoLockTimer = null;
    }
    if (!VaultAPI.isUnlocked()) return;

    const prefs = VaultAPI.getPreferences();
    $('session-autolock-label').textContent = `Verrouillage auto : ${prefs.autoLockMinutes} min`;

    state.autoLockTimer = global.setTimeout(() => {
      if (VaultAPI.isUnlocked()) {
        performLock('Coffre verrouillé automatiquement après inactivité.');
      }
    }, prefs.autoLockMinutes * 60 * 1000);
  }

  function performLock(reasonMessage) {
    VaultAPI.lock();
    state.revealedIds.clear();
    if (state.autoLockTimer) {
      global.clearTimeout(state.autoLockTimer);
      state.autoLockTimer = null;
    }
    if (state.totpTimer) {
      global.clearInterval(state.totpTimer);
      state.totpTimer = null;
    }
    closeEntryModal();
    renderAppView();
    if (reasonMessage) {
      showToast(reasonMessage, 'info');
    }
  }

  /* ==========================================================================
     Rendu des vues principales (Auth vs Workspace)
     ========================================================================== */

  async function renderAppView() {
    const authView = $('view-auth');
    const workspaceView = $('view-workspace');
    const initPanel = $('auth-init-panel');
    const unlockPanel = $('auth-unlock-panel');
    const lockBtnTop = $('btn-lock-top');

    if (VaultAPI.isUnlocked()) {
      authView.classList.add('hidden');
      workspaceView.classList.remove('hidden');
      lockBtnTop.classList.remove('hidden');
      resetAutoLockTimer();
      await renderWorkspace();
      return;
    }

    workspaceView.classList.add('hidden');
    authView.classList.remove('hidden');
    lockBtnTop.classList.add('hidden');

    if (VaultAPI.hasVault()) {
      initPanel.classList.add('hidden');
      unlockPanel.classList.remove('hidden');
      showInlineError($('unlock-error'), '');
      $('unlock-password').value = '';
      const meta = await VaultAPI.getMetadata();
      if (meta) {
        $('unlock-meta-cipher').textContent = meta.cipher;
        $('unlock-meta-kdf').textContent = `${meta.kdf} (${meta.iterations.toLocaleString('fr-FR')})`;
        $('unlock-meta-updated').textContent = formatDate(meta.updatedAt);
        $('unlock-meta-fingerprint').textContent = `${meta.fingerprint.slice(0, 16)}…`;
      }
      $('unlock-password').focus();
    } else {
      unlockPanel.classList.add('hidden');
      initPanel.classList.remove('hidden');
      showInlineError($('init-error'), '');
      $('init-password').value = '';
      $('init-password-confirm').value = '';
      updateStrengthUI(
        '',
        $('init-strength-fill'),
        $('init-strength-label'),
        $('init-strength-bits'),
        $('init-strength-advice')
      );
    }
  }

  async function renderWorkspace() {
    renderEntries();
    startTotpTicker();
    await renderSecurityDiagnostics();
    renderPreferencesForm();
    if (!state.lastGeneratedPassword) {
      runPasswordGenerator();
    }
    if (!state.lastGeneratedPassphrase) {
      runPassphraseGenerator();
    }
  }

  function switchTab(tabName, focusTab = false) {
    state.activeTab = tabName;
    document.querySelectorAll('.tab-btn').forEach((btn) => {
      const active = btn.dataset.tab === tabName;
      btn.classList.toggle('is-active', active);
      btn.setAttribute('aria-selected', String(active));
      btn.tabIndex = active ? 0 : -1;
      if (active && focusTab) btn.focus();
    });

    ['vault', 'teams', 'generator', 'security'].forEach((name) => {
      const panel = $(`tab-${name}`);
      if (panel) {
        panel.classList.toggle('hidden', name !== tabName);
      }
    });

    if (tabName === 'security') {
      renderSecurityDiagnostics();
    } else if (tabName === 'teams') {
      renderTeamsTab();
    }
  }

  function startTotpTicker() {
    if (state.totpTimer) global.clearInterval(state.totpTimer);
    refreshLiveTotpBadges();
    state.totpTimer = global.setInterval(() => {
      if (VaultAPI.isUnlocked()) {
        refreshLiveTotpBadges();
      }
    }, 1000);
  }

  async function refreshLiveTotpBadges() {
    if (!TotpAPI || !VaultAPI.isUnlocked()) return;
    const nodes = document.querySelectorAll('[data-totp-entry-id]');
    for (const node of nodes) {
      const entry = VaultAPI.getEntry(node.dataset.totpEntryId);
      if (!entry || !entry.totpSecret) continue;
      try {
        const res = await TotpAPI.generateCode(entry.totpSecret);
        const codeEl = node.querySelector('[data-totp-code]');
        const timerEl = node.querySelector('[data-totp-timer]');
        if (codeEl) codeEl.textContent = res.formatted;
        if (timerEl) {
          timerEl.textContent = `${res.remainingSeconds}s`;
          timerEl.classList.toggle('is-expiring', res.remainingSeconds <= 5);
        }
      } catch (_err) {
        const codeEl = node.querySelector('[data-totp-code]');
        if (codeEl) codeEl.textContent = 'Clé invalide';
      }
    }
  }

  /* ==========================================================================
     Rendu de la liste des secrets
     ========================================================================== */

  function renderEntries() {
    if (!VaultAPI.isUnlocked()) return;

    const container = $('entries-container');
    const entries = VaultAPI.listEntries({
      query: state.searchQuery,
      category: state.activeCategory,
    });

    if (entries.length === 0) {
      const hasAny = VaultAPI.getVaultInfo().totalEntries > 0;
      container.innerHTML = `
        <div class="empty-state">
          <h3>${hasAny ? 'Aucun secret ne correspond à ce filtre' : 'Votre coffre Aegis est prêt'}</h3>
          <p>
            ${
              hasAny
                ? 'Modifiez vos termes de recherche ou sélectionnez une autre catégorie.'
                : 'Ajoutez votre premier identifiant, clé API ou accès infrastructure. Chaque entrée est chiffrée localement en AES-256-GCM.'
            }
          </p>
          ${
            hasAny
              ? '<button type="button" class="btn btn-secondary btn-sm" id="btn-clear-filters">Réinitialiser les filtres</button>'
              : '<button type="button" class="btn btn-primary" id="btn-empty-add">+ Ajouter mon premier secret</button>'
          }
        </div>
      `;

      const emptyAdd = $('btn-empty-add');
      if (emptyAdd) emptyAdd.addEventListener('click', () => openEntryModal(null));

      const clearFilters = $('btn-clear-filters');
      if (clearFilters) {
        clearFilters.addEventListener('click', () => {
          state.searchQuery = '';
          state.activeCategory = 'all';
          $('search-entries').value = '';
          document.querySelectorAll('#category-filters .filter-pill').forEach((p) => {
            p.classList.toggle('is-active', p.dataset.category === 'all');
          });
          renderEntries();
        });
      }
      return;
    }

    const cardsHtml = entries
      .map((entry) => {
        const categoryInfo = VaultAPI.CATEGORIES[entry.category] || { label: entry.category };
        const isRevealed = state.revealedIds.has(entry.id);
        const maskedSecret = entry.secret ? '•'.repeat(Math.min(18, Math.max(10, entry.secret.length))) : '—';
        const displayedSecret = isRevealed ? entry.secret || '—' : maskedSecret;

        const tagsHtml =
          entry.tags && entry.tags.length > 0
            ? `<div class="entry-tags">${entry.tags
                .map((tag) => `<span class="tag-chip">#${escapeHtml(tag)}</span>`)
                .join('')}</div>`
            : '';

        const urlField = entry.url
          ? `<div class="entry-field">
               <span class="entry-field-label">URL</span>
               <span class="entry-field-value">
                 ${
                   isSafeHttpUrl(entry.url)
                     ? `<a href="${escapeHtml(entry.url)}" target="_blank" rel="noopener noreferrer">${escapeHtml(entry.url)}</a>`
                     : escapeHtml(entry.url)
                 }
               </span>
             </div>`
          : '';

        const notesHtml = entry.notes
          ? `<p class="entry-notes">${escapeHtml(entry.notes)}</p>`
          : '';

        return `
          <article class="entry-card" data-entry-id="${escapeHtml(entry.id)}">
            <div class="entry-top">
              <div class="entry-title-wrap">
                <h3 class="entry-title">${escapeHtml(entry.title)}</h3>
                <span class="entry-category">${escapeHtml(categoryInfo.label)}</span>
              </div>
              <button
                type="button"
                class="favorite-btn ${entry.favorite ? 'is-fav' : ''}"
                data-action="favorite"
                title="${entry.favorite ? 'Retirer des favoris' : 'Ajouter aux favoris'}"
                aria-label="Basculer favori"
              >${entry.favorite ? '★' : '☆'}</button>
            </div>

            <div class="entry-fields">
              ${
                entry.username
                  ? `<div class="entry-field">
                       <span class="entry-field-label">Identifiant</span>
                       <span class="entry-field-value">${escapeHtml(entry.username)}</span>
                       <button type="button" class="btn btn-secondary btn-sm" data-action="copy-user">Copier</button>
                     </div>`
                  : ''
              }
              <div class="entry-field">
                <span class="entry-field-label">Secret</span>
                <span class="entry-field-value">${escapeHtml(displayedSecret)}</span>
                <button type="button" class="btn btn-secondary btn-sm" data-action="toggle-secret">
                  ${isRevealed ? 'Masquer' : 'Voir'}
                </button>
                <button type="button" class="btn btn-primary btn-sm" data-action="copy-secret">
                  Copier
                </button>
              </div>
              ${
                entry.totpSecret
                  ? `<div class="entry-field" data-totp-entry-id="${escapeHtml(entry.id)}">
                       <span class="entry-field-label">2FA TOTP</span>
                       <span class="totp-pill">
                         <span data-totp-code>••• •••</span>
                         <span class="totp-timer" data-totp-timer>30s</span>
                       </span>
                       <button type="button" class="btn btn-secondary btn-sm" data-action="copy-totp">Copier 2FA</button>
                     </div>`
                  : ''
              }
              ${urlField}
            </div>

            ${tagsHtml}
            ${notesHtml}

            <div class="entry-footer">
              <span class="entry-updated">Modifié le ${escapeHtml(formatDate(entry.updatedAt))}</span>
              <div class="entry-actions">
                <button type="button" class="btn btn-secondary btn-sm" data-action="edit">Modifier</button>
                <button type="button" class="btn btn-danger btn-sm" data-action="delete">Supprimer</button>
              </div>
            </div>
          </article>
        `;
      })
      .join('');

    container.innerHTML = `<div class="entries-grid">${cardsHtml}</div>`;
    refreshLiveTotpBadges();
  }

  /* ==========================================================================
     Audit & Diagnostic Sécurité
     ========================================================================== */

  async function renderSecurityDiagnostics() {
    if (!VaultAPI.isUnlocked()) return;

    const [audit, meta] = await Promise.all([VaultAPI.auditSecurity(), VaultAPI.getMetadata()]);
    const info = VaultAPI.getVaultInfo();

    const alertCount = audit.weakEntries.length + audit.reusedGroups.length + audit.staleEntries.length;

    $('stat-total').textContent = String(audit.totalEntries);
    $('stat-favorites').textContent = String(audit.favoritesCount);
    $('stat-score').textContent = `${audit.globalScore}%`;
    $('stat-alerts').textContent = String(alertCount);

    const auditList = $('audit-summary-list');
    if (auditList) {
      const weakNames = audit.weakEntries.map((e) => e.title).slice(0, 3).join(', ');
      const staleNames = audit.staleEntries.map((e) => e.title).slice(0, 3).join(', ');

      auditList.innerHTML = `
        <li class="audit-item">
          <span>Score global d’hygiène défensive</span>
          <span class="badge ${audit.globalScore >= 80 ? 'badge-ok' : audit.globalScore >= 55 ? 'badge-warn' : 'badge-danger'}">
            ${audit.globalScore} / 100
          </span>
        </li>
        <li class="audit-item">
          <div>
            <div>Secrets faibles ou modérés (&lt; 56 bits)</div>
            ${weakNames ? `<small class="form-hint">Ex. : ${escapeHtml(weakNames)}</small>` : ''}
          </div>
          <span class="badge ${audit.weakEntries.length === 0 ? 'badge-ok' : 'badge-danger'}">
            ${audit.weakEntries.length} détecté(s)
          </span>
        </li>
        <li class="audit-item">
          <span>Secrets réutilisés entre plusieurs entrées</span>
          <span class="badge ${audit.reusedGroups.length === 0 ? 'badge-ok' : 'badge-warn'}">
            ${audit.reusedCount} entrée(s)
          </span>
        </li>
        <li class="audit-item">
          <div>
            <div>Couverture 2FA TOTP intégrée (NIS2 MFA)</div>
          </div>
          <span class="badge ${(audit.totpCount || 0) > 0 ? 'badge-ok' : 'badge-warn'}">
            ${audit.totpCount || 0} / ${audit.secretCount} entrée(s)
          </span>
        </li>
        <li class="audit-item">
          <div>
            <div>Secrets non renouvelés (&gt; 180 jours)</div>
            ${staleNames ? `<small class="form-hint">Ex. : ${escapeHtml(staleNames)}</small>` : ''}
          </div>
          <span class="badge ${audit.staleEntries.length === 0 ? 'badge-ok' : 'badge-warn'}">
            ${audit.staleEntries.length} ancien(s)
          </span>
        </li>
      `;
    }

    if (meta) {
      $('diag-cipher').textContent = meta.cipher;
      $('diag-kdf').textContent = `${meta.kdf} (${meta.iterations.toLocaleString('fr-FR')} itérations)`;
      $('diag-revision').textContent = `v${info.revision} · ${info.name}`;
      $('diag-size').textContent = formatBytes(meta.sizeBytes);
      $('diag-updated').textContent = formatDate(meta.updatedAt);
      $('diag-fingerprint').textContent = meta.fingerprint;
    }

    renderSyncPanel();
    await renderMfaPanel();
  }

  async function renderMfaPanel() {
    const badge = $('mfa-status-badge');
    const info = $('mfa-info-text');
    const offBox = $('mfa-actions-off');
    const onBox = $('mfa-actions-on');
    const setupBox = $('mfa-setup-box');
    if (!badge || !info || !offBox || !onBox) return;

    const sync = VaultAPI.getSyncState();
    if (!sync.connected) {
      badge.textContent = 'Hors-ligne';
      badge.className = 'badge';
      info.textContent = 'Connectez-vous au serveur MySQL ci-dessous pour activer le 2FA TOTP sur votre compte.';
      offBox.classList.add('hidden');
      onBox.classList.add('hidden');
      if (setupBox) setupBox.classList.add('hidden');
      return;
    }

    try {
      const mfa = await VaultAPI.getMfaStatus();
      if (mfa.enabled) {
        badge.textContent = '2FA Actif (NIS2)';
        badge.className = 'badge badge-ok';
        info.textContent = `Double authentification active · ${mfa.recovery_codes_remaining} code(s) de secours restant(s).`;
        offBox.classList.add('hidden');
        if (setupBox) setupBox.classList.add('hidden');
        onBox.classList.remove('hidden');
      } else {
        badge.textContent = 'Inactif';
        badge.className = 'badge badge-warn';
        info.textContent = 'Protégez votre compte serveur par code TOTP à 6 chiffres (RFC 6238).';
        onBox.classList.add('hidden');
        offBox.classList.remove('hidden');
      }
    } catch (_err) {
      badge.textContent = 'Indisponible';
      badge.className = 'badge';
    }
  }

  async function renderTeamsTab() {
    const offlineBox = $('teams-offline-box');
    const onlineBox = $('teams-online-box');
    if (!offlineBox || !onlineBox) return;

    const sync = VaultAPI.getSyncState();
    if (!sync.connected) {
      offlineBox.classList.remove('hidden');
      onlineBox.classList.add('hidden');
      return;
    }

    offlineBox.classList.add('hidden');
    onlineBox.classList.remove('hidden');
    showInlineError($('teams-error'), '');

    try {
      const res = await VaultAPI.fetchTeams();
      $('teams-keypair-setup').classList.toggle('hidden', res.hasKeypair);
      $('teams-workspace').classList.toggle('hidden', !res.hasKeypair);

      const container = $('teams-list-container');
      if (!res.hasKeypair || !container) return;

      if (!res.teams || res.teams.length === 0) {
        container.innerHTML =
          '<div class="empty-state"><h3>Aucune équipe partagée</h3><p>Créez votre premier coffre d’équipe ci-dessus pour partager des secrets chiffrés avec vos collaborateurs.</p></div>';
        return;
      }

      container.innerHTML = res.teams
        .map((team) => {
          const canManage = team.role === 'owner' || team.role === 'admin';
          const canEdit = canManage || team.role === 'editor';
          const membersHtml = (team.members || [])
            .map(
              (m) => `
              <div class="team-member-row">
                <span><strong>${escapeHtml(m.display_name)}</strong> (${escapeHtml(m.email)}) · <span class="badge">${escapeHtml(m.role)}</span></span>
                ${
                  canManage && m.role !== 'owner'
                    ? `<button type="button" class="btn btn-danger btn-sm" data-team-act="revoke" data-team-id="${escapeHtml(team.id)}" data-user-id="${escapeHtml(m.user_id)}">Révoquer</button>`
                    : ''
                }
              </div>`
            )
            .join('');

          const secretsHtml =
            team.entries && team.entries.length > 0
              ? team.entries
                  .map(
                    (s) => `
                    <div class="entry-field">
                      <span class="entry-field-label">${escapeHtml(s.title)}</span>
                      <span class="entry-field-value">${escapeHtml(s.username || '—')}</span>
                      <button type="button" class="btn btn-primary btn-sm" data-team-act="copy-secret" data-team-id="${escapeHtml(team.id)}" data-secret-id="${escapeHtml(s.id)}">Copier</button>
                      ${
                        canEdit
                          ? `<button type="button" class="btn btn-danger btn-sm" data-team-act="del-secret" data-team-id="${escapeHtml(team.id)}" data-secret-id="${escapeHtml(s.id)}">Suppr.</button>`
                          : ''
                      }
                    </div>`
                  )
                  .join('')
              : '<p class="form-hint m-0">Aucun secret partagé dans cette équipe.</p>';

          return `
            <article class="card mb-20" data-team-card="${escapeHtml(team.id)}">
              <div class="card-header card-header-compact">
                <div>
                  <h3 class="card-title">${escapeHtml(team.name)}</h3>
                  <p class="card-subtitle">Révision v${team.revision} · Votre rôle : <strong>${escapeHtml(team.role)}</strong></p>
                </div>
                <span class="badge badge-ok">${team.entries.length} secret(s)</span>
              </div>

              <div class="two-col-grid">
                <div>
                  <h4 class="section-sub-heading-sm">Secrets partagés (chiffrés AES-256-GCM)</h4>
                  <div class="entry-fields mb-12">${secretsHtml}</div>
                  ${
                    canEdit
                      ? `<button type="button" class="btn btn-primary btn-sm" data-team-act="add-secret" data-team-id="${escapeHtml(team.id)}">+ Ajouter un secret partagé</button>`
                      : ''
                  }
                </div>
                <div>
                  <h4 class="section-sub-heading-sm">Membres autorisés (${team.members.length})</h4>
                  <div class="entry-fields mb-12">${membersHtml}</div>
                  ${
                    canManage
                      ? `<button type="button" class="btn btn-secondary btn-sm" data-team-act="add-member" data-team-id="${escapeHtml(team.id)}">+ Inviter un collaborateur</button>`
                      : ''
                  }
                </div>
              </div>
            </article>
          `;
        })
        .join('');
    } catch (err) {
      showInlineError($('teams-error'), err.message);
    }
  }

  function runPassphraseGenerator() {
    const wordsInput = $('gen-passphrase-words');
    if (!wordsInput) return;
    const wordCount = Number(wordsInput.value) || 5;
    $('gen-passphrase-words-val').textContent = String(wordCount);

    const res = CryptoAPI.generatePassphrase({
      wordCount,
      capitalize: $('gen-passphrase-cap').checked,
      includeNumber: $('gen-passphrase-num').checked,
    });
    state.lastGeneratedPassphrase = res.passphrase;
    $('gen-passphrase-output').textContent = res.passphrase;
    $('gen-passphrase-meta').textContent = `Entropie Diceware FR : ~${res.entropyBits} bits (${wordCount} mots aléatoires)`;
  }

  function renderSyncPanel() {
    const badge = $('sync-status-badge');
    const outBox = $('sync-logged-out');
    const inBox = $('sync-logged-in');
    if (!badge || !outBox || !inBox) return;

    const sync = VaultAPI.getSyncState();
    if (sync.connected && sync.user) {
      badge.textContent = 'Connecté · Sync active';
      badge.className = 'badge badge-ok';
      outBox.classList.add('hidden');
      inBox.classList.remove('hidden');

      $('sync-user-email').textContent = `${sync.user.display_name} (${sync.user.email})`;
      $('sync-server-rev').textContent = sync.serverRevision ? `v${sync.serverRevision}` : 'Aucune enveloppe envoyée';
      $('sync-last-at').textContent = formatDate(sync.lastSyncAt);

      const list = $('sync-audit-list');
      if (list) {
        if (!sync.auditLogs || sync.auditLogs.length === 0) {
          list.innerHTML = '<li class="audit-item"><span>Aucun événement enregistré.</span></li>';
        } else {
          list.innerHTML = sync.auditLogs
            .slice(0, 6)
            .map(
              (ev) => `
              <li class="audit-item">
                <span><code>${escapeHtml(ev.event_type)}</code> · ${escapeHtml(formatDate(ev.created_at))}</span>
                <span class="badge ${ev.severity === 'warning' ? 'badge-warn' : ev.severity === 'critical' ? 'badge-danger' : 'badge-ok'}">
                  ${escapeHtml(ev.severity)}
                </span>
              </li>`
            )
            .join('');
        }
      }
    } else {
      badge.textContent = 'Mode local';
      badge.className = 'badge';
      inBox.classList.add('hidden');
      outBox.classList.remove('hidden');
    }
  }

  function renderPreferencesForm() {
    const prefs = VaultAPI.getPreferences();
    $('pref-autolock').value = String(prefs.autoLockMinutes);
    $('pref-clipboard').value = String(prefs.clipboardClearSeconds);
    $('session-autolock-label').textContent = `Verrouillage auto : ${prefs.autoLockMinutes} min`;
  }

  /* ==========================================================================
     Générateur de mots de passe CSPRNG
     ========================================================================== */

  function runPasswordGenerator() {
    const length = Number($('gen-length').value) || 24;
    $('gen-length-val').textContent = String(length);

    const options = {
      length,
      uppercase: $('gen-upper').checked,
      lowercase: $('gen-lower').checked,
      digits: $('gen-digits').checked,
      symbols: $('gen-symbols').checked,
      excludeAmbiguous: $('gen-no-ambiguous').checked,
    };

    try {
      const pw = CryptoAPI.generatePassword(options);
      state.lastGeneratedPassword = pw;
      $('gen-output').textContent = pw;
      updateStrengthUI(
        pw,
        $('gen-strength-fill'),
        $('gen-strength-label'),
        $('gen-strength-bits'),
        $('gen-strength-advice')
      );
    } catch (err) {
      $('gen-output').textContent = 'Sélectionnez au moins un jeu de caractères.';
      showToast(err.message, 'error');
    }
  }

  /* ==========================================================================
     Modale d'ajout / édition de secret
     ========================================================================== */

  function openEntryModal(entry = null, prefillSecret = '') {
    const modal = $('modal-entry');
    state.lastFocusedBeforeModal = document.activeElement;
    showInlineError($('entry-error'), '');

    $('modal-entry-title').textContent = entry ? 'Modifier le secret' : 'Nouveau secret';
    $('entry-id').value = entry ? entry.id : '';
    $('entry-title').value = entry ? entry.title : '';
    $('entry-category').value = entry ? entry.category : 'identifiant';
    $('entry-username').value = entry ? entry.username : '';
    $('entry-secret').value = entry ? entry.secret : prefillSecret;
    $('entry-secret').type = prefillSecret ? 'text' : 'password';
    $('btn-toggle-entry-secret').textContent = prefillSecret ? 'Masquer' : 'Afficher';
    if ($('entry-totp')) $('entry-totp').value = entry ? entry.totpSecret || '' : '';
    $('entry-url').value = entry ? entry.url : '';
    $('entry-tags').value = entry ? (entry.tags || []).join(', ') : '';
    $('entry-notes').value = entry ? entry.notes : '';
    $('entry-favorite').checked = entry ? Boolean(entry.favorite) : false;

    updateEntrySecretHint();
    if (typeof modal.showModal === 'function') {
      if (!modal.open) modal.showModal();
    } else {
      modal.setAttribute('open', '');
    }
    $('entry-title').focus();
  }

  function closeEntryModal() {
    const modal = $('modal-entry');
    if (modal && modal.open && typeof modal.close === 'function') {
      modal.close();
    } else if (modal) {
      modal.removeAttribute('open');
    }
  }

  function cleanupAfterModalClose() {
    $('form-entry').reset();
    $('entry-secret').type = 'password';
    $('btn-toggle-entry-secret').textContent = 'Afficher';
    if (state.lastFocusedBeforeModal && typeof state.lastFocusedBeforeModal.focus === 'function') {
      state.lastFocusedBeforeModal.focus();
      state.lastFocusedBeforeModal = null;
    }
  }

  function updateEntrySecretHint() {
    const val = $('entry-secret').value;
    const hint = $('entry-secret-strength');
    if (!val) {
      hint.textContent = '';
      return;
    }
    const res = CryptoAPI.evaluatePasswordStrength(val);
    hint.textContent = `Robustesse estimée : ${res.label} (${res.entropyBits} bits)`;
  }

  /* ==========================================================================
     Import / Export / Purge
     ========================================================================== */

  function triggerBackupImport() {
    const input = $('input-import-file');
    input.value = '';
    input.click();
  }

  function handleBackupExport() {
    try {
      const backup = VaultAPI.exportEncryptedBackup();
      const blob = new Blob([backup.content], { type: 'application/json;charset=utf-8' });
      const url = URL.createObjectURL(blob);
      const link = document.createElement('a');
      link.href = url;
      link.download = backup.filename;
      document.body.appendChild(link);
      link.click();
      link.remove();
      URL.revokeObjectURL(url);
      showToast(`Sauvegarde chiffrée téléchargée (${backup.filename}).`, 'success');
    } catch (err) {
      showToast(err.message, 'error');
    }
  }

  function handleVaultPurge() {
    const confirmed = global.confirm(
      'Attention : cette action supprime définitivement le coffre chiffré stocké dans ce navigateur. Pensez à exporter une sauvegarde .aegis.json auparavant. Continuer ?'
    );
    if (!confirmed) return;

    VaultAPI.destroyVault();
    state.revealedIds.clear();
    renderAppView();
    showToast('Coffre local purgé définitivement.', 'info');
  }

  /* ==========================================================================
     Initialisation des événements
     ========================================================================== */

  function bindEvents() {
    // Visibilité mots de passe
    bindPasswordToggle($('init-password'), $('btn-toggle-init-pw'));
    bindPasswordToggle($('unlock-password'), $('btn-toggle-unlock-pw'));
    bindPasswordToggle($('entry-secret'), $('btn-toggle-entry-secret'));

    // Évaluation en direct du mot de passe maître lors de la création
    $('init-password').addEventListener('input', (e) => {
      updateStrengthUI(
        e.target.value,
        $('init-strength-fill'),
        $('init-strength-label'),
        $('init-strength-bits'),
        $('init-strength-advice')
      );
    });

    // Création d'un coffre
    $('form-create-vault').addEventListener('submit', async (e) => {
      e.preventDefault();
      const errorEl = $('init-error');
      const btn = $('btn-create-vault');
      showInlineError(errorEl, '');

      const name = $('init-vault-name').value.trim();
      const pw = $('init-password').value;
      const confirmPw = $('init-password-confirm').value;

      if (pw.length < 8) {
        showInlineError(errorEl, 'Le mot de passe maître doit contenir au moins 8 caractères.');
        return;
      }
      if (pw !== confirmPw) {
        showInlineError(errorEl, 'Les deux saisies du mot de passe maître ne correspondent pas.');
        return;
      }

      btn.disabled = true;
      btn.textContent = 'Dérivation PBKDF2-SHA256 en cours…';
      try {
        await VaultAPI.createVault(pw, name);
        showToast('Coffre Aegis initialisé et chiffré en AES-256-GCM.', 'success');
        await renderAppView();
      } catch (err) {
        showInlineError(errorEl, err.message);
      } finally {
        btn.disabled = false;
        btn.textContent = 'Créer et chiffrer le coffre';
      }
    });

    // Déverrouillage d'un coffre existant
    $('form-unlock-vault').addEventListener('submit', async (e) => {
      e.preventDefault();
      const errorEl = $('unlock-error');
      const btn = $('btn-unlock-vault');
      showInlineError(errorEl, '');

      const pw = $('unlock-password').value;
      if (!pw) {
        showInlineError(errorEl, 'Veuillez saisir votre mot de passe maître.');
        return;
      }

      btn.disabled = true;
      btn.textContent = 'Vérification & déchiffrement…';
      try {
        await VaultAPI.unlock(pw);
        $('unlock-password').value = '';
        showToast('Coffre déverrouillé en mémoire vive.', 'success');
        await renderAppView();
      } catch (err) {
        showInlineError(errorEl, err.message);
      } finally {
        btn.disabled = false;
        btn.textContent = 'Déverrouiller le coffre';
      }
    });

    // Bouton verrouillage rapide
    $('btn-lock-top').addEventListener('click', () => {
      performLock('Coffre verrouillé · secrets purgés de la mémoire.');
    });

    // Import / Reset depuis écrans Auth & Sécurité
    $('btn-import-from-init').addEventListener('click', triggerBackupImport);
    $('btn-import-from-unlock').addEventListener('click', triggerBackupImport);
    $('btn-import-vault').addEventListener('click', triggerBackupImport);
    $('btn-export-vault').addEventListener('click', handleBackupExport);
    $('btn-reset-from-unlock').addEventListener('click', handleVaultPurge);
    $('btn-destroy-vault').addEventListener('click', handleVaultPurge);

    $('input-import-file').addEventListener('change', async (e) => {
      const file = e.target.files && e.target.files[0];
      if (!file) return;
      try {
        const text = await file.text();
        VaultAPI.importEncryptedBackup(text);
        showToast('Sauvegarde chiffrée importée. Saisissez son mot de passe maître.', 'success');
        await renderAppView();
      } catch (err) {
        showToast(err.message, 'error');
      }
    });

    // Onglets (clic + flèches clavier ArrowLeft / ArrowRight)
    const tabButtons = Array.from(document.querySelectorAll('.tab-btn'));
    tabButtons.forEach((btn, idx) => {
      btn.addEventListener('click', () => switchTab(btn.dataset.tab));
      btn.addEventListener('keydown', (e) => {
        if (e.key === 'ArrowRight' || e.key === 'ArrowLeft') {
          e.preventDefault();
          const nextIdx = e.key === 'ArrowRight'
            ? (idx + 1) % tabButtons.length
            : (idx - 1 + tabButtons.length) % tabButtons.length;
          switchTab(tabButtons[nextIdx].dataset.tab, true);
        }
      });
    });

    // Recherche & filtres
    $('search-entries').addEventListener('input', (e) => {
      state.searchQuery = e.target.value;
      renderEntries();
    });

    $('category-filters').addEventListener('click', (e) => {
      const pill = e.target.closest('.filter-pill');
      if (!pill) return;
      state.activeCategory = pill.dataset.category;
      document.querySelectorAll('#category-filters .filter-pill').forEach((p) => {
        p.classList.toggle('is-active', p === pill);
      });
      renderEntries();
    });

    // Délégation des actions sur les cartes de secrets
    $('entries-container').addEventListener('click', async (e) => {
      const btn = e.target.closest('[data-action]');
      if (!btn) return;
      const card = btn.closest('[data-entry-id]');
      if (!card) return;
      const entryId = card.dataset.entryId;
      const entry = VaultAPI.getEntry(entryId);
      if (!entry) return;

      const action = btn.dataset.action;
      try {
        if (action === 'toggle-secret') {
          if (state.revealedIds.has(entryId)) {
            state.revealedIds.delete(entryId);
          } else {
            state.revealedIds.add(entryId);
          }
          renderEntries();
        } else if (action === 'copy-secret') {
          await copyToClipboard(entry.secret, true);
        } else if (action === 'copy-totp') {
          if (!TotpAPI || !entry.totpSecret) return;
          const totp = await TotpAPI.generateCode(entry.totpSecret);
          await copyToClipboard(totp.code, true);
          showToast(`Code 2FA (${totp.formatted}) copié · valable ${totp.remainingSeconds} s.`, 'success');
        } else if (action === 'copy-user') {
          await copyToClipboard(entry.username, false);
        } else if (action === 'favorite') {
          await VaultAPI.toggleFavorite(entryId);
          renderEntries();
          await renderSecurityDiagnostics();
        } else if (action === 'edit') {
          openEntryModal(entry);
        } else if (action === 'delete') {
          if (!global.confirm(`Supprimer définitivement « ${entry.title} » du coffre ?`)) {
            return;
          }
          await VaultAPI.deleteEntry(entryId);
          state.revealedIds.delete(entryId);
          showToast(`Entrée « ${entry.title} » supprimée et coffre rechiffré.`, 'info');
          renderEntries();
          await renderSecurityDiagnostics();
        }
      } catch (err) {
        showToast(err.message, 'error');
      }
    });

    // Modale native <dialog>
    $('btn-new-entry').addEventListener('click', () => openEntryModal(null));
    $('btn-close-modal').addEventListener('click', closeEntryModal);
    $('btn-cancel-modal').addEventListener('click', closeEntryModal);
    $('modal-entry').addEventListener('click', (e) => {
      if (e.target === $('modal-entry')) closeEntryModal();
    });
    $('modal-entry').addEventListener('close', cleanupAfterModalClose);

    $('entry-secret').addEventListener('input', updateEntrySecretHint);
    $('btn-generate-entry-secret').addEventListener('click', () => {
      const pw = CryptoAPI.generatePassword({
        length: 22,
        uppercase: true,
        lowercase: true,
        digits: true,
        symbols: true,
      });
      $('entry-secret').value = pw;
      $('entry-secret').type = 'text';
      $('btn-toggle-entry-secret').textContent = 'Masquer';
      updateEntrySecretHint();
    });

    $('form-entry').addEventListener('submit', async (e) => {
      e.preventDefault();
      const errorEl = $('entry-error');
      showInlineError(errorEl, '');

      const id = $('entry-id').value;
      const payload = {
        title: $('entry-title').value,
        category: $('entry-category').value,
        username: $('entry-username').value,
        secret: $('entry-secret').value,
        totpSecret: $('entry-totp') ? $('entry-totp').value.trim() : '',
        url: $('entry-url').value,
        tags: $('entry-tags').value,
        notes: $('entry-notes').value,
        favorite: $('entry-favorite').checked,
      };

      try {
        if (id) {
          await VaultAPI.updateEntry(id, payload);
          showToast('Secret mis à jour et rechiffré.', 'success');
        } else {
          await VaultAPI.addEntry(payload);
          showToast('Nouveau secret ajouté et chiffré.', 'success');
        }
        closeEntryModal();
        renderEntries();
        await renderSecurityDiagnostics();
      } catch (err) {
        showInlineError(errorEl, err.message);
      }
    });

    // Générateur CSPRNG
    ['gen-length', 'gen-upper', 'gen-lower', 'gen-digits', 'gen-symbols', 'gen-no-ambiguous'].forEach(
      (id) => {
        $(id).addEventListener('input', runPasswordGenerator);
        $(id).addEventListener('change', runPasswordGenerator);
      }
    );
    $('btn-gen-refresh').addEventListener('click', runPasswordGenerator);
    $('btn-gen-copy').addEventListener('click', () =>
      copyToClipboard(state.lastGeneratedPassword, true)
    );
    $('btn-gen-use-new').addEventListener('click', () => {
      switchTab('vault');
      openEntryModal(null, state.lastGeneratedPassword);
    });

    // Phrase de passe Diceware FR
    ['gen-passphrase-words', 'gen-passphrase-cap', 'gen-passphrase-num'].forEach((id) => {
      if ($(id)) {
        $(id).addEventListener('input', runPassphraseGenerator);
        $(id).addEventListener('change', runPassphraseGenerator);
      }
    });
    if ($('btn-passphrase-refresh')) $('btn-passphrase-refresh').addEventListener('click', runPassphraseGenerator);
    if ($('btn-passphrase-copy')) {
      $('btn-passphrase-copy').addEventListener('click', () =>
        copyToClipboard(state.lastGeneratedPassphrase, true)
      );
    }
    if ($('btn-passphrase-use')) {
      $('btn-passphrase-use').addEventListener('click', () => {
        switchTab('vault');
        openEntryModal(null, state.lastGeneratedPassphrase);
      });
    }

    // Rapport NIS2 (CSV & Impression PDF) + Vérification HIBP k-Anonymity
    if ($('btn-export-nis2-csv')) {
      $('btn-export-nis2-csv').addEventListener('click', async () => {
        if (!ImporterAPI) return;
        const [audit, meta] = await Promise.all([VaultAPI.auditSecurity(), VaultAPI.getMetadata()]);
        const entries = VaultAPI.listEntries({});
        const csv = ImporterAPI.buildNis2CsvReport(audit, meta, entries, VaultAPI.getSyncState());
        const blob = new Blob([csv], { type: 'text/csv;charset=utf-8' });
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = `aegis-rapport-nis2-${new Date().toISOString().slice(0, 10)}.csv`;
        document.body.appendChild(a);
        a.click();
        a.remove();
        URL.revokeObjectURL(url);
        showToast('Rapport de conformité NIS2 (CSV) téléchargé sans aucun secret en clair.', 'success');
      });
    }

    if ($('btn-print-nis2')) {
      $('btn-print-nis2').addEventListener('click', () => global.print());
    }

    if ($('btn-check-hibp')) {
      $('btn-check-hibp').addEventListener('click', async () => {
        const btn = $('btn-check-hibp');
        const card = $('hibp-results-card');
        const list = $('hibp-results-list');
        const entries = VaultAPI.listEntries({}).filter((e) => e.secret && e.category !== 'note_securisee');
        if (entries.length === 0) {
          showToast('Aucun mot de passe à analyser dans le coffre.', 'info');
          return;
        }
        btn.disabled = true;
        btn.textContent = 'Analyse k-Anonymity…';
        card.classList.remove('hidden');
        list.innerHTML = '<li class="audit-item"><span>Vérification locale des préfixes SHA-1 en cours…</span></li>';

        try {
          const compromised = [];
          for (const entry of entries) {
            const res = await CryptoAPI.checkPwnedPassword(entry.secret);
            if (res.pwned) {
              compromised.push({ title: entry.title, count: res.count });
            }
          }
          if (compromised.length === 0) {
            list.innerHTML = `<li class="audit-item"><span>Aucun des ${entries.length} mot(s) de passe n’apparaît dans les fuites connues HIBP.</span><span class="badge badge-ok">SAIN</span></li>`;
            showToast('Contrôle HIBP terminé : aucune fuite détectée.', 'success');
          } else {
            list.innerHTML = compromised
              .map(
                (c) => `
                <li class="audit-item pwned-alert-row">
                  <span><strong>${escapeHtml(c.title)}</strong> — vu ${c.count.toLocaleString('fr-FR')} fois dans des fuites publiques</span>
                  <span class="badge badge-danger">À CHANGER</span>
                </li>`
              )
              .join('');
            showToast(`${compromised.length} mot(s) de passe compromis détecté(s) !`, 'error');
          }
        } catch (err) {
          list.innerHTML = `<li class="audit-item pwned-alert-row"><span>${escapeHtml(err.message)}</span></li>`;
        } finally {
          btn.disabled = false;
          btn.textContent = 'Vérifier fuites HIBP';
        }
      });
    }

    // Migration Chrome / Edge / Bitwarden / .env + Export .env DevOps
    if ($('btn-import-migrate') && $('input-migrate-file')) {
      $('btn-import-migrate').addEventListener('click', () => {
        $('input-migrate-file').value = '';
        $('input-migrate-file').click();
      });
      $('input-migrate-file').addEventListener('change', async (e) => {
        const file = e.target.files && e.target.files[0];
        if (!file || !ImporterAPI) return;
        try {
          const text = await file.text();
          const parsed = ImporterAPI.autoDetectAndParse(file.name, text);
          const count = await VaultAPI.bulkAddEntries(parsed.entries);
          showToast(`${count} secret(s) importé(s) (${parsed.format}) et chiffré(s).`, 'success');
          renderEntries();
          await renderSecurityDiagnostics();
        } catch (err) {
          showToast(err.message, 'error');
        }
      });
    }

    if ($('form-dotenv-paste')) {
      $('form-dotenv-paste').addEventListener('submit', async (e) => {
        e.preventDefault();
        if (!ImporterAPI) return;
        try {
          const entries = ImporterAPI.importDotEnv($('dotenv-paste').value, 'env');
          const count = await VaultAPI.bulkAddEntries(entries);
          $('dotenv-paste').value = '';
          showToast(`${count} variable(s) .env importée(s) et chiffrée(s).`, 'success');
          renderEntries();
          await renderSecurityDiagnostics();
        } catch (err) {
          showToast(err.message, 'error');
        }
      });
    }

    if ($('btn-export-dotenv')) {
      $('btn-export-dotenv').addEventListener('click', () => {
        if (!ImporterAPI) return;
        const targets = VaultAPI.listEntries({}).filter(
          (e) => e.category === 'cle_api' || e.category === 'acces_infra'
        );
        if (targets.length === 0) {
          showToast('Aucune entrée de catégorie Clé API ou Accès infrastructure à exporter.', 'info');
          return;
        }
        const content = ImporterAPI.exportDotEnv(targets);
        const blob = new Blob([content], { type: 'text/plain;charset=utf-8' });
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = `aegis-secrets-${new Date().toISOString().slice(0, 10)}.env`;
        document.body.appendChild(a);
        a.click();
        a.remove();
        URL.revokeObjectURL(url);
        showToast(`${targets.length} secret(s) exporté(s) en .env (à ne jamais commiter).`, 'info');
      });
    }

    // 2FA TOTP du compte serveur (NIS2 MFA)
    if ($('btn-mfa-setup')) {
      $('btn-mfa-setup').addEventListener('click', async () => {
        showInlineError($('mfa-error'), '');
        try {
          const data = await VaultAPI.setupMfa();
          $('mfa-secret-display').textContent = data.secret_b32;
          $('mfa-uri-display').textContent = data.otpauth_uri;
          $('mfa-actions-off').classList.add('hidden');
          $('mfa-setup-box').classList.remove('hidden');
          $('mfa-verify-code').focus();
        } catch (err) {
          showInlineError($('mfa-error'), err.message);
        }
      });
    }

    if ($('form-mfa-confirm')) {
      $('form-mfa-confirm').addEventListener('submit', async (e) => {
        e.preventDefault();
        showInlineError($('mfa-error'), '');
        try {
          const data = await VaultAPI.confirmMfa($('mfa-verify-code').value.trim());
          $('mfa-verify-code').value = '';
          $('mfa-setup-box').classList.add('hidden');
          $('mfa-recovery-grid').innerHTML = (data.recovery_codes || [])
            .map((c) => `<span class="recovery-code-item">${escapeHtml(c)}</span>`)
            .join('');
          $('mfa-recovery-box').classList.remove('hidden');
          await renderMfaPanel();
          showToast('2FA TOTP activé avec succès sur votre compte.', 'success');
        } catch (err) {
          showInlineError($('mfa-error'), err.message);
        }
      });
    }

    if ($('form-mfa-disable')) {
      $('form-mfa-disable').addEventListener('submit', async (e) => {
        e.preventDefault();
        showInlineError($('mfa-error'), '');
        try {
          await VaultAPI.disableMfa($('mfa-disable-code').value.trim());
          $('mfa-disable-code').value = '';
          $('mfa-recovery-box').classList.add('hidden');
          await renderMfaPanel();
          showToast('2FA TOTP désactivé sur votre compte.', 'info');
        } catch (err) {
          showInlineError($('mfa-error'), err.message);
        }
      });
    }

    // Équipes & Partage RBAC
    if ($('btn-go-sync-from-teams')) {
      $('btn-go-sync-from-teams').addEventListener('click', () => switchTab('security'));
    }
    if ($('btn-init-team-keypair')) {
      $('btn-init-team-keypair').addEventListener('click', async () => {
        const btn = $('btn-init-team-keypair');
        btn.disabled = true;
        btn.textContent = 'Génération RSA-OAEP-2048…';
        try {
          await VaultAPI.initializeTeamKeypair();
          showToast('Paire de clés RSA-OAEP-2048 générée et activée.', 'success');
          await renderTeamsTab();
        } catch (err) {
          showInlineError($('teams-error'), err.message);
        } finally {
          btn.disabled = false;
          btn.textContent = 'Générer mes clés RSA-OAEP d’équipe';
        }
      });
    }
    if ($('btn-refresh-teams')) {
      $('btn-refresh-teams').addEventListener('click', renderTeamsTab);
    }
    if ($('form-create-team')) {
      $('form-create-team').addEventListener('submit', async (e) => {
        e.preventDefault();
        const name = $('team-new-name').value.trim();
        if (!name) return;
        try {
          await VaultAPI.createSharedTeam(name);
          $('team-new-name').value = '';
          showToast(`Coffre d’équipe « ${name} » créé et chiffré.`, 'success');
          await renderTeamsTab();
        } catch (err) {
          showInlineError($('teams-error'), err.message);
        }
      });
    }
    if ($('teams-list-container')) {
      $('teams-list-container').addEventListener('click', async (e) => {
        const btn = e.target.closest('[data-team-act]');
        if (!btn) return;
        const act = btn.dataset.teamAct;
        const teamId = btn.dataset.teamId;
        try {
          if (act === 'add-member') {
            const email = global.prompt('Adresse e-mail du collaborateur (compte Aegis actif requis) :');
            if (!email) return;
            const role = global.prompt('Rôle RBAC (admin, editor, viewer) :', 'editor') || 'editor';
            await VaultAPI.addTeamMember(teamId, email, role.trim().toLowerCase());
            showToast(`Collaborateur ${email} ajouté au coffre d’équipe.`, 'success');
            await renderTeamsTab();
          } else if (act === 'revoke') {
            if (!global.confirm('Révoquer l’accès de ce membre à ce coffre d’équipe ?')) return;
            await VaultAPI.revokeTeamMember(teamId, btn.dataset.userId);
            showToast('Accès membre révoqué.', 'info');
            await renderTeamsTab();
          } else if (act === 'add-secret') {
            const title = global.prompt('Titre du secret partagé (ex. Compte OVH Prod) :');
            if (!title) return;
            const username = global.prompt('Identifiant :', '') || '';
            const secret = global.prompt('Mot de passe / Clé (laissez vide pour générer) :') || CryptoAPI.generatePassword({ length: 22 });
            await VaultAPI.addTeamSecret(teamId, { title, username, secret, category: 'identifiant' });
            showToast(`Secret partagé « ${title} » ajouté et chiffré.`, 'success');
            await renderTeamsTab();
          } else if (act === 'copy-secret') {
            const data = await VaultAPI.fetchTeams();
            const team = data.teams.find((t) => t.id === teamId);
            const item = team && team.entries.find((s) => s.id === btn.dataset.secretId);
            if (item) await copyToClipboard(item.secret, true);
          } else if (act === 'del-secret') {
            if (!global.confirm('Supprimer ce secret partagé ?')) return;
            await VaultAPI.deleteTeamSecret(teamId, btn.dataset.secretId);
            showToast('Secret partagé supprimé.', 'info');
            await renderTeamsTab();
          }
        } catch (err) {
          showInlineError($('teams-error'), err.message);
        }
      });
    }

    // Préférences de sécurité
    $('form-preferences').addEventListener('submit', (e) => {
      e.preventDefault();
      VaultAPI.savePreferences({
        autoLockMinutes: $('pref-autolock').value,
        clipboardClearSeconds: $('pref-clipboard').value,
      });
      resetAutoLockTimer();
      showToast('Préférences de sécurité enregistrées.', 'success');
    });

    // Rotation du mot de passe maître
    $('form-rotate-master').addEventListener('submit', async (e) => {
      e.preventDefault();
      const errorEl = $('rot-error');
      const btn = $('btn-rotate-master');
      showInlineError(errorEl, '');

      const currentPw = $('rot-current').value;
      const newPw = $('rot-new').value;
      const confirmPw = $('rot-confirm').value;

      if (newPw.length < 8) {
        showInlineError(errorEl, 'Le nouveau mot de passe doit contenir au moins 8 caractères.');
        return;
      }
      if (newPw !== confirmPw) {
        showInlineError(errorEl, 'La confirmation du nouveau mot de passe ne correspond pas.');
        return;
      }

      btn.disabled = true;
      btn.textContent = 'Rotation de la clé en cours…';
      try {
        await VaultAPI.changeMasterPassword(currentPw, newPw);
        $('form-rotate-master').reset();
        showToast('Mot de passe maître renouvelé · coffre rechiffré avec un nouveau sel.', 'success');
        await renderSecurityDiagnostics();
      } catch (err) {
        showInlineError(errorEl, err.message);
      } finally {
        btn.disabled = false;
        btn.textContent = 'Rechiffrer avec le nouveau mot de passe';
      }
    });

    // Actualisation API Santé
    $('btn-refresh-health').addEventListener('click', refreshHealthStatus);

    // Récupération d'un coffre depuis le serveur MySQL (écran verrouillé)
    const restoreForm = $('form-server-restore');
    if (restoreForm) {
      restoreForm.addEventListener('submit', async (e) => {
        e.preventDefault();
        const errEl = $('restore-error');
        const btn = $('btn-server-restore');
        showInlineError(errEl, '');

        const email = $('restore-email').value.trim();
        const pw = $('restore-password').value;
        if (!email || !pw) {
          showInlineError(errEl, 'Renseignez votre e-mail et votre mot de passe maître.');
          return;
        }

        btn.disabled = true;
        btn.textContent = 'Authentification & récupération…';
        try {
          let res = await VaultAPI.loginServerAccount({ email, masterPassword: pw, pullAndUnlock: true });
          if (res.mfaRequired) {
            const mfaCode = global.prompt('Code 2FA TOTP (6 chiffres) ou code de secours :');
            if (!mfaCode) throw new Error('Authentification 2FA annulée.');
            res = await VaultAPI.verifyServerMfa({
              mfaTicket: res.mfaTicket,
              code: mfaCode.trim(),
              masterPassword: pw,
              pullAndUnlock: true,
            });
          }
          $('restore-password').value = '';
          if (res.pulled) {
            showToast('Coffre chiffré récupéré du serveur et déverrouillé localement.', 'success');
            await renderAppView();
          } else {
            showInlineError(errEl, 'Compte connecté, mais aucun coffre n’est encore synchronisé sur le serveur.');
          }
        } catch (err) {
          showInlineError(errEl, err.message);
        } finally {
          btn.disabled = false;
          btn.textContent = 'Connexion serveur & déchiffrement local';
        }
      });
    }

    // Inscription / connexion / synchronisation serveur depuis Diagnostic & Sécurité
    const regForm = $('form-sync-register');
    if (regForm) {
      regForm.addEventListener('submit', async (e) => {
        e.preventDefault();
        const errEl = $('sync-error');
        const btn = $('btn-sync-register');
        showInlineError(errEl, '');
        btn.disabled = true;
        btn.textContent = 'Dérivation & création…';
        try {
          await VaultAPI.registerServerAccount({
            displayName: $('sync-reg-name').value.trim(),
            email: $('sync-reg-email').value.trim(),
            masterPassword: $('sync-reg-password').value,
          });
          regForm.reset();
          showToast('Compte serveur créé et enveloppe chiffrée synchronisée.', 'success');
          renderSyncPanel();
        } catch (err) {
          showInlineError(errEl, err.message);
        } finally {
          btn.disabled = false;
          btn.textContent = 'Créer le compte & synchroniser';
        }
      });
    }

    const loginForm = $('form-sync-login');
    if (loginForm) {
      loginForm.addEventListener('submit', async (e) => {
        e.preventDefault();
        const errEl = $('sync-error');
        const btn = $('btn-sync-login');
        showInlineError(errEl, '');
        btn.disabled = true;
        btn.textContent = 'Connexion…';
        try {
          const res = await VaultAPI.loginServerAccount({
            email: $('sync-login-email').value.trim(),
            masterPassword: $('sync-login-password').value,
            pullAndUnlock: false,
          });
          if (res.mfaRequired) {
            const mfaCode = global.prompt('Code 2FA TOTP (6 chiffres) ou code de secours :');
            if (!mfaCode) throw new Error('Authentification 2FA annulée.');
            await VaultAPI.verifyServerMfa({ mfaTicket: res.mfaTicket, code: mfaCode.trim() });
          }
          loginForm.reset();
          showToast('Session serveur activée. Vous pouvez envoyer ou récupérer votre coffre.', 'success');
          renderSyncPanel();
          await renderMfaPanel();
        } catch (err) {
          showInlineError(errEl, err.message);
        } finally {
          btn.disabled = false;
          btn.textContent = 'Se connecter au serveur';
        }
      });
    }

    const pushBtn = $('btn-sync-push');
    if (pushBtn) {
      pushBtn.addEventListener('click', async () => {
        showInlineError($('sync-error'), '');
        pushBtn.disabled = true;
        try {
          const res = await VaultAPI.pushVaultToServer({ force: false });
          await VaultAPI.checkServerSession();
          renderSyncPanel();
          showToast(`Coffre chiffré envoyé au serveur (révision v${res.revision}).`, 'success');
        } catch (err) {
          if (err.status === 409 && global.confirm('Une version plus récente existe sur le serveur. Forcer l’envoi de votre version locale ?')) {
            const forced = await VaultAPI.pushVaultToServer({ force: true });
            await VaultAPI.checkServerSession();
            renderSyncPanel();
            showToast(`Version locale envoyée (révision v${forced.revision}).`, 'success');
          } else {
            showInlineError($('sync-error'), err.message);
          }
        } finally {
          pushBtn.disabled = false;
        }
      });
    }

    const pullBtn = $('btn-sync-pull');
    if (pullBtn) {
      pullBtn.addEventListener('click', async () => {
        showInlineError($('sync-error'), '');
        pullBtn.disabled = true;
        try {
          const pulled = await VaultAPI.pullVaultFromServer(null);
          if (!pulled) {
            showToast('Aucun coffre enregistré sur le serveur pour ce compte.', 'info');
          } else {
            VaultAPI.lock();
            showToast('Enveloppe serveur téléchargée. Saisissez votre mot de passe maître pour déchiffrer.', 'success');
            await renderAppView();
          }
        } catch (err) {
          showInlineError($('sync-error'), err.message);
        } finally {
          pullBtn.disabled = false;
        }
      });
    }

    const logoutBtn = $('btn-sync-logout');
    if (logoutBtn) {
      logoutBtn.addEventListener('click', async () => {
        await VaultAPI.logoutServerAccount();
        renderSyncPanel();
        showToast('Synchronisation serveur déconnectée (coffre local conservé).', 'info');
      });
    }

    // Raccourcis clavier & détection d'activité pour l'auto-verrouillage
    document.addEventListener('keydown', (e) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k' && VaultAPI.isUnlocked()) {
        e.preventDefault();
        switchTab('vault');
        $('search-entries').focus();
      }
    });

    ['click', 'keydown', 'mousemove'].forEach((evt) => {
      document.addEventListener(evt, resetAutoLockTimer, { passive: true });
    });
  }

  /* ==========================================================================
     Démarrage
     ========================================================================== */

  document.addEventListener('DOMContentLoaded', async () => {
    if (!CryptoAPI || !CryptoAPI.isAvailable()) {
      $('crypto-context-banner').classList.remove('hidden');
    }
    bindEvents();
    refreshHealthStatus();
    await VaultAPI.checkServerSession();
    await renderAppView();
  });
})(window);
