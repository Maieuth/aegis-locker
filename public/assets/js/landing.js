/**
 * Aegis · par Artémis Security
 * Contrôleur de la page vitrine (index.html) :
 * - Maquette interactive de coffre-fort (données fictives, zéro impact sur votre vrai coffre)
 * - Démonstration en direct du chiffrement AES-256-GCM via Web Crypto API (AegisCrypto)
 * - Mini-générateur CSPRNG testable sans compte
 */
(function (global) {
  'use strict';

  const CryptoAPI = global.AegisCrypto;
  const $ = (id) => document.getElementById(id);

  const DEMO_ENTRIES = [
    {
      id: 'demo-1',
      title: 'GitLab Artémis (Démo)',
      category: 'Identifiant web',
      username: 'claire.martin@artemis-sec.local',
      secret: 'K9#mV4!qR8@xL2$pW7&nZ5',
      url: 'https://gitlab.artemis-sec.local',
      tags: ['dev', '2fa'],
    },
    {
      id: 'demo-2',
      title: 'Clé API Passerelle Paiement (Démo)',
      category: 'Clé API / Jeton',
      username: 'service-billing-prod',
      secret: 'aegis_live_demo_8f4c92a1e7b03d5561a9',
      url: 'https://api.paiement.exemple.fr',
      tags: ['prod', 'rotation-90j'],
    },
    {
      id: 'demo-3',
      title: 'Bastion SSH · EU-West (Démo)',
      category: 'Accès infrastructure',
      username: 'ops-admin',
      secret: 'Tr#94!vN2@kB8$xQ6&mD3*pJ',
      url: 'ssh://bastion.eu-west.local:2222',
      tags: ['ssh', 'infra'],
    },
    {
      id: 'demo-4',
      title: 'Certificat TLS Interne (Démo)',
      category: 'Certificat / Clé',
      username: 'ca-interne-artemis',
      secret: 'PFX-PASS-7c91-AEGIS-DEMO-4820',
      url: 'https://pki.artemis-sec.local',
      tags: ['tls', 'pki'],
    },
  ];

  const revealedDemoIds = new Set();
  let demoQuery = '';

  function escapeHtml(val) {
    return String(val ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  function showDemoToast(message) {
    const container = $('landing-toast');
    if (!container) return;
    const toast = document.createElement('div');
    toast.className = 'toast';
    toast.textContent = message;
    container.appendChild(toast);
    global.setTimeout(() => toast.remove(), 2800);
  }

  function renderDemoVault() {
    const list = $('demo-entries-list');
    if (!list) return;

    const q = demoQuery.trim().toLowerCase();
    const filtered = DEMO_ENTRIES.filter((item) => {
      if (!q) return true;
      return [item.title, item.category, item.username, item.url, ...item.tags]
        .join(' ')
        .toLowerCase()
        .includes(q);
    });

    if (filtered.length === 0) {
      list.innerHTML =
        '<div class="empty-state"><p class="m-0">Aucune entrée fictive ne correspond à cette recherche.</p></div>';
      return;
    }

    list.innerHTML = `<div class="entries-grid">${filtered
      .map((item) => {
        const shown = revealedDemoIds.has(item.id);
        const secretView = shown ? item.secret : '••••••••••••••••••••';
        const tagsHtml = item.tags.map((t) => `<span class="tag-chip">#${escapeHtml(t)}</span>`).join('');
        return `
          <article class="entry-card" data-demo-id="${escapeHtml(item.id)}">
            <div class="entry-top">
              <div class="entry-title-wrap">
                <h3 class="entry-title">${escapeHtml(item.title)}</h3>
                <span class="entry-category">${escapeHtml(item.category)}</span>
              </div>
              <span class="badge">Démo</span>
            </div>
            <div class="entry-fields">
              <div class="entry-field">
                <span class="entry-field-label">Identifiant</span>
                <span class="entry-field-value">${escapeHtml(item.username)}</span>
              </div>
              <div class="entry-field">
                <span class="entry-field-label">Secret</span>
                <span class="entry-field-value">${escapeHtml(secretView)}</span>
                <button type="button" class="btn btn-secondary btn-sm" data-demo-act="toggle">
                  ${shown ? 'Masquer' : 'Voir'}
                </button>
                <button type="button" class="btn btn-primary btn-sm" data-demo-act="copy">
                  Copier
                </button>
              </div>
            </div>
            <div class="entry-tags">${tagsHtml}</div>
          </article>
        `;
      })
      .join('')}</div>`;
  }

  async function runLiveCipherDemo() {
    const inputEl = $('demo-cipher-input');
    const outIv = $('demo-cipher-iv');
    const outCt = $('demo-cipher-ct');
    const btn = $('btn-demo-encrypt');
    if (!inputEl || !outIv || !outCt) return;

    const text = inputEl.value.trim() || 'Secret de démonstration Aegis';
    if (!CryptoAPI || !CryptoAPI.isAvailable()) {
      outIv.textContent = 'Web Crypto indisponible';
      outCt.textContent = 'Ouvrez via http://localhost/aegis-locker/public/';
      return;
    }

    if (btn) btn.disabled = true;
    try {
      // Itérations réduites (20k) uniquement pour une réactivité instantanée dans la démo vitrine
      const res = await CryptoAPI.encryptJSON(
        { demo: text },
        'CleDemoAegis!2026',
        { iterations: 20000 }
      );
      outIv.textContent = res.envelope.cipher.iv;
      outCt.textContent = res.envelope.ciphertext;
    } catch (err) {
      outCt.textContent = err.message;
    } finally {
      if (btn) btn.disabled = false;
    }
  }

  function runDemoPassword() {
    if (!CryptoAPI || !CryptoAPI.isAvailable()) return;
    const pw = CryptoAPI.generatePassword({
      length: 24,
      uppercase: true,
      lowercase: true,
      digits: true,
      symbols: true,
    });
    const ev = CryptoAPI.evaluatePasswordStrength(pw);
    const out = $('demo-gen-pw');
    const meta = $('demo-gen-meta');
    if (out) out.textContent = pw;
    if (meta) meta.textContent = `${ev.label} · ${ev.entropyBits} bits d’entropie`;
  }

  document.addEventListener('DOMContentLoaded', () => {
    renderDemoVault();
    runDemoPassword();
    runLiveCipherDemo();

    const search = $('demo-search');
    if (search) {
      search.addEventListener('input', (e) => {
        demoQuery = e.target.value;
        renderDemoVault();
      });
    }

    const entriesList = $('demo-entries-list');
    if (entriesList) {
      entriesList.addEventListener('click', async (e) => {
        const btn = e.target.closest('[data-demo-act]');
        if (!btn) return;
        const card = btn.closest('[data-demo-id]');
        if (!card) return;
        const item = DEMO_ENTRIES.find((d) => d.id === card.dataset.demoId);
        if (!item) return;

        if (btn.dataset.demoAct === 'toggle') {
          if (revealedDemoIds.has(item.id)) revealedDemoIds.delete(item.id);
          else revealedDemoIds.add(item.id);
          renderDemoVault();
        } else if (btn.dataset.demoAct === 'copy') {
          try {
            await navigator.clipboard.writeText(item.secret);
            showDemoToast(`Secret fictif « ${item.title} » copié.`);
          } catch (_err) {
            showDemoToast('Copie indisponible dans ce contexte.');
          }
        }
      });
    }

    const encBtn = $('btn-demo-encrypt');
    if (encBtn) encBtn.addEventListener('click', runLiveCipherDemo);

    const genBtn = $('btn-demo-gen');
    if (genBtn) genBtn.addEventListener('click', runDemoPassword);

    const copyGenBtn = $('btn-demo-gen-copy');
    if (copyGenBtn) {
      copyGenBtn.addEventListener('click', async () => {
        const val = $('demo-gen-pw') ? $('demo-gen-pw').textContent : '';
        if (!val) return;
        try {
          await navigator.clipboard.writeText(val);
          showDemoToast('Mot de passe généré copié.');
        } catch (_err) {
          showDemoToast('Copie impossible.');
        }
      });
    }
  });
})(window);
