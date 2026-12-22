/**
 * Aegis Drop — Contrôleur client de partage éphémère Zero-Knowledge (Burn-After-Reading).
 * La clé AES-256 reste exclusivement dans le #fragment de l'URL et n'est jamais envoyée au serveur.
 */
(function (global) {
  'use strict';

  const CryptoAPI = global.AegisCrypto;
  const $ = (id) => document.getElementById(id);

  function showToast(msg) {
    const c = $('drop-toast');
    if (!c) return;
    const el = document.createElement('div');
    el.className = 'toast';
    el.textContent = msg;
    c.appendChild(el);
    global.setTimeout(() => el.remove(), 3000);
  }

  function showError(id, msg) {
    const el = $(id);
    if (!el) return;
    if (!msg) {
      el.textContent = '';
      el.classList.add('hidden');
      return;
    }
    el.textContent = msg;
    el.classList.remove('hidden');
  }

  async function initCreateMode() {
    $('drop-create-section').classList.remove('hidden');
    $('drop-receive-section').classList.add('hidden');

    $('form-drop-create').addEventListener('submit', async (e) => {
      e.preventDefault();
      showError('drop-error', '');
      const secretText = $('drop-secret').value;
      if (!secretText.trim()) {
        showError('drop-error', 'Saisissez un secret ou message à chiffrer.');
        return;
      }

      const btn = $('btn-drop-create');
      btn.disabled = true;
      btn.textContent = 'Chiffrement AES-256-GCM…';
      try {
        const title = $('drop-title').value.trim();
        const maxViews = Number($('drop-views').value) || 1;
        const ttlMinutes = Number($('drop-ttl').value) || 1440;

        const enc = await CryptoAPI.encryptEphemeral({
          title,
          secret: secretText,
          createdAt: new Date().toISOString(),
        });

        const res = await fetch('./api/share.php', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
          body: JSON.stringify({
            iv: enc.iv,
            ciphertext: enc.ciphertext,
            hint_title: title,
            max_views: maxViews,
            ttl_minutes: ttlMinutes,
          }),
        });
        const data = await res.json().catch(() => ({}));
        if (!res.ok) {
          throw new Error(data.message || `Erreur serveur (HTTP ${res.status}).`);
        }

        const baseUrl = global.location.href.split('?')[0].split('#')[0];
        const shareLink = `${baseUrl}?id=${encodeURIComponent(data.id)}#${enc.keyB64Url}`;

        $('drop-share-url').value = shareLink;
        $('drop-result-meta').textContent = `Expire le ${new Date(data.expires_at).toLocaleString('fr-FR')} · ${data.max_views} lecture(s) autorisée(s).`;
        $('drop-result-box').classList.remove('hidden');
        $('drop-secret').value = '';
        showToast('Lien chiffré autodestructif généré.');
      } catch (err) {
        showError('drop-error', err.message);
      } finally {
        btn.disabled = false;
        btn.textContent = 'Chiffrer et générer le lien autodestructif';
      }
    });

    $('btn-drop-copy').addEventListener('click', async () => {
      try {
        await navigator.clipboard.writeText($('drop-share-url').value);
        showToast('Lien Aegis Drop copié.');
      } catch (_err) {
        showToast('Copie refusée.');
      }
    });
  }

  async function initReceiveMode(shareId, keyFragment) {
    $('drop-create-section').classList.add('hidden');
    $('drop-receive-section').classList.remove('hidden');

    if (!keyFragment || keyFragment.length < 32) {
      showError('drop-receive-error', 'Clé de déchiffrement absente du fragment #URL. Lien incomplet.');
      $('drop-confirm-step').classList.add('hidden');
      return;
    }

    try {
      const peekRes = await fetch(`./api/share.php?id=${encodeURIComponent(shareId)}&peek=1`, {
        headers: { Accept: 'application/json' },
      });
      const peekData = await peekRes.json().catch(() => ({}));
      if (!peekRes.ok) {
        throw new Error(peekData.message || 'Ce partage n’existe plus.');
      }
      const label = peekData.hint_title ? `« ${peekData.hint_title} » · ` : '';
      $('drop-receive-meta').textContent = `${label}${peekData.remaining_views} lecture(s) restante(s) · Expire le ${new Date(peekData.expires_at).toLocaleString('fr-FR')}.`;
    } catch (err) {
      showError('drop-receive-error', err.message);
      $('drop-confirm-step').classList.add('hidden');
      return;
    }

    $('btn-drop-reveal').addEventListener('click', async () => {
      const btn = $('btn-drop-reveal');
      btn.disabled = true;
      btn.textContent = 'Récupération et déchiffrement local…';
      showError('drop-receive-error', '');
      try {
        const res = await fetch(`./api/share.php?id=${encodeURIComponent(shareId)}`, {
          headers: { Accept: 'application/json' },
        });
        const data = await res.json().catch(() => ({}));
        if (!res.ok) {
          throw new Error(data.message || 'Impossible de récupérer le secret.');
        }

        const decrypted = await CryptoAPI.decryptEphemeral(data.iv, data.ciphertext, keyFragment);
        $('drop-decrypted-output').value = decrypted.secret || '';
        $('drop-destroyed-notice').textContent = data.destroyed
          ? 'Secret déchiffré localement et DÉTRUIT définitivement du serveur.'
          : `Secret déchiffré localement · ${data.remaining_views} lecture(s) restante(s).`;

        // Efface la clé de la barre d'adresse après lecture
        if (global.history && global.history.replaceState) {
          global.history.replaceState(null, '', global.location.pathname);
        }

        $('drop-confirm-step').classList.add('hidden');
        $('drop-decrypted-step').classList.remove('hidden');
      } catch (err) {
        showError('drop-receive-error', err.message || 'Clé invalide ou partage corrompu.');
        btn.disabled = false;
        btn.textContent = 'Révéler et déchiffrer le secret maintenant';
      }
    });

    $('btn-drop-copy-decrypted').addEventListener('click', async () => {
      try {
        await navigator.clipboard.writeText($('drop-decrypted-output').value);
        showToast('Secret déchiffré copié.');
      } catch (_err) {
        showToast('Copie refusée.');
      }
    });
  }

  document.addEventListener('DOMContentLoaded', () => {
    const params = new URLSearchParams(global.location.search);
    const id = params.get('id');
    const keyFragment = (global.location.hash || '').replace(/^#/, '').trim();
    if (id) {
      initReceiveMode(id, keyFragment);
    } else {
      initCreateMode();
    }
  });
})(window);
