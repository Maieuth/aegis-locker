/**
 * Aegis · par Artémis Security
 * Interactions de la page Tarifs : bascule Mensuel / Annuel (-20 %) et envoi réel vers api/contact.php.
 */
(function () {
  'use strict';

  const $ = (id) => document.getElementById(id);

  function setBillingMode(mode) {
    const isAnnual = mode === 'annual';

    document.querySelectorAll('.billing-btn').forEach((btn) => {
      btn.classList.toggle('is-active', btn.dataset.billing === mode);
    });

    document.querySelectorAll('[data-price-monthly]').forEach((el) => {
      el.textContent = isAnnual ? el.dataset.priceAnnual : el.dataset.priceMonthly;
    });

    document.querySelectorAll('[data-note-monthly]').forEach((el) => {
      el.textContent = isAnnual ? el.dataset.noteAnnual : el.dataset.noteMonthly;
    });
  }

  document.addEventListener('DOMContentLoaded', () => {
    document.querySelectorAll('.billing-btn').forEach((btn) => {
      btn.addEventListener('click', () => setBillingMode(btn.dataset.billing));
    });

    document.querySelectorAll('[data-select-plan]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const plan = btn.dataset.selectPlan;
        const select = $('quote-plan');
        if (select) select.value = plan;
        const target = $('demande-devis');
        if (target) target.scrollIntoView({ behavior: 'smooth', block: 'start' });
        const nameInput = $('quote-name');
        if (nameInput) nameInput.focus();
      });
    });

    const form = $('form-quote');
    if (form) {
      form.addEventListener('submit', async (e) => {
        e.preventDefault();
        const errEl = $('quote-error');
        const okEl = $('quote-feedback');
        const submitBtn = $('btn-quote-submit');
        errEl.classList.add('hidden');
        okEl.classList.add('hidden');

        const plan = $('quote-plan').value;
        const fullName = $('quote-name').value.trim();
        const email = $('quote-email').value.trim();
        const teamScope = $('quote-seats').value.trim();
        const notes = $('quote-notes').value.trim();
        const website = $('quote-website') ? $('quote-website').value : '';

        if (!fullName || !email || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
          errEl.textContent =
            'Veuillez renseigner votre nom/organisation et une adresse e-mail professionnelle valide.';
          errEl.classList.remove('hidden');
          return;
        }

        if (submitBtn) {
          submitBtn.disabled = true;
          submitBtn.textContent = 'Envoi sécurisé en cours…';
        }

        try {
          const res = await fetch('./api/contact.php', {
            method: 'POST',
            headers: {
              'Content-Type': 'application/json',
              Accept: 'application/json',
            },
            body: JSON.stringify({
              plan,
              full_name: fullName,
              email,
              team_scope: teamScope,
              notes,
              website,
            }),
          });

          const data = await res.json().catch(() => ({}));
          if (!res.ok) {
            throw new Error(data.message || `Erreur serveur (HTTP ${res.status}).`);
          }

          okEl.textContent = data.message || `Demande enregistrée (référence ${data.reference || 'OK'}).`;
          okEl.classList.remove('hidden');
          form.reset();
          $('quote-plan').value = plan;
        } catch (err) {
          errEl.textContent =
            err.message ||
            'Impossible de joindre l’API de contact. Vérifiez que WAMP est démarré.';
          errEl.classList.remove('hidden');
        } finally {
          if (submitBtn) {
            submitBtn.disabled = false;
            submitBtn.textContent = 'Envoyer ma demande de devis';
          }
        }
      });
    }
  });
})();
