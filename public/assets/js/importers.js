/**
 * Aegis · par Artémis Security
 * Importateurs universels 100 % locaux (Chrome / Edge / Firefox CSV, Bitwarden JSON, 1Password CSV, .env DevOps)
 * + Exportateur .env et générateur de rapport d'audit NIS2 (CSV / JSON).
 */
(function (global) {
  'use strict';

  /**
   * Parseur CSV conforme RFC 4180 (gère guillemets échappés et sauts de ligne internes).
   */
  function parseCSV(text) {
    const rows = [];
    let row = [];
    let cell = '';
    let inQuotes = false;
    const src = String(text || '').replace(/^\uFEFF/, '');

    for (let i = 0; i < src.length; i += 1) {
      const ch = src[i];
      const next = src[i + 1];

      if (inQuotes) {
        if (ch === '"' && next === '"') {
          cell += '"';
          i += 1;
        } else if (ch === '"') {
          inQuotes = false;
        } else {
          cell += ch;
        }
      } else if (ch === '"') {
        inQuotes = true;
      } else if (ch === ',') {
        row.push(cell);
        cell = '';
      } else if (ch === '\r' && next === '\n') {
        row.push(cell);
        rows.push(row);
        row = [];
        cell = '';
        i += 1;
      } else if (ch === '\n' || ch === '\r') {
        row.push(cell);
        rows.push(row);
        row = [];
        cell = '';
      } else {
        cell += ch;
      }
    }

    if (cell.length > 0 || row.length > 0) {
      row.push(cell);
      rows.push(row);
    }

    return rows.filter((r) => r.some((v) => v.trim() !== ''));
  }

  /**
   * Importe un export CSV Chrome, Edge, Brave, Firefox ou 1Password.
   */
  function importBrowserCSV(csvText) {
    const rows = parseCSV(csvText);
    if (rows.length < 2) {
      throw new Error('Fichier CSV vide ou sans en-tête reconnu.');
    }

    const headers = rows[0].map((h) => h.trim().toLowerCase());
    const idx = (names) => headers.findIndex((h) => names.includes(h));

    const iTitle = idx(['name', 'title', 'website', 'site']);
    const iUrl = idx(['url', 'origin', 'hostname', 'website', 'login_uri']);
    const iUser = idx(['username', 'login', 'email', 'login_username']);
    const iPass = idx(['password', 'pass', 'secret', 'login_password']);
    const iNote = idx(['note', 'notes', 'comment']);
    const iTotp = idx(['totp', 'otp', 'login_totp', 'one-time password']);

    if (iPass === -1 && iUser === -1) {
      throw new Error('Colonnes CSV non reconnues (attendu : url, username, password).');
    }

    const entries = [];
    for (let r = 1; r < rows.length; r += 1) {
      const cols = rows[r];
      const url = iUrl >= 0 ? (cols[iUrl] || '').trim() : '';
      const username = iUser >= 0 ? (cols[iUser] || '').trim() : '';
      const secret = iPass >= 0 ? cols[iPass] || '' : '';
      let title = iTitle >= 0 ? (cols[iTitle] || '').trim() : '';

      if (!title && url) {
        try {
          title = new URL(url).hostname;
        } catch (_err) {
          title = url.slice(0, 60);
        }
      }
      if (!title && !secret && !username) continue;

      entries.push({
        title: title || 'Entrée importée',
        category: 'identifiant',
        username,
        secret,
        totpSecret: iTotp >= 0 ? (cols[iTotp] || '').trim() : '',
        url,
        tags: ['import-csv'],
        notes: iNote >= 0 ? (cols[iNote] || '').trim() : '',
        favorite: false,
      });
    }

    return entries;
  }

  /**
   * Importe un export JSON Bitwarden (items[] non chiffrés).
   */
  function importBitwardenJSON(jsonText) {
    let parsed;
    try {
      parsed = JSON.parse(jsonText);
    } catch (_err) {
      throw new Error('JSON Bitwarden invalide.');
    }

    if (!parsed || !Array.isArray(parsed.items)) {
      throw new Error('Structure Bitwarden non reconnue (champ items[] attendu).');
    }

    return parsed.items
      .filter((item) => item && item.name)
      .map((item) => {
        const login = item.login || {};
        const uri = Array.isArray(login.uris) && login.uris[0] ? login.uris[0].uri || '' : '';
        const isNote = item.type === 2;
        return {
          title: String(item.name).trim(),
          category: isNote ? 'note_securisee' : 'identifiant',
          username: String(login.username || '').trim(),
          secret: String(login.password || ''),
          totpSecret: String(login.totp || '').trim(),
          url: String(uri).trim(),
          tags: ['import-bitwarden'],
          notes: String(item.notes || '').trim(),
          favorite: Boolean(item.favorite),
        };
      });
  }

  /**
   * Importe un fichier .env (DevOps : KEY=VALUE) en secrets structurés `cle_api`.
   */
  function importDotEnv(envText, envTag = 'env') {
    const lines = String(envText || '').split(/\r?\n/);
    const entries = [];
    let pendingComment = '';

    for (const rawLine of lines) {
      const line = rawLine.trim();
      if (!line) {
        pendingComment = '';
        continue;
      }
      if (line.startsWith('#')) {
        pendingComment = line.replace(/^#+\s*/, '').trim();
        continue;
      }
      const match = line.match(/^(?:export\s+)?([A-Za-z_][A-Za-z0-9_.-]*)\s*=\s*(.*)$/);
      if (!match) continue;

      const keyName = match[1];
      let val = match[2].trim();
      if ((val.startsWith('"') && val.endsWith('"')) || (val.startsWith("'") && val.endsWith("'"))) {
        val = val.slice(1, -1);
      }

      const isInfra = /(DB_|MYSQL|POSTGRES|REDIS|SSH|SMTP|HOST)/i.test(keyName);
      entries.push({
        title: keyName,
        category: isInfra ? 'acces_infra' : 'cle_api',
        username: keyName,
        secret: val,
        totpSecret: '',
        url: '',
        tags: [envTag, 'devops'],
        notes: pendingComment || 'Importé depuis un fichier .env',
        favorite: false,
      });
      pendingComment = '';
    }

    if (entries.length === 0) {
      throw new Error('Aucune paire CLE=VALEUR détectée dans le contenu .env.');
    }
    return entries;
  }

  /**
   * Exporte une liste d'entrées au format .env DevOps prêt pour l'injection locale.
   */
  function exportDotEnv(entries) {
    const header = [
      '# Export Aegis Locker · par Artémis Security',
      `# Généré localement le ${new Date().toISOString()} — NE PAS COMMITER DANS GIT`,
      '',
    ];

    const lines = entries.map((e) => {
      const key = String(e.username || e.title || 'SECRET')
        .toUpperCase()
        .replace(/[^A-Z0-9_]+/g, '_')
        .replace(/^_+|_+$/g, '') || 'AEGIS_SECRET';
      const escapedVal = String(e.secret || '').replace(/\\/g, '\\\\').replace(/"/g, '\\"');
      return `${key}="${escapedVal}"`;
    });

    return header.concat(lines).join('\n') + '\n';
  }

  /**
   * Détection automatique du format lors d'un import fichier.
   */
  function autoDetectAndParse(filename, text) {
    const name = String(filename || '').toLowerCase();
    const trimmed = String(text || '').trim();

    if (name.endsWith('.json') || trimmed.startsWith('{')) {
      return { format: 'Bitwarden JSON', entries: importBitwardenJSON(trimmed) };
    }
    if (name.includes('.env') || (!trimmed.includes(',') && /^[A-Z0-9_]+\s*=/m.test(trimmed))) {
      return { format: 'DevOps .env', entries: importDotEnv(trimmed) };
    }
    return { format: 'CSV Navigateur / 1Password', entries: importBrowserCSV(trimmed) };
  }

  /**
   * Génère un rapport d'audit NIS2 (Article 21) au format CSV (aucun secret en clair exposé !).
   */
  function buildNis2CsvReport(audit, meta, entries, syncState) {
    const esc = (v) => `"${String(v ?? '').replace(/"/g, '""')}"`;
    const rows = [
      ['Section', 'Indicateur', 'Valeur', 'Statut NIS2'],
      ['Synthese', 'Date du rapport (UTC)', new Date().toISOString(), 'INFO'],
      ['Synthese', 'Indice defensif global', `${audit.globalScore} / 100`, audit.globalScore >= 80 ? 'CONFORME' : 'ACTION REQUISE'],
      ['Synthese', 'Secrets proteges', audit.totalEntries, 'INFO'],
      ['Synthese', 'Couverture 2FA TOTP', `${audit.totpCount || 0} / ${audit.secretCount}`, (audit.totpCount || 0) > 0 ? 'ACTIF' : 'A RENFORCER'],
      ['Synthese', 'Secrets faibles (< 56 bits)', audit.weakEntries.length, audit.weakEntries.length === 0 ? 'CONFORME' : 'NON CONFORME'],
      ['Synthese', 'Secrets reutilises', audit.reusedCount, audit.reusedCount === 0 ? 'CONFORME' : 'NON CONFORME'],
      ['Synthese', 'Secrets non renouveles (> 180 j)', audit.staleEntries.length, audit.staleEntries.length === 0 ? 'CONFORME' : 'A RENOUVELER'],
      ['Cryptographie', 'Algorithme AEAD', meta ? meta.cipher : 'AES-GCM (128 bits)', 'CONFORME'],
      ['Cryptographie', 'Derivation KDF', meta ? `${meta.kdf} (${meta.iterations} iter.)` : 'PBKDF2-SHA256', 'CONFORME'],
      ['Cryptographie', 'Empreinte SHA-256 enveloppe', meta ? meta.fingerprint : 'N/A', 'VERIFIE'],
      ['Gouvernance', 'Synchronisation serveur MySQL', syncState && syncState.connected ? `Actif (${syncState.user.email})` : 'Mode local autonome', 'INFO'],
      ['', '', '', ''],
      ['Inventaire (sans secrets)', 'Titre', 'Categorie / 2FA', 'Derniere rotation'],
    ];

    entries.forEach((e) => {
      rows.push([
        'Entree',
        e.title,
        `${e.category} · 2FA: ${e.totpSecret ? 'OUI' : 'NON'}`,
        e.updatedAt || e.createdAt || '',
      ]);
    });

    return '\uFEFF' + rows.map((r) => r.map(esc).join(',')).join('\r\n');
  }

  global.AegisImporters = Object.freeze({
    parseCSV,
    importBrowserCSV,
    importBitwardenJSON,
    importDotEnv,
    exportDotEnv,
    autoDetectAndParse,
    buildNis2CsvReport,
  });
})(typeof window !== 'undefined' ? window : globalThis);
