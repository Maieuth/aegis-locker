# Aegis · par Artémis Security

[![Aegis Locker CI](https://github.com/Maieuth/aegis-locker/actions/workflows/ci.yml/badge.svg)](https://github.com/Maieuth/aegis-locker/actions/workflows/ci.yml)

**Aegis** est la branche coffre-fort, sécurité défensive et gestion de secrets d'**Artémis Security** (pôle pentest / sécurité offensive).  
L'application adopte une architecture **Zero-Knowledge** : la dérivation de clé et le chiffrement authentifié s'exécutent intégralement dans votre navigateur via **Web Crypto API**, sans jamais exposer le mot de passe maître ni les secrets en clair au serveur.

---

## Identité visuelle (Charte DA)

- **Fond :** blanc pur (`#FFFFFF`) sur la page, les panneaux et les cartes, avec une grille subtile sur l'en-tête / héros.
- **Marque « Aegis » & bouclier :** dégradé doré métallique (`#F59E0B` → `#D4AF37` → `#92400E`).
- **Contours, champs & séparateurs :** vert cyan (`#06B6D4` / `#22D3EE`).
- **Actions principales :** boutons vert franc (`#10B981` / `#059669`, survol `#047857`).
- **Actions secondaires :** boutons contour vert sur fond blanc pur.

---

## Architecture & Arborescence

```text
aegis-locker/
├── .htaccess                  # Protection racine Apache (bloque config/, database/, storage/, scripts/)
├── .vscode/
│   └── settings.json
├── config/
│   ├── config.example.php     # Modèle de configuration (variables AEGIS_* supportées)
│   └── config.php             # Configuration locale WAMP (repli auto ports 3306 / 3307)
├── docker/
│   ├── Dockerfile             # Image PHP 8.3-Apache durcie (DocumentRoot public/)
│   └── Caddyfile              # Reverse-proxy HTTPS automatique (Let's Encrypt)
├── docker-compose.yml         # Déploiement souverain 1-clic (App + MariaDB 11.4 + Caddy HTTPS)
├── docs/
│   └── openapi.yaml           # Contrat OpenAPI 3.1 complet des APIs
├── database/
│   └── schema.sql             # Schéma MySQL/MariaDB Zero-Knowledge (10 tables : users, vaults, teams, user_mfa, ephemeral_shares, audit_logs…)
├── public/
│   ├── .htaccess              # CSP stricte (style-src 'self'), HSTS, X-Frame-Options
│   ├── index.html             # Site principal (vitrine NIS2, maquette interactive & téléchargements .zip)
│   ├── vault.html             # Mon coffre (secrets + 2FA TOTP live + Équipes RBAC + Diceware FR + NIS2 + HIBP + .env)
│   ├── share.html             # Aegis Drop : partage éphémère chiffré Burn-After-Reading (#fragment)
│   ├── pentest.html           # Pôle Sécurité Offensive & Pentest Artémis Security
│   ├── about.html             # Qui sommes-nous ? Que faisons-nous ?
│   ├── pricing.html           # Tarifs Aegis (Essentiel 0 €, Équipe dès 4 €/u, Souverain dès 149 €)
│   ├── privacy.html           # Politique de confidentialité Zero-Knowledge (RGPD / CWS) & Mentions légales
│   ├── assets/
│   │   ├── css/aegis.css
│   │   └── js/
│   │       ├── crypto.js      # AES-256-GCM, PBKDF2-SHA256, RSA-OAEP-2048, Diceware FR, HIBP k-Anonymity
│   │       ├── totp.js        # Moteur 2FA TOTP RFC 6238 (Base32 & otpauth://)
│   │       ├── importers.js   # Migration Chrome/Edge/1Password CSV, Bitwarden JSON, .env & Rapport NIS2 CSV
│   │       ├── vault.js       # Coffre local + Sync MySQL + Équipes RBAC + 2FA compte
│   │       ├── app.js         # Contrôleur principal de l'espace coffre-fort
│   │       ├── share.js       # Contrôleur Aegis Drop
│   │       ├── landing.js     # Contrôleur maquette vitrine
│   │       └── pricing.js     # Contrôleur tarifs & envoi devis API
│   └── api/
│       ├── _bootstrap.php     # Socle PDO, Argon2id, SameSite=Strict, CSRF Content-Type, rate-limit atomique
│       ├── auth.php           # Inscription, connexion (+ défi MFA 2FA), déconnexion, rotation + révocation
│       ├── vault.php          # Synchronisation enveloppes chiffrées avec contrôle de révision (409)
│       ├── teams.php          # Coffres partagés d'équipe RBAC (clés RSA-OAEP enveloppées)
│       ├── totp_account.php   # Activation/vérification 2FA TOTP RFC 6238 + 8 codes de secours
│       ├── share.php          # Partage éphémère Burn-After-Reading (MySQL + repli fichier sécurisé)
│       ├── contact.php        # Réception devis (MySQL + repli storage/quote_requests.jsonl)
│       ├── download.php       # Génération sécurisée des .zip (extension MV3 & package local)
│       └── health.php         # Diagnostic PHP / extensions / sonde MySQL (v3.0.0)
├── extension/                 # Extension navigateur Manifest V3 v3.0.0 (autofill + TOTP 2FA + sync serveur)
├── scripts/
│   ├── aegis-cli.php          # CLI DevOps (health, init-db, audit-summary, purge-expired-shares, check-security)
│   ├── init-db.php            # Initialisation CLI de la base MySQL/MariaDB
│   └── package-extension.ps1  # Empaquetage store-ready (Chrome / Edge / Firefox)
├── tests/
│   └── crypto-check.html      # Suite autonome de 16 contrôles cryptographiques (NIST, RFC 6238, RSA-OAEP…)
├── CHROMEWEBSTORE.md          # Dossier complet prêt pour soumission Chrome Web Store
├── DEPLOYMENT.md              # Guide de mise en production HTTPS & sauvegardes
└── README.md
```

---

## Garanties cryptographiques

| Mécanisme | Implémentation |
| :--- | :--- |
| **Clé de chiffrement du coffre** | `PBKDF2-HMAC-SHA256`, **310 000 itérations**, sel aléatoire 128 bits, `CryptoKey` non extractible |
| **Authentification serveur** | Clé séparée par domaine (`deriveAuthKey`: sel `aegis-auth:<email>`) hachée côté serveur par **Argon2id** |
| **Chiffrement authentifié (AEAD)** | `AES-256-GCM`, IV aléatoire 96 bits régénéré à chaque écriture, tag 128 bits + AAD (`aegis-vault:v1`) |
| **Protection API** | Sessions opaques hachées SHA-256 (cookie `HttpOnly` + `Bearer`), limitation de débit SQL (`rate_limits`), `audit_logs` |
| **Sauvegardes portables** | Export / import chiffré `.aegis.json` 100 % compatible entre application web et extension MV3 |

---

## Mise en route sous WAMP

1. **Démarrez WAMP** (Apache + MySQL ou MariaDB en vert).
2. **Initialisez la base de données** (une seule fois) :
   ```powershell
   C:\wamp64\bin\php\php8.6.0\php.exe C:\wamp64\www\aegis-locker\scripts\init-db.php
   ```
   *(Ou importez `database/schema.sql` dans `http://localhost/phpmyadmin/`.)*
3. **Ouvrez le site** :
   - Site principal (vitrine, maquette & téléchargements) : `http://localhost/aegis-locker/public/`
   - Mon coffre-fort : `http://localhost/aegis-locker/public/vault.html`
   - Qui sommes-nous : `http://localhost/aegis-locker/public/about.html`
   - Tarifs & devis : `http://localhost/aegis-locker/public/pricing.html`
   - Diagnostic API : `http://localhost/aegis-locker/public/api/health.php`
   - Suite de 12 tests crypto : `http://localhost/aegis-locker/tests/crypto-check.html`

---

## Installer ou empaqueter l'extension navigateur (Manifest V3)

- **Test local immédiat :** dans `chrome://extensions` (ou `edge://extensions`), activez le **Mode développeur** → **Charger l'extension non empaquetée** → sélectionnez `C:\wamp64\www\aegis-locker\extension\`.
- **Package prêt pour les stores :** exécutez `.\scripts\package-extension.ps1 -ProductionUrl "https://votre-domaine.fr/"`.
- Consultez [DEPLOYMENT.md](./DEPLOYMENT.md) pour la mise en production HTTPS et la sauvegarde MySQL.
