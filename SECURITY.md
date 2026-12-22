# Politique de sécurité — Aegis · par Artémis Security

## Statut de maturité cryptographique (Transparence)

**Aegis Locker** est publié en open source afin que son modèle Zero-Knowledge (`Web Crypto API` : `PBKDF2-HMAC-SHA256` 310 000 itérations, `AES-256-GCM`, `RSA-OAEP-2048`, `TOTP RFC 6238`) soit entièrement inspectable et vérifiable.

> **Avertissement de transparence :** ce projet est en phase de pré-lancement public et n'a pas encore fait l'objet d'un audit cryptographique externe indépendant. Avant un usage en production critique, validez votre environnement (HTTPS obligatoire, sauvegardes `.aegis.json`, tests `tests/crypto-check.html`).

---

## Versions maintenues

| Version | Statut |
| :--- | :--- |
| `3.x` | Maintenue activement |
| `< 3.0` | Non maintenue |

---

## Signaler une vulnérabilité (Divulgation responsable)

**Ne créez jamais d'issue GitHub publique** pour une vulnérabilité de sécurité.

Utilisez de préférence **GitHub Security Advisories** (*Onglet Security → Advisories → Report a vulnerability*) ou envoyez un signalement chiffré/confidentiel à l'équipe **Artémis Security** en incluant :

1. La description précise de la faille et son impact potentiel.
2. Les étapes de reproduction (preuve de concept minimale).
3. Les fichiers ou endpoints concernés (`public/api/*`, `public/assets/js/*`, `extension/*`).

### Engagements
- Accusé de réception sous **48 heures ouvrées**.
- Évaluation et correctif prioritaire pour toute faille critique ou haute (Zero-Knowledge, contournement MFA, XSS, CSRF, injection SQL, fuite de clé).
- Crédit au chercheur dans les notes de version si souhaité après publication du correctif.

---

## Périmètre couvert
- Primitives client (`public/assets/js/crypto.js`, `totp.js`, `vault.js`, `share.js`)
- APIs PHP & isolation sessions/cookies (`public/api/*.php`, `public/.htaccess`)
- Extension navigateur Manifest V3 (`extension/*`)
- Configuration Docker & déploiement (`docker/*`, `docker-compose.yml`)
