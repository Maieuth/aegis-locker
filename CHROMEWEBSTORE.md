# Chrome Web Store Listing — Aegis · par Artémis Security

> Last Updated: 2026-11-30

## Store Listing

**Extension Name** [REQUIRED]
Aegis · par Artémis Security

**Short Description** [REQUIRED]
Coffre-fort défensif à connaissance nulle : gérez, générez et remplissez vos mots de passe chiffrés en local ou synchronisés.

**Detailed Description** [REQUIRED]
Protégez vos identifiants, clés API et accès critiques dans un coffre-fort chiffré localement sur votre poste, conçu par Artémis Security.

Fonctionnalités principales :
Déverrouillage rapide de votre coffre depuis la barre d'outils du navigateur
Détection automatique du site actif et remplissage de vos identifiants sur un clic explicite
Générateur intégré de mots de passe robustes avec jauge d'entropie
Verrouillage automatique après inactivité et effacement de la session à la fermeture du navigateur
Export et import portables au format chiffré .aegis.json
Synchronisation facultative avec votre propre serveur Aegis (local ou HTTPS auto-hébergé)

Comment l'utiliser :
1. Cliquez sur le bouclier doré Aegis et choisissez un mot de passe maître robuste (ou importez votre sauvegarde .aegis.json).
2. Enregistrez vos comptes et générez des mots de passe uniques pour chaque service.
3. Sur une page de connexion, ouvrez Aegis et cliquez sur « Remplir » pour renseigner vos champs en toute sécurité.

Confidentialité et sécurité :
Votre mot de passe maître et vos secrets en clair ne quittent jamais votre navigateur. L'extension ne contient aucune publicité, aucun traceur analytique et n'exécute aucun code distant.

Support :
Pour toute question ou signalement de sécurité, contactez l'équipe Artémis Security via le site officiel Aegis Locker.

**Category** [REQUIRED]
Productivity

**Single Purpose** [REQUIRED]
Stocke, génère et remplit de manière chiffrée les mots de passe et secrets de l'utilisateur sur les sites web qu'il visite.

**Primary Language** [REQUIRED]
French (fr)

## Graphics & Assets

| Asset | Dimensions | Status | Filename |
|-------|-----------|--------|----------|
| Store Icon [REQUIRED] | 128×128 PNG | ✅ Ready | `extension/icons/icon-128.png` |
| Screenshot 1 [REQUIRED] | 1280×800 or 640×400 | ⬜ Not created | Popup verrouillée / déverrouillée |
| Screenshot 2 [RECOMMENDED] | 1280×800 or 640×400 | ⬜ Not created | Remplissage sur clic sur un site actif |
| Screenshot 3 [RECOMMENDED] | 1280×800 or 640×400 | ⬜ Not created | Générateur de mots de passe & Sync |
| Small Promo Tile [RECOMMENDED] | 440×280 | ⬜ Not created | |

### Screenshot Notes
Capturer l'extension sur un formulaire de connexion fictif (aucune donnée réelle visible), en montrant le badge « Site actif », le bouton « Remplir » et le générateur de mots de passe.

## Permissions Justification

| Permission | Type | Justification |
|------------|------|---------------|
| `storage` | permissions | Stocke localement le coffre-fort chiffré sur le poste de l'utilisateur et maintient temporairement la session déverrouillée en mémoire vive jusqu'au verrouillage automatique ou à la fermeture du navigateur. |
| `activeTab` | permissions | Identifie le nom de domaine de l'onglet actif au clic sur l'icône Aegis afin de proposer les identifiants correspondants sans lire l'historique de navigation. |
| `scripting` | permissions | Remplit les champs identifiant et mot de passe dans l'onglet actif uniquement lorsque l'utilisateur clique explicitement sur le bouton « Remplir ». |
| `alarms` | permissions | Déclenche le verrouillage automatique du coffre-fort après le délai d'inactivité configuré par l'utilisateur (1 à 60 minutes), même lorsque la fenêtre popup est fermée. |
| `clipboardWrite` | permissions | Permet de copier en un clic un identifiant ou un mot de passe généré dans le presse-papiers à la demande explicite de l'utilisateur. |
| `http://localhost/*`, `http://127.0.0.1/*` | host_permissions | Permet à l'utilisateur d'activer la synchronisation chiffrée facultative avec une instance locale auto-hébergée d'Aegis (ex. WAMP/serveur local). |
| `https://*/*` | optional_host_permissions | Demandée dynamiquement uniquement si l'utilisateur configure son propre serveur Aegis auto-hébergé en HTTPS dans les paramètres de synchronisation. |

## Privacy & Data Use

### Data Collection

**Does the extension collect user data?** Yes (stockage local chiffré des identifiants saisis par l'utilisateur ; transmission chiffrée uniquement vers le serveur explicitement configuré par l'utilisateur s'il active la synchronisation).

| Data Type | Collected? | Transmitted Off-Device? | Purpose | Shared with Third Parties? |
|-----------|-----------|------------------------|---------|---------------------------|
| Personally identifiable info | Optional (email si sync activée) | Only to user-configured server | Authentification au serveur de synchronisation choisi par l'utilisateur | No |
| Health info | No | No | — | No |
| Financial info | No | No | — | No |
| Authentication info | Yes (chiffré localement) | Only encrypted envelope if sync enabled | Gestion et remplissage des mots de passe de l'utilisateur | No |
| Personal communications | No | No | — | No |
| Location | No | No | — | No |
| Web history | No | No | — | No |
| User activity | No | No | — | No |
| Website content | No | No | — | No |

### Data Use Certification
- [x] Data is NOT sold to third parties
- [x] Data is NOT used for purposes unrelated to the extension's core functionality
- [x] Data is NOT used for creditworthiness or lending purposes

## Privacy Policy

**Privacy Policy URL** [REQUIRED]
`https://aegis-locker.fr/privacy.html` *(fichier prêt dans `public/privacy.html`, localement testable sur `http://localhost/aegis-locker/public/privacy.html`)*

## Distribution

**Visibility**: Public
**Regions**: All regions

## Developer Info

**Publisher Name** [REQUIRED]
Artémis Security

**Contact Email** [REQUIRED]
*(À renseigner avant soumission, ex. `contact@aegis-locker.fr`)*

**Support URL / Email** [RECOMMENDED]
*(ex. `https://aegis-locker.fr/about.html`)*

**Homepage URL** [RECOMMENDED]
*(ex. `https://aegis-locker.fr/`)*

## Version History

| Version | Date | Changes | Status |
|---------|------|---------|--------|
| 2.0.1 | 2026-11-30 | Description ≤ 132 car., demande dynamique de permission HTTPS, Service Worker 100 % async/await, accessibilité WCAG AA | Draft |
| 2.0.0 | 2026-11-30 | Synchronisation serveur Zero-Knowledge configurable et verrouillage auto | Draft |
| 1.0.0 | 2026-11-27 | Version initiale Manifest V3 (coffre local, remplissage sur clic, générateur) | Draft |

## Review Notes

### Known Issues / Limitations
- Avant soumission Chrome Web Store, vérifier que `scripts/package-extension.ps1` est exécuté avec `-ProductionUrl "https://votre-domaine/"` et que les captures d'écran et l'URL de politique de confidentialité sont renseignées.
- L'archive produite dans `dist/aegis-extension-mv3.zip` n'inclut jamais `CHROMEWEBSTORE.md` ni les fichiers serveur.
