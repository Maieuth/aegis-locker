# Contribuer à Aegis Locker

Merci pour votre intérêt pour **Aegis · par Artémis Security** !

## Principes techniques à respecter sur toute Pull Request

1. **Zero-Knowledge strict :** aucun mot de passe maître, clé privée ou secret en clair ne doit jamais quitter le navigateur vers le serveur.
2. **CSP stricte (`style-src 'self'`, `script-src 'self'`) :**
   - Zéro `<script>` inline, zéro handler `onclick="..."`, zéro attribut `style="..."` dans le HTML et zéro `.style.*` en JavaScript.
3. **Accessibilité (WCAG AA) :**
   - Chaque champ `<input>` doit avoir un `<label for="...">` ou `aria-label`.
   - Conserver un contraste texte ≥ 4,5:1 sur fond `#FFFFFF`.
4. **Extension Chrome Manifest V3 :**
   - 100 % `async/await` (aucune chaîne `.then()` dans `background.js`), description `manifest.json` ≤ 132 caractères, permissions minimales justifiées dans `CHROMEWEBSTORE.md`.
5. **Zéro secret commité :** ne jamais ajouter `config/config.php`, `.env.docker`, `storage/` ou des données réelles.

## Vérifications locales avant PR

```powershell
# 1. Contrôle statique de sécurité & durcissement
php scripts/aegis-cli.php check-security

# 2. Lint PHP sur tous les endpoints
php -l public/api/_bootstrap.php
php -l public/api/auth.php
php -l public/api/vault.php
php -l public/api/teams.php
php -l public/api/totp_account.php
php -l public/api/share.php
php -l public/api/contact.php
php -l public/api/download.php
php -l public/api/health.php
```

Ouvrez également `http://localhost/aegis-locker/tests/crypto-check.html` pour confirmer que les **16 contrôles cryptographiques** passent au vert.
