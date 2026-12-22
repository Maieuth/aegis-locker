# Guide de déploiement & mise en production — Aegis · par Artémis Security

Ce guide couvre l'initialisation locale complète sous WAMP, la mise en production HTTPS, la publication de l'extension navigateur et les sauvegardes MySQL.

---

## 1. Initialisation locale sous WAMP (MySQL / MariaDB)

1. Démarrez **WAMP** (icône verte : Apache + MySQL ou MariaDB actifs).
2. Exécutez le script d'initialisation de la base :
   ```powershell
   C:\wamp64\bin\php\php8.6.0\php.exe C:\wamp64\www\aegis-locker\scripts\init-db.php
   ```
   *(Ou importez directement `database/schema.sql` dans `http://localhost/phpmyadmin/`.)*
3. Vérifiez `http://localhost/aegis-locker/public/api/health.php` : le champ `database.mode` doit passer à `"mysql-sync-ready"`.

---

## 2. Mise en production sur serveur (Apache / VPS + HTTPS)

1. **Pointez le `DocumentRoot` du VirtualHost sur `public/`** :
   ```apache
   <VirtualHost *:443>
     ServerName aegis.artemis-security.fr
     DocumentRoot /var/www/aegis-locker/public

     SSLEngine on
     SSLCertificateFile /etc/letsencrypt/live/aegis.artemis-security.fr/fullchain.pem
     SSLCertificateKeyFile /etc/letsencrypt/live/aegis.artemis-security.fr/privkey.pem

     <Directory /var/www/aegis-locker/public>
       AllowOverride All
       Require all granted
     </Directory>
   </VirtualHost>
   ```
   > **Important :** `Web Crypto API` impose **HTTPS** dès que l'application n'est plus sur `localhost`.

2. **Configurez `config/config.php` (ou variables d'environnement)** :
   - `AEGIS_ENV=production`
   - `AEGIS_DB_HOST`, `AEGIS_DB_PORT`, `AEGIS_DB_NAME`, `AEGIS_DB_USER`, `AEGIS_DB_PASS`
   - Dans `config/config.php`, ajoutez votre origine `https://aegis.artemis-security.fr` dans `security.allowed_origins` et passez `contact.send_email` à `true` avec votre adresse destinataire.

3. **Vérifiez les protections Apache** :
   - `.htaccess` racine et `public/.htaccess` bloquent l'accès à `config/`, `database/`, `storage/`, `scripts/`, `_bootstrap.php` et activent `CSP`, `HSTS`, `X-Frame-Options: DENY` et `X-Content-Type-Options: nosniff`.

---

## 3. Publication de l'extension navigateur (Chrome / Edge / Firefox)

1. Générez le package prêt à soumettre avec votre URL de production :
   ```powershell
   .\scripts\package-extension.ps1 -ProductionUrl "https://aegis.artemis-security.fr/"
   ```
2. Soumettez `dist/aegis-extension-mv3.zip` sur :
   - **Chrome Web Store Developer Dashboard**
   - **Microsoft Edge Partner Center**
   - **Firefox Add-ons (AMO)** (pour signature permanente, publique ou privée).

---

## 4. Sauvegarde automatique de la base MySQL

Planifiez une tâche cron quotidienne (les secrets en base étant déjà chiffrés AES-256-GCM) :
```bash
0 3 * * * mysqldump --single-transaction -u aegis_backup -p"$AEGIS_BACKUP_PASS" aegis_locker | gzip > /var/backups/aegis/aegis_$(date +\%F).sql.gz
```
