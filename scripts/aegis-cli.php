<?php
declare(strict_types=1);

/**
 * Aegis · par Artémis Security — Outil CLI DevOps & Administration (`scripts/aegis-cli.php`)
 *
 * Commandes disponibles :
 *   php scripts/aegis-cli.php health                Diagnostic PHP, extensions & base SQL
 *   php scripts/aegis-cli.php init-db               Initialise/met à jour le schéma database/schema.sql
 *   php scripts/aegis-cli.php audit-summary         Synthèse NIS2 des comptes, coffres, 2FA, équipes & audit_logs
 *   php scripts/aegis-cli.php purge-expired-shares  Purge les partages Aegis Drop expirés (base + fichiers)
 *   php scripts/aegis-cli.php check-security        Vérifie la présence des .htaccess, CSP stricte & permissions
 */

if (PHP_SAPI !== 'cli') {
    http_response_code(403);
    exit("Usage CLI uniquement.\n");
}

$root = dirname(__DIR__);
require_once $root . '/public/api/_bootstrap.php';

$cmd = strtolower($argv[1] ?? 'help');

switch ($cmd) {
    case 'health':
        $probe = aegis_db_probe();
        echo "=== Aegis Locker CLI · Diagnostic Santé ===\n";
        echo 'PHP : ' . PHP_VERSION . ' (' . PHP_OS_FAMILY . ")\n";
        foreach (['openssl', 'json', 'mbstring', 'pdo', 'pdo_mysql', 'zip', 'sodium'] as $ext) {
            echo sprintf("  - ext/%-10s : %s\n", $ext, extension_loaded($ext) ? 'OK' : 'MANQUANTE');
        }
        echo 'Base MySQL/MariaDB : ' . ($probe['connected'] ? "CONNECTÉE ({$probe['tables_count']} tables)" : 'HORS-LIGNE') . "\n";
        echo 'Schéma complet     : ' . ($probe['schema_installed'] ? 'OUI' : 'NON (lancez init-db)') . "\n";
        exit(0);

    case 'init-db':
        passthru(escapeshellarg(PHP_BINARY) . ' ' . escapeshellarg(__DIR__ . '/init-db.php'), $exitCode);
        exit((int) $exitCode);

    case 'purge-expired-shares':
        $purgedDb = 0;
        try {
            $pdo = aegis_db();
            $purgedDb = $pdo->exec('DELETE FROM ephemeral_shares WHERE expires_at <= NOW() OR remaining_views = 0');
        } catch (Throwable) {
            echo "Note : MySQL hors-ligne, nettoyage fichiers locaux uniquement.\n";
        }
        $purgedFiles = 0;
        $dir = $root . '/storage/shares';
        if (is_dir($dir)) {
            foreach (glob($dir . '/*.json') ?: [] as $f) {
                $d = json_decode((string) @file_get_contents($f), true);
                if (!is_array($d) || (int) ($d['expires_ts'] ?? 0) <= time() || (int) ($d['remaining_views'] ?? 0) <= 0) {
                    if (@unlink($f)) {
                        $purgedFiles++;
                    }
                }
            }
        }
        echo "Purge Aegis Drop terminée : {$purgedDb} ligne(s) SQL + {$purgedFiles} fichier(s) supprimé(s).\n";
        exit(0);

    case 'audit-summary':
        try {
            $pdo = aegis_db();
        } catch (Throwable $e) {
            fwrite(STDERR, "Base SQL indisponible : {$e->getMessage()}\n");
            exit(1);
        }
        $counts = [
            'Utilisateurs actifs'       => (int) $pdo->query('SELECT COUNT(*) FROM users WHERE is_active = 1')->fetchColumn(),
            'Comptes avec 2FA (NIS2)'   => (int) $pdo->query('SELECT COUNT(*) FROM user_mfa WHERE is_enabled = 1')->fetchColumn(),
            'Coffres personnels'        => (int) $pdo->query('SELECT COUNT(*) FROM vaults')->fetchColumn(),
            'Équipes partagées (RBAC)'  => (int) $pdo->query('SELECT COUNT(*) FROM teams')->fetchColumn(),
            'Partages Aegis Drop actifs'=> (int) $pdo->query('SELECT COUNT(*) FROM ephemeral_shares WHERE expires_at > NOW() AND remaining_views > 0')->fetchColumn(),
            'Événements audit_logs'     => (int) $pdo->query('SELECT COUNT(*) FROM audit_logs')->fetchColumn(),
            'Demandes de devis'         => (int) $pdo->query('SELECT COUNT(*) FROM quote_requests')->fetchColumn(),
        ];
        echo "=== Synthèse Gouvernance & NIS2 (Aegis Locker) ===\n";
        foreach ($counts as $label => $val) {
            echo sprintf("  - %-28s : %d\n", $label, $val);
        }
        exit(0);

    case 'check-security':
        echo "=== Contrôle Durcissement Statique Aegis ===\n";
        $checks = [
            '.htaccess racine présent'      => is_file($root . '/.htaccess'),
            'public/.htaccess présent'      => is_file($root . '/public/.htaccess'),
            'CSP sans unsafe-inline'        => !str_contains((string) @file_get_contents($root . '/public/.htaccess'), 'unsafe-inline'),
            'Cookie SameSite=Strict'        => str_contains((string) @file_get_contents($root . '/public/api/_bootstrap.php'), "'samesite' => 'Strict'"),
            'Contrat OpenAPI présent'       => is_file($root . '/docs/openapi.yaml'),
            'Docker Compose prêt'           => is_file($root . '/docker-compose.yml'),
            'Politique confidentialité'     => is_file($root . '/public/privacy.html'),
        ];
        $allOk = true;
        foreach ($checks as $name => $ok) {
            echo sprintf("  [%s] %s\n", $ok ? 'OK' : 'KO', $name);
            if (!$ok) {
                $allOk = false;
            }
        }
        exit($allOk ? 0 : 1);

    default:
        echo "Aegis Locker CLI v3.0 · par Artémis Security\n\n";
        echo "Usage : php scripts/aegis-cli.php <commande>\n\n";
        echo "Commandes :\n";
        echo "  health                Diagnostic PHP, extensions et sonde SQL\n";
        echo "  init-db               Initialise la base MySQL/MariaDB depuis database/schema.sql\n";
        echo "  audit-summary         Synthèse NIS2 des utilisateurs, 2FA, équipes et logs\n";
        echo "  purge-expired-shares  Supprime les liens Aegis Drop expirés ou consommés\n";
        echo "  check-security        Contrôle statique des protections (.htaccess, CSP, cookies)\n";
        exit(0);
}
