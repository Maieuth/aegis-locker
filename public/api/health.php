<?php
declare(strict_types=1);

/**
 * Aegis · par Artémis Security
 * Endpoint de diagnostic santé de l'environnement WAMP / PHP / MySQL.
 *
 * Aucun secret utilisateur ne transite par cet endpoint.
 */

require_once __DIR__ . '/_bootstrap.php';
aegis_init_api(['GET', 'OPTIONS']);

$requiredExtensions = [
    'openssl'   => extension_loaded('openssl'),
    'json'      => extension_loaded('json'),
    'mbstring'  => extension_loaded('mbstring'),
    'pdo'       => extension_loaded('pdo'),
    'pdo_mysql' => extension_loaded('pdo_mysql'),
    'zip'       => extension_loaded('zip'),
];

$optionalExtensions = [
    'sodium' => extension_loaded('sodium'),
];

$coreHealthy = $requiredExtensions['openssl'] && $requiredExtensions['json'];
$allRecommendedPresent = !in_array(false, $requiredExtensions, true);

$isHttps = aegis_is_https();
$host = $_SERVER['HTTP_HOST'] ?? 'localhost';
$isLocalhost = in_array(
    strtolower(explode(':', $host)[0]),
    ['localhost', '127.0.0.1', '::1'],
    true
);

$dbProbe = aegis_db_probe();

$response = [
    'status'    => $coreHealthy ? ($allRecommendedPresent ? 'ok' : 'degraded') : 'error',
    'service'   => 'Aegis Locker API',
    'brand'     => 'Aegis · par Artémis Security',
    'version'   => '3.0.0',
    'timestamp' => gmdate('c'),
    'runtime'   => [
        'php_version' => PHP_VERSION,
        'sapi'        => PHP_SAPI,
        'os_family'   => PHP_OS_FAMILY,
    ],
    'extensions' => [
        'required' => $requiredExtensions,
        'optional' => $optionalExtensions,
    ],
    'security' => [
        'transport'            => $isHttps ? 'https' : 'http',
        'secure_context_ready' => $isHttps || $isLocalhost,
        'zero_knowledge_mode'  => true,
        'client_cipher'        => 'AES-256-GCM',
        'client_kdf'           => 'PBKDF2-HMAC-SHA256',
    ],
    'database' => [
        'schema_file'      => 'database/schema.sql',
        'driver_ready'     => $requiredExtensions['pdo_mysql'],
        'connected'        => $dbProbe['connected'],
        'schema_installed' => $dbProbe['schema_installed'],
        'tables_count'     => $dbProbe['tables_count'],
        'mode'             => ($dbProbe['connected'] && $dbProbe['schema_installed'])
            ? 'mysql-sync-ready'
            : 'local-vault-first',
    ],
    'endpoints' => [
        'auth'         => 'api/auth.php',
        'vault'        => 'api/vault.php',
        'teams'        => 'api/teams.php',
        'totp_account' => 'api/totp_account.php',
        'share'        => 'api/share.php',
        'contact'      => 'api/contact.php',
        'download'     => 'api/download.php',
    ],
];

aegis_json_response($response, $coreHealthy ? 200 : 503);
