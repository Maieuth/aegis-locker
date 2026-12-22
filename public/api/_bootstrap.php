<?php
declare(strict_types=1);

/**
 * Aegis · par Artémis Security
 * Socle commun sécurisé pour les endpoints PHP (`public/api/*`).
 */

if (basename($_SERVER['SCRIPT_FILENAME'] ?? '') === '_bootstrap.php') {
    http_response_code(403);
    header('Content-Type: application/json; charset=utf-8');
    echo json_encode(['status' => 'error', 'message' => 'Accès direct interdit.'], JSON_UNESCAPED_UNICODE);
    exit;
}

function aegis_config(): array
{
    static $cfg = null;
    if ($cfg !== null) {
        return $cfg;
    }
    $root = dirname(__DIR__, 2);
    $active = $root . '/config/config.php';
    $fallback = $root . '/config/config.example.php';
    $cfg = is_file($active) ? require $active : require $fallback;
    return $cfg;
}

function aegis_init_api(array $allowedMethods = ['GET', 'POST', 'PUT', 'OPTIONS']): void
{
    $cfg = aegis_config();
    $sec = $cfg['security'] ?? [];

    header('Content-Type: application/json; charset=utf-8');
    header('Cache-Control: no-store, no-cache, must-revalidate, max-age=0');
    header('Pragma: no-cache');
    header('X-Content-Type-Options: nosniff');
    header('X-Frame-Options: DENY');
    header('Referrer-Policy: no-referrer');
    header('Permissions-Policy: camera=(), microphone=(), geolocation=()');

    $origin = $_SERVER['HTTP_ORIGIN'] ?? '';
    if ($origin !== '') {
        $isAllowed = in_array($origin, $sec['allowed_origins'] ?? [], true);
        if (!$isAllowed && !empty($sec['allow_extension_cors'])) {
            $isAllowed = (bool) preg_match('/^(chrome-extension|moz-extension):\/\/[a-z0-9\-]+$/i', $origin);
        }
        if ($isAllowed) {
            header('Access-Control-Allow-Origin: ' . $origin);
            header('Vary: Origin');
            header('Access-Control-Allow-Credentials: true');
            header('Access-Control-Allow-Headers: Content-Type, Authorization');
            header('Access-Control-Allow-Methods: ' . implode(', ', $allowedMethods));
        }
    }

    $method = strtoupper($_SERVER['REQUEST_METHOD'] ?? 'GET');
    if ($method === 'OPTIONS') {
        http_response_code(204);
        exit;
    }

    if (!in_array($method, $allowedMethods, true)) {
        aegis_json_error('Méthode HTTP non autorisée.', 405);
    }
}

function aegis_json_response(array $payload, int $statusCode = 200): never
{
    http_response_code($statusCode);
    echo json_encode($payload, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
    exit;
}

function aegis_json_error(string $message, int $statusCode = 400, array $extra = []): never
{
    aegis_json_response(array_merge(['status' => 'error', 'message' => $message], $extra), $statusCode);
}

function aegis_is_https(): bool
{
    return (
        (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off')
        || (isset($_SERVER['SERVER_PORT']) && (int) $_SERVER['SERVER_PORT'] === 443)
        || (strtolower($_SERVER['HTTP_X_FORWARDED_PROTO'] ?? '') === 'https')
    );
}

/**
 * Scope strictement le cookie de session au chemin de l'API (ex: /aegis-locker/public/api/),
 * empêchant les autres applications sur le même hôte (WAMP localhost) de le recevoir.
 */
function aegis_cookie_path(): string
{
    $configured = trim((string) (aegis_config()['security']['cookie_path'] ?? ''));
    if ($configured !== '') {
        return '/' . trim($configured, '/') . '/';
    }
    $scriptDir = str_replace('\\', '/', dirname((string) ($_SERVER['SCRIPT_NAME'] ?? '/api/auth.php')));
    $trimmed = trim($scriptDir, '/');
    return $trimmed === '' ? '/' : '/' . $trimmed . '/';
}

/**
 * Convertit un DATETIME MySQL en horodatage ISO-8601 UTC cohérent.
 */
function aegis_iso_utc(?string $mysqlDateTime): ?string
{
    if ($mysqlDateTime === null || trim($mysqlDateTime) === '') {
        return null;
    }
    $ts = strtotime($mysqlDateTime);
    return $ts === false ? $mysqlDateTime : gmdate('c', $ts);
}

function aegis_client_ip(): string
{
    $ip = $_SERVER['REMOTE_ADDR'] ?? '127.0.0.1';
    return substr((string) $ip, 0, 45);
}

function aegis_uuid_v4(): string
{
    $data = random_bytes(16);
    $data[6] = chr((ord($data[6]) & 0x0f) | 0x40);
    $data[8] = chr((ord($data[8]) & 0x3f) | 0x80);
    return vsprintf('%s%s-%s-%s-%s-%s%s%s', str_split(bin2hex($data), 4));
}

/**
 * Lit et valide le corps JSON en imposant Content-Type: application/json (protection CSRF simple).
 */
function aegis_json_input(): array
{
    $cfg = aegis_config();
    $maxBytes = (int) ($cfg['security']['max_payload_bytes'] ?? (2 * 1024 * 1024));
    $raw = file_get_contents('php://input');
    if ($raw === false || trim($raw) === '') {
        return [];
    }

    $contentType = strtolower((string) ($_SERVER['CONTENT_TYPE'] ?? $_SERVER['HTTP_CONTENT_TYPE'] ?? ''));
    if (!str_contains($contentType, 'application/json')) {
        aegis_json_error('En-tête Content-Type: application/json requis.', 415);
    }

    if (strlen($raw) > $maxBytes) {
        aegis_json_error('Charge utile trop volumineuse.', 413);
    }
    try {
        $decoded = json_decode($raw, true, 32, JSON_THROW_ON_ERROR);
    } catch (Throwable) {
        aegis_json_error('Corps JSON invalide.', 400);
    }
    if (!is_array($decoded)) {
        aegis_json_error('Objet JSON attendu.', 400);
    }
    return $decoded;
}

function aegis_db(): PDO
{
    static $pdo = null;
    if ($pdo instanceof PDO) {
        return $pdo;
    }

    $cfg = aegis_config();
    $db = $cfg['db'];
    $ports = [(int) $db['port']];
    if (($cfg['env'] ?? 'development') === 'development' && !empty($db['fallback_ports'])) {
        foreach ($db['fallback_ports'] as $p) {
            if (!in_array((int) $p, $ports, true)) {
                $ports[] = (int) $p;
            }
        }
    }

    $lastError = null;
    foreach ($ports as $port) {
        $dsn = sprintf(
            'mysql:host=%s;port=%d;dbname=%s;charset=%s',
            $db['host'],
            $port,
            $db['database'],
            $db['charset'] ?? 'utf8mb4'
        );
        try {
            $pdo = new PDO($dsn, $db['username'], $db['password'], [
                PDO::ATTR_ERRMODE            => PDO::ERRMODE_EXCEPTION,
                PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
                PDO::ATTR_EMULATE_PREPARES   => false,
                PDO::ATTR_TIMEOUT            => 3,
            ]);
            return $pdo;
        } catch (PDOException $e) {
            $lastError = $e;
        }
    }

    throw new RuntimeException(
        'Base de données MySQL/MariaDB indisponible ou schéma `aegis_locker` non importé.',
        0,
        $lastError
    );
}

function aegis_db_probe(): array
{
    try {
        $pdo = aegis_db();
        $tables = $pdo->query('SHOW TABLES')->fetchAll(PDO::FETCH_COLUMN);
        $required = ['users', 'vaults', 'sessions', 'audit_logs', 'quote_requests', 'rate_limits'];
        $missing = array_values(array_diff($required, $tables));
        return [
            'connected'        => true,
            'schema_installed' => count($missing) === 0,
            'tables_count'     => count($tables),
            'missing_tables'   => $missing,
        ];
    } catch (Throwable) {
        return [
            'connected'        => false,
            'schema_installed' => false,
            'tables_count'     => 0,
            'missing_tables'   => [],
        ];
    }
}

function aegis_hash_auth_key(string $authKey): string
{
    $algo = defined('PASSWORD_ARGON2ID') ? PASSWORD_ARGON2ID : PASSWORD_BCRYPT;
    return password_hash($authKey, $algo);
}

function aegis_verify_auth_key(string $authKey, string $storedHash): bool
{
    return password_verify($authKey, $storedHash);
}

/**
 * Limitation de débit SQL atomique (sans race condition Duplicate Key).
 */
function aegis_rate_limit(PDO $pdo, string $action, int $maxAttempts, int $windowSeconds): void
{
    $bucketKey = hash('sha256', $action . '|' . aegis_client_ip());
    $now = time();
    $nextReset = $now + $windowSeconds;

    // Mise à jour atomique : réinitialise la fenêtre si expirée, sinon incrémente
    $upsert = $pdo->prepare(
        'INSERT INTO rate_limits (bucket_key, attempts, window_reset_at)
         VALUES (?, 1, FROM_UNIXTIME(?))
         ON DUPLICATE KEY UPDATE
           attempts = IF(window_reset_at <= NOW(), 1, attempts + 1),
           window_reset_at = IF(window_reset_at <= NOW(), FROM_UNIXTIME(?), window_reset_at)'
    );
    $upsert->execute([$bucketKey, $nextReset, $nextReset]);

    $stmt = $pdo->prepare('SELECT attempts, UNIX_TIMESTAMP(window_reset_at) AS reset_ts FROM rate_limits WHERE bucket_key = ?');
    $stmt->execute([$bucketKey]);
    $row = $stmt->fetch();

    if ($row && (int) $row['attempts'] > $maxAttempts) {
        $retryAfter = max(1, (int) $row['reset_ts'] - $now);
        header('Retry-After: ' . $retryAfter);
        aegis_json_error(
            'Trop de tentatives. Veuillez patienter avant de réessayer.',
            429,
            ['retry_after_seconds' => $retryAfter]
        );
    }
}

function aegis_audit_log(
    PDO $pdo,
    ?string $userId,
    ?string $vaultId,
    string $eventType,
    string $severity = 'info',
    array $meta = []
): void {
    try {
        $stmt = $pdo->prepare(
            'INSERT INTO audit_logs (user_id, vault_id, event_type, severity, ip_address, metadata_json)
             VALUES (?, ?, ?, ?, ?, ?)'
        );
        $stmt->execute([
            $userId,
            $vaultId,
            substr($eventType, 0, 64),
            in_array($severity, ['info', 'warning', 'critical'], true) ? $severity : 'info',
            aegis_client_ip(),
            empty($meta) ? null : json_encode($meta, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES),
        ]);
    } catch (Throwable) {
        // Ignorer une erreur ponctuelle de journalisation
    }
}

function aegis_create_session(PDO $pdo, string $userId): array
{
    $cfg = aegis_config();
    $ttl = (int) ($cfg['security']['session_ttl_seconds'] ?? 43200);
    $cookieName = (string) ($cfg['security']['cookie_name'] ?? 'aegis_session');

    $rawToken = bin2hex(random_bytes(32));
    $tokenHash = hash('sha256', $rawToken);
    $sessionId = aegis_uuid_v4();
    $expiresAtTs = time() + $ttl;
    $uaHash = hash('sha256', (string) ($_SERVER['HTTP_USER_AGENT'] ?? ''));

    $stmt = $pdo->prepare(
        'INSERT INTO sessions (id, user_id, token_sha256, ip_address, user_agent_hash, expires_at)
         VALUES (?, ?, ?, ?, ?, FROM_UNIXTIME(?))'
    );
    $stmt->execute([$sessionId, $userId, $tokenHash, aegis_client_ip(), $uaHash, $expiresAtTs]);

    setcookie($cookieName, $rawToken, [
        'expires'  => $expiresAtTs,
        'path'     => aegis_cookie_path(),
        'secure'   => aegis_is_https(),
        'httponly' => true,
        'samesite' => 'Strict',
    ]);

    return [
        'token'      => $rawToken,
        'expires_at' => gmdate('c', $expiresAtTs),
    ];
}

function aegis_clear_session_cookie(): void
{
    $cookieName = (string) (aegis_config()['security']['cookie_name'] ?? 'aegis_session');
    setcookie($cookieName, '', [
        'expires'  => time() - 3600,
        'path'     => aegis_cookie_path(),
        'secure'   => aegis_is_https(),
        'httponly' => true,
        'samesite' => 'Strict',
    ]);
}

function aegis_extract_session_token(): ?string
{
    $authHeader = $_SERVER['HTTP_AUTHORIZATION'] ?? '';
    if ($authHeader === '' && function_exists('apache_request_headers')) {
        $headers = apache_request_headers();
        $authHeader = $headers['Authorization'] ?? $headers['authorization'] ?? '';
    }
    if (preg_match('/^Bearer\s+([a-f0-9]{64})$/i', trim($authHeader), $m)) {
        return strtolower($m[1]);
    }

    $cookieName = (string) (aegis_config()['security']['cookie_name'] ?? 'aegis_session');
    $cookieVal = $_COOKIE[$cookieName] ?? '';
    if (preg_match('/^[a-f0-9]{64}$/i', $cookieVal)) {
        return strtolower($cookieVal);
    }
    return null;
}

function aegis_require_auth(PDO $pdo): array
{
    $rawToken = aegis_extract_session_token();
    if ($rawToken === null) {
        aegis_json_error('Authentification requise.', 401);
    }

    $tokenHash = hash('sha256', $rawToken);
    $stmt = $pdo->prepare(
        'SELECT s.id AS session_id, u.id, u.email, u.display_name, u.kdf_algorithm, u.kdf_iterations,
                u.kdf_salt_b64, u.role, u.is_active, u.last_login_at
         FROM sessions s
         INNER JOIN users u ON u.id = s.user_id
         WHERE s.token_sha256 = ?
           AND s.revoked_at IS NULL
           AND s.expires_at > NOW()
         LIMIT 1'
    );
    $stmt->execute([$tokenHash]);
    $user = $stmt->fetch();

    if (!$user || (int) $user['is_active'] !== 1) {
        aegis_json_error('Session expirée ou révoquée. Veuillez vous reconnecter.', 401);
    }

    return $user;
}

function aegis_validate_envelope(mixed $envelope): bool
{
    if (!is_array($envelope)) {
        return false;
    }
    $minIter = (int) (aegis_config()['security']['min_kdf_iterations'] ?? 100000);
    if (($envelope['format'] ?? '') !== 'aegis-vault' || (int) ($envelope['version'] ?? 0) !== 1) {
        return false;
    }
    $kdf = $envelope['kdf'] ?? null;
    if (
        !is_array($kdf)
        || ($kdf['algorithm'] ?? '') !== 'PBKDF2'
        || ($kdf['hash'] ?? '') !== 'SHA-256'
        || !is_int($kdf['iterations'] ?? null)
        || $kdf['iterations'] < $minIter
        || !is_string($kdf['salt'] ?? null)
        || strlen($kdf['salt']) < 16
    ) {
        return false;
    }
    $cipher = $envelope['cipher'] ?? null;
    if (
        !is_array($cipher)
        || ($cipher['algorithm'] ?? '') !== 'AES-GCM'
        || (int) ($cipher['tagLength'] ?? 0) !== 128
        || !is_string($cipher['iv'] ?? null)
        || strlen($cipher['iv']) < 12
    ) {
        return false;
    }
    if (!is_string($envelope['ciphertext'] ?? null) || strlen($envelope['ciphertext']) < 16) {
        return false;
    }
    return true;
}
