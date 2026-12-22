<?php
declare(strict_types=1);

/**
 * Aegis · par Artémis Security
 * Endpoint 2FA TOTP (RFC 6238) pour la protection du compte serveur (NIS2 MFA).
 *
 * Actions (toutes authentifiées) :
 * - GET  ?action=status  : indique si le 2FA est actif + nombre de codes de secours restants
 * - POST ?action=setup   : génère un secret Base32 aléatoire (160 bits) et l'URI otpauth://
 * - POST ?action=confirm : vérifie le code 6 chiffres, active le 2FA et génère 8 codes de secours uniques
 * - POST ?action=disable : désactive le 2FA après vérification d'un code TOTP valide
 */

require_once __DIR__ . '/_bootstrap.php';

/**
 * Fonctions TOTP RFC 6238 pures PHP (réutilisées aussi par auth.php).
 */
function aegis_base32_encode(string $bytes): string
{
    $alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
    $bits = '';
    for ($i = 0, $len = strlen($bytes); $i < $len; $i++) {
        $bits .= str_pad(decbin(ord($bytes[$i])), 8, '0', STR_PAD_LEFT);
    }
    $out = '';
    for ($i = 0, $blen = strlen($bits); $i < $blen; $i += 5) {
        $chunk = str_pad(substr($bits, $i, 5), 5, '0', STR_PAD_RIGHT);
        $out .= $alphabet[bindec($chunk)];
    }
    return $out;
}

function aegis_base32_decode(string $b32): string
{
    $alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
    $clean = strtoupper(preg_replace('/[^A-Z2-7]/i', '', $b32));
    $bits = '';
    for ($i = 0, $len = strlen($clean); $i < $len; $i++) {
        $pos = strpos($alphabet, $clean[$i]);
        if ($pos === false) {
            continue;
        }
        $bits .= str_pad(decbin($pos), 5, '0', STR_PAD_LEFT);
    }
    $bytes = '';
    for ($i = 0, $blen = strlen($bits); $i + 8 <= $blen; $i += 8) {
        $bytes .= chr(bindec(substr($bits, $i, 8)));
    }
    return $bytes;
}

function aegis_totp_code(string $secretB32, ?int $timestamp = null, int $period = 30, int $digits = 6): string
{
    $ts = $timestamp ?? time();
    $counter = intdiv($ts, $period);
    $key = aegis_base32_decode($secretB32);
    $binCounter = pack('N*', 0) . pack('N*', $counter);
    $hash = hash_hmac('sha1', $binCounter, $key, true);
    $offset = ord($hash[19]) & 0x0f;
    $value = (
        ((ord($hash[$offset]) & 0x7f) << 24)
        | ((ord($hash[$offset + 1]) & 0xff) << 16)
        | ((ord($hash[$offset + 2]) & 0xff) << 8)
        | (ord($hash[$offset + 3]) & 0xff)
    );
    return str_pad((string) ($value % (10 ** $digits)), $digits, '0', STR_PAD_LEFT);
}

/**
 * Vérifie un code TOTP avec tolérance ±1 pas (30s) et retourne le pas validé (anti-rejeu).
 */
function aegis_verify_totp(string $secretB32, string $code, ?int $lastUsedStep = null): ?int
{
    $cleanCode = preg_replace('/\s+/', '', $code);
    if (!preg_match('/^\d{6}$/', $cleanCode)) {
        return null;
    }
    $nowStep = intdiv(time(), 30);
    for ($drift = -1; $drift <= 1; $drift++) {
        $step = $nowStep + $drift;
        if ($lastUsedStep !== null && $step <= $lastUsedStep) {
            continue;
        }
        $expected = aegis_totp_code($secretB32, $step * 30);
        if (hash_equals($expected, $cleanCode)) {
            return $step;
        }
    }
    return null;
}

// Exécution directe comme endpoint HTTP (si inclus par auth.php, on ne lance pas le routeur)
if (basename($_SERVER['SCRIPT_FILENAME'] ?? '') !== 'totp_account.php') {
    return;
}

aegis_init_api(['GET', 'POST', 'OPTIONS']);
$method = strtoupper($_SERVER['REQUEST_METHOD'] ?? 'GET');
$action = strtolower(trim((string) ($_GET['action'] ?? ($method === 'GET' ? 'status' : 'setup'))));

try {
    $pdo = aegis_db();
} catch (Throwable) {
    aegis_json_error('Base de données MySQL/MariaDB indisponible.', 503);
}

$user = aegis_require_auth($pdo);

if ($method === 'GET' && $action === 'status') {
    $stmt = $pdo->prepare('SELECT is_enabled, enabled_at, recovery_hashes_json FROM user_mfa WHERE user_id = ? LIMIT 1');
    $stmt->execute([$user['id']]);
    $row = $stmt->fetch();
    $hashes = ($row && $row['recovery_hashes_json']) ? json_decode($row['recovery_hashes_json'], true) : [];
    aegis_json_response([
        'status'                   => 'ok',
        'enabled'                  => (bool) ($row && (int) $row['is_enabled'] === 1),
        'enabled_at'               => $row ? aegis_iso_utc($row['enabled_at']) : null,
        'recovery_codes_remaining' => is_array($hashes) ? count($hashes) : 0,
    ]);
}

if ($method !== 'POST') {
    aegis_json_error('Méthode POST requise.', 405);
}

$input = aegis_json_input();

if ($action === 'setup') {
    $secret = aegis_base32_encode(random_bytes(20)); // 160 bits
    $upsert = $pdo->prepare(
        'INSERT INTO user_mfa (user_id, totp_secret_b32, is_enabled)
         VALUES (?, ?, 0)
         ON DUPLICATE KEY UPDATE totp_secret_b32 = VALUES(totp_secret_b32), is_enabled = 0, last_used_step = NULL'
    );
    $upsert->execute([$user['id'], $secret]);

    $label = rawurlencode('Aegis:' . $user['email']);
    $issuer = rawurlencode('Aegis Artemis Security');
    $otpauthUri = "otpauth://totp/{$label}?secret={$secret}&issuer={$issuer}&algorithm=SHA1&digits=6&period=30";

    aegis_json_response([
        'status'      => 'ok',
        'secret_b32'  => $secret,
        'otpauth_uri' => $otpauthUri,
    ]);
}

if ($action === 'confirm') {
    $code = (string) ($input['code'] ?? '');
    $stmt = $pdo->prepare('SELECT totp_secret_b32 FROM user_mfa WHERE user_id = ? LIMIT 1');
    $stmt->execute([$user['id']]);
    $row = $stmt->fetch();
    if (!$row) {
        aegis_json_error('Aucune configuration 2FA en attente. Lancez d’abord setup.', 400);
    }

    $step = aegis_verify_totp($row['totp_secret_b32'], $code);
    if ($step === null) {
        aegis_json_error('Code TOTP invalide ou expiré. Vérifiez l’heure de votre appareil.', 422);
    }

    // Génère 8 codes de secours à usage unique (seuls leurs SHA-256 sont stockés en base)
    $plainCodes = [];
    $hashedCodes = [];
    for ($i = 0; $i < 8; $i++) {
        $rawCode = strtoupper(bin2hex(random_bytes(2)) . '-' . bin2hex(random_bytes(2)));
        $plainCodes[] = $rawCode;
        $hashedCodes[] = hash('sha256', $rawCode);
    }

    $pdo->prepare(
        'UPDATE user_mfa
         SET is_enabled = 1, last_used_step = ?, recovery_hashes_json = ?, enabled_at = NOW()
         WHERE user_id = ?'
    )->execute([$step, json_encode($hashedCodes), $user['id']]);

    aegis_audit_log($pdo, $user['id'], null, 'mfa.enabled', 'info');
    aegis_json_response([
        'status'         => 'ok',
        'message'        => '2FA TOTP activé sur votre compte Aegis. Conservez vos 8 codes de secours.',
        'recovery_codes' => $plainCodes,
    ]);
}

if ($action === 'disable') {
    $code = (string) ($input['code'] ?? '');
    $stmt = $pdo->prepare('SELECT totp_secret_b32, last_used_step FROM user_mfa WHERE user_id = ? AND is_enabled = 1 LIMIT 1');
    $stmt->execute([$user['id']]);
    $row = $stmt->fetch();
    if (!$row) {
        aegis_json_error('Le 2FA n’est pas actif sur ce compte.', 400);
    }

    $step = aegis_verify_totp($row['totp_secret_b32'], $code, $row['last_used_step'] !== null ? (int) $row['last_used_step'] : null);
    if ($step === null) {
        aegis_json_error('Code TOTP invalide pour confirmer la désactivation.', 422);
    }

    $pdo->prepare('DELETE FROM user_mfa WHERE user_id = ?')->execute([$user['id']]);
    aegis_audit_log($pdo, $user['id'], null, 'mfa.disabled', 'warning');
    aegis_json_response(['status' => 'ok', 'message' => '2FA TOTP désactivé.']);
}

aegis_json_error('Action MFA inconnue.', 400);
