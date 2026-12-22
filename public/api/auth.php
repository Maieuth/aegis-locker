<?php
declare(strict_types=1);

/**
 * Aegis · par Artémis Security
 * Endpoint d'authentification Zero-Knowledge (`public/api/auth.php`).
 *
 * Actions supportées :
 * - POST ?action=register    : création de compte + dépôt optionnel d'une enveloppe chiffrée initiale
 * - POST ?action=login       : authentification via auth_key dérivée côté client (jamais le mot de passe maître brut)
 * - POST ?action=logout      : révocation de la session active
 * - GET  ?action=me          : profil utilisateur + 10 derniers événements du journal d'audit
 * - POST ?action=rotate_auth : mise à jour de l'auth_verifier et du sel KDF lors d'une rotation du mot de passe maître
 */

require_once __DIR__ . '/_bootstrap.php';
require_once __DIR__ . '/totp_account.php';
aegis_init_api(['GET', 'POST', 'OPTIONS']);

$method = strtoupper($_SERVER['REQUEST_METHOD'] ?? 'GET');
$action = strtolower(trim((string) ($_GET['action'] ?? ($method === 'GET' ? 'me' : 'login'))));

try {
    $pdo = aegis_db();
} catch (Throwable $e) {
    aegis_json_error(
        'Base de données MySQL/MariaDB non disponible. Démarrez WAMP et exécutez database/schema.sql (ou scripts/init-db.php).',
        503
    );
}

/* ============================================================================
   GET ?action=me
   ============================================================================ */
if ($method === 'GET' && $action === 'me') {
    $user = aegis_require_auth($pdo);

    $auditStmt = $pdo->prepare(
        'SELECT event_type, severity, ip_address, created_at
         FROM audit_logs
         WHERE user_id = ?
         ORDER BY id DESC
         LIMIT 10'
    );
    $auditStmt->execute([$user['id']]);
    $logs = array_map(
        static fn (array $row): array => [
            'event_type' => $row['event_type'],
            'severity'   => $row['severity'],
            'ip_address' => $row['ip_address'],
            'created_at' => aegis_iso_utc($row['created_at']),
        ],
        $auditStmt->fetchAll()
    );

    $vaultStmt = $pdo->prepare(
        'SELECT id, name, revision, envelope_sha256, updated_at
         FROM vaults
         WHERE user_id = ?
         LIMIT 1'
    );
    $vaultStmt->execute([$user['id']]);
    $vaultRow = $vaultStmt->fetch();
    $vaultMeta = $vaultRow ? [
        'id'              => $vaultRow['id'],
        'name'            => $vaultRow['name'],
        'revision'        => (int) $vaultRow['revision'],
        'envelope_sha256' => $vaultRow['envelope_sha256'],
        'updated_at'      => aegis_iso_utc($vaultRow['updated_at']),
    ] : null;

    aegis_json_response([
        'status' => 'ok',
        'user'   => [
            'id'             => $user['id'],
            'email'          => $user['email'],
            'display_name'   => $user['display_name'],
            'role'           => $user['role'],
            'kdf_algorithm'  => $user['kdf_algorithm'],
            'kdf_iterations' => (int) $user['kdf_iterations'],
            'kdf_salt_b64'   => $user['kdf_salt_b64'],
            'last_login_at'  => aegis_iso_utc($user['last_login_at']),
        ],
        'vault_meta' => $vaultMeta,
        'audit_logs' => $logs,
    ]);
}

if ($method !== 'POST') {
    aegis_json_error('Méthode POST requise pour cette action.', 405);
}

$input = aegis_json_input();

/* ============================================================================
   POST ?action=register
   ============================================================================ */
if ($action === 'register') {
    aegis_rate_limit($pdo, 'auth.register', 5, 900);

    $email = strtolower(trim((string) ($input['email'] ?? '')));
    $displayName = trim((string) ($input['display_name'] ?? ''));
    $authKey = (string) ($input['auth_key'] ?? '');
    $kdfSalt = trim((string) ($input['kdf_salt_b64'] ?? ''));
    $kdfIterations = (int) ($input['kdf_iterations'] ?? 310000);
    $initialEnvelope = $input['envelope'] ?? null;
    $vaultName = trim((string) ($input['vault_name'] ?? 'Coffre principal'));

    if (!filter_var($email, FILTER_VALIDATE_EMAIL) || strlen($email) > 255) {
        aegis_json_error('Adresse e-mail invalide.', 422);
    }
    if ($displayName === '') {
        $displayName = explode('@', $email)[0];
    }
    $displayName = mb_substr($displayName, 0, 120);

    if (strlen($authKey) < 32 || strlen($authKey) > 256) {
        aegis_json_error('Clé d’authentification dérivée invalide.', 422);
    }
    if (strlen($kdfSalt) < 16 || strlen($kdfSalt) > 64) {
        aegis_json_error('Sel KDF invalide.', 422);
    }
    $minIter = (int) (aegis_config()['security']['min_kdf_iterations'] ?? 100000);
    if ($kdfIterations < $minIter || $kdfIterations > 2000000) {
        aegis_json_error('Nombre d’itérations KDF hors plage sécurisée.', 422);
    }
    if ($initialEnvelope !== null && !aegis_validate_envelope($initialEnvelope)) {
        aegis_json_error('Enveloppe chiffrée initiale non conforme.', 422);
    }

    $exists = $pdo->prepare('SELECT id FROM users WHERE email = ? LIMIT 1');
    $exists->execute([$email]);
    if ($exists->fetch()) {
        aegis_json_error('Un compte existe déjà pour cette adresse e-mail.', 409);
    }

    $userId = aegis_uuid_v4();
    $verifier = aegis_hash_auth_key($authKey);
    $vaultId = null;

    $pdo->beginTransaction();
    try {
        $insUser = $pdo->prepare(
            'INSERT INTO users (id, email, display_name, auth_verifier, kdf_algorithm, kdf_iterations, kdf_salt_b64, role, is_active, last_login_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, NOW())'
        );
        $insUser->execute([
            $userId,
            $email,
            $displayName,
            $verifier,
            'PBKDF2-SHA256',
            $kdfIterations,
            $kdfSalt,
            'user',
        ]);

        if ($initialEnvelope !== null) {
            $vaultId = aegis_uuid_v4();
            $blobJson = json_encode($initialEnvelope, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
            $sha = hash('sha256', $blobJson);
            $insVault = $pdo->prepare(
                'INSERT INTO vaults (id, user_id, name, format_version, cipher_algorithm, iv_b64, kdf_params_json, encrypted_blob, envelope_sha256, revision)
                 VALUES (?, ?, ?, 1, ?, ?, ?, ?, ?, 1)'
            );
            $insVault->execute([
                $vaultId,
                $userId,
                mb_substr($vaultName ?: 'Coffre principal', 0, 120),
                'AES-256-GCM',
                $initialEnvelope['cipher']['iv'],
                json_encode($initialEnvelope['kdf'], JSON_UNESCAPED_SLASHES),
                $blobJson,
                $sha,
            ]);
        }

        $pdo->commit();
    } catch (Throwable $e) {
        $pdo->rollBack();
        aegis_json_error('Erreur lors de la création du compte.', 500);
    }

    $session = aegis_create_session($pdo, $userId);
    aegis_audit_log($pdo, $userId, $vaultId, 'auth.register', 'info', ['has_initial_vault' => $vaultId !== null]);

    aegis_json_response([
        'status'  => 'ok',
        'message' => 'Compte Aegis créé et session active.',
        'user'    => [
            'id'             => $userId,
            'email'          => $email,
            'display_name'   => $displayName,
            'role'           => 'user',
            'kdf_iterations' => $kdfIterations,
            'kdf_salt_b64'   => $kdfSalt,
        ],
        'session' => $session,
    ], 201);
}

/* ============================================================================
   POST ?action=login
   ============================================================================ */
if ($action === 'login') {
    aegis_rate_limit($pdo, 'auth.login', 10, 900);

    $email = strtolower(trim((string) ($input['email'] ?? '')));
    $authKey = (string) ($input['auth_key'] ?? '');

    if (!filter_var($email, FILTER_VALIDATE_EMAIL) || $authKey === '') {
        aegis_json_error('Identifiants invalides.', 401);
    }

    $stmt = $pdo->prepare(
        'SELECT id, email, display_name, auth_verifier, kdf_algorithm, kdf_iterations, kdf_salt_b64, role, is_active
         FROM users
         WHERE email = ?
         LIMIT 1'
    );
    $stmt->execute([$email]);
    $user = $stmt->fetch();

    if (!$user || (int) $user['is_active'] !== 1 || !aegis_verify_auth_key($authKey, $user['auth_verifier'])) {
        aegis_audit_log($pdo, $user['id'] ?? null, null, 'auth.failed', 'warning', ['email_hash' => substr(hash('sha256', $email), 0, 16)]);
        aegis_json_error('Adresse e-mail ou mot de passe maître incorrect.', 401);
    }

    // Vérifie si le 2FA TOTP (NIS2 MFA) est activé sur ce compte
    $mfaStmt = $pdo->prepare('SELECT is_enabled FROM user_mfa WHERE user_id = ? AND is_enabled = 1 LIMIT 1');
    $mfaStmt->execute([$user['id']]);
    if ($mfaStmt->fetch()) {
        $pdo->exec('DELETE FROM mfa_challenges WHERE expires_at <= NOW()');
        $rawTicket = bin2hex(random_bytes(24));
        $pdo->prepare('INSERT INTO mfa_challenges (ticket_sha256, user_id, expires_at) VALUES (?, ?, FROM_UNIXTIME(?))')
            ->execute([hash('sha256', $rawTicket), $user['id'], time() + 300]);

        aegis_json_response([
            'status'     => 'mfa_required',
            'mfa_ticket' => $rawTicket,
            'message'    => 'Code 2FA TOTP (6 chiffres) ou code de secours requis.',
        ]);
    }

    $pdo->prepare('UPDATE users SET last_login_at = NOW() WHERE id = ?')->execute([$user['id']]);
    $session = aegis_create_session($pdo, $user['id']);
    aegis_audit_log($pdo, $user['id'], null, 'auth.success', 'info');

    aegis_json_response([
        'status'  => 'ok',
        'message' => 'Authentification réussie.',
        'user'    => [
            'id'             => $user['id'],
            'email'          => $user['email'],
            'display_name'   => $user['display_name'],
            'role'           => $user['role'],
            'kdf_iterations' => (int) $user['kdf_iterations'],
            'kdf_salt_b64'   => $user['kdf_salt_b64'],
        ],
        'session' => $session,
    ]);
}

/* ============================================================================
   POST ?action=verify_mfa : Finalise une connexion protégée par 2FA TOTP / secours
   ============================================================================ */
if ($action === 'verify_mfa') {
    aegis_rate_limit($pdo, 'auth.mfa', 10, 600);
    $ticket = strtolower(trim((string) ($input['mfa_ticket'] ?? '')));
    $code = trim((string) ($input['code'] ?? ''));

    if (!preg_match('/^[a-f0-9]{48}$/', $ticket) || $code === '') {
        aegis_json_error('Ticket ou code 2FA invalide.', 401);
    }

    $tHash = hash('sha256', $ticket);
    $cStmt = $pdo->prepare('SELECT user_id FROM mfa_challenges WHERE ticket_sha256 = ? AND expires_at > NOW() LIMIT 1');
    $cStmt->execute([$tHash]);
    $challenge = $cStmt->fetch();
    if (!$challenge) {
        aegis_json_error('Défi 2FA expiré. Reconnectez-vous.', 401);
    }

    $mStmt = $pdo->prepare('SELECT totp_secret_b32, last_used_step, recovery_hashes_json FROM user_mfa WHERE user_id = ? AND is_enabled = 1 LIMIT 1');
    $mStmt->execute([$challenge['user_id']]);
    $mfa = $mStmt->fetch();
    if (!$mfa) {
        aegis_json_error('Configuration 2FA introuvable.', 401);
    }

    $usedRecovery = false;
    $step = aegis_verify_totp($mfa['totp_secret_b32'], $code, $mfa['last_used_step'] !== null ? (int) $mfa['last_used_step'] : null);
    if ($step !== null) {
        $pdo->prepare('UPDATE user_mfa SET last_used_step = ? WHERE user_id = ?')->execute([$step, $challenge['user_id']]);
    } else {
        $hashes = $mfa['recovery_hashes_json'] ? json_decode($mfa['recovery_hashes_json'], true) : [];
        $codeHash = hash('sha256', strtoupper($code));
        $idx = is_array($hashes) ? array_search($codeHash, $hashes, true) : false;
        if ($idx === false) {
            aegis_audit_log($pdo, $challenge['user_id'], null, 'mfa.failed', 'warning');
            aegis_json_error('Code 2FA ou code de secours incorrect.', 401);
        }
        unset($hashes[$idx]);
        $pdo->prepare('UPDATE user_mfa SET recovery_hashes_json = ? WHERE user_id = ?')
            ->execute([json_encode(array_values($hashes)), $challenge['user_id']]);
        $usedRecovery = true;
    }

    $pdo->prepare('DELETE FROM mfa_challenges WHERE ticket_sha256 = ?')->execute([$tHash]);

    $uStmt = $pdo->prepare('SELECT id, email, display_name, kdf_iterations, kdf_salt_b64, role FROM users WHERE id = ? LIMIT 1');
    $uStmt->execute([$challenge['user_id']]);
    $user = $uStmt->fetch();

    $pdo->prepare('UPDATE users SET last_login_at = NOW() WHERE id = ?')->execute([$user['id']]);
    $session = aegis_create_session($pdo, $user['id']);
    aegis_audit_log($pdo, $user['id'], null, $usedRecovery ? 'auth.mfa_recovery' : 'auth.mfa_success', $usedRecovery ? 'warning' : 'info');

    aegis_json_response([
        'status'        => 'ok',
        'message'       => $usedRecovery ? 'Connexion réussie via code de secours.' : 'Authentification 2FA réussie.',
        'user'          => [
            'id'             => $user['id'],
            'email'          => $user['email'],
            'display_name'   => $user['display_name'],
            'role'           => $user['role'],
            'kdf_iterations' => (int) $user['kdf_iterations'],
            'kdf_salt_b64'   => $user['kdf_salt_b64'],
        ],
        'session'       => $session,
    ]);
}

/* ============================================================================
   POST ?action=logout
   ============================================================================ */
if ($action === 'logout') {
    $rawToken = aegis_extract_session_token();
    if ($rawToken !== null) {
        $tokenHash = hash('sha256', $rawToken);
        $stmt = $pdo->prepare('SELECT id, user_id FROM sessions WHERE token_sha256 = ? AND revoked_at IS NULL LIMIT 1');
        $stmt->execute([$tokenHash]);
        $sess = $stmt->fetch();
        if ($sess) {
            $pdo->prepare('UPDATE sessions SET revoked_at = NOW() WHERE id = ?')->execute([$sess['id']]);
            aegis_audit_log($pdo, $sess['user_id'], null, 'auth.logout', 'info');
        }
    }

    aegis_clear_session_cookie();

    aegis_json_response(['status' => 'ok', 'message' => 'Session révoquée.']);
}

/* ============================================================================
   POST ?action=rotate_auth
   ============================================================================ */
if ($action === 'rotate_auth') {
    $user = aegis_require_auth($pdo);
    aegis_rate_limit($pdo, 'auth.rotate', 5, 900);

    $currentAuthKey = (string) ($input['current_auth_key'] ?? '');
    $newAuthKey = (string) ($input['new_auth_key'] ?? '');
    $newSalt = trim((string) ($input['new_kdf_salt_b64'] ?? ''));
    $newEnvelope = $input['envelope'] ?? null;

    $uStmt = $pdo->prepare('SELECT auth_verifier FROM users WHERE id = ? LIMIT 1');
    $uStmt->execute([$user['id']]);
    $uRow = $uStmt->fetch();

    if (!$uRow || !aegis_verify_auth_key($currentAuthKey, $uRow['auth_verifier'])) {
        aegis_audit_log($pdo, $user['id'], null, 'key.rotation_failed', 'warning');
        aegis_json_error('Mot de passe maître actuel incorrect.', 401);
    }
    if (strlen($newAuthKey) < 32 || strlen($newSalt) < 16) {
        aegis_json_error('Paramètres de rotation invalides.', 422);
    }
    if ($newEnvelope !== null && !aegis_validate_envelope($newEnvelope)) {
        aegis_json_error('Nouvelle enveloppe chiffrée invalide.', 422);
    }

    $pdo->beginTransaction();
    try {
        $pdo->prepare(
            'UPDATE users SET auth_verifier = ?, kdf_salt_b64 = ? WHERE id = ?'
        )->execute([aegis_hash_auth_key($newAuthKey), $newSalt, $user['id']]);

        $vaultId = null;
        if ($newEnvelope !== null) {
            $blobJson = json_encode($newEnvelope, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
            $sha = hash('sha256', $blobJson);
            $vStmt = $pdo->prepare('SELECT id, revision FROM vaults WHERE user_id = ? LIMIT 1');
            $vStmt->execute([$user['id']]);
            $existingVault = $vStmt->fetch();

            if ($existingVault) {
                $vaultId = $existingVault['id'];
                $pdo->prepare(
                    'UPDATE vaults
                     SET iv_b64 = ?, kdf_params_json = ?, encrypted_blob = ?, envelope_sha256 = ?, revision = revision + 1
                     WHERE id = ?'
                )->execute([
                    $newEnvelope['cipher']['iv'],
                    json_encode($newEnvelope['kdf'], JSON_UNESCAPED_SLASHES),
                    $blobJson,
                    $sha,
                    $vaultId,
                ]);
            }
        }

        // Révoque toutes les autres sessions actives lors d'une rotation de mot de passe maître
        $revokeStmt = $pdo->prepare(
            'UPDATE sessions SET revoked_at = NOW() WHERE user_id = ? AND id <> ? AND revoked_at IS NULL'
        );
        $revokeStmt->execute([$user['id'], $user['session_id']]);
        $revokedOthers = $revokeStmt->rowCount();

        $pdo->commit();
    } catch (Throwable) {
        $pdo->rollBack();
        aegis_json_error('Impossible d’appliquer la rotation sur le serveur.', 500);
    }

    aegis_audit_log($pdo, $user['id'], $vaultId, 'key.rotated', 'info', ['revoked_other_sessions' => $revokedOthers]);
    aegis_json_response([
        'status'                 => 'ok',
        'message'                => 'Clé d’authentification et coffre rechiffré synchronisés.',
        'revoked_other_sessions' => $revokedOthers,
    ]);
}

aegis_json_error('Action inconnue.', 400);
