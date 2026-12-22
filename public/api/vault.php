<?php
declare(strict_types=1);

/**
 * Aegis · par Artémis Security
 * Endpoint de synchronisation du coffre chiffré (`public/api/vault.php`).
 *
 * - GET       : récupère l'enveloppe chiffrée AES-256-GCM stockée en base + révision
 * - PUT/POST  : enregistre une nouvelle enveloppe chiffrée avec contrôle de révision optimiste (409 en cas de conflit)
 *
 * Architecture Zero-Knowledge : le serveur ne déchiffre jamais le contenu.
 */

require_once __DIR__ . '/_bootstrap.php';
aegis_init_api(['GET', 'POST', 'PUT', 'OPTIONS']);

try {
    $pdo = aegis_db();
} catch (Throwable) {
    aegis_json_error('Base de données MySQL/MariaDB indisponible.', 503);
}

$user = aegis_require_auth($pdo);
$method = strtoupper($_SERVER['REQUEST_METHOD'] ?? 'GET');

/* ============================================================================
   GET : Récupération de l'enveloppe chiffrée
   ============================================================================ */
if ($method === 'GET') {
    $stmt = $pdo->prepare(
        'SELECT id, name, revision, encrypted_blob, envelope_sha256, updated_at
         FROM vaults
         WHERE user_id = ?
         LIMIT 1'
    );
    $stmt->execute([$user['id']]);
    $row = $stmt->fetch();

    if (!$row) {
        aegis_json_response([
            'status'    => 'ok',
            'has_vault' => false,
            'vault'     => null,
        ]);
    }

    $envelope = json_decode($row['encrypted_blob'], true);
    if (!aegis_validate_envelope($envelope)) {
        aegis_json_error('Enveloppe chiffrée corrompue en base.', 500);
    }

    aegis_json_response([
        'status'    => 'ok',
        'has_vault' => true,
        'vault'     => [
            'id'              => $row['id'],
            'name'            => $row['name'],
            'revision'        => (int) $row['revision'],
            'envelope_sha256' => $row['envelope_sha256'],
            'updated_at'      => aegis_iso_utc($row['updated_at']),
            'envelope'        => $envelope,
        ],
    ]);
}

/* ============================================================================
   PUT / POST : Sauvegarde chiffrée + contrôle de révision
   ============================================================================ */
$input = aegis_json_input();
$envelope = $input['envelope'] ?? null;
$vaultName = trim((string) ($input['name'] ?? 'Coffre principal'));
$expectedRevision = isset($input['expected_revision']) ? (int) $input['expected_revision'] : null;
$forceOverwrite = !empty($input['force']);

if (!aegis_validate_envelope($envelope)) {
    aegis_json_error('Format d’enveloppe chiffrée Aegis invalide ou paramètres KDF insuffisants.', 422);
}

$blobJson = json_encode($envelope, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
$sha = hash('sha256', $blobJson);

$stmt = $pdo->prepare('SELECT id, revision, encrypted_blob, envelope_sha256, updated_at FROM vaults WHERE user_id = ? LIMIT 1');
$stmt->execute([$user['id']]);
$existing = $stmt->fetch();

if (!$existing) {
    $vaultId = aegis_uuid_v4();
    $ins = $pdo->prepare(
        'INSERT INTO vaults (id, user_id, name, format_version, cipher_algorithm, iv_b64, kdf_params_json, encrypted_blob, envelope_sha256, revision)
         VALUES (?, ?, ?, 1, ?, ?, ?, ?, ?, 1)'
    );
    $ins->execute([
        $vaultId,
        $user['id'],
        mb_substr($vaultName ?: 'Coffre principal', 0, 120),
        'AES-256-GCM',
        $envelope['cipher']['iv'],
        json_encode($envelope['kdf'], JSON_UNESCAPED_SLASHES),
        $blobJson,
        $sha,
    ]);

    aegis_audit_log($pdo, $user['id'], $vaultId, 'vault.created', 'info', ['revision' => 1]);

    aegis_json_response([
        'status'          => 'ok',
        'message'         => 'Coffre chiffré enregistré sur le serveur.',
        'vault_id'        => $vaultId,
        'revision'        => 1,
        'envelope_sha256' => $sha,
        'updated_at'      => gmdate('c'),
    ], 201);
}

$currentRev = (int) $existing['revision'];
if (!$forceOverwrite && $expectedRevision !== null && $expectedRevision !== $currentRev) {
    aegis_json_error(
        'Conflit de révision : une version plus récente existe sur le serveur.',
        409,
        [
            'server_revision' => $currentRev,
            'server_envelope' => json_decode($existing['encrypted_blob'], true),
            'server_updated'  => aegis_iso_utc($existing['updated_at']),
        ]
    );
}

$nextRev = $currentRev + 1;
$upd = $pdo->prepare(
    'UPDATE vaults
     SET name = ?, iv_b64 = ?, kdf_params_json = ?, encrypted_blob = ?, envelope_sha256 = ?, revision = ?
     WHERE id = ?'
);
$upd->execute([
    mb_substr($vaultName ?: 'Coffre principal', 0, 120),
    $envelope['cipher']['iv'],
    json_encode($envelope['kdf'], JSON_UNESCAPED_SLASHES),
    $blobJson,
    $sha,
    $nextRev,
    $existing['id'],
]);

aegis_audit_log($pdo, $user['id'], $existing['id'], 'vault.sync', 'info', [
    'revision' => $nextRev,
    'bytes'    => strlen($blobJson),
]);

aegis_json_response([
    'status'          => 'ok',
    'message'         => 'Coffre synchronisé avec le serveur.',
    'vault_id'        => $existing['id'],
    'revision'        => $nextRev,
    'envelope_sha256' => $sha,
    'updated_at'      => gmdate('c'),
]);
