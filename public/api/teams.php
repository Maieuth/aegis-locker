<?php
declare(strict_types=1);

/**
 * Aegis · par Artémis Security
 * Endpoint Équipes & Coffres partagés Zero-Knowledge (`public/api/teams.php`).
 *
 * Architecture cryptographique hybride :
 * - Chaque utilisateur publie sa clé publique RSA-OAEP-2048 (`public_key_spki_b64`) et stocke sa clé privée chiffrée.
 * - Chaque équipe possède une clé symétrique AES-256 générée côté client, enveloppée (wrapped)
 *   individuellement pour chaque membre via sa clé publique RSA-OAEP (`wrapped_team_key_b64`).
 * - Le serveur applique le contrôle d'accès RBAC (owner, admin, editor, viewer) sans jamais pouvoir déchiffrer.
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
$action = strtolower(trim((string) ($_GET['action'] ?? ($method === 'GET' ? 'list' : 'create'))));

/* ============================================================================
   GET ?action=list : Liste les équipes du membre connecté + clés d'équipe enveloppées
   ============================================================================ */
if ($method === 'GET' && $action === 'list') {
    $uStmt = $pdo->prepare('SELECT public_key_spki_b64, enc_private_key_json FROM users WHERE id = ? LIMIT 1');
    $uStmt->execute([$user['id']]);
    $uKeys = $uStmt->fetch() ?: [];

    $tStmt = $pdo->prepare(
        'SELECT t.id, t.name, t.owner_user_id, t.iv_b64, t.encrypted_blob, t.envelope_sha256, t.revision, t.updated_at,
                tm.role, tm.wrapped_team_key_b64
         FROM team_members tm
         INNER JOIN teams t ON t.id = tm.team_id
         WHERE tm.user_id = ?
         ORDER BY t.updated_at DESC'
    );
    $tStmt->execute([$user['id']]);
    $teams = [];

    $mStmt = $pdo->prepare(
        'SELECT u.id, u.email, u.display_name, u.public_key_spki_b64, tm.role, tm.added_at
         FROM team_members tm
         INNER JOIN users u ON u.id = tm.user_id
         WHERE tm.team_id = ?
         ORDER BY FIELD(tm.role, "owner", "admin", "editor", "viewer"), u.email ASC'
    );

    foreach ($tStmt->fetchAll() as $row) {
        $mStmt->execute([$row['id']]);
        $members = array_map(
            static fn (array $m): array => [
                'user_id'       => $m['id'],
                'email'         => $m['email'],
                'display_name'  => $m['display_name'],
                'role'          => $m['role'],
                'has_public_key'=> !empty($m['public_key_spki_b64']),
                'added_at'      => aegis_iso_utc($m['added_at']),
            ],
            $mStmt->fetchAll()
        );

        $teams[] = [
            'id'                   => $row['id'],
            'name'                 => $row['name'],
            'role'                 => $row['role'],
            'wrapped_team_key_b64' => $row['wrapped_team_key_b64'],
            'iv_b64'               => $row['iv_b64'],
            'encrypted_blob'       => $row['encrypted_blob'],
            'envelope_sha256'      => $row['envelope_sha256'],
            'revision'             => (int) $row['revision'],
            'updated_at'           => aegis_iso_utc($row['updated_at']),
            'members'              => $members,
        ];
    }

    aegis_json_response([
        'status'               => 'ok',
        'has_keypair'          => !empty($uKeys['public_key_spki_b64']) && !empty($uKeys['enc_private_key_json']),
        'public_key_spki_b64'  => $uKeys['public_key_spki_b64'] ?? null,
        'enc_private_key_json' => !empty($uKeys['enc_private_key_json']) ? json_decode($uKeys['enc_private_key_json'], true) : null,
        'teams'                => $teams,
    ]);
}

/* ============================================================================
   GET ?action=pubkey&email=... : Récupère la clé publique RSA-OAEP d'un collaborateur
   ============================================================================ */
if ($method === 'GET' && $action === 'pubkey') {
    $email = strtolower(trim((string) ($_GET['email'] ?? '')));
    if (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
        aegis_json_error('Adresse e-mail invalide.', 422);
    }
    $stmt = $pdo->prepare('SELECT id, email, display_name, public_key_spki_b64 FROM users WHERE email = ? AND is_active = 1 LIMIT 1');
    $stmt->execute([$email]);
    $target = $stmt->fetch();
    if (!$target || empty($target['public_key_spki_b64'])) {
        aegis_json_error('Collaborateur introuvable ou clés d’équipe non encore initialisées sur son compte.', 404);
    }
    aegis_json_response([
        'status'              => 'ok',
        'user_id'             => $target['id'],
        'email'               => $target['email'],
        'display_name'        => $target['display_name'],
        'public_key_spki_b64' => $target['public_key_spki_b64'],
    ]);
}

$input = aegis_json_input();

/* ============================================================================
   POST ?action=publish_keys : Enregistre la paire RSA-OAEP (clé privée chiffrée)
   ============================================================================ */
if ($method === 'POST' && $action === 'publish_keys') {
    $pub = trim((string) ($input['public_key_spki_b64'] ?? ''));
    $encPriv = $input['enc_private_key'] ?? null;
    if (strlen($pub) < 100 || !aegis_validate_envelope($encPriv)) {
        aegis_json_error('Paire de clés asymétriques invalide.', 422);
    }

    $pdo->prepare('UPDATE users SET public_key_spki_b64 = ?, enc_private_key_json = ? WHERE id = ?')->execute([
        $pub,
        json_encode($encPriv, JSON_UNESCAPED_SLASHES),
        $user['id'],
    ]);
    aegis_audit_log($pdo, $user['id'], null, 'team.keypair_published', 'info');
    aegis_json_response(['status' => 'ok', 'message' => 'Paire de clés d’équipe RSA-OAEP activée.']);
}

/* ============================================================================
   POST ?action=create : Crée une équipe + coffre chiffré initial
   ============================================================================ */
if ($method === 'POST' && $action === 'create') {
    $name = mb_substr(trim((string) ($input['name'] ?? '')), 0, 120);
    $wrappedKey = trim((string) ($input['wrapped_team_key_b64'] ?? ''));
    $iv = trim((string) ($input['iv_b64'] ?? ''));
    $ciphertext = trim((string) ($input['encrypted_blob'] ?? ''));

    if ($name === '' || strlen($wrappedKey) < 64 || strlen($iv) < 12 || strlen($ciphertext) < 16) {
        aegis_json_error('Paramètres de création d’équipe incomplets.', 422);
    }

    $teamId = aegis_uuid_v4();
    $sha = hash('sha256', $iv . ':' . $ciphertext);

    $pdo->beginTransaction();
    try {
        $pdo->prepare(
            'INSERT INTO teams (id, name, owner_user_id, iv_b64, encrypted_blob, envelope_sha256, revision)
             VALUES (?, ?, ?, ?, ?, ?, 1)'
        )->execute([$teamId, $name, $user['id'], $iv, $ciphertext, $sha]);

        $pdo->prepare(
            'INSERT INTO team_members (team_id, user_id, role, wrapped_team_key_b64)
             VALUES (?, ?, "owner", ?)'
        )->execute([$teamId, $user['id'], $wrappedKey]);

        $pdo->commit();
    } catch (Throwable) {
        $pdo->rollBack();
        aegis_json_error('Erreur lors de la création de l’équipe.', 500);
    }

    aegis_audit_log($pdo, $user['id'], null, 'team.created', 'info', ['team_id' => $teamId]);
    aegis_json_response(['status' => 'ok', 'team_id' => $teamId, 'message' => "Équipe « {$name} » créée."], 201);
}

/* ============================================================================
   POST ?action=add_member : Ajoute un membre avec sa clé d'équipe enveloppée RSA-OAEP
   ============================================================================ */
if ($method === 'POST' && $action === 'add_member') {
    $teamId = trim((string) ($input['team_id'] ?? ''));
    $targetUserId = trim((string) ($input['user_id'] ?? ''));
    $role = trim((string) ($input['role'] ?? 'editor'));
    $wrappedKey = trim((string) ($input['wrapped_team_key_b64'] ?? ''));

    if (!in_array($role, ['admin', 'editor', 'viewer'], true) || strlen($wrappedKey) < 64) {
        aegis_json_error('Rôle ou clé enveloppée invalide.', 422);
    }

    $check = $pdo->prepare('SELECT role FROM team_members WHERE team_id = ? AND user_id = ? LIMIT 1');
    $check->execute([$teamId, $user['id']]);
    $actor = $check->fetch();
    if (!$actor || !in_array($actor['role'], ['owner', 'admin'], true)) {
        aegis_json_error('Seul un propriétaire ou administrateur peut ajouter un membre.', 403);
    }

    $pdo->prepare(
        'INSERT INTO team_members (team_id, user_id, role, wrapped_team_key_b64)
         VALUES (?, ?, ?, ?)
         ON DUPLICATE KEY UPDATE role = VALUES(role), wrapped_team_key_b64 = VALUES(wrapped_team_key_b64)'
    )->execute([$teamId, $targetUserId, $role, $wrappedKey]);

    aegis_audit_log($pdo, $user['id'], null, 'team.member_added', 'info', ['team_id' => $teamId, 'role' => $role]);
    aegis_json_response(['status' => 'ok', 'message' => 'Membre ajouté avec accès chiffré Zero-Knowledge.']);
}

/* ============================================================================
   POST ?action=revoke_member : Révoque un membre (RBAC)
   ============================================================================ */
if ($method === 'POST' && $action === 'revoke_member') {
    $teamId = trim((string) ($input['team_id'] ?? ''));
    $targetUserId = trim((string) ($input['user_id'] ?? ''));

    $check = $pdo->prepare('SELECT role FROM team_members WHERE team_id = ? AND user_id = ? LIMIT 1');
    $check->execute([$teamId, $user['id']]);
    $actor = $check->fetch();
    if (!$actor || !in_array($actor['role'], ['owner', 'admin'], true)) {
        aegis_json_error('Droits insuffisants pour révoquer un membre.', 403);
    }
    if ($targetUserId === $user['id']) {
        aegis_json_error('Impossible de vous révoquer vous-même en tant que propriétaire.', 400);
    }

    $pdo->prepare('DELETE FROM team_members WHERE team_id = ? AND user_id = ? AND role <> "owner"')->execute([$teamId, $targetUserId]);
    aegis_audit_log($pdo, $user['id'], null, 'team.member_revoked', 'warning', ['team_id' => $teamId]);
    aegis_json_response(['status' => 'ok', 'message' => 'Accès membre révoqué. Pensez à renouveler les secrets partagés sensibles.']);
}

/* ============================================================================
   PUT ?action=sync_vault : Met à jour le coffre chiffré d'une équipe (owner/admin/editor)
   ============================================================================ */
if (($method === 'PUT' || $method === 'POST') && $action === 'sync_vault') {
    $teamId = trim((string) ($input['team_id'] ?? ''));
    $iv = trim((string) ($input['iv_b64'] ?? ''));
    $ciphertext = trim((string) ($input['encrypted_blob'] ?? ''));

    if (strlen($iv) < 12 || strlen($ciphertext) < 16) {
        aegis_json_error('Enveloppe d’équipe invalide.', 422);
    }

    $check = $pdo->prepare('SELECT role FROM team_members WHERE team_id = ? AND user_id = ? LIMIT 1');
    $check->execute([$teamId, $user['id']]);
    $actor = $check->fetch();
    if (!$actor || !in_array($actor['role'], ['owner', 'admin', 'editor'], true)) {
        aegis_json_error('Votre rôle (lecteur) ne permet pas de modifier ce coffre d’équipe.', 403);
    }

    $sha = hash('sha256', $iv . ':' . $ciphertext);
    $pdo->prepare(
        'UPDATE teams SET iv_b64 = ?, encrypted_blob = ?, envelope_sha256 = ?, revision = revision + 1 WHERE id = ?'
    )->execute([$iv, $ciphertext, $sha, $teamId]);

    $rev = (int) $pdo->query("SELECT revision FROM teams WHERE id = " . $pdo->quote($teamId))->fetchColumn();
    aegis_audit_log($pdo, $user['id'], null, 'team.vault_synced', 'info', ['team_id' => $teamId, 'revision' => $rev]);
    aegis_json_response(['status' => 'ok', 'revision' => $rev, 'updated_at' => gmdate('c')]);
}

aegis_json_error('Action d’équipe inconnue.', 400);
