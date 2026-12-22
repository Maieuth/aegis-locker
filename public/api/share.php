<?php
declare(strict_types=1);

/**
 * Aegis Drop — Partage éphémère Zero-Knowledge (Burn After Reading)
 * Endpoint `public/api/share.php`.
 *
 * - POST          : crée un partage chiffré (seuls IV + ciphertext sont stockés ; la clé reste dans le #fragment URL).
 * - GET ?id=XXXX  : retourne les métadonnées (sans consommer de vue) si &peek=1,
 *                   ou délivre le ciphertext et décrémente atomiquement les vues (suppression définitive à 0).
 *
 * Fonctionne avec MySQL (`ephemeral_shares`) ET dispose d'un repli sécurisé sur `storage/shares/`
 * lorsque la base n'est pas encore démarrée.
 */

require_once __DIR__ . '/_bootstrap.php';
aegis_init_api(['GET', 'POST', 'OPTIONS']);

$method = strtoupper($_SERVER['REQUEST_METHOD'] ?? 'GET');
$storageDir = dirname(__DIR__, 2) . DIRECTORY_SEPARATOR . 'storage' . DIRECTORY_SEPARATOR . 'shares';

function share_file_path(string $dir, string $id): string
{
    return $dir . DIRECTORY_SEPARATOR . $id . '.json';
}

function purge_expired_file_shares(string $dir): void
{
    if (!is_dir($dir)) {
        return;
    }
    $now = time();
    foreach (glob($dir . DIRECTORY_SEPARATOR . '*.json') ?: [] as $file) {
        $raw = @file_get_contents($file);
        if (!$raw) {
            continue;
        }
        $data = json_decode($raw, true);
        if (!is_array($data) || (int) ($data['expires_ts'] ?? 0) <= $now || (int) ($data['remaining_views'] ?? 0) <= 0) {
            @unlink($file);
        }
    }
}

/* ============================================================================
   POST : Créer un partage éphémère chiffré
   ============================================================================ */
if ($method === 'POST') {
    $input = aegis_json_input();

    $iv = trim((string) ($input['iv'] ?? ''));
    $ciphertext = trim((string) ($input['ciphertext'] ?? ''));
    $hintTitle = mb_substr(trim((string) ($input['hint_title'] ?? '')), 0, 120);
    $maxViews = max(1, min(10, (int) ($input['max_views'] ?? 1)));
    $ttlMinutes = max(5, min(10080, (int) ($input['ttl_minutes'] ?? 1440))); // 5 min à 7 jours

    if (strlen($iv) < 12 || strlen($iv) > 32 || strlen($ciphertext) < 16 || strlen($ciphertext) > 262144) {
        aegis_json_error('Charge chiffrée Aegis Drop invalide ou trop volumineuse (256 Ko max).', 422);
    }

    $id = bin2hex(random_bytes(12)); // 24 car. hex cryptographiquement aléatoires
    $expiresTs = time() + ($ttlMinutes * 60);
    $expiresIso = gmdate('c', $expiresTs);
    $backend = 'mysql';

    try {
        $pdo = aegis_db();
        aegis_rate_limit($pdo, 'share.create', 20, 900);
        $pdo->exec('DELETE FROM ephemeral_shares WHERE expires_at <= NOW() OR remaining_views = 0');

        $stmt = $pdo->prepare(
            'INSERT INTO ephemeral_shares (id, iv_b64, ciphertext_b64, hint_title, remaining_views, max_views, expires_at, created_ip)
             VALUES (?, ?, ?, ?, ?, ?, FROM_UNIXTIME(?), ?)'
        );
        $stmt->execute([
            $id,
            $iv,
            $ciphertext,
            $hintTitle !== '' ? $hintTitle : null,
            $maxViews,
            $maxViews,
            $expiresTs,
            aegis_client_ip(),
        ]);
    } catch (Throwable) {
        $backend = 'local-file';
        if (!is_dir($storageDir)) {
            @mkdir($storageDir, 0750, true);
        }
        purge_expired_file_shares($storageDir);
        $record = [
            'id'              => $id,
            'iv_b64'          => $iv,
            'ciphertext_b64'  => $ciphertext,
            'hint_title'      => $hintTitle,
            'remaining_views' => $maxViews,
            'max_views'       => $maxViews,
            'expires_ts'      => $expiresTs,
            'expires_at'      => $expiresIso,
            'created_at'      => gmdate('c'),
        ];
        if (@file_put_contents(share_file_path($storageDir, $id), json_encode($record, JSON_UNESCAPED_SLASHES), LOCK_EX) === false) {
            aegis_json_error('Impossible d’enregistrer le partage éphémère.', 500);
        }
    }

    aegis_json_response([
        'status'          => 'ok',
        'id'              => $id,
        'max_views'       => $maxViews,
        'remaining_views' => $maxViews,
        'expires_at'      => $expiresIso,
        'storage'         => $backend,
    ], 201);
}

/* ============================================================================
   GET ?id=XXXX (&peek=1 pour prévisualiser sans détruire)
   ============================================================================ */
$id = strtolower(trim((string) ($_GET['id'] ?? '')));
$peekOnly = ($_GET['peek'] ?? '') === '1';

if (!preg_match('/^[a-f0-9]{24}$/', $id)) {
    aegis_json_error('Identifiant de partage invalide.', 400);
}

try {
    $pdo = aegis_db();
    $pdo->exec('DELETE FROM ephemeral_shares WHERE expires_at <= NOW() OR remaining_views = 0');

    if ($peekOnly) {
        $stmt = $pdo->prepare(
            'SELECT id, hint_title, remaining_views, max_views, expires_at
             FROM ephemeral_shares
             WHERE id = ? AND expires_at > NOW() AND remaining_views > 0
             LIMIT 1'
        );
        $stmt->execute([$id]);
        $row = $stmt->fetch();
        if (!$row) {
            aegis_json_error('Ce partage a expiré ou a déjà été détruit après lecture.', 404);
        }
        aegis_json_response([
            'status'          => 'ok',
            'id'              => $row['id'],
            'hint_title'      => $row['hint_title'],
            'remaining_views' => (int) $row['remaining_views'],
            'max_views'       => (int) $row['max_views'],
            'expires_at'      => aegis_iso_utc($row['expires_at']),
        ]);
    }

    $pdo->beginTransaction();
    $stmt = $pdo->prepare(
        'SELECT id, iv_b64, ciphertext_b64, hint_title, remaining_views, max_views, expires_at
         FROM ephemeral_shares
         WHERE id = ? AND expires_at > NOW() AND remaining_views > 0
         LIMIT 1 FOR UPDATE'
    );
    $stmt->execute([$id]);
    $row = $stmt->fetch();

    if (!$row) {
        $pdo->rollBack();
        aegis_json_error('Ce partage a expiré ou a déjà été détruit après lecture.', 404);
    }

    $nextViews = (int) $row['remaining_views'] - 1;
    if ($nextViews <= 0) {
        $pdo->prepare('DELETE FROM ephemeral_shares WHERE id = ?')->execute([$id]);
    } else {
        $pdo->prepare('UPDATE ephemeral_shares SET remaining_views = ? WHERE id = ?')->execute([$nextViews, $id]);
    }
    $pdo->commit();

    aegis_json_response([
        'status'          => 'ok',
        'id'              => $row['id'],
        'iv'              => $row['iv_b64'],
        'ciphertext'      => $row['ciphertext_b64'],
        'hint_title'      => $row['hint_title'],
        'remaining_views' => $nextViews,
        'destroyed'       => $nextViews <= 0,
        'expires_at'      => aegis_iso_utc($row['expires_at']),
    ]);
} catch (Throwable) {
    // Repli fichier sécurisé
    purge_expired_file_shares($storageDir);
    $path = share_file_path($storageDir, $id);
    if (!is_file($path)) {
        aegis_json_error('Ce partage a expiré ou a déjà été détruit après lecture.', 404);
    }
    $fp = @fopen($path, 'c+');
    if (!$fp) {
        aegis_json_error('Erreur d’accès au partage.', 500);
    }
    flock($fp, LOCK_EX);
    $raw = stream_get_contents($fp);
    $row = json_decode((string) $raw, true);

    if (!is_array($row) || (int) ($row['expires_ts'] ?? 0) <= time() || (int) ($row['remaining_views'] ?? 0) <= 0) {
        flock($fp, LOCK_UN);
        fclose($fp);
        @unlink($path);
        aegis_json_error('Ce partage a expiré ou a déjà été détruit après lecture.', 404);
    }

    if ($peekOnly) {
        flock($fp, LOCK_UN);
        fclose($fp);
        aegis_json_response([
            'status'          => 'ok',
            'id'              => $row['id'],
            'hint_title'      => $row['hint_title'] ?? '',
            'remaining_views' => (int) $row['remaining_views'],
            'max_views'       => (int) $row['max_views'],
            'expires_at'      => $row['expires_at'],
        ]);
    }

    $nextViews = (int) $row['remaining_views'] - 1;
    if ($nextViews <= 0) {
        flock($fp, LOCK_UN);
        fclose($fp);
        @unlink($path);
    } else {
        $row['remaining_views'] = $nextViews;
        ftruncate($fp, 0);
        rewind($fp);
        fwrite($fp, json_encode($row, JSON_UNESCAPED_SLASHES));
        flock($fp, LOCK_UN);
        fclose($fp);
    }

    aegis_json_response([
        'status'          => 'ok',
        'id'              => $row['id'],
        'iv'              => $row['iv_b64'],
        'ciphertext'      => $row['ciphertext_b64'],
        'hint_title'      => $row['hint_title'] ?? '',
        'remaining_views' => $nextViews,
        'destroyed'       => $nextViews <= 0,
        'expires_at'      => $row['expires_at'],
    ]);
}
