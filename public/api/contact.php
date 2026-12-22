<?php
declare(strict_types=1);

/**
 * Aegis · par Artémis Security
 * Endpoint de réception des demandes de devis / contact (`public/api/contact.php`).
 *
 * - Validation stricte des champs + champ pot-de-miel anti-spam (`website`)
 * - Limitation de débit (5 demandes / 30 min par IP lorsque MySQL est actif)
 * - Persistance dans `quote_requests` (MySQL) avec repli sûr vers `storage/quote_requests.jsonl`
 *   si la base est momentanément arrêtée
 * - Envoi d'e-mail optionnel via `config/config.php`
 */

require_once __DIR__ . '/_bootstrap.php';
aegis_init_api(['POST', 'OPTIONS']);

$input = aegis_json_input();

// Champ pot-de-miel anti-robots (doit rester vide)
if (trim((string) ($input['website'] ?? '')) !== '') {
    aegis_json_response([
        'status'    => 'ok',
        'reference' => 'AEG-' . gmdate('Ymd') . '-0000',
        'message'   => 'Demande enregistrée.',
    ]);
}

$allowedPlans = [
    'Aegis Équipe',
    'Aegis Souverain (Entreprise)',
    'Aegis Souverain — Sur-mesure (SSO / SLA)',
];

$plan = trim((string) ($input['plan'] ?? ''));
$fullName = trim((string) ($input['full_name'] ?? ''));
$email = strtolower(trim((string) ($input['email'] ?? '')));
$teamScope = trim((string) ($input['team_scope'] ?? ''));
$notes = trim((string) ($input['notes'] ?? ''));

if (!in_array($plan, $allowedPlans, true)) {
    aegis_json_error('Offre sélectionnée invalide.', 422);
}
if ($fullName === '' || mb_strlen($fullName) > 150) {
    aegis_json_error('Veuillez renseigner votre nom ou organisation (150 caractères max).', 422);
}
if (!filter_var($email, FILTER_VALIDATE_EMAIL) || strlen($email) > 255) {
    aegis_json_error('Veuillez renseigner une adresse e-mail professionnelle valide.', 422);
}
if (mb_strlen($teamScope) > 255 || mb_strlen($notes) > 4000) {
    aegis_json_error('Le texte saisi dépasse la longueur maximale autorisée.', 422);
}

$referenceCode = 'AEG-' . gmdate('Ymd') . '-' . strtoupper(bin2hex(random_bytes(2)));
$ip = aegis_client_ip();
$storageBackend = 'mysql';

try {
    $pdo = aegis_db();
    aegis_rate_limit($pdo, 'contact.quote', 5, 1800);

    $stmt = $pdo->prepare(
        'INSERT INTO quote_requests (reference_code, plan, full_name, email, team_scope, notes, ip_address, status)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)'
    );
    $stmt->execute([
        $referenceCode,
        $plan,
        $fullName,
        $email,
        $teamScope !== '' ? $teamScope : null,
        $notes !== '' ? $notes : null,
        $ip,
        'new',
    ]);
} catch (Throwable) {
    // Repli propre sur journal local sécurisé (dossier storage/ interdit en HTTP via .htaccess)
    $storageBackend = 'local-file';
    $storageDir = dirname(__DIR__, 2) . DIRECTORY_SEPARATOR . 'storage';
    if (!is_dir($storageDir)) {
        @mkdir($storageDir, 0750, true);
    }
    $record = [
        'reference_code' => $referenceCode,
        'plan'           => $plan,
        'full_name'      => $fullName,
        'email'          => $email,
        'team_scope'     => $teamScope,
        'notes'          => $notes,
        'ip_address'     => $ip,
        'created_at'     => gmdate('c'),
    ];
    $written = @file_put_contents(
        $storageDir . DIRECTORY_SEPARATOR . 'quote_requests.jsonl',
        json_encode($record, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES) . PHP_EOL,
        FILE_APPEND | LOCK_EX
    );
    if ($written === false) {
        aegis_json_error('Impossible d’enregistrer votre demande pour le moment.', 500);
    }
}

// Notification e-mail optionnelle en production
$contactCfg = aegis_config()['contact'] ?? [];
$mailSent = false;
if (!empty($contactCfg['send_email']) && function_exists('mail')) {
    $to = (string) ($contactCfg['recipient_email'] ?? '');
    $from = (string) ($contactCfg['sender_email'] ?? 'no-reply@artemis-security.local');
    if (filter_var($to, FILTER_VALIDATE_EMAIL)) {
        $subject = "[Aegis] Demande de devis {$referenceCode} — {$plan}";
        $body = "Référence : {$referenceCode}\n"
            . "Offre : {$plan}\n"
            . "Nom / Organisation : {$fullName}\n"
            . "E-mail : {$email}\n"
            . "Périmètre : {$teamScope}\n\n"
            . "Précisions :\n{$notes}\n";
        $headers = "From: {$from}\r\nReply-To: {$email}\r\nContent-Type: text/plain; charset=UTF-8\r\n";
        $mailSent = @mail($to, $subject, $body, $headers);
    }
}

aegis_json_response([
    'status'    => 'ok',
    'reference' => $referenceCode,
    'storage'   => $storageBackend,
    'mail_sent' => $mailSent,
    'message'   => "Votre demande ({$referenceCode}) a bien été enregistrée pour « {$plan} ». L’équipe Artémis Security vous répondra à {$email}.",
], 201);
