<?php
declare(strict_types=1);

/**
 * Aegis · par Artémis Security
 * Modèle de configuration serveur (copier vers config.php et adapter en production).
 * Les variables d'environnement AEGIS_* sont prioritaires si définies.
 */
return [
    'env' => getenv('AEGIS_ENV') ?: 'development',

    'db' => [
        'host'           => getenv('AEGIS_DB_HOST') ?: '127.0.0.1',
        'port'           => (int) (getenv('AEGIS_DB_PORT') ?: 3306),
        // Sous WAMP, MySQL écoute sur 3306 et MariaDB sur 3307 (repli automatique en dev)
        'fallback_ports' => [3306, 3307],
        'database'       => getenv('AEGIS_DB_NAME') ?: 'aegis_locker',
        'username'       => getenv('AEGIS_DB_USER') ?: 'root',
        'password'       => getenv('AEGIS_DB_PASS') !== false ? (string) getenv('AEGIS_DB_PASS') : '',
        'charset'        => 'utf8mb4',
    ],

    'security' => [
        'session_ttl_seconds'   => 60 * 60 * 12, // 12 heures
        'cookie_name'           => 'aegis_session',
        // Vide = calcul automatique sur le dossier de l'API (ex. /aegis-locker/public/api/)
        'cookie_path'           => getenv('AEGIS_COOKIE_PATH') ?: '',
        'max_payload_bytes'     => 2 * 1024 * 1024, // 2 Mo max par enveloppe chiffrée
        'min_kdf_iterations'    => 100000,
        'allow_extension_cors'  => true,
        'allowed_origins'       => [
            'http://localhost',
            'http://127.0.0.1',
        ],
    ],

    'contact' => [
        // Mettre à true en production une fois SMTP/sendmail configuré sur votre serveur
        'send_email'       => false,
        'recipient_email'  => getenv('AEGIS_CONTACT_TO') ?: 'contact@artemis-security.local',
        'sender_email'     => getenv('AEGIS_CONTACT_FROM') ?: 'no-reply@artemis-security.local',
    ],
];
