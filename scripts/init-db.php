<?php
declare(strict_types=1);

/**
 * Aegis · par Artémis Security
 * Script CLI d'initialisation de la base MySQL / MariaDB depuis database/schema.sql.
 *
 * Usage :
 *   php scripts/init-db.php
 */

if (PHP_SAPI !== 'cli') {
    http_response_code(403);
    exit('Ce script doit être exécuté en ligne de commande uniquement.');
}

$root = dirname(__DIR__);
$cfgFile = is_file($root . '/config/config.php')
    ? $root . '/config/config.php'
    : $root . '/config/config.example.php';
$cfg = require $cfgFile;
$db = $cfg['db'];

$schemaPath = $root . '/database/schema.sql';
if (!is_file($schemaPath)) {
    fwrite(STDERR, "Erreur : fichier introuvable : {$schemaPath}\n");
    exit(1);
}

$ports = [(int) $db['port']];
foreach ($db['fallback_ports'] ?? [] as $p) {
    if (!in_array((int) $p, $ports, true)) {
        $ports[] = (int) $p;
    }
}

$pdo = null;
$connectedPort = null;
foreach ($ports as $port) {
    try {
        $pdo = new PDO(
            sprintf('mysql:host=%s;port=%d;charset=%s', $db['host'], $port, $db['charset'] ?? 'utf8mb4'),
            $db['username'],
            $db['password'],
            [
                PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
                PDO::ATTR_TIMEOUT => 3,
            ]
        );
        $connectedPort = $port;
        break;
    } catch (PDOException $e) {
        fwrite(STDERR, "Port {$port} indisponible : {$e->getMessage()}\n");
    }
}

if (!$pdo) {
    fwrite(STDERR, "\nImpossible de joindre MySQL ou MariaDB. Démarrez WAMP puis relancez ce script.\n");
    exit(1);
}

echo "Connecté au serveur SQL sur le port {$connectedPort} (version : " . $pdo->query('SELECT VERSION()')->fetchColumn() . ")\n";

$sql = file_get_contents($schemaPath);
// Supprimer les commentaires SQL pleine ligne et exécuter chaque instruction
$cleanSql = preg_replace('/^\s*--.*$/m', '', $sql);
$statements = array_filter(array_map('trim', explode(';', (string) $cleanSql)));

foreach ($statements as $statement) {
    if ($statement === '') {
        continue;
    }
    $pdo->exec($statement);
}

$pdo->exec('USE `' . str_replace('`', '', (string) $db['database']) . '`');
$tables = $pdo->query('SHOW TABLES')->fetchAll(PDO::FETCH_COLUMN);

echo "Base `{$db['database']}` prête (" . count($tables) . " tables) :\n";
foreach ($tables as $t) {
    echo "  - {$t}\n";
}
echo "\nInitialisation terminée avec succès.\n";
