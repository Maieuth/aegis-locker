<?php
declare(strict_types=1);

/**
 * Aegis · par Artémis Security
 * Endpoint sécurisé de téléchargement ZIP (Extension MV3 & Package local).
 * Liste blanche stricte des cibles — jamais de fichier config.php privé ni storage/.
 */

header('Cache-Control: no-store, no-cache, must-revalidate, max-age=0');
header('X-Content-Type-Options: nosniff');
header('X-Frame-Options: DENY');
header('Referrer-Policy: no-referrer');

$target = $_GET['target'] ?? '';
$allowedTargets = ['extension', 'local'];

if (!in_array($target, $allowedTargets, true)) {
    http_response_code(400);
    header('Content-Type: application/json; charset=utf-8');
    echo json_encode([
        'status'  => 'error',
        'message' => 'Cible de téléchargement invalide. Valeurs autorisées : extension, local.',
    ], JSON_UNESCAPED_UNICODE);
    exit;
}

if (!class_exists('ZipArchive')) {
    http_response_code(503);
    header('Content-Type: application/json; charset=utf-8');
    echo json_encode([
        'status'  => 'error',
        'message' => 'Extension PHP ZipArchive non activée dans WAMP.',
    ], JSON_UNESCAPED_UNICODE);
    exit;
}

$projectRoot = realpath(__DIR__ . '/../../');
if ($projectRoot === false) {
    http_response_code(500);
    header('Content-Type: application/json; charset=utf-8');
    echo json_encode(['status' => 'error', 'message' => 'Répertoire racine introuvable.'], JSON_UNESCAPED_UNICODE);
    exit;
}

function addDirectoryToZip(ZipArchive $zip, string $sourceDir, string $zipPrefix): void
{
    if (!is_dir($sourceDir)) {
        return;
    }
    $iterator = new RecursiveIteratorIterator(
        new RecursiveDirectoryIterator($sourceDir, FilesystemIterator::SKIP_DOTS),
        RecursiveIteratorIterator::SELF_FIRST
    );
    $baseLen = strlen($sourceDir) + 1;

    foreach ($iterator as $item) {
        $fullPath = $item->getPathname();
        $relative = str_replace('\\', '/', substr($fullPath, $baseLen));
        $entryName = rtrim($zipPrefix, '/') . '/' . $relative;

        if ($item->isDir()) {
            $zip->addEmptyDir($entryName);
        } elseif ($item->isFile()) {
            $zip->addFile($fullPath, $entryName);
        }
    }
}

$tmpFile = tempnam(sys_get_temp_dir(), 'aegis_zip_');
if ($tmpFile === false) {
    http_response_code(500);
    header('Content-Type: application/json; charset=utf-8');
    echo json_encode(['status' => 'error', 'message' => 'Impossible de créer le fichier temporaire.'], JSON_UNESCAPED_UNICODE);
    exit;
}

$zip = new ZipArchive();
if ($zip->open($tmpFile, ZipArchive::OVERWRITE) !== true) {
    @unlink($tmpFile);
    http_response_code(500);
    header('Content-Type: application/json; charset=utf-8');
    echo json_encode(['status' => 'error', 'message' => 'Impossible d’ouvrir l’archive ZIP.'], JSON_UNESCAPED_UNICODE);
    exit;
}

if ($target === 'extension') {
    $downloadName = 'aegis-extension-mv3.zip';
    addDirectoryToZip($zip, $projectRoot . DIRECTORY_SEPARATOR . 'extension', 'aegis-extension');
} else {
    $downloadName = 'aegis-locker-local.zip';
    addDirectoryToZip($zip, $projectRoot . DIRECTORY_SEPARATOR . 'public', 'aegis-locker/public');
    addDirectoryToZip($zip, $projectRoot . DIRECTORY_SEPARATOR . 'database', 'aegis-locker/database');
    addDirectoryToZip($zip, $projectRoot . DIRECTORY_SEPARATOR . 'tests', 'aegis-locker/tests');
    addDirectoryToZip($zip, $projectRoot . DIRECTORY_SEPARATOR . 'extension', 'aegis-locker/extension');
    addDirectoryToZip($zip, $projectRoot . DIRECTORY_SEPARATOR . 'scripts', 'aegis-locker/scripts');
    addDirectoryToZip($zip, $projectRoot . DIRECTORY_SEPARATOR . 'docker', 'aegis-locker/docker');
    addDirectoryToZip($zip, $projectRoot . DIRECTORY_SEPARATOR . 'docs', 'aegis-locker/docs');

    // Inclure uniquement les modèles de config (jamais config.php ni .env.docker)
    foreach ([
        'config/config.example.php',
        'docker-compose.yml',
        '.env.docker.example',
        '.htaccess',
        'README.md',
        'DEPLOYMENT.md',
    ] as $relFile) {
        $abs = $projectRoot . DIRECTORY_SEPARATOR . str_replace('/', DIRECTORY_SEPARATOR, $relFile);
        if (is_file($abs)) {
            $zip->addFile($abs, 'aegis-locker/' . $relFile);
        }
    }
}

$zip->close();

if (!is_file($tmpFile) || filesize($tmpFile) === 0) {
    @unlink($tmpFile);
    http_response_code(500);
    header('Content-Type: application/json; charset=utf-8');
    echo json_encode(['status' => 'error', 'message' => 'Archive générée vide.'], JSON_UNESCAPED_UNICODE);
    exit;
}

header('Content-Type: application/zip');
header('Content-Disposition: attachment; filename="' . $downloadName . '"');
header('Content-Length: ' . (string) filesize($tmpFile));

readfile($tmpFile);
@unlink($tmpFile);
exit;
