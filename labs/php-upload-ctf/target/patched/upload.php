<?php
declare(strict_types=1);

function fail(string $message): void
{
    http_response_code(400);
    header('Content-Type: text/plain; charset=utf-8');
    echo "Upload rejected: {$message}\n";
    exit;
}

if ($_SERVER['REQUEST_METHOD'] !== 'POST' || !isset($_FILES['file'])) {
    fail('send one file in the "file" field');
}

$file = $_FILES['file'];
if (!is_array($file) || $file['error'] !== UPLOAD_ERR_OK || !is_uploaded_file($file['tmp_name'])) {
    fail('the upload did not complete');
}

$original = (string)$file['name'];
if (!preg_match('/\A[A-Za-z0-9][A-Za-z0-9._ -]{0,80}\z/', $original)) {
    fail('filename contains unsupported characters');
}

$extension = strtolower((string)pathinfo($original, PATHINFO_EXTENSION));
$allowedTypes = [
    'jpg' => IMAGETYPE_JPEG,
    'jpeg' => IMAGETYPE_JPEG,
    'png' => IMAGETYPE_PNG,
    'gif' => IMAGETYPE_GIF,
];
if (!isset($allowedTypes[$extension])) {
    fail('only JPG, PNG and GIF images are accepted');
}

$info = @getimagesize($file['tmp_name']);
if ($info === false || !isset($info[2]) || $info[2] !== $allowedTypes[$extension]) {
    fail('the file is not a valid image matching its extension');
}

$uploadDir = __DIR__ . '/uploads';
if (!is_dir($uploadDir) && !mkdir($uploadDir, 0750, true) && !is_dir($uploadDir)) {
    fail('storage is unavailable');
}

$canonicalExtensions = [
    IMAGETYPE_JPEG => 'jpg',
    IMAGETYPE_PNG => 'png',
    IMAGETYPE_GIF => 'gif',
];
$storedName = date('Ymd') . '-' . bin2hex(random_bytes(8)) . '.' . $canonicalExtensions[$info[2]];
if (!move_uploaded_file($file['tmp_name'], $uploadDir . '/' . $storedName)) {
    fail('could not store the upload');
}

header('Location: index.php?msg=' . rawurlencode('Uploaded ' . $storedName));
