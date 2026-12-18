<?php
$uploadDir = __DIR__ . '/uploads';
$files = [];
if (is_dir($uploadDir)) {
    foreach (scandir($uploadDir) as $entry) {
        if ($entry === '.' || $entry === '..' || $entry[0] === '.') {
            continue;
        }
        $files[] = $entry;
    }
}
$message = isset($_GET['msg']) ? (string)$_GET['msg'] : '';
?>
<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>NimbusFiles — Upload</title>
<link rel="stylesheet" href="style.css">
</head>
<body>
<main>
  <header>
    <h1>NimbusFiles</h1>
    <p>Share a picture with the team.</p>
  </header>
  <?php if ($message !== ''): ?>
    <p class="notice"><?= htmlspecialchars($message, ENT_QUOTES, 'UTF-8') ?></p>
  <?php endif; ?>
  <form action="upload.php" method="post" enctype="multipart/form-data">
    <label for="file">Image file</label>
    <input id="file" type="file" name="file" accept="image/*" required>
    <button type="submit">Upload</button>
  </form>
  <section>
    <h2>Recent uploads</h2>
    <?php if (!$files): ?>
      <p class="empty">Nothing here yet.</p>
    <?php else: ?>
      <ul>
      <?php foreach ($files as $file): ?>
        <li><a href="uploads/<?= htmlspecialchars(rawurlencode($file), ENT_QUOTES, 'UTF-8') ?>"><?= htmlspecialchars($file, ENT_QUOTES, 'UTF-8') ?></a></li>
      <?php endforeach; ?>
      </ul>
    <?php endif; ?>
  </section>
</main>
</body>
</html>
