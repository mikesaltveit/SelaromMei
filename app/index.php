<?php
require '/lib/filen.php';

define('DOWNLOAD_PASSWORD', getenv('DOWNLOAD_PASSWORD') ?: 'asdfasdf');
define('PENDING_FOLDER',    'drop_pending');

// ── Shared: authenticate once per request ────────────────────────────────────
function get_filen(): array {
    static $cache = null;
    if ($cache) return $cache;
    $cache = filen_auth(getenv('FILEN_EMAIL'), getenv('FILEN_PASSWORD'));
    return $cache;
}

function get_pending_folder(): string {
    static $uuid = null;
    if ($uuid) return $uuid;
    ['api_key' => $api_key, 'master_key' => $master_key] = get_filen();
    $base = filen_base_folder($api_key);
    $uuid = filen_get_or_create_folder(PENDING_FOLDER, $base, $api_key, $master_key);
    return $uuid;
}

// ── API: upload ───────────────────────────────────────────────────────────────
if ($_SERVER['REQUEST_METHOD'] === 'POST' && ($_POST['action'] ?? '') === 'upload') {
    ['api_key' => $ak, 'master_key' => $mk] = get_filen();
    $folder = get_pending_folder();

    // Store message
    $msg = trim($_POST['message'] ?? '');
    if ($msg !== '') {
        filen_store_message($msg, $folder, $ak, $mk);
    }

    // Store files
    foreach ($_FILES['files']['error'] ?? [] as $i => $err) {
        if ($err !== UPLOAD_ERR_OK) continue;
        $filename = basename($_FILES['files']['name'][$i]);
        $mime     = mime_content_type($_FILES['files']['tmp_name'][$i]) ?: 'application/octet-stream';
        $content  = file_get_contents($_FILES['files']['tmp_name'][$i]);
        if ($content !== false) {
            filen_upload_file($content, $filename, $mime, $folder, $ak, $mk);
        }
    }

    header('Location: /?sent=1');
    exit;
}

// ── API: download ─────────────────────────────────────────────────────────────
if ($_SERVER['REQUEST_METHOD'] === 'POST' && ($_POST['action'] ?? '') === 'download') {
    if ($_POST['password'] !== DOWNLOAD_PASSWORD) {
        header('Location: /?page=collect&err=1');
        exit;
    }

    ['api_key' => $ak, 'master_key' => $mk] = get_filen();
    $folder = get_pending_folder();
    $items  = filen_list_folder($folder, $ak, $mk);

    if (empty($items)) {
        header('Location: /?page=collect&empty=1');
        exit;
    }

    // Build zip in /tmp
    $zip_path = '/tmp/data_' . time() . '.zip';
    $zip = new ZipArchive();
    $zip->open($zip_path, ZipArchive::CREATE | ZipArchive::OVERWRITE);

    $msgs_txt = '';
    $seen     = [];

    foreach ($items as $item) {
        $content = filen_download_file($item, $ak);
        if ($content === null) continue;

        // Messages stored as __msg_*.json — collect into messages.txt
        if (str_starts_with($item['name'], '__msg_') && str_ends_with($item['name'], '.json')) {
            $m = json_decode($content, true);
            if ($m) $msgs_txt .= date('Y-m-d H:i:s', $m['ts'] ?? 0) . "\n" . ($m['text'] ?? '') . "\n\n---\n\n";
            filen_trash_item($item['uuid'], $ak);
            continue;
        }

        // Regular file — deduplicate name in zip
        $name = $item['name'];
        $n    = 1;
        while (isset($seen[$name])) {
            $ext  = pathinfo($item['name'], PATHINFO_EXTENSION);
            $base = pathinfo($item['name'], PATHINFO_FILENAME);
            $name = $base . "_$n" . ($ext ? ".$ext" : '');
            $n++;
        }
        $seen[$name] = true;
        $zip->addFromString($name, $content);
        filen_trash_item($item['uuid'], $ak);
    }

    if ($msgs_txt !== '') {
        $zip->addFromString('messages.txt', trim($msgs_txt));
    }

    $zip->close();

    $size = filesize($zip_path);
    header('Content-Type: application/zip');
    header('Content-Disposition: attachment; filename="data.zip"');
    header('Content-Length: ' . $size);
    readfile($zip_path);
    unlink($zip_path);
    exit;
}

// ── Debug page ────────────────────────────────────────────────────────────────
if (($_GET['page'] ?? '') === 'debug' && ($_GET['pw'] ?? '') === DOWNLOAD_PASSWORD) {
    header('Content-Type: text/plain');

    echo "=== ENV ===\n";
    echo 'FILEN_EMAIL:    ' . (getenv('FILEN_EMAIL')    ? '✓ set' : '✗ MISSING') . "\n";
    echo 'FILEN_PASSWORD: ' . (getenv('FILEN_PASSWORD') ? '✓ set' : '✗ MISSING') . "\n";
    echo 'DOWNLOAD_PASSWORD: ' . (getenv('DOWNLOAD_PASSWORD') ? '✓ set' : '✗ MISSING') . "\n\n";

    echo "=== OPENSSL ===\n";
    if (function_exists('openssl_encrypt')) {
        $key  = str_repeat('a', 32);
        $iv   = str_repeat('b', 12);
        $tag  = '';
        $enc  = openssl_encrypt('test', 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $iv, $tag);
        echo ($enc !== false ? '✓ openssl_encrypt AES-256-GCM works' : '✗ openssl_encrypt returned false') . "\n\n";
    } else {
        echo "✗ openssl_encrypt not available\n\n";
    }

    echo "=== FILEN AUTH ===\n";
    $email = getenv('FILEN_EMAIL');
    $pass  = getenv('FILEN_PASSWORD');
    $info_raw = @file_get_contents(FILEN_API . '/v3/auth/info?email=' . rawurlencode($email));
    $info     = json_decode($info_raw, true);
    echo 'auth/info status: ' . ($info['status'] ?? 'null') . "\n";
    echo 'salt present: '     . (!empty($info['data']['salt']) ? '✓' : '✗') . "\n";
    $salt     = $info['data']['salt'] ?? '';
    $auth_ver = $info['data']['authVersion'] ?? 0;
    echo "authVersion: $auth_ver\n";

    $derived    = hash_pbkdf2('sha512', $pass, $salt, 200000, 64, true);
    $hex        = bin2hex($derived);
    $master_key = substr($hex, 0, 64);
    $login_pw   = hash('sha512', substr($hex, 64));

    $login_body = json_encode(['email' => $email, 'password' => $login_pw, 'authVersion' => $auth_ver, 'twoFactorCode' => 'XXXXXX']);
    $ctx = stream_context_create(['http' => ['method' => 'POST', 'header' => "Content-Type: application/json\r\n", 'content' => $login_body, 'ignore_errors' => true]]);
    $login_raw  = @file_get_contents(FILEN_API . '/v3/login', false, $ctx);
    $login_resp = json_decode($login_raw, true);
    echo 'login status: '  . ($login_resp['status'] ?? 'null') . "\n";
    echo 'apiKey present: ' . (!empty($login_resp['data']['apiKey']) ? '✓' : '✗ ' . ($login_resp['message'] ?? '')) . "\n\n";

    $api_key = $login_resp['data']['apiKey'] ?? '';

    echo "=== BASE FOLDER ===\n";
    $base = filen_base_folder($api_key);
    echo 'base folder UUID: ' . ($base ?: '✗ empty') . "\n\n";

    echo "=== PENDING FOLDER ===\n";
    $folder = filen_get_or_create_folder(PENDING_FOLDER, $base, $api_key, $master_key);
    echo 'pending folder UUID: ' . ($folder ?: '✗ empty') . "\n\n";

    echo "=== TEST UPLOAD ===\n";
    $ok = filen_upload_file('hello debug', 'debug_test.txt', 'text/plain', $folder, $api_key, $master_key);
    echo 'upload result: ' . ($ok ? '✓ success' : '✗ failed') . "\n\n";

    echo "=== FOLDER LISTING ===\n";
    $items = filen_list_folder($folder, $api_key, $master_key);
    echo 'items found: ' . count($items) . "\n";
    foreach ($items as $item) {
        echo '  - ' . $item['name'] . ' (' . $item['size'] . " bytes)\n";
    }

    exit;
}

// ── Page routing ──────────────────────────────────────────────────────────────
$page = $_GET['page'] ?? 'home';
?>
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Drop</title>
<style>
*, *::before, *::after { box-sizing: border-box; margin: 0; padding: 0; }
:root {
  --bg:      #0c0c0c;
  --surface: #141414;
  --border:  #222;
  --muted:   #555;
  --text:    #ddd;
  --accent:  #2563eb;
  --radius:  10px;
}
body {
  font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif;
  background: var(--bg); color: var(--text);
  min-height: 100dvh; display: flex; flex-direction: column;
  align-items: center; padding: 48px 16px 64px;
}
nav { width: 100%; max-width: 560px; display: flex; gap: 4px; margin-bottom: 48px; }
nav a { color: var(--muted); text-decoration: none; font-size: 13px; padding: 6px 12px; border-radius: 6px; transition: color .15s; }
nav a:hover, nav a.active { color: var(--text); }
.card { width: 100%; max-width: 560px; background: var(--surface); border: 1px solid var(--border); border-radius: var(--radius); padding: 32px; }
h1 { font-size: 20px; font-weight: 600; margin-bottom: 8px; }
p  { font-size: 14px; color: var(--muted); line-height: 1.6; }
.spacer { height: 24px; }
label { display: block; font-size: 12px; color: var(--muted); margin-bottom: 6px; letter-spacing: .04em; text-transform: uppercase; }
textarea, input[type=password] {
  width: 100%; background: var(--bg); border: 1px solid var(--border); border-radius: var(--radius);
  padding: 10px 14px; font-size: 14px; color: var(--text); outline: none; font-family: inherit;
}
textarea { resize: vertical; min-height: 100px; }
textarea:focus, input:focus { border-color: var(--accent); }
.drop-zone {
  border: 1px dashed var(--border); border-radius: var(--radius); padding: 32px 20px;
  text-align: center; cursor: pointer; transition: border-color .15s; position: relative;
}
.drop-zone:hover, .drop-zone.over { border-color: var(--accent); }
.drop-zone input[type=file] { position: absolute; inset: 0; opacity: 0; cursor: pointer; width: 100%; height: 100%; }
.drop-label { font-size: 14px; color: var(--muted); pointer-events: none; }
.drop-label strong { color: var(--text); }
#file-list { margin-top: 12px; font-size: 13px; color: var(--muted); text-align: left; }
#file-list li { list-style: none; padding: 2px 0; }
button {
  display: block; width: 100%; background: var(--accent); color: #fff; border: none;
  border-radius: var(--radius); padding: 12px 20px; font-size: 14px; font-weight: 600;
  cursor: pointer; font-family: inherit; transition: opacity .15s;
}
button:hover { opacity: .85; }
.notice { font-size: 13px; padding: 10px 14px; border-radius: var(--radius); margin-bottom: 20px; }
.notice.ok   { background: #14532d22; border: 1px solid #16a34a44; color: #4ade80; }
.notice.err  { background: #7f1d1d22; border: 1px solid #dc262644; color: #f87171; }
.notice.info { background: #1e3a5f22; border: 1px solid #2563eb44; color: #60a5fa; }
.home-links { display: flex; gap: 12px; margin-top: 32px; }
.home-links a {
  flex: 1; background: var(--surface); border: 1px solid var(--border); border-radius: var(--radius);
  padding: 20px; text-decoration: none; color: var(--text); font-size: 14px;
  transition: border-color .15s; text-align: center;
}
.home-links a:hover { border-color: var(--accent); }
.home-links a span { display: block; font-size: 22px; margin-bottom: 8px; }
.home-links a small { color: var(--muted); font-size: 12px; }
</style>
</head>
<body>
<nav>
  <a href="/" class="<?= $page === 'home'    ? 'active' : '' ?>">Home</a>
  <a href="/?page=leave"   class="<?= $page === 'leave'   ? 'active' : '' ?>">Leave something</a>
  <a href="/?page=collect" class="<?= $page === 'collect' ? 'active' : '' ?>">Collect</a>
</nav>

<?php if ($page === 'home'): ?>
<div class="card">
  <h1>Drop</h1>
  <div class="spacer"></div>
  <p>A private place to leave files and messages.<br>Anything left here can be collected once — then it's gone.</p>
  <div class="home-links">
    <a href="/?page=leave">
      <span>&#8679;</span>Leave something<br><small>Files or a message</small>
    </a>
    <a href="/?page=collect">
      <span>&#8681;</span>Collect<br><small>Download &amp; clear</small>
    </a>
  </div>
</div>

<?php elseif ($page === 'leave'): ?>
<div class="card">
  <h1>Leave something</h1>
  <div class="spacer"></div>
  <?php if (isset($_GET['sent'])): ?>
    <div class="notice ok">Received.</div>
  <?php endif; ?>
  <form method="POST" enctype="multipart/form-data">
    <input type="hidden" name="action" value="upload">
    <label>Message (optional)</label>
    <textarea name="message" placeholder="Write something…"></textarea>
    <div class="spacer"></div>
    <label>Files (optional)</label>
    <div class="drop-zone" id="dropzone">
      <input type="file" name="files[]" id="file-input" multiple accept="image/*,video/*">
      <p class="drop-label">Drag files here or <strong>click to browse</strong></p>
      <ul id="file-list"></ul>
    </div>
    <div class="spacer"></div>
    <button type="submit">Send</button>
  </form>
</div>

<?php elseif ($page === 'collect'): ?>
<div class="card">
  <h1>Collect</h1>
  <div class="spacer"></div>
  <?php if (isset($_GET['err'])): ?>
    <div class="notice err">Wrong password.</div>
  <?php elseif (isset($_GET['empty'])): ?>
    <div class="notice info">Nothing here yet.</div>
  <?php endif; ?>
  <form method="POST">
    <input type="hidden" name="action" value="download">
    <label>Password</label>
    <input type="password" name="password" placeholder="Enter password" autofocus>
    <div class="spacer"></div>
    <button type="submit">Download everything</button>
  </form>
</div>
<?php endif; ?>

<script>
const input = document.getElementById('file-input');
const dz    = document.getElementById('dropzone');
const list  = document.getElementById('file-list');
if (input) {
  const update = () => {
    list.innerHTML = '';
    Array.from(input.files).forEach(f => {
      const li = document.createElement('li');
      li.textContent = f.name + ' — ' + (f.size/1024/1024).toFixed(1) + ' MB';
      list.appendChild(li);
    });
  };
  input.addEventListener('change', update);
  dz.addEventListener('dragover', e => { e.preventDefault(); dz.classList.add('over'); });
  dz.addEventListener('dragleave', () => dz.classList.remove('over'));
  dz.addEventListener('drop', e => {
    e.preventDefault(); dz.classList.remove('over');
    const dt = new DataTransfer();
    Array.from(e.dataTransfer.files).forEach(f => dt.items.add(f));
    input.files = dt.files; update();
  });
}
</script>
</body>
</html>
