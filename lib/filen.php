<?php
// Filen.io API helper — auth version 2, encryption version 2 (AES-256-GCM)

define('FILEN_API',    'https://gateway.filen.io');
define('FILEN_INGEST', 'https://ingest.filen.io');
define('CHUNK_SIZE',   1048576); // 1 MiB

// ── Utilities ─────────────────────────────────────────────────────────────────

function filen_random_str(int $len): string {
    $chars = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789';
    $out   = '';
    for ($i = 0; $i < $len; $i++) $out .= $chars[random_int(0, 61)];
    return $out;
}

// PBKDF2-transform a key string into 32 raw bytes for AES-256-GCM
function filen_derive_key(string $key_str): string {
    return hash_pbkdf2('sha512', $key_str, $key_str, 1, 32, true);
}

// ── Encryption / Decryption ───────────────────────────────────────────────────

// Encrypt a metadata string (filename, size, mime, or the file metadata JSON)
// Format: "002" + iv(12 chars) + base64(ciphertext + 16-byte auth tag)
function filen_encrypt_meta(string $plaintext, string $key_hex): string {
    $key = filen_derive_key($key_hex);
    $iv  = filen_random_str(12); // 12 ASCII chars = 12 bytes
    $tag = '';
    $ct  = openssl_encrypt($plaintext, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $iv, $tag, '', 16);
    return '002' . $iv . base64_encode($ct . $tag);
}

function filen_decrypt_meta(string $data, string $key_hex): ?string {
    if (substr($data, 0, 3) !== '002') return null; // unsupported version
    $iv        = substr($data, 3, 12);
    $raw       = base64_decode(substr($data, 15));
    $tag       = substr($raw, -16);
    $ct        = substr($raw, 0, -16);
    $key       = filen_derive_key($key_hex);
    $result    = openssl_decrypt($ct, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $iv, $tag);
    return $result !== false ? $result : null;
}

// Encrypt a file data chunk
// Format: iv(12 bytes) + ciphertext + auth_tag(16 bytes)
function filen_encrypt_chunk(string $data, string $file_key): string {
    $key = filen_derive_key($file_key);
    $iv  = filen_random_str(12);
    $tag = '';
    $ct  = openssl_encrypt($data, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $iv, $tag, '', 16);
    return $iv . $ct . $tag;
}

function filen_decrypt_chunk(string $data, string $file_key): ?string {
    $iv     = substr($data, 0, 12);
    $tag    = substr($data, -16);
    $ct     = substr($data, 12, -16);
    $key    = filen_derive_key($file_key);
    $result = openssl_decrypt($ct, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $iv, $tag);
    return $result !== false ? $result : null;
}

// ── Authentication ────────────────────────────────────────────────────────────

function filen_auth(string $email, string $password): array {
    // Step 1: get salt + authVersion
    $info_raw = @file_get_contents(FILEN_API . '/v3/auth/info?email=' . rawurlencode($email));
    $info     = json_decode($info_raw, true);
    $salt     = $info['data']['salt'] ?? '';
    $auth_ver = $info['data']['authVersion'] ?? 2;

    // Step 2: PBKDF2 derive — 64 raw bytes → 128 hex chars
    $derived     = hash_pbkdf2('sha512', $password, $salt, 200000, 64, true);
    $hex         = bin2hex($derived);
    $master_key  = substr($hex, 0, 64);   // first 64 hex chars
    $login_pw    = hash('sha512', substr($hex, 64)); // SHA512 of second 64 hex chars

    // Step 3: login
    $body = json_encode(['email' => $email, 'password' => $login_pw, 'authVersion' => $auth_ver, 'twoFactorCode' => 'XXXXXX']);
    $resp = filen_post('/v3/login', $body);
    $api_key = $resp['data']['apiKey'] ?? '';

    return ['api_key' => $api_key, 'master_key' => $master_key];
}

// ── API helpers ───────────────────────────────────────────────────────────────

function filen_post(string $path, string $body, string $api_key = ''): array {
    $headers = "Content-Type: application/json\r\nContent-Length: " . strlen($body);
    if ($api_key) $headers .= "\r\nAuthorization: Bearer $api_key";
    $ctx = stream_context_create(['http' => [
        'method'        => 'POST',
        'header'        => $headers,
        'content'       => $body,
        'ignore_errors' => true,
    ]]);
    $raw = @file_get_contents(FILEN_API . $path, false, $ctx);
    return $raw ? (json_decode($raw, true) ?? []) : [];
}

function filen_get(string $path, string $api_key = ''): array {
    $headers = 'Content-Type: application/json';
    if ($api_key) $headers .= "\r\nAuthorization: Bearer $api_key";
    $ctx = stream_context_create(['http' => ['method' => 'GET', 'header' => $headers, 'ignore_errors' => true]]);
    $raw = @file_get_contents(FILEN_API . $path, false, $ctx);
    return $raw ? (json_decode($raw, true) ?? []) : [];
}

// ── Folders ───────────────────────────────────────────────────────────────────

function filen_base_folder(string $api_key): string {
    $resp = filen_get('/v3/user/baseFolder', $api_key);
    return $resp['data']['uuid'] ?? '';
}

function filen_list_folder(string $uuid, string $api_key, string $master_key): array {
    $resp  = filen_get('/v3/dir/content?uuid=' . rawurlencode($uuid), $api_key);
    $files = [];
    foreach ($resp['data']['uploads'] ?? [] as $f) {
        $meta_raw = filen_decrypt_meta($f['metadata'] ?? '', $master_key);
        if (!$meta_raw) continue;
        $meta = json_decode($meta_raw, true);
        if (!$meta) continue;
        $files[] = [
            'uuid'    => $f['uuid'],
            'name'    => $meta['name'] ?? 'file',
            'mime'    => $meta['mime'] ?? 'application/octet-stream',
            'size'    => $meta['size'] ?? 0,
            'key'     => $meta['key'] ?? '',
            'chunks'  => $f['chunks'] ?? 1,
            'region'  => $f['region'] ?? '',
            'bucket'  => $f['bucket'] ?? '',
        ];
    }
    return $files;
}

function filen_create_folder(string $name, string $parent_uuid, string $api_key, string $master_key): string {
    $uuid = sprintf('%04x%04x-%04x-%04x-%04x-%04x%04x%04x',
        random_int(0, 0xffff), random_int(0, 0xffff), random_int(0, 0xffff),
        random_int(0, 0x0fff) | 0x4000, random_int(0, 0x3fff) | 0x8000,
        random_int(0, 0xffff), random_int(0, 0xffff), random_int(0, 0xffff));
    $meta = filen_encrypt_meta(json_encode(['name' => $name]), $master_key);
    $name_hashed = hash_pbkdf2('sha512', strtolower($name), $master_key, 1, 0, false);
    filen_post('/v3/dir/create', json_encode([
        'uuid'        => $uuid,
        'name'        => $meta,
        'nameHashed'  => $name_hashed,
        'parent'      => $parent_uuid,
    ]), $api_key);
    return $uuid;
}

function filen_get_or_create_folder(string $name, string $parent_uuid, string $api_key, string $master_key): string {
    $resp = filen_get('/v3/dir/content?uuid=' . rawurlencode($parent_uuid), $api_key);
    foreach ($resp['data']['folders'] ?? [] as $f) {
        $decrypted = filen_decrypt_meta($f['name'] ?? '', $master_key);
        $folder_meta = $decrypted ? json_decode($decrypted, true) : null;
        if (($folder_meta['name'] ?? '') === $name) return $f['uuid'];
    }
    return filen_create_folder($name, $parent_uuid, $api_key, $master_key);
}

// ── Upload ────────────────────────────────────────────────────────────────────

function filen_upload_file(string $content, string $filename, string $mime, string $parent_uuid, string $api_key, string $master_key): bool {
    $file_uuid  = sprintf('%04x%04x-%04x-%04x-%04x-%04x%04x%04x',
        random_int(0, 0xffff), random_int(0, 0xffff), random_int(0, 0xffff),
        random_int(0, 0x0fff) | 0x4000, random_int(0, 0x3fff) | 0x8000,
        random_int(0, 0xffff), random_int(0, 0xffff), random_int(0, 0xffff));
    $file_key   = filen_random_str(32); // per-file encryption key
    $upload_key = filen_random_str(32);
    $file_size  = strlen($content);
    $chunks     = (int)ceil($file_size / CHUNK_SIZE);
    if ($chunks === 0) $chunks = 1;

    $last_bucket = '';
    $last_region = '';

    for ($i = 0; $i < $chunks; $i++) {
        $chunk_data     = substr($content, $i * CHUNK_SIZE, CHUNK_SIZE);
        $encrypted      = filen_encrypt_chunk($chunk_data, $file_key);
        $hash           = hash('sha512', $encrypted);

        $url = FILEN_INGEST . '/v3/upload?' . http_build_query([
            'uuid'      => $file_uuid,
            'index'     => $i,
            'parent'    => $parent_uuid,
            'uploadKey' => $upload_key,
            'hash'      => $hash,
        ]);

        $ctx = stream_context_create(['http' => [
            'method'        => 'POST',
            'header'        => "Authorization: Bearer $api_key\r\nContent-Type: application/octet-stream\r\nContent-Length: " . strlen($encrypted),
            'content'       => $encrypted,
            'ignore_errors' => true,
        ]]);
        $raw  = @file_get_contents($url, false, $ctx);
        $resp = $raw ? json_decode($raw, true) : [];
        $last_bucket = $resp['data']['bucket'] ?? $last_bucket;
        $last_region = $resp['data']['region'] ?? $last_region;
    }

    // Build upload/done metadata
    $rm           = filen_random_str(32);
    $name_enc     = filen_encrypt_meta($filename, $file_key);
    $size_enc     = filen_encrypt_meta((string)$file_size, $file_key);
    $mime_enc     = filen_encrypt_meta($mime, $file_key);
    $name_hashed  = hash_pbkdf2('sha512', strtolower($filename), $master_key, 1, 0, false);
    $metadata_enc = filen_encrypt_meta(json_encode([
        'name'         => $filename,
        'size'         => $file_size,
        'mime'         => $mime,
        'key'          => $file_key,
        'lastModified' => time() * 1000,
    ]), $master_key);

    $done = filen_post('/v3/upload/done', json_encode([
        'uuid'        => $file_uuid,
        'name'        => $name_enc,
        'nameHashed'  => $name_hashed,
        'size'        => $size_enc,
        'chunks'      => $chunks,
        'mime'        => $mime_enc,
        'rm'          => $rm,
        'metadata'    => $metadata_enc,
        'version'     => 2,
        'uploadKey'   => $upload_key,
    ]), $api_key);

    return ($done['status'] ?? false) === true;
}

// ── Download ──────────────────────────────────────────────────────────────────

function filen_download_file(array $file_info, string $api_key): ?string {
    $content = '';
    for ($i = 0; $i < $file_info['chunks']; $i++) {
        $url = 'https://' . $file_info['region'] . '.filen.io/' . $file_info['bucket'] . '/' . $file_info['uuid'] . '/' . $i;
        $ctx = stream_context_create(['http' => [
            'method'        => 'GET',
            'header'        => "Authorization: Bearer $api_key",
            'ignore_errors' => true,
        ]]);
        $encrypted = @file_get_contents($url, false, $ctx);
        if ($encrypted === false || $encrypted === '') return null;
        $decrypted = filen_decrypt_chunk($encrypted, $file_info['key']);
        if ($decrypted === null) return null;
        $content .= $decrypted;
    }
    return $content;
}

// ── Trash ─────────────────────────────────────────────────────────────────────

function filen_trash_item(string $uuid, string $api_key): void {
    filen_post('/v3/item/trash', json_encode(['uuid' => $uuid, 'type' => 'file']), $api_key);
}

// ── Messages (stored as a special JSON file in the pending folder) ─────────────

function filen_store_message(string $text, string $folder_uuid, string $api_key, string $master_key): bool {
    $content = json_encode(['text' => $text, 'ts' => time()]);
    return filen_upload_file($content, '__msg_' . time() . '_' . filen_random_str(6) . '.json', 'application/json', $folder_uuid, $api_key, $master_key);
}
