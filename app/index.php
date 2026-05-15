<?php
// ── Config ────────────────────────────────────────────────────────────────────
$redis_url   = getenv('UPSTASH_REDIS_REST_URL');
$redis_token = getenv('UPSTASH_REDIS_REST_TOKEN');
$chat_key    = 'tintin:messages';
$max_msgs    = 100;

// ── Upstash helper ────────────────────────────────────────────────────────────
function upstash(string $path, $body = null) {
    global $redis_url, $redis_token;
    $opts = [
        'http' => [
            'method'  => $body !== null ? 'POST' : 'GET',
            'header'  => "Authorization: Bearer $redis_token\r\nContent-Type: application/json\r\n",
            'content' => $body !== null ? json_encode($body) : null,
            'ignore_errors' => true,
        ]
    ];
    $raw = @file_get_contents($redis_url . $path, false, stream_context_create($opts));
    return $raw ? json_decode($raw, true) : null;
}

// ── API routes ────────────────────────────────────────────────────────────────
$action = $_GET['action'] ?? '';

if ($action === 'send' && $_SERVER['REQUEST_METHOD'] === 'POST') {
    header('Content-Type: application/json');
    $data   = json_decode(file_get_contents('php://input'), true);
    $sender = trim(htmlspecialchars($data['sender'] ?? ''));
    $text   = trim(htmlspecialchars($data['text'] ?? ''));
    if ($sender === '' || $text === '') { echo '{"ok":false}'; exit; }
    $msg = json_encode(['sender' => $sender, 'text' => $text, 'ts' => time()]);
    upstash("/lpush/$chat_key", [$msg]);
    upstash("/ltrim/$chat_key/0/" . ($max_msgs - 1));
    echo '{"ok":true}';
    exit;
}

if ($action === 'poll') {
    header('Content-Type: application/json');
    $since  = (int)($_GET['since'] ?? 0);
    $result = upstash("/lrange/$chat_key/0/-1");
    $items  = array_reverse($result['result'] ?? []); // oldest first
    $msgs   = array_map('json_decode', $items);
    if ($since > 0) {
        $msgs = array_values(array_filter($msgs, fn($m) => ($m->ts ?? 0) > $since));
    }
    echo json_encode($msgs);
    exit;
}

// ── HTML UI ───────────────────────────────────────────────────────────────────
?><!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>TINTIN</title>
<style>
  *, *::before, *::after { box-sizing: border-box; margin: 0; padding: 0; }

  body {
    font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif;
    background: #0f0f0f;
    color: #e8e8e8;
    height: 100dvh;
    display: flex;
    flex-direction: column;
  }

  header {
    padding: 14px 20px;
    font-size: 13px;
    font-weight: 600;
    letter-spacing: .12em;
    text-transform: uppercase;
    color: #888;
    border-bottom: 1px solid #1e1e1e;
    display: flex;
    align-items: center;
    gap: 10px;
  }

  header .dot {
    width: 8px; height: 8px;
    background: #22c55e;
    border-radius: 50%;
  }

  #chat {
    flex: 1;
    overflow-y: auto;
    padding: 20px 16px;
    display: flex;
    flex-direction: column;
    gap: 8px;
    scroll-behavior: smooth;
  }

  .msg {
    max-width: 72%;
    padding: 10px 14px;
    border-radius: 18px;
    font-size: 15px;
    line-height: 1.45;
    word-break: break-word;
  }

  .msg.mine {
    align-self: flex-end;
    background: #2563eb;
    color: #fff;
    border-bottom-right-radius: 4px;
  }

  .msg.theirs {
    align-self: flex-start;
    background: #1e1e1e;
    color: #e8e8e8;
    border-bottom-left-radius: 4px;
  }

  .msg .meta {
    font-size: 11px;
    margin-top: 4px;
    opacity: .55;
  }

  .msg.mine .meta { text-align: right; }

  #bar {
    display: flex;
    gap: 8px;
    padding: 12px 16px;
    border-top: 1px solid #1e1e1e;
    background: #0f0f0f;
  }

  #input {
    flex: 1;
    background: #1a1a1a;
    border: 1px solid #2a2a2a;
    border-radius: 22px;
    padding: 10px 16px;
    font-size: 15px;
    color: #e8e8e8;
    outline: none;
    resize: none;
    line-height: 1.4;
    max-height: 120px;
    overflow-y: auto;
  }

  #input:focus { border-color: #2563eb; }

  #send {
    background: #2563eb;
    border: none;
    border-radius: 50%;
    width: 44px; height: 44px;
    cursor: pointer;
    flex-shrink: 0;
    display: flex;
    align-items: center;
    justify-content: center;
    transition: background .15s;
  }

  #send:hover { background: #1d4ed8; }

  #send svg { width: 18px; height: 18px; fill: #fff; }

  /* Name prompt overlay */
  #overlay {
    position: fixed; inset: 0;
    background: rgba(0,0,0,.8);
    display: flex; align-items: center; justify-content: center;
    z-index: 99;
  }

  #overlay.hidden { display: none; }

  #prompt-box {
    background: #1a1a1a;
    border: 1px solid #2a2a2a;
    border-radius: 16px;
    padding: 32px;
    width: min(360px, 90vw);
    display: flex;
    flex-direction: column;
    gap: 16px;
  }

  #prompt-box h2 { font-size: 20px; }
  #prompt-box p  { font-size: 14px; color: #888; line-height: 1.5; }

  #name-input {
    background: #0f0f0f;
    border: 1px solid #2a2a2a;
    border-radius: 10px;
    padding: 10px 14px;
    font-size: 15px;
    color: #e8e8e8;
    outline: none;
    width: 100%;
  }

  #name-input:focus { border-color: #2563eb; }

  #name-btn {
    background: #2563eb;
    border: none;
    border-radius: 10px;
    padding: 12px;
    color: #fff;
    font-size: 15px;
    font-weight: 600;
    cursor: pointer;
    width: 100%;
  }

  #name-btn:hover { background: #1d4ed8; }
</style>
</head>
<body>

<div id="overlay">
  <div id="prompt-box">
    <h2>Who are you?</h2>
    <p>Enter your name. It'll be saved in this browser so you don't have to type it again.</p>
    <input id="name-input" type="text" placeholder="Your name" maxlength="32" autocomplete="off">
    <button id="name-btn">Start chatting</button>
  </div>
</div>

<header>
  <span class="dot"></span>
  TINTIN
</header>

<div id="chat"></div>

<div id="bar">
  <textarea id="input" rows="1" placeholder="Message…"></textarea>
  <button id="send">
    <svg viewBox="0 0 24 24"><path d="M2.01 21L23 12 2.01 3 2 10l15 2-15 2z"/></svg>
  </button>
</div>

<script>
const ME_KEY = 'tintin_name';
let myName   = localStorage.getItem(ME_KEY) || '';
let lastTs   = 0;

// ── Name prompt ───────────────────────────────────────────────────────────────
const overlay   = document.getElementById('overlay');
const nameInput = document.getElementById('name-input');
const nameBtn   = document.getElementById('name-btn');

function initName() {
  if (myName) { overlay.classList.add('hidden'); startPolling(); return; }
  overlay.classList.remove('hidden');
  nameInput.focus();
}

function saveName() {
  const v = nameInput.value.trim();
  if (!v) return;
  myName = v;
  localStorage.setItem(ME_KEY, myName);
  overlay.classList.add('hidden');
  startPolling();
}

nameBtn.addEventListener('click', saveName);
nameInput.addEventListener('keydown', e => { if (e.key === 'Enter') saveName(); });

// ── Chat ──────────────────────────────────────────────────────────────────────
const chat = document.getElementById('chat');

function fmt(ts) {
  return new Date(ts * 1000).toLocaleTimeString([], {hour:'2-digit', minute:'2-digit'});
}

function appendMsg(m, scroll = false) {
  const mine = m.sender === myName;
  const el   = document.createElement('div');
  el.className = 'msg ' + (mine ? 'mine' : 'theirs');
  el.innerHTML = `
    <div class="text">${m.text}</div>
    <div class="meta">${mine ? '' : m.sender + ' · '}${fmt(m.ts)}</div>
  `;
  chat.appendChild(el);
  if (scroll || mine) chat.scrollTop = chat.scrollHeight;
}

async function poll() {
  try {
    const r = await fetch(`?action=poll&since=${lastTs}`);
    const msgs = await r.json();
    if (msgs.length) {
      msgs.forEach(m => appendMsg(m));
      lastTs = msgs[msgs.length - 1].ts;
      chat.scrollTop = chat.scrollHeight;
    }
  } catch (_) {}
}

async function loadHistory() {
  const r    = await fetch('?action=poll&since=0');
  const msgs = await r.json();
  msgs.forEach(m => appendMsg(m));
  if (msgs.length) lastTs = msgs[msgs.length - 1].ts;
  chat.scrollTop = chat.scrollHeight;
}

function startPolling() {
  loadHistory();
  setInterval(poll, 3000);
}

// ── Send ──────────────────────────────────────────────────────────────────────
const input = document.getElementById('input');
const send  = document.getElementById('send');

async function sendMsg() {
  const text = input.value.trim();
  if (!text || !myName) return;
  input.value = '';
  input.style.height = '';
  await fetch('?action=send', {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({ sender: myName, text })
  });
  poll();
}

send.addEventListener('click', sendMsg);
input.addEventListener('keydown', e => {
  if (e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); sendMsg(); }
});

// Auto-resize textarea
input.addEventListener('input', () => {
  input.style.height = 'auto';
  input.style.height = input.scrollHeight + 'px';
});

initName();
</script>
</body>
</html>
