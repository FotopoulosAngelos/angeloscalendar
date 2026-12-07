<?php
/*
 * Ώρες & Deadlines — βάση δεδομένων (PHP + SQLite)
 * Ανέβασέ το δίπλα στο index.html. Την πρώτη φορά που ανοίγεις τη σελίδα,
 * σου δίνει τη γραμμή $PASSWORD_SHA256 για να τη βάλεις εδώ.
 */

// ---------------- ΡΥΘΜΙΣΕΙΣ ----------------
$PASSWORD_SHA256 = '';                 // ← εδώ μπαίνει η γραμμή που σου δίνει η σελίδα
$DATA_DIR        = __DIR__ . '/data';  // φάκελος της βάσης (προστατεύεται με .htaccess)
$KEEP_SNAPSHOTS  = 500;                // πόσα αυτόματα αντίγραφα κρατάει
$SNAPSHOT_EVERY  = 900;                // νέο αντίγραφο το πολύ κάθε 15 λεπτά
// -------------------------------------------

header('Content-Type: application/json; charset=utf-8');
header('Cache-Control: no-store');
header('X-Content-Type-Options: nosniff');
header('Referrer-Policy: no-referrer');

function out($code, $data) {
    http_response_code($code);
    echo json_encode($data, JSON_UNESCAPED_UNICODE);
    exit;
}

if (!preg_match('/^[a-f0-9]{64}$/', $PASSWORD_SHA256)) {
    out(503, ['error' => 'setup', 'message' => 'Λείπει ο κωδικός στο api.php']);
}
$key = isset($_SERVER['HTTP_X_KEY']) ? rawurldecode((string)$_SERVER['HTTP_X_KEY']) : '';
if ($key === '' || !hash_equals($PASSWORD_SHA256, hash('sha256', $key))) {
    usleep(500000); // φρένο σε δοκιμές κωδικών
    out(401, ['error' => 'auth']);
}

// Φάκελος δεδομένων, κλειδωμένος από τον browser
if (!is_dir($DATA_DIR) && !@mkdir($DATA_DIR, 0700, true)) {
    out(500, ['error' => 'db', 'message' => 'Δεν μπόρεσα να φτιάξω τον φάκελο data']);
}
if (!file_exists("$DATA_DIR/.htaccess")) {
    @file_put_contents("$DATA_DIR/.htaccess",
        "<IfModule mod_authz_core.c>\nRequire all denied\n</IfModule>\n<IfModule !mod_authz_core.c>\nOrder allow,deny\nDeny from all\n</IfModule>\n");
}
if (!file_exists("$DATA_DIR/index.html")) @file_put_contents("$DATA_DIR/index.html", '');

try {
    $db = new PDO('sqlite:' . $DATA_DIR . '/ores.sqlite');
    $db->setAttribute(PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION);
    $db->exec('PRAGMA busy_timeout = 5000');
    $db->exec('CREATE TABLE IF NOT EXISTS state (id INTEGER PRIMARY KEY CHECK (id = 1), body TEXT NOT NULL, rev INTEGER NOT NULL, updated INTEGER NOT NULL)');
    $db->exec('CREATE TABLE IF NOT EXISTS snapshots (id INTEGER PRIMARY KEY AUTOINCREMENT, body TEXT NOT NULL, rev INTEGER NOT NULL, saved INTEGER NOT NULL)');
} catch (Exception $e) {
    out(500, ['error' => 'db', 'message' => 'Η SQLite δεν άνοιξε']);
}

$method = $_SERVER['REQUEST_METHOD'];

if ($method === 'GET') {
    $r = $db->query('SELECT body, rev, updated FROM state WHERE id = 1')->fetch(PDO::FETCH_ASSOC);
    if (!$r) out(200, ['rev' => 0, 'state' => null]);
    out(200, ['rev' => (int)$r['rev'], 'updated' => (int)$r['updated'], 'state' => json_decode($r['body'], true)]);
}

if ($method === 'POST') {
    $raw = file_get_contents('php://input');
    if (strlen($raw) > 10 * 1024 * 1024) out(413, ['error' => 'too_large']);
    $in = json_decode($raw, true);
    if (!is_array($in) || !isset($in['state']) || !is_array($in['state'])) out(400, ['error' => 'bad_request']);
    $base = isset($in['rev']) ? (int)$in['rev'] : 0;

    $db->exec('BEGIN IMMEDIATE');
    $r = $db->query('SELECT body, rev FROM state WHERE id = 1')->fetch(PDO::FETCH_ASSOC);
    $cur = $r ? (int)$r['rev'] : 0;
    if ($cur !== $base) {
        // Άλλη συσκευή έσωσε στο μεταξύ: η σελίδα συγχωνεύει και ξαναστέλνει
        $db->exec('ROLLBACK');
        out(409, ['error' => 'conflict', 'rev' => $cur, 'state' => $r ? json_decode($r['body'], true) : null]);
    }
    $now = time();
    if ($r) {
        $last = (int)$db->query('SELECT COALESCE(MAX(saved), 0) FROM snapshots')->fetchColumn();
        if ($now - $last >= $SNAPSHOT_EVERY) {
            $db->prepare('INSERT INTO snapshots (body, rev, saved) VALUES (?, ?, ?)')->execute([$r['body'], $cur, $now]);
            $db->exec('DELETE FROM snapshots WHERE id NOT IN (SELECT id FROM snapshots ORDER BY id DESC LIMIT ' . (int)$KEEP_SNAPSHOTS . ')');
        }
    }
    $body = json_encode($in['state'], JSON_UNESCAPED_UNICODE);
    $new = $cur + 1;
    $db->prepare('INSERT OR REPLACE INTO state (id, body, rev, updated) VALUES (1, ?, ?, ?)')->execute([$body, $new, $now]);
    $db->exec('COMMIT');
    out(200, ['rev' => $new]);
}

out(405, ['error' => 'method']);
