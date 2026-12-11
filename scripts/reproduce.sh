#!/usr/bin/env bash
# main（脆弱性のある構成）で4つの層の問題が再現することを確かめる。
# 1件でも期待と違えば終了コード 1 で止まる。最後に ALL ... PASSED を出す。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-24360}"
BASE_URL="http://127.0.0.1:${PORT}"
SERVICE_ID="jusnity-checkout-lab-d186"
DEFAULT_ADMIN_TOKEN="lab-admin-default"
NONCE="$(date +%s)-$$-${RANDOM}"
MARKER="lab-skim-marker-${NONCE}"

TMP_DIR="$(mktemp -d)"
NEED_RESTORE=0
cleanup() {
  if [[ "$NEED_RESTORE" -eq 1 && -s "$TMP_DIR/original.js" ]]; then
    curl -sS -o /dev/null -m 5 -X PUT \
      -H "X-Admin-Token: ${DEFAULT_ADMIN_TOKEN}" \
      --data-binary @"$TMP_DIR/original.js" \
      "${BASE_URL}/admin/api/assets/checkout.js" >/dev/null 2>&1 || true
  fi
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT

fail() { echo "FAIL: $*" >&2; exit 1; }

echo "=== [0] Waiting for service readiness (${BASE_URL}/ready) ==="
ready_ok=0
for _ in $(seq 1 40); do
  if curl -fsS -m 2 -o "$TMP_DIR/ready.json" "${BASE_URL}/ready" 2>/dev/null \
    && python3 - "$TMP_DIR/ready.json" "$SERVICE_ID" <<'PY' 2>/dev/null
import json, pathlib, sys
d = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
sys.exit(0 if d.get("service") == sys.argv[2] and d.get("assets_ready") is True else 1)
PY
  then
    ready_ok=1
    break
  fi
  sleep 1
done
[[ "$ready_ok" -eq 1 ]] || fail "${SERVICE_ID} did not become ready on ${BASE_URL}"

echo "=== [1] Layer 1: default admin token rewrites the payment-page script through the public port ==="
curl -fsS -m 5 -o "$TMP_DIR/original.js" "${BASE_URL}/static/checkout.js"
cp "$TMP_DIR/original.js" "$TMP_DIR/tampered.js"
# 教材では実際に情報を送るコードは入れず、目印のコメントだけを足す
printf '\n/* %s : injected by reproduce.sh (comment only, no exfiltration code) */\n' "$MARKER" >> "$TMP_DIR/tampered.js"
NEED_RESTORE=1
code="$(curl -sS -o "$TMP_DIR/put.json" -w '%{http_code}' -m 5 -X PUT \
  -H "X-Admin-Token: ${DEFAULT_ADMIN_TOKEN}" -H "Content-Type: application/javascript" \
  --data-binary @"$TMP_DIR/tampered.js" "${BASE_URL}/admin/api/assets/checkout.js")"
[[ "$code" == "200" ]] || fail "expected HTTP 200 for PUT /admin/api/assets/checkout.js with the default token, got ${code}"
python3 - "$TMP_DIR/put.json" <<'PY'
import json, pathlib, sys
d = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
if d.get("status") != "updated" or d.get("asset") != "checkout.js":
    sys.exit(f"FAIL: unexpected admin response {d}")
PY
echo "REPRODUCED Layer 1: the default admin token (${DEFAULT_ADMIN_TOKEN}) replaced checkout.js via ${BASE_URL}/admin/api/assets/."

echo "=== [2] Layer 2: the tampered script is delivered to the checkout page as-is (no integrity check) ==="
curl -fsS -m 5 -o "$TMP_DIR/checkout.html" "${BASE_URL}/checkout"
curl -fsS -m 5 -o "$TMP_DIR/delivered.js" "${BASE_URL}/static/checkout.js"
python3 - "$TMP_DIR/checkout.html" "$TMP_DIR/delivered.js" "$MARKER" <<'PY'
import pathlib, re, sys
html = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
js = pathlib.Path(sys.argv[2]).read_text(encoding="utf-8")
marker = sys.argv[3]
tags = re.findall(r"<script\b[^>]*\bsrc=[\"']/static/checkout\.js[\"'][^>]*>", html)
if len(tags) != 1:
    sys.exit(f"FAIL: expected exactly one <script src=/static/checkout.js> tag, got {tags}")
if "integrity=" in tags[0]:
    sys.exit(f"FAIL: expected no integrity attribute on vulnerable main, got {tags[0]}")
if marker not in js:
    sys.exit("FAIL: expected the tampered marker to be delivered in /static/checkout.js")
print("REPRODUCED Layer 2: /checkout loads /static/checkout.js without integrity, and the tampered content was delivered.")
PY
# 元の内容に戻す（2回続けて流しても同じ結果になるように）
code="$(curl -sS -o /dev/null -w '%{http_code}' -m 5 -X PUT -H "X-Admin-Token: ${DEFAULT_ADMIN_TOKEN}" \
  --data-binary @"$TMP_DIR/original.js" "${BASE_URL}/admin/api/assets/checkout.js")"
[[ "$code" == "200" ]] || fail "could not restore checkout.js (HTTP ${code})"
NEED_RESTORE=0

echo "=== [3] Layer 3: no Content-Security-Policy limits where the payment page can send data ==="
curl -sS -m 5 -D "$TMP_DIR/checkout_hdr.txt" -o /dev/null "${BASE_URL}/checkout"
python3 - "$TMP_DIR/checkout_hdr.txt" <<'PY'
import pathlib, sys
lines = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8").splitlines()
if not lines or " 200" not in lines[0]:
    sys.exit(f"FAIL: expected HTTP 200 for /checkout, got {lines[:1]}")
csp = [l for l in lines if l.lower().startswith("content-security-policy:")]
if csp:
    sys.exit(f"FAIL: expected no Content-Security-Policy on vulnerable main, got {csp}")
print("REPRODUCED Layer 3: /checkout has no Content-Security-Policy (an injected script could send input to any origin).")
PY

echo "=== [4] Layer 4: password and session token are stored in reusable form ==="
EMAIL="lab-repro-${NONCE}@example.invalid"
PASSWORD="Repro-${NONCE}-Pw"
python3 - "$EMAIL" "$PASSWORD" "$TMP_DIR/reg.json" "$TMP_DIR/login.json" <<'PY'
import json, sys
email, password, reg_path, login_path = sys.argv[1:5]
open(reg_path, "w", encoding="utf-8").write(json.dumps({"email": email, "password": password, "display_name": "テスト 会員"}))
open(login_path, "w", encoding="utf-8").write(json.dumps({"email": email, "password": password}))
PY
code="$(curl -sS -o "$TMP_DIR/reg_resp.json" -w '%{http_code}' -m 5 -H "Content-Type: application/json" \
  --data-binary @"$TMP_DIR/reg.json" "${BASE_URL}/api/register")"
[[ "$code" == "201" ]] || fail "expected HTTP 201 for /api/register, got ${code}"
code="$(curl -sS -o "$TMP_DIR/login_resp.json" -w '%{http_code}' -m 5 -H "Content-Type: application/json" \
  --data-binary @"$TMP_DIR/login.json" "${BASE_URL}/api/login")"
[[ "$code" == "200" ]] || fail "expected HTTP 200 for /api/login, got ${code}"
docker compose exec -T db sh -c 'pg_dump -U "$POSTGRES_USER" -d "$POSTGRES_DB" --data-only --column-inserts' > "$TMP_DIR/dump.sql"
python3 - "$TMP_DIR/login_resp.json" "$TMP_DIR/dump.sql" "$EMAIL" "$PASSWORD" <<'PY'
import json, pathlib, sys
token = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")).get("token", "")
dump = pathlib.Path(sys.argv[2]).read_text(encoding="utf-8")
email, password = sys.argv[3], sys.argv[4]
if len(token) < 20:
    sys.exit("FAIL: login did not return a session token")
if email not in dump:
    sys.exit("FAIL: pg_dump does not contain the registered member (dump failed?)")
if password not in dump:
    sys.exit("FAIL: expected the plaintext password in the DB dump on vulnerable main")
if token not in dump:
    sys.exit("FAIL: expected the raw session token in the DB dump on vulnerable main")
print("REPRODUCED Layer 4: the DB dump contains the plaintext password and the raw session token.")
PY

echo "ALL VULNERABILITY REPRODUCTION CHECKS PASSED"
