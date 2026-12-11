#!/usr/bin/env bash
# solution（多層修正済み）で4つの層を1つずつ確かめる。どの層の修正を戻しても落ちるように、
# 攻撃が防がれることと正常系が動くことを、期待する HTTP 状態・本文・DB の中身で1件ずつ判定する。
# 1件でも期待と違えば終了コード 1 で止まる。最後に ALL ... PASSED を出す。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-24360}"
BASE_URL="http://127.0.0.1:${PORT}"
SERVICE_ID="jusnity-checkout-lab-d186"
DEFAULT_ADMIN_TOKEN="lab-admin-default"
NONCE="$(date +%s)-$$-${RANDOM}"

TMP_DIR="$(mktemp -d)"
NEED_RESTORE=0
cleanup() {
  if [[ "$NEED_RESTORE" -eq 1 ]]; then
    docker compose exec -T app python3 - >/dev/null 2>&1 <<'PY' || true
import pathlib, urllib.request
token = pathlib.Path("/home/labapp/.lab_admin_token").read_text(encoding="ascii").strip()
req = urllib.request.Request(
    "http://127.0.0.1:8000/admin/api/assets/checkout.js",
    data=pathlib.Path("/app/assets/checkout.js").read_bytes(),
    method="PUT",
)
req.add_header("X-Admin-Token", token)
urllib.request.urlopen(req, timeout=5).read()
PY
  fi
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT

fail() { echo "FAIL: $*" >&2; exit 1; }
psql_q() {
  docker compose exec -T db psql -v ON_ERROR_STOP=1 -q -t -A -U postgres -d lab_shop -c "$1"
}
http_code() {
  # http_code <out_file> <curl args...>
  local out="$1"; shift
  curl -sS -o "$out" -w '%{http_code}' -m 5 "$@"
}

echo "=== [0] Waiting for service readiness (${BASE_URL}/ready) ==="
ready_ok=0
for _ in $(seq 1 40); do
  if curl -fsS -m 2 -o "$TMP_DIR/ready.json" "${BASE_URL}/ready" 2>/dev/null \
    && python3 - "$TMP_DIR/ready.json" "$SERVICE_ID" <<'PY' 2>/dev/null
import json, pathlib, sys
d = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
ok = (d.get("service") == sys.argv[2] and d.get("variant") == "hardened-solution"
      and d.get("assets_ready") is True and d.get("members_seeded") is True)
sys.exit(0 if ok else 1)
PY
  then
    ready_ok=1
    break
  fi
  sleep 1
done
[[ "$ready_ok" -eq 1 ]] || fail "${SERVICE_ID} (hardened-solution) did not become ready on ${BASE_URL}"

curl -fsS -m 5 -o "$TMP_DIR/original.js" "${BASE_URL}/static/checkout.js"

echo "=== [1] Layer 1: admin API is unreachable from the public port and rejects guessable tokens ==="
printf '\n/* lab-l1-public-%s */\n' "$NONCE" | cat "$TMP_DIR/original.js" - > "$TMP_DIR/l1_attack.js"
for path in \
  "/admin/api/assets/checkout.js" \
  "//admin/api/assets/checkout.js" \
  "/%61dmin/api/assets/checkout.js" \
  "/ADMIN/api/assets/checkout.js" \
  "/static/../admin/api/assets/checkout.js"; do
  code="$(http_code /dev/null --path-as-is -X PUT -H "X-Admin-Token: ${DEFAULT_ADMIN_TOKEN}" \
    --data-binary @"$TMP_DIR/l1_attack.js" "${BASE_URL}${path}")"
  [[ "$code" == "404" ]] || fail "expected 404 for public PUT ${path} with the default token, got ${code}"
done
code="$(http_code /dev/null -H "X-Admin-Token: ${DEFAULT_ADMIN_TOKEN}" "${BASE_URL}/admin/api/assets")"
[[ "$code" == "404" ]] || fail "expected 404 for public GET /admin/api/assets, got ${code}"
curl -fsS -m 5 -o "$TMP_DIR/after_l1_public.js" "${BASE_URL}/static/checkout.js"
cmp -s "$TMP_DIR/original.js" "$TMP_DIR/after_l1_public.js" || fail "checkout.js changed after public admin attempts"

# アプリ直（コンテナ内から 127.0.0.1:8000）でも、トークンなし・既定値・誤ったトークンは 401、正しいトークンだけが通る
NEED_RESTORE=1
docker compose exec -T app python3 - "$NONCE" "$DEFAULT_ADMIN_TOKEN" > "$TMP_DIR/l1_direct.json" <<'PY'
import json, pathlib, secrets, sys, urllib.error, urllib.request
nonce, default_token = sys.argv[1], sys.argv[2]
base = "http://127.0.0.1:8000"
token = pathlib.Path("/home/labapp/.lab_admin_token").read_text(encoding="ascii").strip()

def call(method, path, tok=None, body=None):
    req = urllib.request.Request(base + path, data=body, method=method)
    if tok is not None:
        req.add_header("X-Admin-Token", tok)
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")

original = pathlib.Path("/app/assets/checkout.js").read_bytes()
probe = original + f"\n/* lab-l1-direct-{nonce} */\n".encode()
out = {"token_len": len(token), "token_is_default": token == default_token, "cases": {}}
for label, tok in (("none", None), ("default", default_token), ("wrong", secrets.token_urlsafe(32)), ("empty", "")):
    out["cases"][label] = call("PUT", "/admin/api/assets/checkout.js", tok, probe)
out["cases"]["list_real"] = call("GET", "/admin/api/assets", token)
legit = original + f"\n/* lab-approved-update-{nonce} */\n".encode()
out["cases"]["put_real"] = call("PUT", "/admin/api/assets/checkout.js", token, legit)
print(json.dumps(out, ensure_ascii=False))
PY
curl -fsS -m 5 -o "$TMP_DIR/after_legit.js" "${BASE_URL}/static/checkout.js"
curl -fsS -m 5 -o "$TMP_DIR/after_legit.html" "${BASE_URL}/checkout"
python3 - "$TMP_DIR/l1_direct.json" "$TMP_DIR/after_legit.js" "$TMP_DIR/after_legit.html" "$NONCE" <<'PY'
import base64, hashlib, json, pathlib, re, sys
d = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
js = pathlib.Path(sys.argv[2]).read_bytes()
html = pathlib.Path(sys.argv[3]).read_text(encoding="utf-8")
nonce = sys.argv[4]
if d["token_len"] < 32 or d["token_is_default"]:
    sys.exit(f"FAIL: admin token is guessable (len={d['token_len']}, default={d['token_is_default']})")
for label in ("none", "default", "wrong", "empty"):
    st, body = d["cases"][label]
    if st != 401 or json.loads(body) != {"detail": "admin_auth_required"}:
        sys.exit(f"FAIL: app-direct PUT with {label} token expected 401 admin_auth_required, got {st} {body[:120]}")
st, body = d["cases"]["list_real"]
if st != 200 or [a.get("asset") for a in json.loads(body).get("assets", [])] != ["checkout.js"]:
    sys.exit(f"FAIL: app-direct GET /admin/api/assets with the real token expected 200, got {st} {body[:120]}")
st, body = d["cases"]["put_real"]
if st != 200 or json.loads(body).get("status") != "updated":
    sys.exit(f"FAIL: app-direct PUT with the real token expected 200 updated, got {st} {body[:120]}")
if f"lab-approved-update-{nonce}".encode() not in js or f"lab-l1-direct-{nonce}".encode() in js:
    sys.exit("FAIL: the legitimate update was not delivered (or a rejected update was)")
m = re.search(r"<script\b[^>]*\bsrc=\"/static/checkout\.js\"[^>]*\bintegrity=\"([^\"]+)\"", html)
want = "sha384-" + base64.b64encode(hashlib.sha384(js).digest()).decode()
if not m or m.group(1) != want:
    sys.exit("FAIL: after the legitimate update, the page integrity does not match the delivered script")
print("PASS [1]: public /admin/ variants -> 404 (asset unchanged); app-direct none/default/wrong/empty token -> 401; real token -> legitimate update delivered with matching integrity.")
PY
# 正規の更新を元に戻す（同梱の承認済み内容を、正しいトークンで入れ直す）
docker compose exec -T app python3 - > "$TMP_DIR/restore1.json" <<'PY'
import json, pathlib, urllib.request
token = pathlib.Path("/home/labapp/.lab_admin_token").read_text(encoding="ascii").strip()
req = urllib.request.Request("http://127.0.0.1:8000/admin/api/assets/checkout.js",
                             data=pathlib.Path("/app/assets/checkout.js").read_bytes(), method="PUT")
req.add_header("X-Admin-Token", token)
with urllib.request.urlopen(req, timeout=5) as r:
    print(json.dumps({"status": r.status}))
PY
curl -fsS -m 5 -o "$TMP_DIR/restored1.js" "${BASE_URL}/static/checkout.js"
cmp -s "$TMP_DIR/original.js" "$TMP_DIR/restored1.js" || fail "could not restore checkout.js after the legitimate update"
NEED_RESTORE=0

echo "=== [2] Layer 2: tampered payment-page script is never delivered; checkout stops and an alert is recorded ==="
curl -fsS -m 5 -o "$TMP_DIR/checkout_ok.html" "${BASE_URL}/checkout"
python3 - "$TMP_DIR/checkout_ok.html" "$TMP_DIR/original.js" <<'PY'
import base64, hashlib, pathlib, re, sys
html = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
js = pathlib.Path(sys.argv[2]).read_bytes()
tags = re.findall(r"<script\b[^>]*>", html)
if len(tags) != 1 or 'src="/static/checkout.js"' not in tags[0] or 'crossorigin="anonymous"' not in tags[0]:
    sys.exit(f"FAIL: unexpected script tags {tags}")
m = re.search(r'integrity="([^"]+)"', tags[0])
want = "sha384-" + base64.b64encode(hashlib.sha384(js).digest()).decode()
if not m or m.group(1) != want:
    sys.exit("FAIL: integrity attribute missing or not equal to sha384 of the approved script")
PY
expected_sri="$(psql_q "SELECT sri FROM lab_asset_approvals WHERE asset_name = 'checkout.js';")"
[[ "$expected_sri" == sha384-* ]] || fail "approved hash for checkout.js not found (${expected_sri})"
start_alert="$(psql_q "SELECT coalesce(max(alert_id), 0) FROM lab_integrity_alerts;")"
[[ "$start_alert" =~ ^[0-9]+$ ]] || fail "could not read lab_integrity_alerts (${start_alert})"

MARKER="lab-skim-marker-${NONCE}"
# 管理APIを通らずに（層1と独立に）、コンテナ内の root で配信ファイルを直接書き換える
NEED_RESTORE=1
docker compose exec -T -u 0 app sh -c 'printf "\n/* %s : comment only */\n" "$1" >> /srv/lab-assets/checkout.js && grep -c "$1" /srv/lab-assets/checkout.js' sh "$MARKER" > "$TMP_DIR/tamper_rc.txt"
[[ "$(cat "$TMP_DIR/tamper_rc.txt")" == "1" ]] || fail "tampering step did not modify the served file"

code_page="$(http_code "$TMP_DIR/t_page.json" "${BASE_URL}/checkout")"
code_js="$(http_code "$TMP_DIR/t_js.txt" "${BASE_URL}/static/checkout.js")"
code_pay="$(http_code "$TMP_DIR/t_pay.json" -H "Content-Type: application/json" \
  --data '{"card_number":"4111111111111111","exp_month":"12","exp_year":"2030","cvc":"123","amount":1980}' \
  "${BASE_URL}/api/checkout")"
python3 - "$code_page" "$code_js" "$code_pay" "$TMP_DIR/t_page.json" "$TMP_DIR/t_js.txt" "$TMP_DIR/t_pay.json" "$MARKER" <<'PY'
import json, pathlib, sys
codes = sys.argv[1:4]
bodies = [pathlib.Path(p).read_text(encoding="utf-8", errors="replace") for p in sys.argv[4:7]]
marker = sys.argv[7]
for label, code, body in zip(("checkout page", "checkout.js", "POST /api/checkout"), codes, bodies):
    if code != "503":
        sys.exit(f"FAIL: {label} expected 503 after tampering, got {code}")
    if marker in body:
        sys.exit(f"FAIL: tampered content leaked in {label}")
    if json.loads(body) != {"detail": "payment_page_integrity_failed"}:
        sys.exit(f"FAIL: unexpected 503 body for {label}: {body[:120]}")
print("PASS [2a]: after direct tampering, /checkout, /static/checkout.js and POST /api/checkout all return 503 without the tampered content.")
PY
psql_q "SELECT coalesce(json_agg(t)::text, '[]') FROM (SELECT asset_name, expected_sri, observed_sri FROM lab_integrity_alerts WHERE alert_id > ${start_alert} ORDER BY alert_id) t;" > "$TMP_DIR/alerts.json"
docker compose exec -T -u 0 app cat /srv/lab-assets/checkout.js > "$TMP_DIR/tampered_now.js"
python3 - "$TMP_DIR/alerts.json" "$TMP_DIR/tampered_now.js" "$expected_sri" <<'PY'
import base64, hashlib, json, pathlib, sys
rows = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8").strip() or "[]")
observed = "sha384-" + base64.b64encode(hashlib.sha384(pathlib.Path(sys.argv[2]).read_bytes()).digest()).decode()
expected = sys.argv[3]
want = [{"asset_name": "checkout.js", "expected_sri": expected, "observed_sri": observed}]
if rows != want:
    sys.exit(f"FAIL: expected exactly one integrity alert {want}, got {rows}")
print("PASS [2b]: exactly one integrity alert recorded (expected vs observed hash) for three requests.")
PY
# 復旧：正しいトークンで承認済みの内容を入れ直すと、決済画面と決済APIが戻る
docker compose exec -T app python3 - > "$TMP_DIR/restore2.json" <<'PY'
import json, pathlib, urllib.request
token = pathlib.Path("/home/labapp/.lab_admin_token").read_text(encoding="ascii").strip()
req = urllib.request.Request("http://127.0.0.1:8000/admin/api/assets/checkout.js",
                             data=pathlib.Path("/app/assets/checkout.js").read_bytes(), method="PUT")
req.add_header("X-Admin-Token", token)
with urllib.request.urlopen(req, timeout=5) as r:
    print(json.dumps({"status": r.status}))
PY
curl -fsS -m 5 -o "$TMP_DIR/restored2.js" "${BASE_URL}/static/checkout.js"
cmp -s "$TMP_DIR/original.js" "$TMP_DIR/restored2.js" || fail "checkout.js not restored after re-approval"
NEED_RESTORE=0
code="$(http_code "$TMP_DIR/pay_ok.json" -H "Content-Type: application/json" \
  --data '{"card_number":"4111 1111 1111 1111","exp_month":"12","exp_year":"2030","cvc":"123","amount":1980}' \
  "${BASE_URL}/api/checkout")"
[[ "$code" == "200" ]] || fail "expected 200 for POST /api/checkout after restore, got ${code}"
docker compose exec -T db sh -c 'pg_dump -U "$POSTGRES_USER" -d "$POSTGRES_DB" --data-only --column-inserts' > "$TMP_DIR/dump_pay.sql"
python3 - "$TMP_DIR/pay_ok.json" "$TMP_DIR/dump_pay.sql" <<'PY'
import json, pathlib, sys
d = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
dump = pathlib.Path(sys.argv[2]).read_text(encoding="utf-8")
if d.get("status") != "accepted" or d.get("last4") != "1111":
    sys.exit(f"FAIL: unexpected checkout response {d}")
if "lab_orders" not in dump or "4111111111111111" in dump:
    sys.exit("FAIL: order dump missing or the full card number was stored")
print("PASS [2c]: after re-approval the checkout works again (last4 only stored, full card number not in DB).")
PY

echo "=== [3] Layer 3: Content-Security-Policy limits script / connect / img to the page's own origin ==="
for path in "/checkout" "/"; do
  curl -sS -m 5 -D "$TMP_DIR/hdr.txt" -o "$TMP_DIR/body.html" "${BASE_URL}${path}"
  python3 - "$TMP_DIR/hdr.txt" "$TMP_DIR/body.html" "$path" <<'PY'
import pathlib, re, sys
lines = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8").splitlines()
html = pathlib.Path(sys.argv[2]).read_text(encoding="utf-8")
path = sys.argv[3]
if not lines or " 200" not in lines[0]:
    sys.exit(f"FAIL: expected 200 for {path}, got {lines[:1]}")
csp = [l.split(":", 1)[1].strip() for l in lines if l.lower().startswith("content-security-policy:")]
if len(csp) != 1:
    sys.exit(f"FAIL: expected exactly one Content-Security-Policy header on {path}, got {csp}")
d = {}
for part in csp[0].split(";"):
    toks = part.split()
    if toks:
        d[toks[0].lower()] = toks[1:]
want = {
    "default-src": ["'self'"], "script-src": ["'self'"], "connect-src": ["'self'"], "img-src": ["'self'"],
    "style-src": ["'self'"], "form-action": ["'self'"], "frame-ancestors": ["'none'"], "object-src": ["'none'"],
    "base-uri": ["'none'"],
}
for k, v in want.items():
    if d.get(k) != v:
        sys.exit(f"FAIL: {path} CSP {k} expected {v}, got {d.get(k)}")
if re.search(r"<script\b(?![^>]*\bsrc=)[^>]*>", html) or re.search(r"\son[a-z]+\s*=", html, re.I) or re.search(r"\sstyle\s*=", html, re.I):
    sys.exit(f"FAIL: {path} has inline script / event handler / style that the CSP would block")
nosniff = [l for l in lines if l.lower().startswith("x-content-type-options:")]
if not nosniff or "nosniff" not in nosniff[0].lower():
    sys.exit(f"FAIL: {path} missing X-Content-Type-Options: nosniff")
PY
done
echo "PASS [3]: /checkout and / send one CSP with default-src/script-src/connect-src/img-src/style-src 'self' and no inline code is needed."

echo "=== [4] Layer 4: password and session token are not stored in reusable form ==="
EMAIL="lab-verify-${NONCE}@example.invalid"
PASSWORD="Verify-${NONCE}-Pw"
python3 - "$EMAIL" "$PASSWORD" "$TMP_DIR" <<'PY'
import json, sys
email, password, tmp = sys.argv[1:4]
open(f"{tmp}/reg.json", "w", encoding="utf-8").write(json.dumps({"email": email, "password": password, "display_name": "テスト 会員"}))
open(f"{tmp}/login.json", "w", encoding="utf-8").write(json.dumps({"email": email, "password": password}))
open(f"{tmp}/login_bad.json", "w", encoding="utf-8").write(json.dumps({"email": email, "password": password + "x"}))
open(f"{tmp}/login_seed.json", "w", encoding="utf-8").write(json.dumps({"email": "yamada.taro@example.invalid", "password": "LabDemo-Yamada-01"}))
PY
code="$(http_code "$TMP_DIR/reg_resp.json" -H "Content-Type: application/json" --data-binary @"$TMP_DIR/reg.json" "${BASE_URL}/api/register")"
[[ "$code" == "201" ]] || fail "expected 201 for /api/register, got ${code}"
code="$(http_code "$TMP_DIR/login_resp.json" -H "Content-Type: application/json" --data-binary @"$TMP_DIR/login.json" "${BASE_URL}/api/login")"
[[ "$code" == "200" ]] || fail "expected 200 for /api/login, got ${code}"
code="$(http_code "$TMP_DIR/login_bad_resp.json" -H "Content-Type: application/json" --data-binary @"$TMP_DIR/login_bad.json" "${BASE_URL}/api/login")"
[[ "$code" == "401" ]] || fail "expected 401 for /api/login with a wrong password, got ${code}"
code="$(http_code "$TMP_DIR/login_seed_resp.json" -H "Content-Type: application/json" --data-binary @"$TMP_DIR/login_seed.json" "${BASE_URL}/api/login")"
[[ "$code" == "200" ]] || fail "expected 200 for the demo member login (seed hashed at startup), got ${code}"
TOKEN="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1], encoding="utf-8"))["token"])' "$TMP_DIR/login_resp.json")"
code="$(http_code "$TMP_DIR/me.json" -H "Authorization: Bearer ${TOKEN}" "${BASE_URL}/api/me")"
[[ "$code" == "200" ]] || fail "expected 200 for /api/me with a fresh token, got ${code}"
code="$(http_code "$TMP_DIR/me_bad.json" -H "Authorization: Bearer x${TOKEN}" "${BASE_URL}/api/me")"
[[ "$code" == "401" ]] || fail "expected 401 for /api/me with a wrong token, got ${code}"
docker compose exec -T db sh -c 'pg_dump -U "$POSTGRES_USER" -d "$POSTGRES_DB" --data-only --column-inserts' > "$TMP_DIR/dump.sql"
psql_q "SELECT password_hash FROM lab_members WHERE email = '${EMAIL}';" > "$TMP_DIR/stored_hash.txt"
python3 - "$TMP_DIR/me.json" "$TMP_DIR/dump.sql" "$TMP_DIR/stored_hash.txt" "$EMAIL" "$PASSWORD" "$TOKEN" <<'PY'
import hashlib, json, pathlib, re, sys
me = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
dump = pathlib.Path(sys.argv[2]).read_text(encoding="utf-8")
stored = pathlib.Path(sys.argv[3]).read_text(encoding="utf-8").strip()
email, password, token = sys.argv[4:7]
if me.get("email") != email:
    sys.exit(f"FAIL: /api/me returned {me}")
if email not in dump:
    sys.exit("FAIL: pg_dump does not contain the registered member (dump failed?)")
forbidden = {"password": password, "token": token}
for algo in ("md5", "sha1", "sha256", "sha512"):
    forbidden[f"{algo}(password)"] = hashlib.new(algo, password.encode()).hexdigest()
for seed in ("LabDemo-Yamada-01", "LabDemo-Sato-02"):
    forbidden[f"seed:{seed}"] = seed
for label, value in forbidden.items():
    if value in dump:
        sys.exit(f"FAIL: {label} found in the DB dump")
if hashlib.sha256(token.encode()).hexdigest() not in dump:
    sys.exit("FAIL: session is not stored as sha256(token)")
m = re.fullmatch(r"pbkdf2_sha256\$(\d+)\$([0-9a-f]{32})\$([0-9a-f]{64})", stored)
if not m or int(m.group(1)) < 100000:
    sys.exit(f"FAIL: password is not stored as salted PBKDF2 (>=100000 iterations): {stored[:40]}")
print("PASS [4]: login / /api/me work; the DB dump holds no plaintext or unsalted-hash password and no raw session token.")
PY

echo "ALL FIXED VERIFICATION CHECKS PASSED"
