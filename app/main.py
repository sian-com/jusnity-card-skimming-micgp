"""教材用の架空ショップ（決済画面のスクリプト改ざんを学ぶためのラボ / hardened-solution）。

実在のサービスの実装を写したものではありません。データはすべて架空です。
"""
import base64
import hashlib
import hmac
import os
import pathlib
import re
import secrets
import shutil
import tempfile
import threading
from contextlib import asynccontextmanager

import psycopg
from fastapi import FastAPI, Header, Request
from fastapi.responses import HTMLResponse, JSONResponse, Response

SERVICE_ID = "jusnity-checkout-lab-d186"
VARIANT = "hardened-solution"
DATABASE_URL = os.environ["DATABASE_URL"]
BUNDLED_ASSETS = pathlib.Path("/app/assets")
ASSET_DIR = pathlib.Path(os.environ.get("LAB_ASSET_DIR", "/srv/lab-assets"))
ASSET_NAMES = ("checkout.js",)
ADMIN_TOKEN_FILE = pathlib.Path("/home/labapp/.lab_admin_token")
EMAIL_RE = re.compile(r"^[A-Za-z0-9._+-]{1,64}@[A-Za-z0-9.-]{1,120}$")
PBKDF2_ITERATIONS = 600_000
NO_STORE = {"Cache-Control": "no-store"}
INTEGRITY_FAILED = {"detail": "payment_page_integrity_failed"}
ASSET_LOCK = threading.Lock()

# 教材のデモ会員の初期パスワード。DB には平文で置かず、起動時にハッシュにして入れる
DEMO_SEED_PASSWORDS = {
    "yamada.taro@example.invalid": "LabDemo-Yamada-01",
    "sato.hanako@example.invalid": "LabDemo-Sato-02",
}

# 修正（層1）：既定値を持たない。起動ごとに推測できない値を作り、コンテナ内の 0600 ファイルにだけ置く
ADMIN_TOKEN = ""


def db():
    return psycopg.connect(DATABASE_URL, autocommit=True)


def sri_of(data: bytes) -> str:
    return "sha384-" + base64.b64encode(hashlib.sha384(data).digest()).decode("ascii")


def hash_password(password: str) -> str:
    salt = secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), bytes.fromhex(salt), PBKDF2_ITERATIONS)
    return f"pbkdf2_sha256${PBKDF2_ITERATIONS}${salt}${dk.hex()}"


def check_password(password: str, stored: str | None) -> bool:
    try:
        algo, iterations, salt, expected = (stored or "").split("$")
        if algo != "pbkdf2_sha256":
            return False
        dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), bytes.fromhex(salt), int(iterations))
        return hmac.compare_digest(dk.hex(), expected)
    except ValueError:
        return False


def token_digest(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def approve_asset(conn, name: str, data: bytes, by: str) -> str:
    sri = sri_of(data)
    conn.execute(
        "INSERT INTO lab_asset_approvals (asset_name, sri, approved_by) VALUES (%s, %s, %s) "
        "ON CONFLICT (asset_name) DO UPDATE SET sri = EXCLUDED.sri, approved_by = EXCLUDED.approved_by, approved_at = now()",
        (name, sri, by),
    )
    return sri


@asynccontextmanager
async def lifespan(_app):
    global ADMIN_TOKEN
    token = secrets.token_urlsafe(32)
    fd = os.open(str(ADMIN_TOKEN_FILE), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="ascii") as fh:
        fh.write(token)
    os.chmod(ADMIN_TOKEN_FILE, 0o600)
    ADMIN_TOKEN = token

    ASSET_DIR.mkdir(parents=True, exist_ok=True)
    with db() as conn:
        for name in ASSET_NAMES:
            data = (BUNDLED_ASSETS / name).read_bytes()
            shutil.copyfile(BUNDLED_ASSETS / name, ASSET_DIR / name)
            approve_asset(conn, name, data, "bundled_release")
        for email, password in DEMO_SEED_PASSWORDS.items():
            conn.execute(
                "UPDATE lab_members SET password_hash = %s WHERE email = %s AND password_hash IS NULL",
                (hash_password(password), email),
            )
    yield


app = FastAPI(lifespan=lifespan, openapi_url=None, docs_url=None, redoc_url=None)


def verified_asset(name: str) -> tuple[bytes | None, str | None]:
    """承認済みハッシュと一致したときだけ中身を返す。違えば記録して None を返す。"""
    path = ASSET_DIR / name
    with ASSET_LOCK:
        try:
            data = path.read_bytes()
            observed = sri_of(data)
        except OSError:
            data, observed = None, "missing"
        with db() as conn:
            row = conn.execute("SELECT sri FROM lab_asset_approvals WHERE asset_name = %s", (name,)).fetchone()
            expected = row[0] if row else None
            if data is not None and expected is not None and hmac.compare_digest(observed, expected):
                return data, expected
            conn.execute(
                "INSERT INTO lab_integrity_alerts (asset_name, expected_sri, observed_sri) VALUES (%s, %s, %s) "
                "ON CONFLICT (asset_name, observed_sri) DO NOTHING",
                (name, expected, observed),
            )
    return None, expected


async def read_json_body(request: Request) -> tuple[dict | None, JSONResponse | None]:
    """Content-Type が application/json であることを確認し、JSON オブジェクトを読む。"""
    ctype = request.headers.get("content-type", "").split(";", 1)[0].strip().lower()
    if ctype != "application/json":
        return None, JSONResponse({"detail": "unsupported_media_type"}, status_code=415)
    try:
        data = await request.json()
    except Exception:
        return None, JSONResponse({"detail": "invalid_json"}, status_code=400)
    if not isinstance(data, dict):
        return None, JSONResponse({"detail": "invalid_json"}, status_code=400)
    return data, None


def page(title: str, body: str, status: int = 200) -> HTMLResponse:
    html = (
        "<!doctype html><html lang=\"ja\"><head><meta charset=\"utf-8\">"
        f"<title>{title}</title></head><body>{body}</body></html>"
    )
    return HTMLResponse(html, status_code=status, headers=NO_STORE)


@app.get("/ready")
def ready():
    assets_ok = all((ASSET_DIR / n).is_file() for n in ASSET_NAMES)
    with db() as conn:
        approved = conn.execute("SELECT count(*) FROM lab_asset_approvals").fetchone()[0]
        unhashed = conn.execute("SELECT count(*) FROM lab_members WHERE password_hash IS NULL").fetchone()[0]
    return {
        "service": SERVICE_ID,
        "variant": VARIANT,
        "assets_ready": bool(assets_ok and approved == len(ASSET_NAMES) and ADMIN_TOKEN),
        "members_seeded": unhashed == 0,
    }


@app.get("/", response_class=HTMLResponse)
def index():
    return page("Lab Shop（教材）", "<h1>Lab Shop（架空の教材ショップ）</h1><p><a href=\"/checkout\">決済画面へ</a></p>")


@app.get("/checkout", response_class=HTMLResponse)
def checkout_page():
    data, expected = verified_asset("checkout.js")
    if data is None:
        # 修正（層2）：承認されていないスクリプトを見つけたら決済画面を止める
        return JSONResponse(INTEGRITY_FAILED, status_code=503, headers=NO_STORE)
    body = (
        "<h1>お支払い（教材・架空）</h1>"
        "<form id=\"checkout-form\" action=\"/api/checkout\" method=\"post\">"
        "<label>カード番号 <input name=\"card_number\" autocomplete=\"cc-number\"></label>"
        "<label>有効期限（月） <input name=\"exp_month\" size=\"2\"></label>"
        "<label>有効期限（年） <input name=\"exp_year\" size=\"4\"></label>"
        "<label>セキュリティコード <input name=\"cvc\" size=\"4\"></label>"
        "<button type=\"submit\">支払う（1,980円）</button>"
        "</form><p id=\"checkout-result\"></p>"
        # 修正（層2）：integrity は承認時のハッシュで固定（配信中の内容から計算し直さない）
        f"<script src=\"/static/checkout.js\" integrity=\"{expected}\" crossorigin=\"anonymous\" defer></script>"
    )
    return page("お支払い", body)


@app.get("/static/{name}")
def static_asset(name: str):
    if name not in ASSET_NAMES:
        return JSONResponse({"detail": "not_found"}, status_code=404)
    data, _expected = verified_asset(name)
    if data is None:
        return JSONResponse(INTEGRITY_FAILED, status_code=503, headers=NO_STORE)
    return Response(data, media_type="application/javascript", headers=NO_STORE)


@app.post("/api/checkout")
async def api_checkout(request: Request):
    data_ok, _ = verified_asset("checkout.js")
    if data_ok is None:
        return JSONResponse(INTEGRITY_FAILED, status_code=503, headers=NO_STORE)
    data, err = await read_json_body(request)
    if err is not None:
        return err
    card = re.sub(r"[\s-]", "", str(data.get("card_number", "")))
    try:
        amount = int(data.get("amount", 0))
    except (TypeError, ValueError):
        amount = 0
    if not re.fullmatch(r"\d{12,19}", card) or not re.fullmatch(r"\d{3,4}", str(data.get("cvc", ""))) or amount <= 0:
        return JSONResponse({"detail": "invalid_card_input"}, status_code=400)
    # 教材用の模擬決済：カード番号は保存せず、末尾4桁だけを注文に残す
    with db() as conn:
        oid = conn.execute(
            "INSERT INTO lab_orders (amount, card_last4) VALUES (%s, %s) RETURNING order_id", (amount, card[-4:])
        ).fetchone()[0]
    return JSONResponse({"status": "accepted", "order_id": oid, "last4": card[-4:]}, headers=NO_STORE)


@app.post("/api/register")
async def api_register(request: Request):
    data, err = await read_json_body(request)
    if err is not None:
        return err
    email = str(data.get("email", "")).strip().lower()
    password = str(data.get("password", ""))
    name = str(data.get("display_name", "")).strip() or "テスト 会員"
    if not EMAIL_RE.fullmatch(email) or len(password) < 10:
        return JSONResponse({"detail": "invalid_input"}, status_code=400)
    with db() as conn:
        try:
            mid = conn.execute(
                "INSERT INTO lab_members (email, display_name, password_hash) VALUES (%s, %s, %s) RETURNING member_id",
                (email, name, hash_password(password)),
            ).fetchone()[0]
        except psycopg.errors.UniqueViolation:
            return JSONResponse({"detail": "already_registered"}, status_code=409)
    return JSONResponse({"member_id": mid, "email": email}, status_code=201)


_DUMMY_HASH = hash_password(secrets.token_hex(16))


@app.post("/api/login")
async def api_login(request: Request):
    data, err = await read_json_body(request)
    if err is not None:
        return err
    email = str(data.get("email", "")).strip().lower()
    password = str(data.get("password", ""))
    with db() as conn:
        row = conn.execute("SELECT member_id, password_hash FROM lab_members WHERE email = %s", (email,)).fetchone()
        # 会員の有無で処理時間が大きく変わらないよう、見つからないときもハッシュを計算する
        ok = check_password(password, row[1] if row else _DUMMY_HASH) and row is not None
        if not ok:
            return JSONResponse({"detail": "invalid_credentials"}, status_code=401)
        token = secrets.token_urlsafe(32)
        conn.execute("INSERT INTO lab_sessions (member_id, token_hash) VALUES (%s, %s)", (row[0], token_digest(token)))
    return JSONResponse({"token": token}, headers=NO_STORE)


@app.get("/api/me")
def api_me(authorization: str | None = Header(default=None)):
    if not authorization or not authorization.startswith("Bearer "):
        return JSONResponse({"detail": "authentication_required"}, status_code=401)
    token = authorization.removeprefix("Bearer ").strip()
    with db() as conn:
        row = conn.execute(
            "SELECT m.member_id, m.email, m.display_name FROM lab_sessions s JOIN lab_members m USING (member_id) "
            "WHERE s.token_hash = %s AND s.expires_at > now()",
            (token_digest(token),),
        ).fetchone()
    if not row:
        return JSONResponse({"detail": "authentication_required"}, status_code=401)
    return JSONResponse({"member_id": row[0], "email": row[1], "display_name": row[2]}, headers=NO_STORE)


def admin_ok(given: str | None) -> bool:
    if not given or len(ADMIN_TOKEN) < 32:
        return False
    return hmac.compare_digest(given.encode("utf-8"), ADMIN_TOKEN.encode("utf-8"))


@app.get("/admin/api/assets")
def admin_list_assets(x_admin_token: str | None = Header(default=None)):
    if not admin_ok(x_admin_token):
        return JSONResponse({"detail": "admin_auth_required"}, status_code=401)
    out = []
    with db() as conn:
        for name in ASSET_NAMES:
            row = conn.execute("SELECT sri FROM lab_asset_approvals WHERE asset_name = %s", (name,)).fetchone()
            out.append({"asset": name, "approved_sri": row[0] if row else None})
    return {"assets": out}


@app.put("/admin/api/assets/{name}")
async def admin_put_asset(name: str, request: Request, x_admin_token: str | None = Header(default=None)):
    if not admin_ok(x_admin_token):
        return JSONResponse({"detail": "admin_auth_required"}, status_code=401)
    if name not in ASSET_NAMES:
        return JSONResponse({"detail": "unknown_asset"}, status_code=404)
    data = await request.body()
    if not data or len(data) > 256 * 1024:
        return JSONResponse({"detail": "invalid_asset_body"}, status_code=400)
    # 正規の更新：ファイル置換・DB 承認更新・verified_asset 読み取りを直列化し、失敗時は一時ファイルを削除する
    fd, tmp = tempfile.mkstemp(dir=str(ASSET_DIR), prefix=".upload-")
    tmp_path = pathlib.Path(tmp)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        with ASSET_LOCK:
            with psycopg.connect(DATABASE_URL) as conn:
                sri = approve_asset(conn, name, data, "admin_api")
                os.replace(tmp_path, ASSET_DIR / name)
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise
    return {"status": "updated", "asset": name, "approved_sri": sri}
