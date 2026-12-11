"""教材用の架空ショップ（決済画面のスクリプト改ざんを学ぶためのラボ / vulnerable-main）。

実在のサービスの実装を写したものではありません。データはすべて架空です。
"""
import hashlib
import os
import pathlib
import re
import secrets
import shutil
from contextlib import asynccontextmanager

import psycopg
from fastapi import FastAPI, Header, Request
from fastapi.responses import HTMLResponse, JSONResponse

SERVICE_ID = "jusnity-checkout-lab-d186"
VARIANT = "vulnerable-main"
DATABASE_URL = os.environ["DATABASE_URL"]
# 脆弱性（層1）：管理APIのトークンが配布時の既定値のまま、公開口からも届く
ADMIN_TOKEN = os.environ.get("LAB_ADMIN_TOKEN", "lab-admin-default")
BUNDLED_ASSETS = pathlib.Path("/app/assets")
ASSET_DIR = pathlib.Path(os.environ.get("LAB_ASSET_DIR", "/srv/lab-assets"))
ASSET_NAMES = ("checkout.js",)
EMAIL_RE = re.compile(r"^[A-Za-z0-9._+-]{1,64}@[A-Za-z0-9.-]{1,120}$")


def db():
    return psycopg.connect(DATABASE_URL, autocommit=True)


@asynccontextmanager
async def lifespan(_app):
    ASSET_DIR.mkdir(parents=True, exist_ok=True)
    for name in ASSET_NAMES:
        shutil.copyfile(BUNDLED_ASSETS / name, ASSET_DIR / name)
    yield


app = FastAPI(lifespan=lifespan)


def page(title: str, body: str, status: int = 200) -> HTMLResponse:
    html = (
        "<!doctype html><html lang=\"ja\"><head><meta charset=\"utf-8\">"
        f"<title>{title}</title></head><body>{body}</body></html>"
    )
    return HTMLResponse(html, status_code=status)


@app.get("/ready")
def ready():
    assets_ok = all((ASSET_DIR / n).is_file() for n in ASSET_NAMES)
    with db() as conn:
        members = conn.execute("SELECT count(*) FROM lab_members").fetchone()[0]
    return {"service": SERVICE_ID, "variant": VARIANT, "assets_ready": assets_ok, "members_seeded": members >= 2}


@app.get("/", response_class=HTMLResponse)
def index():
    return page("Lab Shop（教材）", "<h1>Lab Shop（架空の教材ショップ）</h1><p><a href=\"/checkout\">決済画面へ</a></p>")


@app.get("/checkout", response_class=HTMLResponse)
def checkout_page():
    body = (
        "<h1>お支払い（教材・架空）</h1>"
        "<form id=\"checkout-form\" action=\"/api/checkout\" method=\"post\">"
        "<label>カード番号 <input name=\"card_number\" autocomplete=\"cc-number\"></label>"
        "<label>有効期限（月） <input name=\"exp_month\" size=\"2\"></label>"
        "<label>有効期限（年） <input name=\"exp_year\" size=\"4\"></label>"
        "<label>セキュリティコード <input name=\"cvc\" size=\"4\"></label>"
        "<button type=\"submit\">支払う（1,980円）</button>"
        "</form><p id=\"checkout-result\"></p>"
        # 脆弱性（層2）：配信するスクリプトの完全性を確かめていない（integrity も照合もない）
        "<script src=\"/static/checkout.js\" defer></script>"
    )
    return page("お支払い", body)


@app.post("/api/checkout")
async def api_checkout(request: Request):
    try:
        data = await request.json()
    except Exception:
        return JSONResponse({"detail": "invalid_json"}, status_code=400)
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
    return {"status": "accepted", "order_id": oid, "last4": card[-4:]}


@app.post("/api/register")
async def api_register(request: Request):
    try:
        data = await request.json()
    except Exception:
        return JSONResponse({"detail": "invalid_json"}, status_code=400)
    email = str(data.get("email", "")).strip().lower()
    password = str(data.get("password", ""))
    name = str(data.get("display_name", "")).strip() or "テスト 会員"
    if not EMAIL_RE.fullmatch(email) or len(password) < 10:
        return JSONResponse({"detail": "invalid_input"}, status_code=400)
    with db() as conn:
        try:
            mid = conn.execute(
                # 脆弱性（層4）：パスワードを平文で保存
                "INSERT INTO lab_members (email, display_name, password) VALUES (%s, %s, %s) RETURNING member_id",
                (email, name, password),
            ).fetchone()[0]
        except psycopg.errors.UniqueViolation:
            return JSONResponse({"detail": "already_registered"}, status_code=409)
    return JSONResponse({"member_id": mid, "email": email}, status_code=201)


@app.post("/api/login")
async def api_login(request: Request):
    try:
        data = await request.json()
    except Exception:
        return JSONResponse({"detail": "invalid_json"}, status_code=400)
    email = str(data.get("email", "")).strip().lower()
    password = str(data.get("password", ""))
    with db() as conn:
        row = conn.execute("SELECT member_id, password FROM lab_members WHERE email = %s", (email,)).fetchone()
        if not row or row[1] != password:
            return JSONResponse({"detail": "invalid_credentials"}, status_code=401)
        token = secrets.token_urlsafe(32)
        # 脆弱性（層4）：セッショントークンをそのまま保存
        conn.execute("INSERT INTO lab_sessions (member_id, token) VALUES (%s, %s)", (row[0], token))
    return {"token": token}


@app.get("/api/me")
def api_me(authorization: str | None = Header(default=None)):
    if not authorization or not authorization.startswith("Bearer "):
        return JSONResponse({"detail": "authentication_required"}, status_code=401)
    token = authorization.removeprefix("Bearer ").strip()
    with db() as conn:
        row = conn.execute(
            "SELECT m.member_id, m.email, m.display_name FROM lab_sessions s JOIN lab_members m USING (member_id) "
            "WHERE s.token = %s",
            (token,),
        ).fetchone()
    if not row:
        return JSONResponse({"detail": "authentication_required"}, status_code=401)
    return {"member_id": row[0], "email": row[1], "display_name": row[2]}


@app.get("/admin/api/assets")
def admin_list_assets(x_admin_token: str | None = Header(default=None)):
    if x_admin_token != ADMIN_TOKEN:
        return JSONResponse({"detail": "admin_auth_required"}, status_code=401)
    out = []
    for name in ASSET_NAMES:
        data = (ASSET_DIR / name).read_bytes()
        out.append({"asset": name, "sha256": hashlib.sha256(data).hexdigest(), "bytes": len(data)})
    return {"assets": out}


@app.put("/admin/api/assets/{name}")
async def admin_put_asset(name: str, request: Request, x_admin_token: str | None = Header(default=None)):
    # 脆弱性（層1）：既定値のトークンを知っていれば、誰でも決済画面のスクリプトを差し替えられる
    if x_admin_token != ADMIN_TOKEN:
        return JSONResponse({"detail": "admin_auth_required"}, status_code=401)
    if name not in ASSET_NAMES:
        return JSONResponse({"detail": "unknown_asset"}, status_code=404)
    data = await request.body()
    if not data or len(data) > 256 * 1024:
        return JSONResponse({"detail": "invalid_asset_body"}, status_code=400)
    (ASSET_DIR / name).write_bytes(data)
    return {"status": "updated", "asset": name, "sha256": hashlib.sha256(data).hexdigest()}
