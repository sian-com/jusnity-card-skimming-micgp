-- 教材用の架空データのみ（実在の人物・会社・カード情報ではありません）
CREATE ROLE lab_shop_app LOGIN PASSWORD 'lab_shop_app_demo_pass';

CREATE TABLE lab_members (
    member_id     SERIAL PRIMARY KEY,
    email         TEXT NOT NULL UNIQUE,
    display_name  TEXT NOT NULL,
    phone         TEXT,
    address       TEXT,
    -- 修正（層4）：ソルト付き PBKDF2 のハッシュだけを保存する（形式 pbkdf2_sha256$<回数>$<salt>$<hash>）。
    -- デモ会員の初期値は空にしておき、アプリの起動時にハッシュで入れる（平文を DB に置かない）
    password_hash TEXT,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE lab_sessions (
    session_id SERIAL PRIMARY KEY,
    member_id  INTEGER NOT NULL REFERENCES lab_members(member_id),
    -- 修正（層4）：トークンそのものではなく SHA-256 の値だけを保存し、24時間の有効期限を持たせる
    token_hash CHAR(64) NOT NULL UNIQUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at TIMESTAMPTZ NOT NULL DEFAULT now() + interval '24 hours'
);

CREATE TABLE lab_orders (
    order_id   SERIAL PRIMARY KEY,
    member_id  INTEGER REFERENCES lab_members(member_id),
    amount     INTEGER NOT NULL,
    card_last4 CHAR(4) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 修正（層2）：決済画面に読み込ませてよいスクリプトの承認済みハッシュ
CREATE TABLE lab_asset_approvals (
    asset_name  TEXT PRIMARY KEY,
    sri         TEXT NOT NULL,
    approved_by TEXT NOT NULL,
    approved_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- 修正（層2）：承認済みハッシュと違う内容を見つけた記録（同じ内容は1回だけ記録する）
CREATE TABLE lab_integrity_alerts (
    alert_id     SERIAL PRIMARY KEY,
    asset_name   TEXT NOT NULL,
    expected_sri TEXT,
    observed_sri TEXT NOT NULL,
    detected_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (asset_name, observed_sri)
);

INSERT INTO lab_members (email, display_name, phone, address, password_hash) VALUES
    ('yamada.taro@example.invalid', '山田 太郎', '090-0000-0011', '東京都サンプル区1-1-1', NULL),
    ('sato.hanako@example.invalid', '佐藤 花子', '090-0000-0022', '東京都サンプル区2-2-2', NULL);

INSERT INTO lab_orders (member_id, amount, card_last4) VALUES (1, 1980, '1111');

GRANT CONNECT ON DATABASE lab_shop TO lab_shop_app;
GRANT USAGE ON SCHEMA public TO lab_shop_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO lab_shop_app;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO lab_shop_app;
