-- 教材用の架空データのみ（実在の人物・会社・カード情報ではありません）
CREATE ROLE lab_shop_app LOGIN PASSWORD 'lab_shop_app_demo_pass';

CREATE TABLE lab_members (
    member_id    SERIAL PRIMARY KEY,
    email        TEXT NOT NULL UNIQUE,
    display_name TEXT NOT NULL,
    phone        TEXT,
    address      TEXT,
    -- 脆弱性：パスワードを平文のまま保存している
    password     TEXT NOT NULL,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE lab_sessions (
    session_id SERIAL PRIMARY KEY,
    member_id  INTEGER NOT NULL REFERENCES lab_members(member_id),
    -- 脆弱性：セッショントークンをそのまま保存している（DBが漏れるとそのまま使える）
    token      TEXT NOT NULL UNIQUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE lab_orders (
    order_id   SERIAL PRIMARY KEY,
    member_id  INTEGER REFERENCES lab_members(member_id),
    amount     INTEGER NOT NULL,
    card_last4 CHAR(4) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

INSERT INTO lab_members (email, display_name, phone, address, password) VALUES
    ('yamada.taro@example.invalid', '山田 太郎', '090-0000-0011', '東京都サンプル区1-1-1', 'LabDemo-Yamada-01'),
    ('sato.hanako@example.invalid', '佐藤 花子', '090-0000-0022', '東京都サンプル区2-2-2', 'LabDemo-Sato-02');

INSERT INTO lab_orders (member_id, amount, card_last4) VALUES (1, 1980, '1111');

GRANT CONNECT ON DATABASE lab_shop TO lab_shop_app;
GRANT USAGE ON SCHEMA public TO lab_shop_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO lab_shop_app;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO lab_shop_app;
