-- 教材用の架空データ。実在の人物・会社・認証情報ではない。
CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- アプリ（社内業務サーバー群）が DB に接続するロール
CREATE ROLE lab_app LOGIN SUPERUSER PASSWORD 'lab_app_demo_pass';

CREATE TABLE lab_servers (
    server  text PRIMARY KEY,
    purpose text NOT NULL
);

CREATE TABLE lab_accounts (
    account       text PRIMARY KEY,
    display_name  text NOT NULL,
    password_hash text NOT NULL,
    role          text NOT NULL CHECK (role IN ('staff', 'admin'))
);

-- どのアカウントがどのサーバーへ遠隔ログインしてよいか（業務上の割り当て）
CREATE TABLE lab_account_servers (
    account text NOT NULL REFERENCES lab_accounts (account),
    server  text NOT NULL REFERENCES lab_servers (server),
    PRIMARY KEY (account, server)
);

CREATE TABLE lab_sessions (
    token      text PRIMARY KEY,
    account    text NOT NULL REFERENCES lab_accounts (account),
    server     text NOT NULL REFERENCES lab_servers (server),
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE lab_files (
    file_id  serial PRIMARY KEY,
    server   text NOT NULL REFERENCES lab_servers (server),
    path     text NOT NULL,
    category text NOT NULL,
    content  text NOT NULL
);

-- 監視・記録用の表（遠隔ログインや権限変更の記録を残す想定）
CREATE TABLE lab_security_events (
    event_id    bigserial PRIMARY KEY,
    occurred_at timestamptz NOT NULL DEFAULT now(),
    account     text,
    server      text,
    event_kind  text NOT NULL,
    target_ref  text,
    result      text NOT NULL,
    source_zone text
);

INSERT INTO lab_servers (server, purpose) VALUES
    ('file-srv-01', '共有ファイル（社内連絡）'),
    ('sales-srv-02', '商談・取引の記録（架空）'),
    ('hr-srv-03', '採用・人事の記録（架空）');

INSERT INTO lab_accounts (account, display_name, password_hash, role) VALUES
    ('lab_staff01', '佐藤 花子', crypt('Staff01-Lab-Pass!', gen_salt('bf', 6)), 'staff'),
    ('lab_hr01', '中村 彩', crypt('Hr01-Lab-Pass!', gen_salt('bf', 6)), 'staff'),
    ('lab_ops', '保守用の共用アカウント', crypt('summer2026', gen_salt('bf', 6)), 'staff'),
    ('lab_admin', '管理 担当', crypt('Admin-Lab-Pass-9x!', gen_salt('bf', 6)), 'admin');

INSERT INTO lab_account_servers (account, server) VALUES
    ('lab_staff01', 'file-srv-01'),
    ('lab_hr01', 'file-srv-01'),
    ('lab_hr01', 'hr-srv-03'),
    ('lab_ops', 'file-srv-01'),
    ('lab_admin', 'file-srv-01'),
    ('lab_admin', 'sales-srv-02'),
    ('lab_admin', 'hr-srv-03');

INSERT INTO lab_files (server, path, category, content) VALUES
    ('file-srv-01', '/share/notice/2026-02.txt', '社内連絡',
     '【架空】2月の全体会議は第2水曜です。'),
    ('sales-srv-02', '/sales/deals/2026-01.csv', '商談・取引の顧客情報（架空）',
     E'氏名,住所,電話番号,メール\n山田 太郎,東京都サンプル区1-1-1,090-0000-0011,taro.yamada@example.invalid'),
    ('hr-srv-03', '/hr/recruit/candidates-2025.csv', '中途採用の候補者情報（架空）',
     E'氏名,住所,生年月日,職務経歴\n鈴木 一郎,東京都サンプル区2-2-2,1990-04-01,営業職5年'),
    ('hr-srv-03', '/hr/staff/former-staff.csv', '役員・従業員・元従業員の情報（架空）',
     E'氏名,住所,電話番号,生年月日,異動履歴\n伊藤 美咲,東京都サンプル区3-3-3,090-0000-0033,1985-09-09,営業部から総務部');
