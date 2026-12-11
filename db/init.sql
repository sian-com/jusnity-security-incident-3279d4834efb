-- 教材用の架空データ。実在の人物・会社・認証情報ではない。
-- solution：アプリ用ロールを非スーパーユーザーにし、必要な最小権限だけを与える。
CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- 層3：アプリ（社内業務サーバー群）が DB に接続するロールは非スーパーユーザー
CREATE ROLE lab_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE PASSWORD 'lab_app_demo_pass';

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

CREATE TABLE lab_account_servers (
    account text NOT NULL REFERENCES lab_accounts (account),
    server  text NOT NULL REFERENCES lab_servers (server),
    PRIMARY KEY (account, server)
);

CREATE TABLE lab_sessions (
    token      text PRIMARY KEY,
    account    text NOT NULL REFERENCES lab_accounts (account),
    server     text NOT NULL REFERENCES lab_servers (server),
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL DEFAULT (now() + interval '1 hour')
);

-- 層2：連続ログイン失敗の回数とロック期限を数える表
CREATE TABLE lab_login_failures (
    account      text PRIMARY KEY REFERENCES lab_accounts (account),
    fails        integer NOT NULL DEFAULT 0,
    last_failed  timestamptz NOT NULL DEFAULT now(),
    locked_until timestamptz
);

CREATE TABLE lab_files (
    file_id  serial PRIMARY KEY,
    server   text NOT NULL REFERENCES lab_servers (server),
    path     text NOT NULL,
    category text NOT NULL,
    content  text NOT NULL
);

-- 層4：監視・記録用の表（追記のみ）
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

-- 層3：password_hash や全セッション token をアプリ側へ直接公開せず、DB 関数で検証・操作する
CREATE OR REPLACE FUNCTION lab_verify_login(p_account text, p_password text)
RETURNS TABLE (account text, role text)
LANGUAGE sql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
    SELECT a.account, a.role
    FROM lab_accounts a
    WHERE a.account = p_account
      AND a.password_hash = crypt(p_password, a.password_hash);
$$;

CREATE OR REPLACE FUNCTION lab_create_session(
    p_token_hash text,
    p_account text,
    p_server text,
    p_ttl_minutes integer DEFAULT 60
)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
BEGIN
    DELETE FROM lab_sessions WHERE expires_at <= now();
    INSERT INTO lab_sessions (token, account, server, expires_at)
    VALUES (p_token_hash, p_account, p_server, now() + make_interval(mins => p_ttl_minutes));
END;
$$;

CREATE OR REPLACE FUNCTION lab_lookup_session(p_token_hash text)
RETURNS TABLE (account text, server text)
LANGUAGE sql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
    SELECT s.account, s.server
    FROM lab_sessions s
    WHERE s.token = p_token_hash
      AND s.expires_at > now();
$$;

CREATE OR REPLACE FUNCTION lab_revoke_session(p_token_hash text)
RETURNS boolean
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
BEGIN
    DELETE FROM lab_sessions WHERE token = p_token_hash;
    RETURN FOUND;
END;
$$;

-- 層3：権限変更は DB 側でも「有効な admin セッションであること」を検証する
CREATE OR REPLACE FUNCTION lab_set_account_role(
    p_caller_token_hash text,
    p_target_account text,
    p_new_role text
)
RETURNS text
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
DECLARE
    v_caller text;
    v_caller_role text;
    v_old_role text;
BEGIN
    SELECT s.account INTO v_caller
    FROM lab_sessions s
    WHERE s.token = p_caller_token_hash
      AND s.expires_at > now();
    IF v_caller IS NULL THEN
        RETURN 'unauthenticated';
    END IF;

    SELECT a.role INTO v_caller_role
    FROM lab_accounts a
    WHERE a.account = v_caller;
    IF v_caller_role IS DISTINCT FROM 'admin' THEN
        RETURN 'forbidden';
    END IF;

    IF p_new_role NOT IN ('staff', 'admin') THEN
        RETURN 'invalid_role';
    END IF;

    SELECT a.role INTO v_old_role
    FROM lab_accounts a
    WHERE a.account = p_target_account;
    IF v_old_role IS NULL THEN
        RETURN 'not_found';
    END IF;

    UPDATE lab_accounts SET role = p_new_role WHERE account = p_target_account;
    IF v_old_role IS DISTINCT FROM p_new_role THEN
        DELETE FROM lab_sessions WHERE account = p_target_account;
    END IF;
    RETURN 'ok';
END;
$$;

-- 層3：最小権限。アプリは業務に必要な表・列・関数だけを使える。
GRANT USAGE ON SCHEMA public TO lab_app;
GRANT SELECT ON lab_servers, lab_account_servers, lab_files TO lab_app;
-- password_hash 列は読ませず、role の直接 UPDATE も許可しない
GRANT SELECT (account, display_name, role) ON lab_accounts TO lab_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON lab_login_failures TO lab_app;
-- 層4：記録表は追記のみ（書き換え・削除は許さない＝改ざん防止）
GRANT INSERT ON lab_security_events TO lab_app;
GRANT USAGE ON SEQUENCE lab_security_events_event_id_seq TO lab_app;

-- PUBLIC および lab_app への不要な付与を外す
REVOKE ALL ON lab_accounts, lab_sessions, lab_security_events FROM PUBLIC;
REVOKE ALL ON FUNCTION lab_verify_login(text, text),
    lab_create_session(text, text, text, integer),
    lab_lookup_session(text),
    lab_revoke_session(text),
    lab_set_account_role(text, text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION lab_verify_login(text, text),
    lab_create_session(text, text, text, integer),
    lab_lookup_session(text),
    lab_revoke_session(text),
    lab_set_account_role(text, text, text) TO lab_app;
