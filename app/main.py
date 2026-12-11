"""教材用の社内業務サーバー群（架空）— 多層修正済み（solution）。

修正の要点:
  層1 ゾーン境界：ゾーンは中継機器が設定する値だけを信じる。アプリは直通ポートに出さない。
  層2 連続失敗：同一アカウントの連続ログイン失敗を原子的トランザクションで数え、しきい値に達したら期限付きでロックする。
  層3 最小権限・横移動防止：セッションはログインしたサーバーだけを扱え、割り当ての無いサーバーは拒否。
       権限変更は現在 admin のアカウントだけ（DB 関数でも検証）。DB ロールは非スーパーユーザー・最小権限。
  層4 監視記録：遠隔ログイン・ログアウト・権限変更・拒否を、資格情報を含めず lab_security_events に記録。
"""
import hashlib
import os
import secrets

import psycopg
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse
from psycopg.rows import dict_row
from pydantic import BaseModel, Field

SERVICE = "jusnity-lab-d201-ops"
VARIANT = "hardened-solution"
DATABASE_URL = os.environ["DATABASE_URL"]
LOCK_THRESHOLD = 5         # 連続失敗がこの回数に達したらロック
LOCK_DURATION_MINUTES = 15 # ロックの自動解除時間（分）
SESSION_TTL_MINUTES = 60   # セッション有効期限（分）

app = FastAPI(title="Lab Office Servers", docs_url=None, redoc_url=None, openapi_url=None)


class LoginBody(BaseModel):
    account: str = Field(max_length=64)
    password: str = Field(max_length=128)
    server: str = Field(max_length=64)


class RoleBody(BaseModel):
    account: str = Field(max_length=64)
    role: str = Field(max_length=16)


class UnlockBody(BaseModel):
    account: str = Field(max_length=64)


def db():
    return psycopg.connect(DATABASE_URL, autocommit=True, row_factory=dict_row)


def reply(status: int, content: dict) -> JSONResponse:
    return JSONResponse(status_code=status, content=content, headers={"Cache-Control": "no-store"})


def err(status: int, detail: str) -> JSONResponse:
    return reply(status, {"detail": detail})


def zone_of(request: Request) -> str:
    # 層1：ゾーンは中継機器（edge）が設定した値だけを信じる。アプリは直通ポートに出していないため
    # クライアントがこのヘッダーを自由に付けることはできない。未設定・不明は external 扱い。
    return "internal" if request.headers.get("x-lab-zone", "").strip().lower() == "internal" else "external"


def bearer(request: Request) -> str:
    h = request.headers.get("authorization", "")
    return h[7:].strip() if h.lower().startswith("bearer ") else ""


def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def session_of(c, request: Request):
    tok = bearer(request)
    if not tok:
        return None
    return c.execute("SELECT account, server FROM lab_lookup_session(%s)", (token_hash(tok),)).fetchone()


def record(c, *, account, server, kind, target_ref, result, zone):
    # 層4：資格情報（パスワード・トークン）は記録しない。
    c.execute(
        """INSERT INTO lab_security_events (account, server, event_kind, target_ref, result, source_zone)
           VALUES (%s, %s, %s, %s, %s, %s)""",
        (account, server, kind, target_ref, result, zone),
    )


@app.get("/ready")
def ready():
    with db() as c:
        n = c.execute("SELECT count(*) AS n FROM lab_accounts").fetchone()["n"]
    return {"service": SERVICE, "variant": VARIANT, "accounts_seeded": n}


PORTAL_HTML = """<!doctype html>
<html lang="ja"><head><meta charset="utf-8"><title>Lab 社内ポータル（架空）</title></head>
<body>
<h1>Lab 社内ポータル（架空）</h1>
<p id="portal-ok">お知らせ：2月の全体会議は第2水曜です（架空）。</p>
<p>社内のサーバーへの遠隔ログインは、社内の端末からだけ使えます。</p>
</body></html>
"""


@app.get("/portal/", response_class=HTMLResponse)
def portal():
    return HTMLResponse(PORTAL_HTML, headers={"Cache-Control": "no-store"})


@app.get("/portal/status")
def portal_status(request: Request):
    return reply(200, {"service": SERVICE, "zone": zone_of(request)})


@app.post("/remote/login")
def remote_login(body: LoginBody, request: Request):
    zone = zone_of(request)
    if zone != "internal":
        with db() as c:
            record(c, account=body.account, server=body.server, kind="remote_login",
                   target_ref=f"server:{body.server}", result="denied_external", zone=zone)
        return err(403, "internal_only")
    with db() as c:
        with c.transaction():
            acct_row = c.execute("SELECT account FROM lab_accounts WHERE account = %s", (body.account,)).fetchone()
            if acct_row is None:
                record(c, account=body.account, server=body.server, kind="remote_login",
                       target_ref=f"server:{body.server}", result="denied_bad_credentials", zone=zone)
                return err(401, "invalid_credentials")

            # 層2：行ロック（FOR UPDATE）で失敗回数の参照と加算を原子化し、競合を防ぐ
            c.execute(
                "INSERT INTO lab_login_failures (account, fails) VALUES (%s, 0) ON CONFLICT (account) DO NOTHING",
                (body.account,),
            )
            st = c.execute(
                """SELECT fails, locked_until,
                          (locked_until IS NOT NULL AND locked_until > now()) AS is_locked
                   FROM lab_login_failures WHERE account = %s FOR UPDATE""",
                (body.account,),
            ).fetchone()
            if st["is_locked"] or (st["locked_until"] is None and st["fails"] >= LOCK_THRESHOLD):
                record(c, account=body.account, server=body.server, kind="remote_login",
                       target_ref=f"server:{body.server}", result="denied_locked", zone=zone)
                return err(423, "account_locked")
            current_fails = 0 if st["locked_until"] is not None else st["fails"]

            acc = c.execute("SELECT account, role FROM lab_verify_login(%s, %s)", (body.account, body.password)).fetchone()
            if acc is None:
                new_fails = current_fails + 1
                if new_fails >= LOCK_THRESHOLD:
                    c.execute(
                        """UPDATE lab_login_failures
                           SET fails = %s, last_failed = now(),
                               locked_until = now() + make_interval(mins => %s)
                           WHERE account = %s""",
                        (new_fails, LOCK_DURATION_MINUTES, body.account),
                    )
                else:
                    c.execute(
                        """UPDATE lab_login_failures
                           SET fails = %s, last_failed = now(), locked_until = NULL
                           WHERE account = %s""",
                        (new_fails, body.account),
                    )
                record(c, account=body.account, server=body.server, kind="remote_login",
                       target_ref=f"server:{body.server}", result="denied_bad_credentials", zone=zone)
                return err(401, "invalid_credentials")

            if c.execute("SELECT 1 FROM lab_servers WHERE server = %s", (body.server,)).fetchone() is None:
                record(c, account=acc["account"], server=body.server, kind="remote_login",
                       target_ref=f"server:{body.server}", result="denied_unknown_server", zone=zone)
                return err(404, "unknown_server")
            # 層3：そのアカウントに割り当てられたサーバーだけログインできる
            if c.execute(
                "SELECT 1 FROM lab_account_servers WHERE account = %s AND server = %s",
                (acc["account"], body.server),
            ).fetchone() is None:
                record(c, account=acc["account"], server=body.server, kind="remote_login",
                       target_ref=f"server:{body.server}", result="denied_not_assigned", zone=zone)
                return err(403, "server_not_assigned")

            # 成功：失敗回数をリセットしてハッシュ化したトークンで期限付きセッションを発行
            c.execute("DELETE FROM lab_login_failures WHERE account = %s", (body.account,))
            token = secrets.token_hex(24)
            c.execute(
                "SELECT lab_create_session(%s, %s, %s, %s)",
                (token_hash(token), acc["account"], body.server, SESSION_TTL_MINUTES),
            )
            record(c, account=acc["account"], server=body.server, kind="remote_login",
                   target_ref=f"server:{body.server}", result="allowed", zone=zone)
    return reply(200, {"token": token, "account": acc["account"], "server": body.server, "role": acc["role"]})


@app.post("/remote/logout")
def remote_logout(request: Request):
    zone = zone_of(request)
    if zone != "internal":
        with db() as c:
            record(c, account=None, server=None, kind="remote_logout",
                   target_ref="session", result="denied_external", zone=zone)
        return err(403, "internal_only")
    with db() as c:
        sess = session_of(c, request)
        if sess is None:
            record(c, account=None, server=None, kind="remote_logout",
                   target_ref="session", result="denied_unauthenticated", zone=zone)
            return err(401, "authentication_required")
        c.execute("SELECT lab_revoke_session(%s)", (token_hash(bearer(request)),))
        record(c, account=sess["account"], server=sess["server"], kind="remote_logout",
               target_ref=f"server:{sess['server']}", result="allowed", zone=zone)
    return reply(200, {"logged_out": True})


@app.get("/remote/servers/{server}/files")
def list_files(server: str, request: Request):
    zone = zone_of(request)
    if zone != "internal":
        with db() as c:
            record(c, account=None, server=server, kind="file_access",
                   target_ref=f"server:{server}", result="denied_external", zone=zone)
        return err(403, "internal_only")
    with db() as c:
        sess = session_of(c, request)
        if sess is None:
            record(c, account=None, server=server, kind="file_access",
                   target_ref=f"server:{server}", result="denied_unauthenticated", zone=zone)
            return err(401, "authentication_required")
        # 層3：ログインしたサーバー以外、かつ割り当ての無いサーバーは読めない
        assigned = c.execute(
            "SELECT 1 FROM lab_account_servers WHERE account = %s AND server = %s",
            (sess["account"], server),
        ).fetchone()
        if sess["server"] != server or assigned is None:
            record(c, account=sess["account"], server=server, kind="file_access",
                   target_ref=f"server:{server}", result="denied_forbidden", zone=zone)
            return err(403, "forbidden_or_not_assigned")
        rows = c.execute(
            "SELECT path, category, content FROM lab_files WHERE server = %s ORDER BY path",
            (server,),
        ).fetchall()
        record(c, account=sess["account"], server=server, kind="file_access",
               target_ref=f"server:{server}", result="allowed", zone=zone)
    return reply(200, {"server": server, "files": rows})


@app.post("/remote/admin/role")
def change_role(body: RoleBody, request: Request):
    zone = zone_of(request)
    if zone != "internal":
        with db() as c:
            record(c, account=None, server=None, kind="role_change",
                   target_ref=f"account:{body.account}", result="denied_external", zone=zone)
        return err(403, "internal_only")
    with db() as c:
        sess = session_of(c, request)
        if sess is None:
            record(c, account=None, server=None, kind="role_change",
                   target_ref=f"account:{body.account}", result="denied_unauthenticated", zone=zone)
            return err(401, "authentication_required")
        # 層3：権限変更は、現在 admin のアカウントのセッションだけに許す（DB 関数でも検証）
        status = c.execute(
            "SELECT lab_set_account_role(%s, %s, %s) AS st",
            (token_hash(bearer(request)), body.account, body.role),
        ).fetchone()["st"]
        if status == "unauthenticated":
            record(c, account=None, server=None, kind="role_change",
                   target_ref=f"account:{body.account}", result="denied_unauthenticated", zone=zone)
            return err(401, "authentication_required")
        if status == "forbidden":
            record(c, account=sess["account"], server=None, kind="role_change",
                   target_ref=f"account:{body.account}", result="denied_forbidden", zone=zone)
            return err(403, "admin_required")
        if status == "invalid_role":
            record(c, account=sess["account"], server=None, kind="role_change",
                   target_ref=f"account:{body.account}", result="denied_invalid_role", zone=zone)
            return err(400, "invalid_role")
        if status == "not_found":
            record(c, account=sess["account"], server=None, kind="role_change",
                   target_ref=f"account:{body.account}", result="denied_unknown_account", zone=zone)
            return err(404, "unknown_account")
        record(c, account=sess["account"], server=None, kind="role_change",
               target_ref=f"account:{body.account}->{body.role}", result="allowed", zone=zone)
    return reply(200, {"account": body.account, "role": body.role})


@app.post("/remote/admin/unlock")
def unlock_account(body: UnlockBody, request: Request):
    zone = zone_of(request)
    if zone != "internal":
        with db() as c:
            record(c, account=None, server=None, kind="account_unlock",
                   target_ref=f"account:{body.account}", result="denied_external", zone=zone)
        return err(403, "internal_only")
    with db() as c:
        sess = session_of(c, request)
        if sess is None:
            record(c, account=None, server=None, kind="account_unlock",
                   target_ref=f"account:{body.account}", result="denied_unauthenticated", zone=zone)
            return err(401, "authentication_required")
        caller = c.execute("SELECT role FROM lab_accounts WHERE account = %s", (sess["account"],)).fetchone()
        if caller is None or caller["role"] != "admin":
            record(c, account=sess["account"], server=None, kind="account_unlock",
                   target_ref=f"account:{body.account}", result="denied_forbidden", zone=zone)
            return err(403, "admin_required")
        if c.execute("SELECT 1 FROM lab_accounts WHERE account = %s", (body.account,)).fetchone() is None:
            record(c, account=sess["account"], server=None, kind="account_unlock",
                   target_ref=f"account:{body.account}", result="denied_unknown_account", zone=zone)
            return err(404, "unknown_account")
        c.execute("DELETE FROM lab_login_failures WHERE account = %s", (body.account,))
        record(c, account=sess["account"], server=None, kind="account_unlock",
               target_ref=f"account:{body.account}", result="allowed", zone=zone)
    return reply(200, {"account": body.account, "unlocked": True})
