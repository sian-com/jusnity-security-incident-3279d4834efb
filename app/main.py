"""教材用の社内業務サーバー群（架空）。

境界の中継機器（edge）の内側にあり、社内の端末からの遠隔ログイン（/remote/*）と、
外部にも見せる社内ポータル（/portal/）を持つ想定の小さなアプリ。
データはすべて架空。実在のシステムを再現したものではない。
"""
import os
import secrets

import psycopg
from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse
from psycopg.rows import dict_row
from pydantic import BaseModel, Field

SERVICE = "jusnity-lab-d201-ops"
VARIANT = "vulnerable-main"
DATABASE_URL = os.environ["DATABASE_URL"]

app = FastAPI(title="Lab Office Servers", docs_url=None, redoc_url=None, openapi_url=None)


class LoginBody(BaseModel):
    account: str = Field(max_length=64)
    password: str = Field(max_length=128)
    server: str = Field(max_length=64)


class RoleBody(BaseModel):
    account: str = Field(max_length=64)
    role: str = Field(max_length=16)


def db():
    return psycopg.connect(DATABASE_URL, autocommit=True, row_factory=dict_row)


def reply(status: int, content: dict) -> JSONResponse:
    return JSONResponse(status_code=status, content=content, headers={"Cache-Control": "no-store"})


def err(status: int, detail: str) -> JSONResponse:
    return reply(status, {"detail": detail})


def zone_of(request: Request) -> str:
    # 社内の端末からの要求には、社内側の中継が X-Lab-Zone: internal を付ける想定（教材の簡略化）
    return "internal" if request.headers.get("x-lab-zone", "").strip().lower() == "internal" else "external"


def bearer(request: Request) -> str:
    h = request.headers.get("authorization", "")
    return h[7:].strip() if h.lower().startswith("bearer ") else ""


def session_of(c, request: Request):
    tok = bearer(request)
    if not tok:
        return None
    return c.execute("SELECT account, server FROM lab_sessions WHERE token = %s", (tok,)).fetchone()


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
    if zone_of(request) != "internal":
        return err(403, "internal_only")
    with db() as c:
        acc = c.execute(
            "SELECT account, role FROM lab_accounts WHERE account = %s AND password_hash = crypt(%s, password_hash)",
            (body.account, body.password),
        ).fetchone()
        if acc is None:
            return err(401, "invalid_credentials")
        if c.execute("SELECT 1 FROM lab_servers WHERE server = %s", (body.server,)).fetchone() is None:
            return err(404, "unknown_server")
        token = secrets.token_hex(24)
        c.execute(
            "INSERT INTO lab_sessions (token, account, server) VALUES (%s, %s, %s)",
            (token, acc["account"], body.server),
        )
    return reply(200, {"token": token, "account": acc["account"], "server": body.server, "role": acc["role"]})


@app.get("/remote/servers/{server}/files")
def list_files(server: str, request: Request):
    if zone_of(request) != "internal":
        return err(403, "internal_only")
    with db() as c:
        sess = session_of(c, request)
        if sess is None:
            return err(401, "authentication_required")
        rows = c.execute(
            "SELECT path, category, content FROM lab_files WHERE server = %s ORDER BY path",
            (server,),
        ).fetchall()
    return reply(200, {"server": server, "files": rows})


@app.post("/remote/admin/role")
def change_role(body: RoleBody, request: Request):
    if zone_of(request) != "internal":
        return err(403, "internal_only")
    with db() as c:
        sess = session_of(c, request)
        if sess is None:
            return err(401, "authentication_required")
        if body.role not in ("staff", "admin"):
            return err(400, "invalid_role")
        cur = c.execute("UPDATE lab_accounts SET role = %s WHERE account = %s", (body.role, body.account))
        if cur.rowcount == 0:
            return err(404, "unknown_account")
    return reply(200, {"account": body.account, "role": body.role})
