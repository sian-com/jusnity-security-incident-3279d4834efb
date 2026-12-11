#!/usr/bin/env bash
# solution（多層修正済み）で、4つの層が直っていることを層ごとに確かめる。
# どれか1層でも main の状態に戻すと、この検査は終了コード 1 で落ちる。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-24660}"              # 外部側の入口（ゾーン external）
INT_PORT="${LAB_INTERNAL_PORT:-24661}" # 内部側の入口（ゾーン internal）
EXT="http://127.0.0.1:${PORT}"
INT="http://127.0.0.1:${INT_PORT}"
SERVICE_ID="jusnity-lab-d201-ops"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

fail() { echo "FAIL: $*" >&2; exit 1; }

psql_pg() {
  docker compose exec -T db psql -U postgres -d lab_office -t -A -q -c "$1"
}

jpost() { # jpost <base> <path> <json> [header...]
  local base="$1" path="$2" json="$3"; shift 3
  curl -s -o "$TMP_DIR/body.json" -w '%{http_code}' -m 6 -X POST \
    -H 'Content-Type: application/json' "$@" --data "$json" "${base}${path}"
}

jget() { # jget <base> <path> [header...]
  local base="$1" path="$2"; shift 2
  curl -s -o "$TMP_DIR/body.json" -w '%{http_code}' -m 6 "$@" "${base}${path}"
}

echo "=== [0] Waiting for hardened-solution on ${INT}/ready ==="
ready_ok=0
for _ in $(seq 1 40); do
  resp="$(curl -fsS -m 2 "${INT}/ready" 2>/dev/null || true)"
  if printf '%s' "$resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")==sys.argv[1] and d.get("variant")=="hardened-solution" else 1)' "$SERVICE_ID" 2>/dev/null; then
    ready_ok=1; break
  fi
  sleep 1
done
[[ "$ready_ok" -eq 1 ]] || { echo "ERROR: hardened-solution not ready on ${INT}" >&2; exit 1; }

# 冪等化：テスト用の状態（失敗回数・セッション）を postgres 側でリセット
psql_pg "DELETE FROM lab_login_failures; DELETE FROM lab_sessions;" >/dev/null
start_max="$(psql_pg "SELECT coalesce(max(event_id),0) FROM lab_security_events;")"
[[ "$start_max" =~ ^[0-9]+$ ]] || fail "could not read event baseline (got '${start_max}')"

echo "=== [1] Zone boundary: edge sets the zone; client cannot spoof it; app has no direct host port ==="
# 外部側の入口に internal を名乗っても、中継機器が external に上書きするので遠隔ログインは拒否
code="$(jpost "$EXT" /remote/login '{"account":"lab_staff01","password":"Staff01-Lab-Pass!","server":"file-srv-01"}' -H 'X-Lab-Zone: internal')"
[[ "$code" == "403" ]] || fail "[1] spoofed X-Lab-Zone via external edge should be 403, got ${code}"
python3 - "$TMP_DIR/body.json" <<'PY'
import json,pathlib,sys
d=json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
if d!={"detail":"internal_only"}: sys.exit(f"FAIL: unexpected 403 body {d}")
PY
code="$(jget "$EXT" /portal/status -H 'X-Lab-Zone: internal')"
[[ "$code" == "200" ]] || fail "[1] /portal/status should be 200, got ${code}"
python3 - "$TMP_DIR/body.json" <<'PY'
import json,pathlib,sys
d=json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
if d.get("zone")!="external": sys.exit(f"FAIL: external edge must report zone=external even when spoofed, got {d}")
PY
# 内部側の入口からは遠隔ログインが通る（正常系）
code="$(jpost "$INT" /remote/login '{"account":"lab_staff01","password":"Staff01-Lab-Pass!","server":"file-srv-01"}')"
[[ "$code" == "200" ]] || fail "[1] internal-gateway login should be 200, got ${code}"
# app はホストに直接出していない（直通ポートが閉じている）
app_cid="$(docker compose ps -q app)"
[[ -n "$app_cid" ]] || fail "[1] app container not found"
app_ports="$(docker inspect -f '{{json .NetworkSettings.Ports}}' "$app_cid")"
python3 - "$app_ports" <<'PY'
import json,sys
p=json.loads(sys.argv[1])
pub=[k for k,v in p.items() if v]
if pub: sys.exit(f"FAIL: app must not publish host ports, found {pub}")
PY
echo "PASS [1]: edge fixes the zone, spoofed header is ignored, internal login works, and app has no direct host port."

echo "=== [2] Lockout: repeated failed logins lock the account; other accounts are unaffected ==="
for i in 1 2 3 4 5; do
  code="$(jpost "$INT" /remote/login '{"account":"lab_ops","password":"nope","server":"file-srv-01"}')"
  [[ "$code" == "401" ]] || fail "[2] wrong attempt #${i} should be 401, got ${code}"
done
# ロック後は、正しいパスワードでも拒否される
code="$(jpost "$INT" /remote/login '{"account":"lab_ops","password":"summer2026","server":"file-srv-01"}')"
[[ "$code" == "423" ]] || fail "[2] after 5 failures the correct password should be locked (423), got ${code}"
python3 - "$TMP_DIR/body.json" <<'PY'
import json,pathlib,sys
d=json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
if d!={"detail":"account_locked"}: sys.exit(f"FAIL: unexpected lock body {d}")
PY
# 別のアカウントは巻き添えにならない（正常系）
code="$(jpost "$INT" /remote/login '{"account":"lab_hr01","password":"Hr01-Lab-Pass!","server":"hr-srv-03"}')"
[[ "$code" == "200" ]] || fail "[2] a different account must still log in (200), got ${code}"
hr_token="$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["token"])' "$TMP_DIR/body.json")"
[[ -n "$hr_token" ]] || fail "[2] could not obtain lab_hr01 token"
echo "PASS [2]: lab_ops locked after 5 failures, lab_hr01 unaffected."

echo "=== [3] Least privilege & lateral movement: session scope, admin-only role API, non-superuser DB ==="
# lab_hr01 のセッション（hr-srv-03）で割り当て済みの hr-srv-03 は読める（正常系）
code="$(jget "$INT" /remote/servers/hr-srv-03/files -H "Authorization: Bearer ${hr_token}")"
[[ "$code" == "200" ]] || fail "[3] assigned server read should be 200, got ${code}"
grep -q "鈴木 一郎" "$TMP_DIR/body.json" || fail "[3] expected hr-srv-03 content for assigned session"
# 同じセッションで別サーバー（file-srv-01：割り当てはあるがセッション外）は拒否
code="$(jget "$INT" /remote/servers/file-srv-01/files -H "Authorization: Bearer ${hr_token}")"
[[ "$code" == "403" ]] || fail "[3] cross-server read (session scope) should be 403, got ${code}"
# 未割り当てのサーバー（sales-srv-02）も拒否
code="$(jget "$INT" /remote/servers/sales-srv-02/files -H "Authorization: Bearer ${hr_token}")"
[[ "$code" == "403" ]] || fail "[3] unassigned server read should be 403, got ${code}"
# 未認証も拒否
code="$(jget "$INT" /remote/servers/hr-srv-03/files)"
[[ "$code" == "401" ]] || fail "[3] unauthenticated file read should be 401, got ${code}"
# staff セッションは権限変更 API を使えない
code="$(jpost "$INT" /remote/admin/role '{"account":"lab_ops","role":"admin"}' -H "Authorization: Bearer ${hr_token}")"
[[ "$code" == "403" ]] || fail "[3] staff session calling role API should be 403, got ${code}"
# admin セッションは権限変更ができる（正常系）
code="$(jpost "$INT" /remote/login '{"account":"lab_admin","password":"Admin-Lab-Pass-9x!","server":"file-srv-01"}')"
[[ "$code" == "200" ]] || fail "[3] admin login should be 200, got ${code}"
adm_token="$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["token"])' "$TMP_DIR/body.json")"
code="$(jpost "$INT" /remote/admin/role '{"account":"lab_staff01","role":"staff"}' -H "Authorization: Bearer ${adm_token}")"
[[ "$code" == "200" ]] || fail "[3] admin session role change should be 200, got ${code}"

# DB 最小権限：非スーパーユーザーかつ、記録表の書き換え・削除や会員行の削除が 42501
docker compose exec -T app python3 - <<'PY'
import os,sys,psycopg
checks=[
  ("delete_events","DELETE FROM lab_security_events"),
  ("update_events","UPDATE lab_security_events SET result='allowed'"),
  ("delete_account","DELETE FROM lab_accounts WHERE account='lab_admin'"),
  ("delete_file","DELETE FROM lab_files WHERE file_id=1"),
]
with psycopg.connect(os.environ["DATABASE_URL"],autocommit=True) as conn:
    if conn.execute("SELECT usesuper FROM pg_user WHERE usename=current_user").fetchone()[0] is not False:
        sys.exit("FAIL: app DB role is still superuser")
    for name,sql in checks:
        try:
            with conn.cursor() as cur:
                cur.execute("BEGIN READ WRITE"); cur.execute(sql); cur.execute("ROLLBACK")
            sys.exit(f"FAIL: {name} unexpectedly allowed")
        except psycopg.Error as e:
            try: conn.execute("ROLLBACK")
            except Exception: pass
            if e.sqlstate!="42501":
                sys.exit(f"FAIL: {name} wrong sqlstate {e.sqlstate}")
print("db-priv ok")
PY
echo "PASS [3]: session-scoped reads, admin-only role API, and non-superuser DB with append-only audit."

echo "=== [4] Monitoring: logins, role changes, and denials recorded without secrets ==="
rows_json="$(psql_pg "SELECT coalesce(json_agg(t)::text,'[]') FROM (SELECT account,server,event_kind,target_ref,result,source_zone FROM lab_security_events WHERE event_id > ${start_max} ORDER BY event_id) t;")"
printf '%s' "$rows_json" > "$TMP_DIR/events.json"
python3 - "$TMP_DIR/events.json" <<'PY'
import json,pathlib,sys
raw=pathlib.Path(sys.argv[1]).read_text(encoding="utf-8").strip() or "[]"
rows=json.loads(raw)
if len(rows)<6: sys.exit(f"FAIL: expected several audit rows, got {len(rows)}")
results=[r["result"] for r in rows]
if not any(r=="allowed" for r in results): sys.exit("FAIL: no allowed events recorded")
if not any(r.startswith("denied") for r in results): sys.exit("FAIL: no denied events recorded")
kinds=set(r["event_kind"] for r in rows)
for k in ("remote_login","file_access","role_change"):
    if k not in kinds: sys.exit(f"FAIL: missing event_kind {k} (got {kinds})")
for secret in ("summer2026","Staff01-Lab-Pass!","Hr01-Lab-Pass!","Admin-Lab-Pass-9x!"):
    if secret in raw: sys.exit(f"FAIL: credential '{secret}' leaked into audit log")
# トークンらしい48桁の16進が記録に混ざっていないこと
import re
if re.search(r"[0-9a-f]{48}", raw): sys.exit("FAIL: a session token leaked into audit log")
print(f"audit rows={len(rows)} kinds={sorted(kinds)}")
PY
echo "PASS [4]: allowed and denied events for logins/files/role changes recorded without credentials or tokens."

echo "ALL FIXED VERIFICATION CHECKS PASSED"
