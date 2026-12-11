import hashlib
import hmac
import os
import time
from pathlib import Path
from typing import Optional

from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, PlainTextResponse
from pydantic import BaseModel

from database import get_connection, init_db
from encryptor import OUTPUT_ENC_PATH, compile_and_encrypt

app = FastAPI(title="AF TUNNEL Management Backend", version="2.0.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

ADMIN_USERNAME = os.getenv("AF_ADMIN_USER", "asta")
ADMIN_PASSWORD = os.getenv("AF_ADMIN_PASS", "af_tunnel_2026")
TOKEN_SECRET = os.getenv("AF_TOKEN_SECRET", "AF_TUNNEL_ADMIN_TOKEN_2026!").encode()
STATIC_DIR = Path(__file__).resolve().parent / "static"


@app.on_event("startup")
def on_startup() -> None:
    init_db()
    if not OUTPUT_ENC_PATH.exists():
        compile_and_encrypt()


class LoginRequest(BaseModel):
    username: str
    password: str


class ServerPayload(BaseModel):
    id: Optional[int] = None
    name: str
    host: str
    port: str = "443"
    protocol: str = "VLESS"
    flag: str = "eu"
    category: str = "v2ray_servers"
    username: Optional[str] = None
    password: Optional[str] = None
    path: Optional[str] = None
    uuid: Optional[str] = None


class HostPayload(BaseModel):
    id: Optional[int] = None
    name: str
    sni: str
    type: str = "sni"
    category: str = "etisalat_line"


class VersionPayload(BaseModel):
    min_version: str
    latest_version: str
    force_update: bool = False


class NotificationPayload(BaseModel):
    title: str
    body: str


class BlockUserPayload(BaseModel):
    device_id: str
    reason: str = "Blocked by admin"


def _make_token(username: str) -> str:
    expiry = int(time.time()) + 86400
    payload = f"{username}:{expiry}"
    sig = hmac.new(TOKEN_SECRET, payload.encode(), hashlib.sha256).hexdigest()
    return f"{payload}:{sig}"


def _verify_admin(authorization: Optional[str] = Header(default=None)) -> str:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Missing admin token")
    token = authorization.removeprefix("Bearer ").strip()
    parts = token.split(":")
    if len(parts) != 3:
        raise HTTPException(status_code=401, detail="Invalid token format")
    username, expiry_str, sig = parts
    expected_sig = hmac.new(
        TOKEN_SECRET, f"{username}:{expiry_str}".encode(), hashlib.sha256
    ).hexdigest()
    if not hmac.compare_digest(sig, expected_sig):
        raise HTTPException(status_code=401, detail="Invalid token signature")
    if int(expiry_str) < int(time.time()):
        raise HTTPException(status_code=401, detail="Token expired")
    return username


@app.get("/")
def serve_dashboard():
    return FileResponse(STATIC_DIR / "index.html")


@app.get("/api/config", response_class=PlainTextResponse)
def get_encrypted_config(device_id: Optional[str] = None):
    if device_id:
        with get_connection() as conn:
            blocked = conn.execute(
                "SELECT reason FROM blocked_users WHERE device_id = ?",
                (device_id,),
            ).fetchone()
            if blocked:
                raise HTTPException(status_code=403, detail=blocked["reason"])

    if not OUTPUT_ENC_PATH.exists():
        compile_and_encrypt()

    return PlainTextResponse(OUTPUT_ENC_PATH.read_text(encoding="utf-8"))


@app.get("/api/version")
def get_version():
    with get_connection() as conn:
        rows = conn.execute("SELECT key, value FROM app_settings").fetchall()
    settings = {r["key"]: r["value"] for r in rows}
    return {
        "min_version": settings.get("min_version", "2.0.0"),
        "latest_version": settings.get("latest_version", "2.0.0"),
        "force_update": settings.get("force_update", "false") == "true",
        "notification": {
            "title": settings.get("notification_title", "AF TUNNEL"),
            "body": settings.get("notification_body", ""),
        },
    }


@app.post("/api/admin/login")
def admin_login(body: LoginRequest):
    if body.username != ADMIN_USERNAME or body.password != ADMIN_PASSWORD:
        raise HTTPException(status_code=401, detail="Invalid credentials")
    return {"token": _make_token(body.username), "username": body.username}


@app.get("/api/admin/servers")
def list_servers(_: str = Depends(_verify_admin)):
    with get_connection() as conn:
        rows = conn.execute("SELECT * FROM servers ORDER BY id DESC").fetchall()
    return [dict(r) for r in rows]


@app.post("/api/admin/server")
def upsert_server(body: ServerPayload, _: str = Depends(_verify_admin)):
    with get_connection() as conn:
        if body.id is not None:
            conn.execute(
                """
                UPDATE servers
                SET name=?, host=?, port=?, protocol=?, flag=?, category=?,
                    username=?, password=?, path=?, uuid=?
                WHERE id=?
                """,
                (
                    body.name,
                    body.host,
                    body.port,
                    body.protocol,
                    body.flag,
                    body.category,
                    body.username,
                    body.password,
                    body.path,
                    body.uuid,
                    body.id,
                ),
            )
            server_id = body.id
        else:
            cur = conn.execute(
                """
                INSERT INTO servers
                (name, host, port, protocol, flag, category, username, password, path, uuid)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    body.name,
                    body.host,
                    body.port,
                    body.protocol,
                    body.flag,
                    body.category,
                    body.username,
                    body.password,
                    body.path,
                    body.uuid,
                ),
            )
            server_id = cur.lastrowid
        conn.commit()
    return {"id": server_id, "status": "saved"}


@app.delete("/api/admin/server/{server_id}")
def delete_server(server_id: int, _: str = Depends(_verify_admin)):
    with get_connection() as conn:
        conn.execute("DELETE FROM servers WHERE id = ?", (server_id,))
        conn.commit()
    return {"id": server_id, "status": "deleted"}


@app.get("/api/admin/hosts")
def list_hosts(_: str = Depends(_verify_admin)):
    with get_connection() as conn:
        rows = conn.execute("SELECT * FROM hosts ORDER BY id DESC").fetchall()
    return [dict(r) for r in rows]


@app.post("/api/admin/host")
def upsert_host(body: HostPayload, _: str = Depends(_verify_admin)):
    with get_connection() as conn:
        if body.id is not None:
            conn.execute(
                """
                UPDATE hosts SET name=?, sni=?, type=?, category=? WHERE id=?
                """,
                (body.name, body.sni, body.type, body.category, body.id),
            )
            host_id = body.id
        else:
            cur = conn.execute(
                """
                INSERT INTO hosts (name, sni, type, category)
                VALUES (?, ?, ?, ?)
                """,
                (body.name, body.sni, body.type, body.category),
            )
            host_id = cur.lastrowid
        conn.commit()
    return {"id": host_id, "status": "saved"}


@app.delete("/api/admin/host/{host_id}")
def delete_host(host_id: int, _: str = Depends(_verify_admin)):
    with get_connection() as conn:
        conn.execute("DELETE FROM hosts WHERE id = ?", (host_id,))
        conn.commit()
    return {"id": host_id, "status": "deleted"}


@app.post("/api/admin/compile")
def compile_endpoint(_: str = Depends(_verify_admin)):
    return compile_and_encrypt()


@app.post("/api/admin/version")
def update_version(body: VersionPayload, _: str = Depends(_verify_admin)):
    with get_connection() as conn:
        conn.execute(
            "INSERT OR REPLACE INTO app_settings (key, value) VALUES ('min_version', ?)",
            (body.min_version,),
        )
        conn.execute(
            "INSERT OR REPLACE INTO app_settings (key, value) VALUES ('latest_version', ?)",
            (body.latest_version,),
        )
        conn.execute(
            "INSERT OR REPLACE INTO app_settings (key, value) VALUES ('force_update', ?)",
            ("true" if body.force_update else "false",),
        )
        conn.commit()
    return {"status": "updated"}


@app.post("/api/admin/notification")
def send_notification(body: NotificationPayload, _: str = Depends(_verify_admin)):
    with get_connection() as conn:
        conn.execute(
            "INSERT OR REPLACE INTO app_settings (key, value) VALUES ('notification_title', ?)",
            (body.title,),
        )
        conn.execute(
            "INSERT OR REPLACE INTO app_settings (key, value) VALUES ('notification_body', ?)",
            (body.body,),
        )
        conn.commit()
    return {"status": "broadcast_saved"}


@app.post("/api/admin/block-user")
def block_user(body: BlockUserPayload, _: str = Depends(_verify_admin)):
    with get_connection() as conn:
        conn.execute(
            "INSERT OR REPLACE INTO blocked_users (device_id, reason) VALUES (?, ?)",
            (body.device_id, body.reason),
        )
        conn.commit()
    return {"status": "blocked", "device_id": body.device_id}
