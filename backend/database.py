import json
import os
import sqlite3
from pathlib import Path
from typing import Any, Dict, List

DB_PATH = Path(__file__).resolve().parent / "af_tunnel.db"
ROOT_DATA_JSON = Path(__file__).resolve().parent.parent / "data.json"


def get_connection() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    with get_connection() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS servers (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                host TEXT NOT NULL,
                port TEXT NOT NULL DEFAULT '443',
                protocol TEXT NOT NULL DEFAULT 'VLESS',
                flag TEXT NOT NULL DEFAULT 'eu',
                category TEXT NOT NULL DEFAULT 'v2ray_servers',
                username TEXT,
                password TEXT,
                path TEXT,
                uuid TEXT
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS hosts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                sni TEXT NOT NULL,
                type TEXT NOT NULL DEFAULT 'sni',
                category TEXT NOT NULL DEFAULT 'etisalat_line'
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS app_settings (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS blocked_users (
                device_id TEXT PRIMARY KEY,
                reason TEXT NOT NULL DEFAULT 'Blocked by admin',
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            )
            """
        )

        defaults = {
            "min_version": "2.0.0",
            "latest_version": "2.0.0",
            "force_update": "false",
            "notification_title": "AF TUNNEL",
            "notification_body": "Fast • Secure • Anonymous",
        }
        for k, v in defaults.items():
            conn.execute(
                "INSERT OR IGNORE INTO app_settings (key, value) VALUES (?, ?)",
                (k, v),
            )

        server_count = conn.execute("SELECT COUNT(*) FROM servers").fetchone()[0]
        host_count = conn.execute("SELECT COUNT(*) FROM hosts").fetchone()[0]

        if server_count == 0 and host_count == 0 and ROOT_DATA_JSON.exists():
            _seed_from_json(conn, ROOT_DATA_JSON)

        conn.commit()


def _seed_from_json(conn: sqlite3.Connection, json_path: Path) -> None:
    with open(json_path, "r", encoding="utf-8") as f:
        data = json.load(f)

    for category, items in data.get("servers", {}).items():
        for item in items:
            conn.execute(
                """
                INSERT INTO servers
                (name, host, port, protocol, flag, category, username, password, path, uuid)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    item.get("name", ""),
                    item.get("host", ""),
                    str(item.get("port", "443")),
                    item.get("protocol", "VLESS"),
                    item.get("flag", "eu"),
                    category,
                    item.get("user"),
                    item.get("pass"),
                    item.get("path"),
                    item.get("uuid"),
                ),
            )

    for category, items in data.get("hosts", {}).items():
        for item in items:
            conn.execute(
                """
                INSERT INTO hosts (name, sni, type, category)
                VALUES (?, ?, ?, ?)
                """,
                (
                    item.get("name", ""),
                    item.get("sni", ""),
                    item.get("type", "sni"),
                    category,
                ),
            )


def export_config_dict() -> Dict[str, Any]:
    with get_connection() as conn:
        servers_rows = conn.execute("SELECT * FROM servers ORDER BY id ASC").fetchall()
        hosts_rows = conn.execute("SELECT * FROM hosts ORDER BY id ASC").fetchall()

    servers_by_cat: Dict[str, List[Dict[str, Any]]] = {}
    for row in servers_rows:
        entry: Dict[str, Any] = {
            "name": row["name"],
            "host": row["host"],
            "port": row["port"],
            "protocol": row["protocol"],
            "flag": row["flag"],
        }
        if row["username"]:
            entry["user"] = row["username"]
        if row["password"]:
            entry["pass"] = row["password"]
        if row["path"]:
            entry["path"] = row["path"]
        if row["uuid"]:
            entry["uuid"] = row["uuid"]
        servers_by_cat.setdefault(row["category"], []).append(entry)

    hosts_by_cat: Dict[str, List[Dict[str, Any]]] = {}
    for row in hosts_rows:
        hosts_by_cat.setdefault(row["category"], []).append(
            {
                "name": row["name"],
                "sni": row["sni"],
                "type": row["type"],
            }
        )

    return {
        "version": "2.0.0",
        "servers": servers_by_cat,
        "hosts": hosts_by_cat,
    }
