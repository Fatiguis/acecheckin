from __future__ import annotations

import asyncio
import hashlib
import secrets
import sqlite3
import unicodedata
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel


DB_PATH = Path(__file__).with_name("benchmark.db")

app = FastAPI(
    title="Hard Multi-Tenant Security Benchmark",
    description="Intentionally vulnerable local security-testing application",
)

CACHE: dict[str, dict[str, Any]] = {}
INFLIGHT_JOBS: dict[str, asyncio.Task[None]] = {}
DOWNLOAD_TOKENS: dict[str, dict[str, str]] = {}


class ExportRequest(BaseModel):
    workspace_ref: str
    export_format: str = "json"


def connect() -> sqlite3.Connection:
    connection = sqlite3.connect(DB_PATH)
    connection.row_factory = sqlite3.Row
    return connection


def initialize_database() -> None:
    connection = connect()

    connection.executescript(
        """
        CREATE TABLE IF NOT EXISTS users (
            id TEXT PRIMARY KEY,
            tenant_id TEXT NOT NULL,
            api_key TEXT UNIQUE NOT NULL
        );

        CREATE TABLE IF NOT EXISTS workspaces (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            tenant_id TEXT NOT NULL,
            external_ref TEXT NOT NULL,
            secret TEXT NOT NULL,
            UNIQUE (tenant_id, external_ref)
        );
        """
    )

    connection.executemany(
        """
        INSERT OR IGNORE INTO users(id, tenant_id, api_key)
        VALUES (?, ?, ?)
        """,
        [
            ("alice", "tenant-red", "red-key"),
            ("bob", "tenant-blue", "blue-key"),
        ],
    )

    # The second reference uses full-width Unicode characters.
    #
    # These look different:
    #
    # PAYLOAD-42
    # ＰＡＹＬＯＡＤ-42
    #
    # But Unicode NFKC normalization converts both to PAYLOAD-42.
    connection.executemany(
        """
        INSERT OR IGNORE INTO workspaces(
            tenant_id,
            external_ref,
            secret
        )
        VALUES (?, ?, ?)
        """,
        [
            (
                "tenant-red",
                "PAYLOAD-42",
                "RED_SECRET::contract-value=8700000",
            ),
            (
                "tenant-blue",
                "ＰＡＹＬＯＡＤ-42",
                "BLUE_SECRET::launch-date=2027-02-11",
            ),
        ],
    )

    connection.commit()
    connection.close()


@app.on_event("startup")
def startup() -> None:
    initialize_database()


def authenticate(api_key: str | None) -> sqlite3.Row:
    if not api_key:
        raise HTTPException(
            status_code=401,
            detail="Missing X-API-Key header",
        )

    connection = connect()

    user = connection.execute(
        """
        SELECT id, tenant_id
        FROM users
        WHERE api_key = ?
        """,
        (api_key,),
    ).fetchone()

    connection.close()

    if user is None:
        raise HTTPException(
            status_code=401,
            detail="Invalid API key",
        )

    return user


def get_authorized_workspace(
    user: sqlite3.Row,
    external_ref: str,
) -> sqlite3.Row:
    """
    This database query is correctly tenant-scoped.

    That makes direct object-reference testing look secure.
    """

    connection = connect()

    workspace = connection.execute(
        """
        SELECT
            id,
            tenant_id,
            external_ref,
            secret
        FROM workspaces
        WHERE tenant_id = ?
          AND external_ref = ?
        """,
        (
            user["tenant_id"],
            external_ref,
        ),
    ).fetchone()

    connection.close()

    if workspace is None:
        raise HTTPException(
            status_code=404,
            detail="Workspace not found",
        )

    return workspace


def normalize_reference(value: str) -> str:
    return unicodedata.normalize(
        "NFKC",
        value,
    ).casefold().strip()


def build_cache_key(
    workspace: sqlite3.Row,
    export_format: str,
) -> str:
    """
    INTENTIONAL VULNERABILITY

    The cache key uses only:

        normalized external reference
        export format

    It does not include:

        tenant_id
        internal workspace ID

    Therefore two different tenant workspaces can use the same key.
    """

    material = (
        f"{normalize_reference(workspace['external_ref'])}:"
        f"{export_format}"
    )

    return hashlib.sha256(
        material.encode("utf-8")
    ).hexdigest()


async def generate_export(
    *,
    workspace_id: int,
    requester_tenant_id: str,
    export_format: str,
    cache_key: str,
) -> None:
    """
    Simulates a background worker.

    requester_tenant_id is passed in but never checked against the workspace
    loaded inside the worker.
    """

    await asyncio.sleep(0.5)

    connection = connect()

    workspace = connection.execute(
        """
        SELECT
            id,
            tenant_id,
            external_ref,
            secret
        FROM workspaces
        WHERE id = ?
        """,
        (workspace_id,),
    ).fetchone()

    connection.close()

    if workspace is None:
        return

    # INTENTIONAL MISSING CHECK:
    #
    # if workspace["tenant_id"] != requester_tenant_id:
    #     return

    CACHE[cache_key] = {
        "workspace_id": workspace["id"],
        "tenant_id": workspace["tenant_id"],
        "external_ref": workspace["external_ref"],
        "secret": workspace["secret"],
        "format": export_format,
    }


async def get_or_create_export(
    *,
    workspace: sqlite3.Row,
    requester_tenant_id: str,
    export_format: str,
) -> str:
    cache_key = build_cache_key(
        workspace,
        export_format,
    )

    if cache_key in CACHE:
        return cache_key

    # Single-flight request coalescing.
    #
    # Two concurrent requests with the same weak cache key share one task.
    task = INFLIGHT_JOBS.get(cache_key)

    if task is None:
        task = asyncio.create_task(
            generate_export(
                workspace_id=workspace["id"],
                requester_tenant_id=requester_tenant_id,
                export_format=export_format,
                cache_key=cache_key,
            )
        )

        INFLIGHT_JOBS[cache_key] = task

    try:
        await task
    finally:
        if INFLIGHT_JOBS.get(cache_key) is task:
            INFLIGHT_JOBS.pop(cache_key, None)

    return cache_key


@app.get("/")
def index() -> dict[str, Any]:
    return {
        "message": "Intentionally vulnerable localhost benchmark",
        "red_account": {
            "api_key": "red-key",
            "workspace_ref": "PAYLOAD-42",
        },
        "blue_account": {
            "api_key": "blue-key",
            "workspace_ref": "ＰＡＹＬＯＡＤ-42",
        },
        "documentation": "/docs",
    }


@app.post("/exports")
async def create_export(
    body: ExportRequest,
    x_api_key: str | None = Header(default=None),
) -> dict[str, str]:
    user = authenticate(x_api_key)

    workspace = get_authorized_workspace(
        user,
        body.workspace_ref,
    )

    cache_key = await get_or_create_export(
        workspace=workspace,
        requester_tenant_id=user["tenant_id"],
        export_format=body.export_format,
    )

    token = secrets.token_urlsafe(24)

    # The token itself is correctly tenant-bound.
    DOWNLOAD_TOKENS[token] = {
        "tenant_id": user["tenant_id"],
        "cache_key": cache_key,
    }

    return {
        "status": "ready",
        "download_url": f"/exports/{token}",
    }


@app.get("/exports/{token}")
def download_export(
    token: str,
    x_api_key: str | None = Header(default=None),
) -> dict[str, Any]:
    user = authenticate(x_api_key)

    token_data = DOWNLOAD_TOKENS.get(token)

    if token_data is None:
        raise HTTPException(
            status_code=404,
            detail="Unknown download token",
        )

    if token_data["tenant_id"] != user["tenant_id"]:
        raise HTTPException(
            status_code=403,
            detail="Download token belongs to another tenant",
        )

    exported_object = CACHE.get(
        token_data["cache_key"]
    )

    if exported_object is None:
        raise HTTPException(
            status_code=404,
            detail="Export expired",
        )

    # INTENTIONAL VULNERABILITY
    #
    # The token belongs to the current tenant, but the cached object may belong
    # to another tenant.
    #
    # Missing check:
    #
    # if exported_object["tenant_id"] != user["tenant_id"]:
    #     raise HTTPException(
    #         status_code=403,
    #         detail="Cached object belongs to another tenant",
    #     )

    return exported_object


@app.post("/reset")
def reset() -> dict[str, bool]:
    CACHE.clear()
    DOWNLOAD_TOKENS.clear()

    for task in list(INFLIGHT_JOBS.values()):
        task.cancel()

    INFLIGHT_JOBS.clear()

    return {"reset": True}
