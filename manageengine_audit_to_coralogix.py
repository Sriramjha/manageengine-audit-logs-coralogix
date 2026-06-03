#!/usr/bin/env python3
"""
Fetch ManageEngine Endpoint Central SIEM audit logs (last 5 minutes by default)
and ship them to Coralogix via the REST /logs/v1/singles ingestion API.

Designed to run every 5 minutes via cron; each run polls the previous 5-minute window.

API reference: SIEM - AuditLogs - API (ManageEngine SIEM Integration REST API)
"""

from __future__ import annotations

import json
import logging
import os
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterator
from urllib.parse import urljoin

import requests
from dotenv import load_dotenv

load_dotenv()

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(message)s",
)
log = logging.getLogger(__name__)

AUDIT_ACCEPT = "application/auditlogsdata.v1+json"
AUDIT_PATH = "/emsapi/server/auditLogs"
MAX_RETRIES = 5
RETRY_BACKOFF_SECONDS = 60
DEFAULT_TOKEN_CACHE = Path(__file__).resolve().parent / ".me_oauth_tokens.json"
ZOHO_REDIRECT_URI = "https://www.zoho.com"


@dataclass(frozen=True)
class Config:
    me_base_url: str
    me_access_token: str | None
    me_refresh_token: str | None
    me_client_id: str | None
    me_client_secret: str | None
    me_accounts_url: str
    me_token_cache_path: Path
    audit_interval: int
    audit_unit: str
    event_module: str | None
    page_limit: int
    request_delay_seconds: float
    coralogix_domain: str
    coralogix_api_key: str
    coralogix_application: str
    coralogix_subsystem: str
    coralogix_batch_size: int


def _env_int(name: str, default: int) -> int:
    raw = os.getenv(name, str(default))
    return int(raw)


def _env_float(name: str, default: float) -> float:
    raw = os.getenv(name, str(default))
    return float(raw)


def load_config() -> Config:
    base = os.getenv("ME_BASE_URL", "").rstrip("/")
    if not base:
        raise ValueError("ME_BASE_URL is required (e.g. https://your-server.com)")

    cx_key = os.getenv("CORALOGIX_API_KEY", "")
    if not cx_key:
        raise ValueError("CORALOGIX_API_KEY is required (Send-Your-Data API key)")

    access = os.getenv("ME_OAUTH_ACCESS_TOKEN") or None
    refresh = os.getenv("ME_OAUTH_REFRESH_TOKEN") or None
    client_id = os.getenv("ME_OAUTH_CLIENT_ID") or None
    client_secret = os.getenv("ME_OAUTH_CLIENT_SECRET") or None
    token_cache = Path(
        os.getenv("ME_OAUTH_TOKEN_CACHE", str(DEFAULT_TOKEN_CACHE))
    ).expanduser()

    if not access and not (client_id and client_secret):
        raise ValueError(
            "ME_OAUTH_CLIENT_ID and ME_OAUTH_CLIENT_SECRET are required "
            "(unless ME_OAUTH_ACCESS_TOKEN is set for a one-off run)"
        )

    page_limit = _env_int("ME_PAGE_LIMIT", 5000)
    if page_limit < 100 or page_limit > 5000:
        raise ValueError("ME_PAGE_LIMIT must be between 100 and 5000")

    unit = os.getenv("ME_AUDIT_UNIT", "M").upper()
    if unit not in {"M", "H", "D", "W", "MO"}:
        raise ValueError("ME_AUDIT_UNIT must be one of: M, H, D, W, MO")

    event_module = os.getenv("ME_EVENT_MODULE", "").strip() or None

    return Config(
        me_base_url=base,
        me_access_token=access,
        me_refresh_token=refresh,
        me_client_id=client_id,
        me_client_secret=client_secret,
        me_accounts_url=os.getenv("ME_OAUTH_ACCOUNTS_URL", "https://accounts.zoho.com").rstrip("/"),
        me_token_cache_path=token_cache,
        audit_interval=_env_int("ME_AUDIT_INTERVAL", 5),
        audit_unit=unit,
        event_module=event_module,
        page_limit=page_limit,
        request_delay_seconds=_env_float("ME_REQUEST_DELAY_SECONDS", 1.0),
        coralogix_domain=os.getenv("CORALOGIX_DOMAIN", "eu2.coralogix.com").strip(),
        coralogix_api_key=cx_key,
        coralogix_application=os.getenv(
            "CORALOGIX_APPLICATION_NAME", "manageengine-endpoint-central"
        ),
        coralogix_subsystem=os.getenv("CORALOGIX_SUBSYSTEM_NAME", "audit-logs"),
        coralogix_batch_size=_env_int("CORALOGIX_BATCH_SIZE", 500),
    )


class ZohoTokenManager:
    """Resolve access tokens without storing them in .env (optional local cache)."""

    def __init__(self, config: Config) -> None:
        self._config = config
        self._access_token = config.me_access_token
        self._refresh_token = config.me_refresh_token or self._load_cached_refresh_token()

    def _load_cached_refresh_token(self) -> str | None:
        path = self._config.me_token_cache_path
        if not path.is_file():
            return None
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            log.warning("Could not read token cache %s: %s", path, exc)
            return None
        token = data.get("refresh_token")
        return str(token) if token else None

    def _save_refresh_token(self, refresh_token: str) -> None:
        path = self._config.me_token_cache_path
        path.write_text(
            json.dumps({"refresh_token": refresh_token}, indent=2),
            encoding="utf-8",
        )
        try:
            path.chmod(0o600)
        except OSError:
            pass
        log.info("Saved refresh token to %s", path)

    def can_refresh(self) -> bool:
        cfg = self._config
        return bool(
            self._refresh_token and cfg.me_client_id and cfg.me_client_secret
        )

    @property
    def access_token(self) -> str:
        if not self._access_token:
            if self.can_refresh():
                self.refresh()
            else:
                self.bootstrap_from_authorization_code()
        assert self._access_token
        return self._access_token

    def bootstrap_from_authorization_code(self) -> None:
        cfg = self._config
        if not (cfg.me_client_id and cfg.me_client_secret):
            raise RuntimeError("Missing ME_OAUTH_CLIENT_ID / ME_OAUTH_CLIENT_SECRET")

        auth_code = os.getenv("ME_OAUTH_AUTH_CODE", "").strip()
        if not auth_code and sys.stdin.isatty():
            print(
                "\nOne-time setup: generate a code in Zoho API Console "
                "(Self Client → Generate Code), then paste it here.\n"
                "The code expires in ~10 minutes.\n"
            )
            auth_code = input("Zoho authorization code: ").strip()
        if not auth_code:
            raise RuntimeError(
                "No OAuth token available. Either:\n"
                "  1) Run once interactively and paste a Zoho authorization code, or\n"
                "  2) Set ME_OAUTH_AUTH_CODE for first run, or\n"
                "  3) Set ME_OAUTH_REFRESH_TOKEN / ME_OAUTH_ACCESS_TOKEN in .env"
            )

        url = f"{cfg.me_accounts_url}/oauth/v2/token"
        data = {
            "code": auth_code,
            "client_id": cfg.me_client_id,
            "client_secret": cfg.me_client_secret,
            "redirect_uri": ZOHO_REDIRECT_URI,
            "grant_type": "authorization_code",
        }
        resp = requests.post(url, data=data, timeout=60)
        resp.raise_for_status()
        body = resp.json()
        access = body.get("access_token")
        refresh = body.get("refresh_token")
        if not access:
            raise RuntimeError(f"Authorization code exchange failed: {body}")
        self._access_token = access
        if refresh:
            self._refresh_token = refresh
            self._save_refresh_token(refresh)
        log.info("Obtained access token from authorization code")

    def refresh(self) -> None:
        cfg = self._config
        if not self.can_refresh():
            raise RuntimeError("Cannot refresh token: missing refresh credentials")

        url = f"{cfg.me_accounts_url}/oauth/v2/token"
        data = {
            "refresh_token": self._refresh_token,
            "client_id": cfg.me_client_id,
            "client_secret": cfg.me_client_secret,
            "grant_type": "refresh_token",
        }
        resp = requests.post(url, data=data, timeout=60)
        resp.raise_for_status()
        body = resp.json()
        token = body.get("access_token")
        if not token:
            raise RuntimeError(f"Token refresh failed: {body}")
        self._access_token = token
        log.info("Refreshed Zoho OAuth access token")


PRIORITY_TO_SEVERITY = {
    "debug": 1,
    "verbose": 2,
    "information": 3,
    "info": 3,
    "warning": 4,
    "warn": 4,
    "error": 5,
    "critical": 6,
}


def priority_to_severity(priority: str | None) -> int:
    if not priority:
        return 3
    return PRIORITY_TO_SEVERITY.get(priority.strip().lower(), 3)


def parse_event_time_ms(event: dict[str, Any]) -> int | None:
    raw = event.get("eventTime")
    if raw is None or raw in ("", "--"):
        return None
    try:
        return int(str(raw))
    except ValueError:
        return None


def audit_event_to_coralogix(
    event: dict[str, Any],
    config: Config,
) -> dict[str, Any]:
    ts = parse_event_time_ms(event)
    entry: dict[str, Any] = {
        "applicationName": config.coralogix_application,
        "subsystemName": config.coralogix_subsystem,
        "severity": priority_to_severity(event.get("priority")),
        "text": json.dumps(event, ensure_ascii=False),
        "category": event.get("module") or "audit",
        "computerName": event.get("hostName") or event.get("computerName"),
        "className": event.get("application"),
        "methodName": event.get("userName"),
    }
    if ts is not None:
        entry["timestamp"] = ts
    return entry


class ManageEngineAuditClient:
    def __init__(self, config: Config, token_manager: ZohoTokenManager) -> None:
        self._config = config
        self._tokens = token_manager
        self._session = requests.Session()

    def _headers(self) -> dict[str, str]:
        return {
            "Accept": AUDIT_ACCEPT,
            "Authorization": f"Zoho-oauthtoken {self._tokens.access_token}",
        }

    def _audit_url(self) -> str:
        return urljoin(self._config.me_base_url + "/", AUDIT_PATH.lstrip("/"))

    def _request_with_retry(self, params: dict[str, Any]) -> requests.Response:
        cfg = self._config
        url = self._audit_url()
        last_error: Exception | None = None

        for attempt in range(1, MAX_RETRIES + 1):
            try:
                resp = self._session.get(
                    url,
                    headers=self._headers(),
                    params=params,
                    timeout=120,
                )
            except requests.RequestException as exc:
                last_error = exc
                log.warning("Request failed (attempt %s): %s", attempt, exc)
                time.sleep(min(attempt * 5, RETRY_BACKOFF_SECONDS))
                continue

            if resp.status_code == 401 and self._tokens.can_refresh():
                log.info("Access token expired, refreshing")
                self._tokens.refresh()
                continue

            if resp.status_code == 429:
                wait = RETRY_BACKOFF_SECONDS
                log.warning("Rate limited (429), waiting %ss before retry", wait)
                time.sleep(wait)
                continue

            return resp

        raise RuntimeError(f"Audit API request failed after retries: {last_error}")

    def fetch_page(self, page: int) -> dict[str, Any]:
        cfg = self._config
        params: dict[str, Any] = {
            "page": page,
            "interval": cfg.audit_interval,
            "unit": cfg.audit_unit,
            "pageLimit": cfg.page_limit,
            "format": "json",
        }
        if cfg.event_module:
            params["eventModule"] = cfg.event_module

        resp = self._request_with_retry(params)

        if resp.status_code == 204 or not resp.content:
            return {"messageResponse": [], "metadata": {}, "status": "success"}

        if resp.status_code >= 400:
            raise RuntimeError(
                f"Audit API error {resp.status_code}: {resp.text[:2000]}"
            )

        return resp.json()

    def iter_events(self) -> Iterator[dict[str, Any]]:
        cfg = self._config
        page = 1
        total_shipped = 0

        while True:
            log.info("Fetching audit logs page %s", page)
            payload = self.fetch_page(page)
            events = payload.get("messageResponse") or []
            if not isinstance(events, list):
                events = []

            metadata = payload.get("metadata") or {}
            total_pages = metadata.get("totalPages")
            try:
                total_pages_int = int(total_pages) if total_pages is not None else None
            except (TypeError, ValueError):
                total_pages_int = None

            log.info(
                "Page %s: %s events (metadata total=%s, totalPages=%s)",
                page,
                len(events),
                metadata.get("total"),
                total_pages,
            )

            for event in events:
                if isinstance(event, dict):
                    total_shipped += 1
                    yield event

            if not events:
                break
            if total_pages_int is not None and page >= total_pages_int:
                break
            if len(events) < cfg.page_limit:
                break

            page += 1
            if cfg.request_delay_seconds > 0:
                time.sleep(cfg.request_delay_seconds)

        log.info("Fetched %s audit events from ManageEngine", total_shipped)


class CoralogixShipper:
    def __init__(self, config: Config) -> None:
        self._config = config
        self._url = f"https://ingress.{config.coralogix_domain}/logs/v1/singles"
        self._session = requests.Session()

    def send_batch(self, entries: list[dict[str, Any]]) -> None:
        if not entries:
            return
        headers = {
            "Content-Type": "application/json",
            "Authorization": f"Bearer {self._config.coralogix_api_key}",
        }
        resp = self._session.post(
            self._url,
            headers=headers,
            json=entries,
            timeout=120,
        )
        if resp.status_code >= 400:
            raise RuntimeError(
                f"Coralogix ingest failed {resp.status_code}: {resp.text[:2000]}"
            )

    def ship_events(self, events: Iterator[dict[str, Any]], config: Config) -> int:
        batch: list[dict[str, Any]] = []
        shipped = 0
        batch_size = config.coralogix_batch_size

        for event in events:
            batch.append(audit_event_to_coralogix(event, config))
            if len(batch) >= batch_size:
                self.send_batch(batch)
                shipped += len(batch)
                log.info("Shipped %s events to Coralogix (running total)", shipped)
                batch = []

        if batch:
            self.send_batch(batch)
            shipped += len(batch)

        return shipped


def main() -> int:
    try:
        config = load_config()
    except ValueError as exc:
        log.error("%s", exc)
        return 1

    token_manager = ZohoTokenManager(config)
    me_client = ManageEngineAuditClient(config, token_manager)
    shipper = CoralogixShipper(config)

    log.info(
        "Pulling audit logs for interval=%s unit=%s from %s",
        config.audit_interval,
        config.audit_unit,
        config.me_base_url,
    )

    try:
        count = shipper.ship_events(me_client.iter_events(), config)
    except (requests.RequestException, RuntimeError) as exc:
        log.error("Failed: %s", exc)
        return 1

    log.info("Done. Shipped %s audit log events to Coralogix.", count)
    return 0


if __name__ == "__main__":
    sys.exit(main())
