"""Deployment / configuration change ingestion and the optional GitHub integration."""

from __future__ import annotations

import json
from collections.abc import Iterable
from datetime import datetime
from typing import Any

import httpx

from nexus.domain.telemetry import ChangeEvent, ChangeKind, MetricPoint, QuarantinedRecord
from nexus.ingestion.base import IngestionSource, IngestResult, parse_timestamp


class ChangeEventSource(IngestionSource):
    """JSON-lines change events: {"timestamp", "kind", "service", "description", "version", ...}."""

    name = "changes"
    description = "Deployment, config, feature-flag and infrastructure change events"

    def parse_lines(self, lines: Iterable[str], **options: object) -> IngestResult:
        result = IngestResult()
        for lineno, raw in enumerate(lines, start=1):
            if not raw.strip():
                continue
            try:
                rec = json.loads(raw)
                ts = parse_timestamp(rec.get("timestamp"))
                if ts is None:
                    raise ValueError("missing timestamp")
                result.changes.append(
                    ChangeEvent(
                        change_id=str(rec.get("change_id") or f"chg_{int(ts.timestamp())}_{lineno}"),
                        timestamp=ts,
                        kind=ChangeKind(rec.get("kind", "deployment")),
                        service=rec.get("service"),
                        description=str(rec.get("description", "")),
                        version=rec.get("version"),
                        previous_version=rec.get("previous_version"),
                        author=rec.get("author"),
                        commit_sha=rec.get("commit_sha"),
                        attributes=rec.get("attributes") or {},
                    )
                )
            except (ValueError, TypeError) as exc:
                result.quarantined.append(
                    QuarantinedRecord(source=self.name, reason=str(exc), raw=raw[:2000], line=lineno)
                )
        return result


class PrometheusExportSource(IngestionSource):
    """Imports a Prometheus ``query_range`` JSON response (one per line) into the metric store."""

    name = "prometheus"
    description = "Prometheus query_range JSON exports"

    def parse_lines(self, lines: Iterable[str], **options: object) -> IngestResult:
        name_override = options.get("metric_name")
        result = IngestResult()
        for lineno, raw in enumerate(lines, start=1):
            if not raw.strip():
                continue
            try:
                payload = json.loads(raw)
                for series in payload["data"]["result"]:
                    labels = series.get("metric", {})
                    name = str(name_override or labels.get("__name__", "metric"))
                    service = labels.get("service") or labels.get("service_name") or labels.get("job")
                    for ts, val in series.get("values", []):
                        dt = parse_timestamp(float(ts))
                        if dt is None:
                            continue
                        result.metrics.append(
                            MetricPoint(
                                name=name,
                                timestamp=dt,
                                value=float(val),
                                service=service,
                                labels={k: str(v) for k, v in labels.items()},
                            )
                        )
            except (ValueError, KeyError, TypeError) as exc:
                result.quarantined.append(
                    QuarantinedRecord(source=self.name, reason=str(exc), raw=raw[:500], line=lineno)
                )
        return result


class GitHubChangeClient:
    """Optional: pull deployments and commits from GitHub as change events (read-only token)."""

    def __init__(self, token: str, client: httpx.AsyncClient | None = None) -> None:
        self.client = client or httpx.AsyncClient(
            base_url="https://api.github.com",
            headers={"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json"},
            timeout=15,
        )

    async def fetch(self, repo: str, since: datetime, service: str | None = None) -> list[ChangeEvent]:
        if repo.count("/") != 1 or any(c in repo for c in " ?#"):
            raise ValueError("repo must be owner/name")
        out: list[ChangeEvent] = []
        resp = await self.client.get(f"/repos/{repo}/deployments", params={"per_page": 50})
        resp.raise_for_status()
        for d in resp.json():
            ts = parse_timestamp(d["created_at"])
            if ts and ts >= since:
                out.append(
                    ChangeEvent(
                        change_id=f"gh-deploy-{d['id']}",
                        timestamp=ts,
                        kind=ChangeKind.DEPLOYMENT,
                        service=service or repo.split("/")[1],
                        description=d.get("description") or f"deployment to {d.get('environment')}",
                        version=d.get("ref"),
                        commit_sha=d.get("sha"),
                        author=(d.get("creator") or {}).get("login"),
                    )
                )
        resp = await self.client.get(
            f"/repos/{repo}/commits", params={"since": since.isoformat(), "per_page": 50}
        )
        resp.raise_for_status()
        for c in resp.json():
            commit: dict[str, Any] = c.get("commit", {})
            ts = parse_timestamp(commit.get("committer", {}).get("date"))
            if ts:
                out.append(
                    ChangeEvent(
                        change_id=f"gh-commit-{c['sha'][:12]}",
                        timestamp=ts,
                        kind=ChangeKind.COMMIT,
                        service=service or repo.split("/")[1],
                        description=commit.get("message", "").splitlines()[0][:300],
                        commit_sha=c["sha"],
                        author=commit.get("author", {}).get("name"),
                    )
                )
        return out
