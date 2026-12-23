"""Deterministic metric anomaly detection: baseline comparison, robust z-scores, onset and trend."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime

import numpy as np

from nexus.domain.telemetry import MetricPoint

# Static thresholds (configurable per deployment) applied in addition to baseline comparison.
DEFAULT_THRESHOLDS: dict[str, float] = {
    "cpu_utilization": 0.90,
    "error_rate": 0.05,
    "db_pool_utilization": 0.95,
    "availability_min": 0.99,
}

HIGHER_IS_WORSE = {
    "cpu_utilization",
    "memory_bytes",
    "memory_utilization",
    "error_rate",
    "latency_p99_ms",
    "latency_p50_ms",
    "db_connections_active",
    "db_pool_utilization",
    "db_connection_wait_ms",
    "queue_depth",
    "consumer_lag",
    "restarts",
    "cache_errors",
    "gc_pause_ms",
}
LOWER_IS_WORSE = {"availability", "request_rate", "worker_healthy", "cache_hit_ratio"}


@dataclass
class MetricAnomaly:
    name: str
    service: str | None
    baseline_mean: float
    baseline_std: float
    incident_mean: float
    incident_max: float
    incident_min: float
    robust_z: float
    ratio: float
    onset: datetime | None
    trend_slope_per_min: float
    trend_r2: float
    threshold_breach: bool
    direction: str  # up | down
    points: int

    @property
    def score(self) -> float:
        return round(min(abs(self.robust_z), 50.0) / 10.0 + (1.0 if self.threshold_breach else 0.0), 3)


def _robust(values: np.ndarray) -> tuple[float, float]:
    med = float(np.median(values))
    mad = float(np.median(np.abs(values - med))) * 1.4826
    return med, mad


def linear_trend(points: list[MetricPoint]) -> tuple[float, float]:
    """Least-squares slope (units per minute) and R²."""
    if len(points) < 3:
        return 0.0, 0.0
    t0 = points[0].timestamp.timestamp()
    x = np.array([(p.timestamp.timestamp() - t0) / 60.0 for p in points])
    y = np.array([p.value for p in points])
    if float(np.ptp(x)) == 0.0:
        return 0.0, 0.0
    slope, intercept = np.polyfit(x, y, 1)
    pred = slope * x + intercept
    ss_res = float(np.sum((y - pred) ** 2))
    ss_tot = float(np.sum((y - y.mean()) ** 2))
    r2 = 1.0 - ss_res / ss_tot if ss_tot > 0 else 0.0
    return float(slope), float(r2)


def detect_onset(
    points: list[MetricPoint], limit: float, direction: str, persistence: int = 3
) -> datetime | None:
    """First timestamp after which ``persistence`` consecutive points breach ``limit``."""
    run = 0
    for i, p in enumerate(points):
        breach = p.value > limit if direction == "up" else p.value < limit
        run = run + 1 if breach else 0
        if run >= persistence:
            return points[i - persistence + 1].timestamp
    return None


def analyze_metric(
    name: str,
    service: str | None,
    baseline: list[MetricPoint],
    incident: list[MetricPoint],
    z_threshold: float = 4.0,
    thresholds: dict[str, float] | None = None,
) -> MetricAnomaly | None:
    """Return an anomaly if the incident window deviates materially from baseline, else None."""
    if len(incident) < 3:
        return None
    thresholds = thresholds or DEFAULT_THRESHOLDS
    inc = np.array([p.value for p in incident])
    base = np.array([p.value for p in baseline]) if len(baseline) >= 3 else inc[: max(3, len(inc) // 4)]
    b_med, b_mad = _robust(base)
    b_mean, b_std = float(base.mean()), float(base.std())
    scale = max(b_mad, b_std, abs(b_mean) * 0.02, 1e-9)
    direction = "down" if name in LOWER_IS_WORSE else "up"
    extreme = float(np.percentile(inc, 90)) if direction == "up" else float(np.percentile(inc, 10))
    if name == "restarts":
        extreme = float(inc.max())  # one restart late in the window is still a restart
    robust_z = (extreme - b_med) / scale
    ratio = (float(inc.mean()) + 1e-9) / (b_mean + 1e-9)
    breach = False
    if name in ("cpu_utilization", "error_rate", "db_pool_utilization") and name in thresholds:
        breach = extreme >= thresholds[name]
    elif name == "availability":
        breach = extreme < thresholds.get("availability_min", 0.99)
    material = (robust_z >= z_threshold and direction == "up") or (
        robust_z <= -z_threshold and direction == "down"
    )
    if not (material or breach):
        return None
    limit = b_med + (z_threshold / 2) * scale if direction == "up" else b_med - (z_threshold / 2) * scale
    slope, r2 = linear_trend(incident)
    return MetricAnomaly(
        name=name,
        service=service,
        baseline_mean=round(b_mean, 4),
        baseline_std=round(b_std, 4),
        incident_mean=round(float(inc.mean()), 4),
        incident_max=round(float(inc.max()), 4),
        incident_min=round(float(inc.min()), 4),
        robust_z=round(float(robust_z), 2),
        ratio=round(ratio, 3),
        onset=detect_onset(incident, limit, direction),
        trend_slope_per_min=round(slope, 4),
        trend_r2=round(r2, 3),
        threshold_breach=breach,
        direction=direction,
        points=len(incident),
    )
