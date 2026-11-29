"""Benchmark / demo scenario catalog (deterministic, seeded). 60 scenarios across 14 fault kinds."""

from __future__ import annotations

from nexus.simulation.generator import FaultSpec, ScenarioSpec
from nexus.simulation.topology import ASTRONOMY_SHOP

SECURITY_KINDS = {"suspicious_dns", "port_scan", "brute_force_auth", "ids_alert", "lateral_movement"}

_RESOLUTION = {
    "db_connection_exhaustion": ["increase_db_pool"],
    "deployment_regression": ["rollback_deployment"],
    "service_crash": ["restart_service"],
    "dependency_timeout": ["restart_service", "scale_out"],
    "memory_leak": ["restart_service", "rollback_deployment"],
    "cpu_saturation": ["scale_out"],
    "cache_failure": ["restart_service"],
    "queue_consumer_lag": ["restart_worker", "scale_out"],
    "config_error": ["revert_config"],
    "suspicious_dns": ["isolate_host"],
    "port_scan": ["block_ip"],
    "brute_force_auth": ["block_ip", "reset_credentials"],
    "ids_alert": ["block_ip"],
    "lateral_movement": ["isolate_host"],
}

# (kind, targets, distractor sets)
_MATRIX: list[tuple[str, list[str], list[list[str]]]] = [
    (
        "db_connection_exhaustion",
        ["product-catalog", "accounting"],
        [
            ["unrelated_deploy:ad"],
            ["noise_errors:email"],
            ["unrelated_deploy:email", "unrelated_flag:frontend"],
        ],
    ),
    (
        "deployment_regression",
        ["currency", "shipping", "payment", "quote", "ad"],
        [["noise_errors:email"], ["unrelated_flag:frontend"]],
    ),
    ("service_crash", ["payment", "currency", "recommendation", "email"], [["unrelated_deploy:ad"], []]),
    (
        "dependency_timeout",
        ["quote", "currency", "product-catalog"],
        [["noise_errors:payment"], ["unrelated_deploy:email"]],
    ),
    ("memory_leak", ["recommendation", "checkout", "ad"], [[], ["noise_errors:email"]]),
    ("cpu_saturation", ["frontend", "product-catalog"], [["unrelated_deploy:currency"], []]),
    ("cache_failure", ["valkey-cart"], [[], ["unrelated_deploy:cart"], ["noise_errors:payment"]]),
    ("queue_consumer_lag", ["accounting", "fraud-detection"], [[], ["unrelated_deploy:checkout"]]),
    ("config_error", ["currency", "shipping", "email"], [["unrelated_deploy:ad"]]),
    ("suspicious_dns", ["10.0.1.14", "10.0.1.21"], [[]]),
    ("port_scan", ["203.0.113.77", "10.0.9.9"], [[]]),
    ("brute_force_auth", ["198.51.100.200", "203.0.113.5"], [[]]),
    ("ids_alert", ["203.0.113.66", "192.0.2.10"], [[]]),
    ("lateral_movement", ["10.0.2.20", "10.0.2.21"], [[]]),
]


def _affected(kind: str, target: str) -> list[str]:
    if kind in SECURITY_KINDS:
        return [target]
    callers = {c for c, deps in ASTRONOMY_SHOP.items() if target in deps}
    return sorted({target, *callers})


def build_catalog() -> list[ScenarioSpec]:
    specs: list[ScenarioSpec] = []
    seed = 1000
    for kind, targets, distractor_sets in _MATRIX:
        for target in targets:
            for i, distractors in enumerate(distractor_sets):
                seed += 7
                sid = f"{kind}__{target.replace('.', '_')}__{i}"
                specs.append(
                    ScenarioSpec(
                        scenario_id=sid,
                        title=f"{kind.replace('_', ' ')} in {target}",
                        fault=FaultSpec(kind=kind, target=target, onset_min=30 + (seed % 5), intensity=1.0),
                        seed=seed,
                        distractors=distractors,
                        expected_category=kind,
                        expected_component=target,
                        expected_affected=_affected(kind, target),
                        expected_resolution=_RESOLUTION[kind],
                        domain="security" if kind in SECURITY_KINDS else "reliability",
                    )
                )
    return specs


# Hard tier: weaker faults (intensity 0.35-0.5), multiple distractors including an unrelated deploy *to a
# symptom service*, and noisy errors elsewhere. These are expected to fail more often.
_HARD: list[tuple[str, str, list[str], list[str]]] = [
    (
        "db_connection_exhaustion",
        "product-catalog",
        ["unrelated_deploy:frontend", "noise_errors:payment"],
        ["traces"],
    ),
    ("db_connection_exhaustion", "accounting", ["unrelated_deploy:checkout"], ["target_metrics"]),
    ("deployment_regression", "currency", ["unrelated_deploy:checkout", "noise_errors:email"], ["traces"]),
    (
        "deployment_regression",
        "quote",
        ["unrelated_deploy:shipping", "unrelated_flag:frontend"],
        ["target_logs"],
    ),
    ("service_crash", "email", ["unrelated_deploy:checkout", "noise_errors:payment"], ["target_metrics"]),
    ("service_crash", "currency", ["noise_errors:email"], ["traces", "target_logs"]),
    ("dependency_timeout", "currency", ["unrelated_deploy:frontend", "noise_errors:email"], ["traces"]),
    ("dependency_timeout", "quote", ["unrelated_deploy:shipping"], ["target_metrics"]),
    ("memory_leak", "checkout", ["unrelated_deploy:frontend"], ["target_logs"]),
    ("memory_leak", "ad", ["noise_errors:payment"], ["changes", "traces"]),
    (
        "cpu_saturation",
        "product-catalog",
        ["unrelated_deploy:recommendation", "noise_errors:email"],
        ["traces"],
    ),
    ("cache_failure", "valkey-cart", ["unrelated_deploy:cart", "unrelated_flag:frontend"], ["traces"]),
    (
        "queue_consumer_lag",
        "fraud-detection",
        ["unrelated_deploy:checkout", "noise_errors:payment"],
        ["target_logs"],
    ),
    ("config_error", "shipping", ["unrelated_deploy:quote", "noise_errors:email"], ["changes"]),
    ("config_error", "email", ["unrelated_deploy:email"], ["traces"]),
]


def build_hard_catalog() -> list[ScenarioSpec]:
    out = []
    for i, (kind, target, distractors, drop) in enumerate(_HARD):
        seed = 5000 + i * 13
        out.append(
            ScenarioSpec(
                scenario_id=f"hard__{kind}__{target}__{'-'.join(drop)}",
                title=f"[hard] {kind.replace('_', ' ')} in {target}",
                fault=FaultSpec(kind=kind, target=target, onset_min=31, intensity=0.35 + (i % 3) * 0.075),
                seed=seed,
                distractors=distractors,
                expected_category=kind,
                expected_component=target,
                expected_affected=_affected(kind, target),
                expected_resolution=_RESOLUTION[kind],
                drop=drop,
                description=f"signal dropout: {', '.join(drop)}",
            )
        )
    return out


def build_control_catalog() -> list[ScenarioSpec]:
    """Healthy systems with distractors only — used to measure the false-positive rate."""
    variants = [
        ["unrelated_deploy:ad"],
        ["noise_errors:email"],
        ["unrelated_deploy:checkout", "noise_errors:payment"],
        ["unrelated_flag:frontend"],
        ["unrelated_deploy:currency", "noise_errors:email"],
    ]
    return [
        ScenarioSpec(
            scenario_id=f"control__healthy__{i}",
            title="healthy system (control)",
            fault=FaultSpec(kind="none", target="none", onset_min=31),
            seed=9000 + i * 11,
            distractors=d,
            expected_category="none",
            expected_component="none",
        )
        for i, d in enumerate(variants)
    ]


CATALOG = build_catalog()
HARD_CATALOG = build_hard_catalog()
CONTROL_CATALOG = build_control_catalog()
BY_ID = {s.scenario_id: s for s in CATALOG + HARD_CATALOG + CONTROL_CATALOG}

# Friendly aliases for the demo script
ALIASES = {
    "database_connection_exhaustion": "db_connection_exhaustion__product-catalog__0",
    "deployment_regression": "deployment_regression__currency__0",
    "service_crash": "service_crash__payment__0",
    "memory_leak": "memory_leak__recommendation__0",
    "cache_failure": "cache_failure__valkey-cart__0",
    "dns_exfiltration": "suspicious_dns__10_0_1_14__0",
    "brute_force": "brute_force_auth__198_51_100_200__0",
    "port_scan": "port_scan__203_0_113_77__0",
    "healthy": "control__healthy__0",
}


def get_scenario(name: str) -> ScenarioSpec:
    sid = ALIASES.get(name, name)
    if sid not in BY_ID:
        raise KeyError(f"unknown scenario {name!r}. Aliases: {sorted(ALIASES)}")
    return BY_ID[sid]
