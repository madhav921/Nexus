"""Service topology modelled on the OpenTelemetry Astronomy Shop demo."""

from __future__ import annotations

# caller -> callees
ASTRONOMY_SHOP: dict[str, list[str]] = {
    "frontend-proxy": ["frontend"],
    "frontend": ["product-catalog", "cart", "checkout", "recommendation", "ad", "currency", "shipping"],
    "checkout": ["cart", "product-catalog", "currency", "shipping", "payment", "email", "kafka"],
    "cart": ["valkey-cart"],
    "recommendation": ["product-catalog"],
    "product-catalog": ["postgres"],
    "shipping": ["quote"],
    "accounting": ["kafka", "postgres"],
    "fraud-detection": ["kafka"],
}

INFRA = {"postgres", "valkey-cart", "kafka"}
DB_CLIENTS = {"product-catalog", "accounting"}
KAFKA_CONSUMERS = {"accounting", "fraud-detection"}
CACHE_CLIENTS = {"cart": "valkey-cart"}

APP_SERVICES = sorted({s for s in ASTRONOMY_SHOP} | {c for cs in ASTRONOMY_SHOP.values() for c in cs} - INFRA)

HOSTS = {svc: f"10.0.1.{i + 10}" for i, svc in enumerate(sorted(set(APP_SERVICES) | INFRA))}


def edges() -> list[tuple[str, str]]:
    return [(a, b) for a, bs in ASTRONOMY_SHOP.items() for b in bs]
