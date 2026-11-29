"""Load the bundled sample runbooks and synthetic historical incidents into a tenant's knowledge base."""

from __future__ import annotations

import json
import re
from pathlib import Path

from nexus.knowledge.base import HistoricalIncidentIn, KnowledgeBase

SEED_DIR = Path(__file__).parent / "seed"


async def seed_knowledge(kb: KnowledgeBase, tenant_id: str) -> dict[str, int]:
    docs = 0
    for path in sorted((SEED_DIR / "runbooks").glob("*.md")):
        text = path.read_text()
        title = text.splitlines()[0].lstrip("# ").strip()
        m = re.search(r"^services:\s*(.+)$", text, re.M)
        services = [s.strip() for s in m.group(1).split(",")] if m else []
        _, created = await kb.add_document(tenant_id, title, text, doc_type="runbook",
                                           source=f"seed/runbooks/{path.name}", services=services)
        docs += int(created)
    items = [HistoricalIncidentIn(**i) for i in json.loads((SEED_DIR / "historical_incidents.json").read_text())]
    incidents = await kb.import_incidents(tenant_id, items)
    return {"runbooks": docs, "historical_incidents": incidents}
