"""CI smoke test: enqueue a demo investigation through Celery and wait for the approval interrupt."""

import asyncio
import secrets
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from nexus.application.auth_service import Principal
from nexus.application.services import build_services
from nexus.config import get_settings


async def main() -> int:
    svc = await build_services(get_settings())
    try:
        org = "celery-" + secrets.token_hex(3)
        p = await svc.auth.register(f"{org}@ci.io", "Correct-Horse-Battery-9", org)
        admin = Principal(p.user_id, p.tenant_id, "admin")
        inc = await svc.incidents.create_demo(admin, "service_crash")
        inv, _ = await svc.investigations.create(admin, inc.id, "celery-smoke")
        await svc.runner.run_investigation(inv.id)
        for _ in range(120):
            await asyncio.sleep(1)
            inv = await svc.investigations.get(admin, inv.id)
            if inv.status in ("awaiting_approval", "completed", "failed"):
                break
        print("celery investigation status:", inv.status)
        return 0 if inv.status == "awaiting_approval" else 1
    finally:
        await svc.container.close()


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
