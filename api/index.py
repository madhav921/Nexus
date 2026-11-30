"""Vercel entrypoint: the whole FastAPI app (API + built UI) as one serverless function.

Configure with NEXUS_TASK_BACKEND=sync, NEXUS_ENVIRONMENT=production, a PostgreSQL NEXUS_DATABASE_URL
(Supabase session pooler) and NEXUS_JWT_SECRET. See docs/DEPLOYMENT.md.
"""

from nexus.api.main import create_app

app = create_app()
