# Vigil Rule Reference and Pinned Versions

Fix guidance in Vigil targets the following pinned framework versions:
- Next.js 15.5+ and 16.x (App Router Route Handlers and `"use server"` Server Actions)
- Supabase JS v2 (both legacy JWT keys and 2026 `sb_publishable_` / `sb_secret_` API keys)
- PostgreSQL 15+ (Row Level Security and `security_invoker = true` views)
- Vite 6+ and Node 24

## Ignoring accepted findings (`.vigilignore`)

Every line in `.vigilignore` requires an explicit reason after `#`. Entries without a reason fail validation:

```text
# Format: RULE_ID:path/or/glob # reason
R14:supabase/migrations/004_blog.sql # Public blog posts are intentionally readable by anonymous visitors
R07:app/api/newsletter/route.ts # Public email signup endpoint protected by Turnstile
```
