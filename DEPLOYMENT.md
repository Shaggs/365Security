# Consolidated release deployment

This release is additive. It does not delete or recreate `tenants`, `token_cache_enc`, `scans`, `findings`, or `changes`.

## Safety defaults

- `GRAPH_WRITES_ENABLED=false` must remain in place during stabilization.
- Do not run hardening or Graph-write tests against a live tenant.
- The application no longer runs `Base.metadata.create_all()` at startup.
- Completion reports require a successful/partial remediation operation with an explicit before/after scan pair.

## Preflight and backup

1. Keep the current application running.
2. Replace placeholder `APP_SECRET` with a long random value before cutover.
3. Do not casually change the existing PostgreSQL password: an initialized PostgreSQL volume does not update its database role password from Compose environment variables.
4. Take a recoverable database backup:

   `docker compose exec -T db pg_dump -U m365sec -d m365sec -Fc > m365-before-consolidation.dump`

5. Verify the backup using `pg_restore --list` and copy it off-host.
6. Build without replacing production: `docker compose build app migrate`.
7. Review generated SQL: `docker compose run --rm migrate alembic upgrade head --sql`.

## Migration and bootstrap

Schedule a short maintenance window, then:

1. Stop only the application container: `docker compose stop app`.
2. Run the additive migration: `docker compose run --rm migrate`.
3. Create the first local administrator interactively:

   `docker compose run --rm app python scripts/create_admin.py --email admin@example.com --name "Administrator"`

4. Confirm `GRAPH_WRITES_ENABLED=false`.
5. Start the new application: `docker compose up -d app`.
6. Confirm `/health`, login, tenant history, scan counts, report access, and audit entries.
7. Use the administrator UI to create named TECHNICIAN and READ_ONLY accounts.

Do not use `docker compose down -v`; that would remove PostgreSQL and report volumes.

## Rollback

The schema migration deliberately has no automated downgrade because audit/history deletion is unsafe. Application rollback is:

1. Stop the new app image.
2. Restore the prior application image.
3. Leave additive tables/columns in place; the prior app ignores them.
4. Restore PostgreSQL from the verified backup only if a database recovery is genuinely required.

## Nginx

Continue proxying HTTPS on 8443 to application port 8088. Preserve `Host` and set `X-Forwarded-For`. Enable `TRUST_PROXY_HEADERS=true` only when direct access to 8088 is firewalled and nginx is the sole trusted proxy.
