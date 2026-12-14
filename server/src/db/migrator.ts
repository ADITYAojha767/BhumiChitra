import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import type { DatabasePool } from './dbPool.js';

function resolveMigrationsDir(): string {
  const here = dirname(fileURLToPath(import.meta.url));
  const candidates = [
    resolve(here, 'migrations'),
    resolve(process.cwd(), 'server/src/db/migrations')
  ];
  for (const dir of candidates) {
    if (existsSync(dir)) {
      return dir;
    }
  }
  throw new Error('Could not locate server/src/db/migrations directory');
}

/**
 * Execute all SQL migrations in lexical order idempotently.
 */
export async function runMigrations(pool: DatabasePool): Promise<void> {
  const dir = resolveMigrationsDir();
  const files = readdirSync(dir)
    .filter((f) => f.endsWith('.sql'))
    .sort();

  for (const file of files) {
    const migrationId = file.replace(/\.sql$/, '');
    const sql = readFileSync(resolve(dir, file), 'utf8');
    const statements = sql
      .split(/;\s*(?:\r?\n|$)/)
      .map((s) => s.trim())
      .filter((s) => s.length > 0);

    await pool.withTransaction(async (client) => {
      if (migrationId !== '001_initial_schema') {
        const applied = await client.query<{ id: string }>(
          'SELECT id FROM schema_migrations WHERE id = $1',
          [migrationId]
        );
        if (applied.rows.length > 0) {
          return;
        }
      }

      for (const stmt of statements) {
        await client.query(stmt);
      }

      await client.query(
        `INSERT INTO schema_migrations (id, applied_at_ms)
         VALUES ($1, $2)
         ON CONFLICT (id) DO NOTHING`,
        [migrationId, Date.now()]
      );
    });
  }
}
