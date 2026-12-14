import { PGlite } from '@electric-sql/pglite';
import { Pool } from 'pg';

export interface QueryResultRow {
  [column: string]: unknown;
}

export interface DbClient {
  query<T = Record<string, unknown>>(
    sql: string,
    params?: readonly unknown[]
  ): Promise<{ rows: T[]; rowCount: number }>;
}

export interface DatabasePool extends DbClient {
  readonly engine: 'postgres' | 'pglite';
  withTransaction<T>(fn: (client: DbClient) => Promise<T>): Promise<T>;
  close(): Promise<void>;
}

export function createDatabasePool(opts: {
  readonly databaseUrl?: string | null;
  readonly pgliteDataDir?: string;
}): DatabasePool {
  if (opts.databaseUrl) {
    const pool = new Pool({ connectionString: opts.databaseUrl });
    return {
      engine: 'postgres',
      async query<T = Record<string, unknown>>(
        sql: string,
        params: readonly unknown[] = []
      ) {
        const res = await pool.query<T & QueryResultRow>(sql, [...params]);
        return { rows: res.rows, rowCount: res.rowCount ?? res.rows.length };
      },
      async withTransaction<T>(fn: (client: DbClient) => Promise<T>): Promise<T> {
        const conn = await pool.connect();
        const wrapped: DbClient = {
          async query<R = Record<string, unknown>>(
            sql: string,
            params: readonly unknown[] = []
          ) {
            const res = await conn.query<R & QueryResultRow>(sql, [...params]);
            return { rows: res.rows, rowCount: res.rowCount ?? res.rows.length };
          }
        };
        try {
          await conn.query('BEGIN');
          const out = await fn(wrapped);
          await conn.query('COMMIT');
          return out;
        } catch (err) {
          await conn.query('ROLLBACK');
          throw err;
        } finally {
          conn.release();
        }
      },
      async close() {
        await pool.end();
      }
    };
  }

  const pglite = new PGlite(opts.pgliteDataDir ?? 'memory://');
  // Serialize transactions on PGlite's single-connection WASM instance
  let txQueue: Promise<unknown> = Promise.resolve();

  const runSerialized = <T>(work: () => Promise<T>): Promise<T> => {
    const next = txQueue.then(work, work);
    txQueue = next.then(
      () => undefined,
      () => undefined
    );
    return next;
  };

  return {
    engine: 'pglite',
    async query<T = Record<string, unknown>>(
      sql: string,
      params: readonly unknown[] = []
    ) {
      return runSerialized(async () => {
        const res = await pglite.query<T>(sql, [...params]);
        return {
          rows: res.rows,
          rowCount: res.affectedRows ?? res.rows.length
        };
      });
    },
    async withTransaction<T>(fn: (client: DbClient) => Promise<T>): Promise<T> {
      return runSerialized(async () => {
        const wrapped: DbClient = {
          async query<R = Record<string, unknown>>(
            sql: string,
            params: readonly unknown[] = []
          ) {
            const res = await pglite.query<R>(sql, [...params]);
            return {
              rows: res.rows,
              rowCount: res.affectedRows ?? res.rows.length
            };
          }
        };
        await pglite.query('BEGIN');
        try {
          const out = await fn(wrapped);
          await pglite.query('COMMIT');
          return out;
        } catch (err) {
          await pglite.query('ROLLBACK');
          throw err;
        }
      });
    },
    async close() {
      await pglite.close();
    }
  };
}
