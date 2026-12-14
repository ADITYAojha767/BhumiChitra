import { buildServer } from './app.js';

async function main() {
  const built = await buildServer();

  if (
    process.env.NODE_ENV === 'production' &&
    built.config.evidenceEncryptionKeySource === 'non_prod_local_dev_fallback'
  ) {
    console.warn(
      '[bhumi-chitra] WARNING: Running with non-production fallback EVIDENCE_ENCRYPTION_KEY_HEX. Set a 64-hex secret key in production.'
    );
  }

  let shuttingDown = false;
  const shutdown = async (signal: string) => {
    if (shuttingDown) return;
    shuttingDown = true;
    console.log(
      `[bhumi-chitra] Received ${signal}; draining background outbox worker and closing server/database...`
    );
    try {
      await built.close();
      process.exit(0);
    } catch (err) {
      console.error('[bhumi-chitra] Graceful shutdown error:', err);
      process.exit(1);
    }
  };
  process.on('SIGINT', () => void shutdown('SIGINT'));
  process.on('SIGTERM', () => void shutdown('SIGTERM'));

  await built.app.listen({
    port: built.config.port,
    host: built.config.host
  });
  console.log(
    `Bhumi Chitra backend listening on http://${built.config.host}:${built.config.port} (db=${built.pool.engine}, dataDir=${built.config.pgliteDataDir}, staticDir=${built.config.serveStaticDir ?? 'disabled'}, outboxPollMs=${built.config.outboxPollIntervalMs}, ledger=${built.ledger.mode}, evidence=${built.evidence.mode})`
  );
}

main().catch((err) => {
  console.error('Failed to start Bhumi Chitra backend:', err);
  process.exit(1);
});
