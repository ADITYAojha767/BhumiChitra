import { afterEach, describe, expect, it, vi } from 'vitest';
import { buildServer, type BuiltServer } from '../../server/src/app.js';
import {
  buildParcelEvidenceAad,
  IpfsAdapterError,
  IpfsHttpEvidenceAdapter,
  LocalContentAddressedStore
} from '../../server/src/adapters/evidenceStorageAdapter.js';
import {
  FabricGatewayError,
  FabricGatewayLedgerAdapter
} from '../../server/src/adapters/ledgerAdapter.js';
import {
  loadServerConfig,
  NON_PROD_LOCAL_DEV_EVIDENCE_KEY_HEX
} from '../../server/src/config.js';
import {
  decryptAes256Gcm,
  encryptAes256Gcm,
  parseAes256KeyHex,
  sha256Hex
} from '../../server/src/crypto/realCrypto.js';
import { createDatabasePool, type DatabasePool } from '../../server/src/db/dbPool.js';
import { runMigrations } from '../../server/src/db/migrator.js';
import { seedBackendGenesis } from '../../server/src/seed/bootstrap.js';

describe('AES-256-GCM Off-Chain Encryption & Hardened Fabric/IPFS Adapters', () => {
  let pool: DatabasePool | null = null;

  afterEach(async () => {
    vi.unstubAllGlobals();
    if (pool) {
      await pool.close();
      pool = null;
    }
  });

  it('encrypts off-chain survey/deed payloads with AES-256-GCM prior to CID/SHA-256 and detects tampering or wrong keys', async () => {
    const devCfg = loadServerConfig({});
    expect(devCfg.evidenceEncryptionKeySource).toBe('non_prod_local_dev_fallback');
    expect(devCfg.evidenceEncryptionKeyHex).toBe(
      NON_PROD_LOCAL_DEV_EVIDENCE_KEY_HEX
    );

    expect(() =>
      loadServerConfig({ EVIDENCE_ENCRYPTION_KEY_HEX: 'too-short' })
    ).toThrow(/64-character hexadecimal/);

    const customKeyHex = 'f'.repeat(64);
    const prodCfg = loadServerConfig({
      EVIDENCE_ENCRYPTION_KEY_HEX: customKeyHex
    });
    expect(prodCfg.evidenceEncryptionKeySource).toBe('env');

    const db = createDatabasePool({ pgliteDataDir: 'memory://' });
    pool = db;
    await runMigrations(db);

    const cas = new LocalContentAddressedStore(db, {
      encryptionKeyHex: customKeyHex
    });
    const secretTitle = 'TOP_SECRET_DEED_TITLE_9911';
    const stored = await cas.putEvidence({
      parcelId: 'PARCEL-ENC-1',
      surveyBoundaryGeoJson: { type: 'Point', coordinates: [77.5946, 12.9716] },
      parcelAreaSqm: 1400,
      deedTitleText: secretTitle,
      nowMs: 1_700_000_000_000
    });

    // Stored payload_json and CID preimage must NOT contain plaintext deed title or coordinates
    expect(stored.payloadJson).toContain('"alg":"AES-256-GCM"');
    expect(stored.payloadJson).not.toContain(secretTitle);
    expect(stored.payloadJson).not.toContain('77.5946');
    expect(stored.sha256).toBe(sha256Hex(stored.payloadJson));

    const verified = await cas.verifyEvidence(stored.evidenceCid);
    expect(verified.valid).toBe(true);
    expect(verified.authTagVerified).toBe(true);

    const decrypted = await cas.getDecryptedEvidence(stored.evidenceCid);
    expect(decrypted.deedTitleText).toBe(secretTitle);
    expect(decrypted.parcelAreaSqm).toBe(1400);

    // Wrong key or wrong parcel AAD fails GCM auth tag
    const wrongCas = new LocalContentAddressedStore(db, {
      encryptionKeyHex: '0'.repeat(64)
    });
    const wrongKeyVerify = await wrongCas.verifyEvidence(stored.evidenceCid);
    expect(wrongKeyVerify.valid).toBe(false);
    expect(wrongKeyVerify.authTagVerified).toBe(false);

    const env = encryptAes256Gcm('hello', parseAes256KeyHex(customKeyHex), {
      keyId: 'k1',
      aad: buildParcelEvidenceAad('PARCEL-ENC-1')
    });
    expect(() =>
      decryptAes256Gcm(
        env,
        parseAes256KeyHex(customKeyHex),
        buildParcelEvidenceAad('PARCEL-OTHER')
      )
    ).toThrow(/AAD mismatch/);

    // Ciphertext tampering fails verification
    await cas.simulateTamper(stored.evidenceCid, 'tampered ciphertext');
    const tamperedVerify = await cas.verifyEvidence(stored.evidenceCid);
    expect(tamperedVerify.valid).toBe(false);
    expect(tamperedVerify.authTagVerified).toBe(false);
  });

  it('hardens IpfsHttpEvidenceAdapter config, uploads encrypted envelopes only, and handles remote errors', async () => {
    const db = createDatabasePool({ pgliteDataDir: 'memory://' });
    pool = db;
    await runMigrations(db);

    expect(
      () => new IpfsHttpEvidenceAdapter('not-a-valid-url', db)
    ).toThrow(IpfsAdapterError);
    expect(
      () => new IpfsHttpEvidenceAdapter('ftp://127.0.0.1:5001', db)
    ).toThrow(/Unsupported IPFS_API_URL protocol/);

    const uploadedBlobs: string[] = [];
    const fetchMock = vi.fn(async (url: string | URL, init?: RequestInit) => {
      const target = String(url);
      if (target.includes('/api/v0/add')) {
        const body = init?.body as FormData;
        const file = body.get('file') as Blob;
        const text = await file.text();
        uploadedBlobs.push(text);
        return new Response(JSON.stringify({ Hash: 'bafyremote' }), {
          status: 200
        });
      }
      if (target.includes('/api/v0/cat')) {
        return new Response(uploadedBlobs[0] ?? '', { status: 200 });
      }
      return new Response('not found', { status: 404 });
    });
    vi.stubGlobal('fetch', fetchMock);

    const ipfs = new IpfsHttpEvidenceAdapter('http://127.0.0.1:5001', db, {
      encryptionKeyHex: 'a'.repeat(64),
      timeoutMs: 2_000
    });
    const stored = await ipfs.putEvidence({
      parcelId: 'PARCEL-IPFS-1',
      surveyBoundaryGeoJson: { coordinates: [12.97, 77.59] },
      parcelAreaSqm: 850,
      deedTitleText: 'PRIVATE_DEED_IPFS_SECRET',
      nowMs: 1_700_000_000_000
    });

    expect(uploadedBlobs).toHaveLength(1);
    expect(uploadedBlobs[0]).toContain('"alg":"AES-256-GCM"');
    expect(uploadedBlobs[0]).not.toContain('PRIVATE_DEED_IPFS_SECRET');

    const fetched = await ipfs.fetchRemoteEncryptedEnvelope(stored.evidenceCid);
    expect(fetched).toBe(stored.payloadJson);

    // HTTP failure surfaces typed IpfsAdapterError
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => new Response('gateway error', { status: 502 }))
    );
    await expect(
      ipfs.putEvidence({
        parcelId: 'PARCEL-IPFS-2',
        surveyBoundaryGeoJson: { coordinates: [1, 2] },
        parcelAreaSqm: 100,
        deedTitleText: 'FAIL_DEED'
      })
    ).rejects.toThrow(/HTTP 502/);
  });

  it('hardens FabricGatewayLedgerAdapter config validation, unreachable peer errors, and Idemix endorsement denial', async () => {
    const db = createDatabasePool({ pgliteDataDir: 'memory://' });
    pool = db;
    await runMigrations(db);
    const cas = new LocalContentAddressedStore(db);
    const seed = await seedBackendGenesis(db, cas, 1_700_000_000_000);

    expect(
      () =>
        new FabricGatewayLedgerAdapter(
          {
            peerEndpoint: 'invalid-no-port',
            channelName: 'bhumichannel',
            chaincodeName: 'landregistrycc',
            mspId: 'RegistrarOrgMSP'
          },
          db
        )
    ).toThrow(FabricGatewayError);

    expect(
      () =>
        new FabricGatewayLedgerAdapter(
          {
            peerEndpoint: 'localhost:7051',
            channelName: 'bhumichannel',
            chaincodeName: 'landregistrycc',
            mspId: 'RegistrarOrgMSP',
            tlsCertPath: 'C:/nonexistent/path/ca.crt'
          },
          db
        )
    ).toThrow(/FABRIC_TLS_CERT_PATH does not exist/);

    const fetchMock = vi.fn(async () => new Response('{}', { status: 200 }));
    vi.stubGlobal('fetch', fetchMock);

    const gw = new FabricGatewayLedgerAdapter(
      {
        peerEndpoint: '127.0.0.1:7051',
        channelName: 'bhumichannel',
        chaincodeName: 'landregistrycc',
        mspId: 'RegistrarOrgMSP',
        timeoutMs: 2_000
      },
      db
    );

    // IDEMIX_MSP endorser rejected locally before hitting peer network
    await db.withTransaction(async (client) => {
      const idemixReject = await gw.endorseTransaction(client, {
        outboxId: 'gw-idemix-test',
        idempotencyKey: 'gw-idem-1',
        parcelId: seed.parcelId,
        payloadHash: 'a'.repeat(64),
        evidenceCid: seed.clearAttributes.deedCid,
        actorId: seed.actorId,
        signingKeyId: seed.actorKeyId,
        newOwnerCommitment: 'b'.repeat(64),
        nullifierHex: 'c'.repeat(64),
        endorsers: [
          {
            orgMspId: 'CitizenIdemixMSP',
            keyId: seed.citizenKeyId,
            mspIdentityType: 'IDEMIX_MSP'
          }
        ]
      });
      expect(idemixReject.ok).toBe(false);
      expect(idemixReject.errorCode).toBe('ERR_IDEMIX_ENDORSEMENT_FORBIDDEN');
    });
    expect(fetchMock).not.toHaveBeenCalled();

    // Valid commit hits Fabric Gateway peer endpoint
    await db.withTransaction(async (client) => {
      const endorsed = await gw.endorseTransaction(client, {
        outboxId: 'gw-ok-test',
        idempotencyKey: 'gw-idem-2',
        parcelId: seed.parcelId,
        payloadHash: 'a'.repeat(64),
        evidenceCid: seed.clearAttributes.deedCid,
        actorId: seed.actorId,
        signingKeyId: seed.actorKeyId,
        newOwnerCommitment: 'b'.repeat(64),
        nullifierHex: 'c'.repeat(64),
        endorsers: seed.endorsers
      });
      expect(endorsed.ok).toBe(true);

      const committed = await gw.commitTransaction(client, {
        outboxId: 'gw-ok-test',
        idempotencyKey: 'gw-idem-2',
        actorId: seed.actorId,
        signingKeyId: seed.actorKeyId,
        readSet: endorsed.readSet,
        writeSet: endorsed.writeSet!,
        endorsements: endorsed.endorsements
      });
      expect(committed.committed).toBe(true);
    });
    expect(fetchMock).toHaveBeenCalledTimes(1);

    // Unreachable peer raises FabricGatewayError
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => {
        throw new Error('ECONNREFUSED');
      })
    );
    await expect(
      db.withTransaction((client) =>
        gw.commitTransaction(client, {
          outboxId: 'gw-fail-test',
          idempotencyKey: 'gw-idem-3',
          actorId: seed.actorId,
          signingKeyId: seed.actorKeyId,
          readSet: [{ parcelId: seed.parcelId, version: 2 }],
          writeSet: {
            parcelId: seed.parcelId,
            nextVersion: 3,
            ownerCommitment: 'd'.repeat(64),
            payloadHash: 'e'.repeat(64),
            evidenceCid: seed.clearAttributes.deedCid,
            nullifierHex: 'f'.repeat(64)
          },
          endorsements: []
        })
      )
    ).rejects.toThrow(FabricGatewayError);
  });

  it('falls back gracefully to Postgres-backed LocalContentAddressedStore during buildServer & genesis seeding when IPFS_API_URL is unreachable', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => {
        throw new TypeError('fetch failed');
      })
    );

    const srv: BuiltServer = await buildServer({
      config: loadServerConfig({
        ...process.env,
        NODE_ENV: 'production',
        PGLITE_DATA_DIR: 'memory://',
        OUTBOX_POLL_INTERVAL_MS: '0',
        SERVE_STATIC_DIR: 'none',
        IPFS_API_URL: 'http://ipfs:5001',
        EVIDENCE_ENCRYPTION_KEY_HEX: 'b'.repeat(64)
      })
    });

    try {
      expect(srv.evidence.mode).toBe('local_cas');

      const stored = await srv.evidence.putEvidence({
        parcelId: 'PARCEL-RAILWAY-FALLBACK-1',
        surveyBoundaryGeoJson: {
          type: 'Polygon',
          coordinates: [
            [77.59, 12.97],
            [77.591, 12.97],
            [77.591, 12.971],
            [77.59, 12.971]
          ]
        },
        parcelAreaSqm: 1120,
        deedTitleText: 'Railway Fallback Encrypted Survey Deed'
      });
      expect(stored.pinService).toBe('local_pin_guard_fallback');

      const fetched = await srv.evidence.getEvidence(stored.evidenceCid);
      expect(fetched?.evidenceCid).toBe(stored.evidenceCid);

      const decrypted = await srv.evidence.getDecryptedEvidence(stored.evidenceCid);
      expect(decrypted.deedTitleText).toBe('Railway Fallback Encrypted Survey Deed');

      const verified = await srv.evidence.verifyEvidence(stored.evidenceCid);
      expect(verified.valid).toBe(true);
      expect(verified.authTagVerified).toBe(true);
    } finally {
      await srv.close();
    }
  });
});
