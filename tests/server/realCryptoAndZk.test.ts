import { afterEach, describe, expect, it } from 'vitest';
import { buildServer, type BuiltServer } from '../../server/src/app.js';
import {
  generateEd25519KeyPair,
  signEd25519,
  verifyEd25519
} from '../../server/src/crypto/realCrypto.js';
import { issueServerChallenge } from '../../server/src/zerotrust/pdpService.js';
import {
  buildSignedServerPresentation,
  evaluateServerIdemixBoundary,
  SERVER_ALL_ATTR_KEYS,
  SERVER_ROLE_MASKS,
  verifyAndRecordSelectiveDisclosure
} from '../../server/src/zk/selectiveDisclosure.js';

describe('Backend Real Cryptography, Selective Disclosure & Fabric Idemix Boundary', () => {
  let srv: BuiltServer | null = null;

  afterEach(async () => {
    if (srv) {
      await srv.close();
      srv = null;
    }
  });

  it('signs and verifies payloads using real Ed25519 keypairs via node:crypto', () => {
    const kp = generateEd25519KeyPair();
    const payload = { parcelId: 'PARCEL-KA-101', version: 2 };
    const sig = signEd25519(payload, kp.privateKeyPem);

    expect(verifyEd25519(payload, sig, kp.publicKeyPem)).toBe(true);
    expect(
      verifyEd25519({ parcelId: 'PARCEL-KA-101', version: 99 }, sig, kp.publicKeyPem)
    ).toBe(false);
  });

  it('verifies role-scoped presentations against PostgreSQL deeds & spent_nullifiers and blocks replay/tamper/leak/lien', async () => {
    srv = await buildServer({ nowMs: 1_700_000_000_000 });
    const { pool, seed } = srv;

    // 1. Valid BUYER presentation
    const chal1 = await issueServerChallenge(pool, {
      challengeId: 'srv-zk-1',
      sessionId: seed.citizenSessionId,
      actorId: seed.citizenActorId,
      nowMs: 1_700_000_001_000
    });
    const pres1 = buildSignedServerPresentation({
      presentationId: 'srv-pres-1',
      deedId: seed.clearDeedId,
      attributes: seed.clearAttributes,
      blindingSalt: seed.blindingSalt,
      ownerSecret: seed.ownerSecret,
      commitmentHex: seed.clearCommitmentHex,
      epoch: 1,
      audienceRole: 'BUYER',
      proverActorId: seed.citizenActorId,
      proverKeyId: seed.citizenKeyId,
      proverMspId: 'CitizenIdemixMSP',
      proverMspType: 'IDEMIX_MSP',
      proverOu: 'citizen-buyer',
      sessionNonce: chal1.nonce,
      privateKeyPem: seed.keys.citizenIdemix.privateKeyPem
    });

    const okTrace = await verifyAndRecordSelectiveDisclosure(pool, pres1, {
      challengeId: chal1.challengeId,
      nowMs: 1_700_000_001_500
    });
    expect(okTrace.verified).toBe(true);
    expect(okTrace.disclosedKeys).toEqual(SERVER_ROLE_MASKS.BUYER.allowed);

    // 2. Replay attack -> ERR_REPLAY_NULLIFIER_USED
    const chalReplay = await issueServerChallenge(pool, {
      challengeId: 'srv-zk-replay',
      sessionId: seed.citizenSessionId,
      actorId: seed.citizenActorId,
      nowMs: 1_700_000_002_000
    });
    const presReplay = buildSignedServerPresentation({
      presentationId: 'srv-pres-replay',
      deedId: seed.clearDeedId,
      attributes: seed.clearAttributes,
      blindingSalt: seed.blindingSalt,
      ownerSecret: seed.ownerSecret,
      commitmentHex: seed.clearCommitmentHex,
      epoch: 1,
      audienceRole: 'BUYER',
      proverActorId: seed.citizenActorId,
      proverKeyId: seed.citizenKeyId,
      proverMspId: 'CitizenIdemixMSP',
      proverMspType: 'IDEMIX_MSP',
      proverOu: 'citizen-buyer',
      sessionNonce: chalReplay.nonce,
      privateKeyPem: seed.keys.citizenIdemix.privateKeyPem
    });
    const replayTrace = await verifyAndRecordSelectiveDisclosure(pool, presReplay, {
      challengeId: chalReplay.challengeId,
      nowMs: 1_700_000_002_100
    });
    expect(replayTrace.verified).toBe(false);
    expect(replayTrace.failureCodes).toContain('ERR_REPLAY_NULLIFIER_USED');

    // 3. Unauthorized leak + tampered attribute + encumbered lien
    const chalLeak = await issueServerChallenge(pool, {
      challengeId: 'srv-zk-leak',
      sessionId: seed.citizenSessionId,
      actorId: seed.citizenActorId,
      nowMs: 1_700_000_003_000
    });
    const leakyPres = buildSignedServerPresentation({
      presentationId: 'srv-pres-leak',
      deedId: seed.encumberedDeedId,
      attributes: seed.encumberedAttributes,
      blindingSalt: 'salt-ka-202-genesis',
      ownerSecret: 'owner-secret-ka-202',
      commitmentHex: seed.encumberedCommitmentHex,
      epoch: 1,
      audienceRole: 'AUDITOR',
      proverActorId: seed.citizenActorId,
      proverKeyId: seed.citizenKeyId,
      proverMspId: 'CitizenIdemixMSP',
      proverMspType: 'IDEMIX_MSP',
      proverOu: 'citizen-audit',
      sessionNonce: chalLeak.nonce,
      privateKeyPem: seed.keys.citizenIdemix.privateKeyPem,
      includeKeys: SERVER_ALL_ATTR_KEYS
    });
    const tamperedLeaky = {
      ...leakyPres,
      disclosedAttributes: leakyPres.disclosedAttributes.map((d) =>
        d.key === 'parcelAreaSqm' ? { ...d, value: 123456 } : d
      )
    };
    const multiFailTrace = await verifyAndRecordSelectiveDisclosure(
      pool,
      tamperedLeaky,
      {
        challengeId: chalLeak.challengeId,
        consumeNullifier: false,
        nowMs: 1_700_000_003_100
      }
    );
    expect(multiFailTrace.verified).toBe(false);
    expect(multiFailTrace.failureCodes).toContain('ERR_UNAUTHORIZED_ATTRIBUTE_LEAK');
    expect(multiFailTrace.failureCodes).toContain('ERR_COMMITMENT_MISMATCH');
    expect(multiFailTrace.failureCodes).toContain('ERR_ENCUMBRANCE_PREDICATE_FAILED');

    // 4. Fabric Idemix endorsement boundary
    const idemixEndorse = await evaluateServerIdemixBoundary(pool, {
      orgMspId: 'CitizenIdemixMSP',
      identityType: 'IDEMIX_MSP',
      operation: 'ENDORSE_CHAINCODE'
    });
    expect(idemixEndorse.allowed).toBe(false);
    expect(idemixEndorse.failureCode).toBe('ERR_IDEMIX_ENDORSEMENT_FORBIDDEN');
  });
});
