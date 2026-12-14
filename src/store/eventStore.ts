import { sha256Canonical } from '../crypto/hash';
import type { DomainEvent, DomainEventPayload } from '../domain/events';
import {
  createInitialWorkbenchState,
  reduceWorkbenchEvent,
  type WorkbenchState
} from './projections';

export const GENESIS_EVENT_HASH =
  '0000000000000000000000000000000000000000000000000000000000000000';

export type StoreListener = (state: WorkbenchState, event: DomainEvent) => void;

export interface AppendMetadata {
  readonly logicalTick?: number;
  readonly actorId?: string;
  readonly parcelId?: string;
}

export interface HashChainVerificationResult {
  readonly valid: boolean;
  readonly eventCount: number;
  readonly brokenAtSeq: number | null;
  readonly stateMatchesReplay: boolean;
  readonly headEventHash: string;
}

/**
 * Single append-only, hash-chained EventStore driving all Bhumi Chitra state projections.
 */
export class EventStore {
  private events: DomainEvent[] = [];
  private state: WorkbenchState = createInitialWorkbenchState();
  private logicalTick = 0;
  private hydratedFromRemote = false;
  private listeners = new Set<StoreListener>();

  isHydratedFromRemote(): boolean {
    return this.hydratedFromRemote;
  }

  hydrateFromProjection(
    nextState: WorkbenchState,
    nextEvents: readonly DomainEvent[]
  ): void {
    this.hydratedFromRemote = true;
    this.events = [...nextEvents];
    this.state = nextState;
    this.logicalTick = nextState.lastLogicalTick;
    const dummyEvent = this.events[this.events.length - 1];
    if (dummyEvent) {
      for (const listener of this.listeners) {
        listener(this.state, dummyEvent);
      }
    }
  }

  getLogicalTick(): number {
    return this.logicalTick;
  }

  /**
   * Explicitly advance the deterministic logical clock (zero fake timers).
   */
  advanceTick(delta = 1): number {
    if (!Number.isInteger(delta) || delta < 0) {
      throw new Error(`Invalid logical tick delta: ${delta}`);
    }
    this.logicalTick += delta;
    return this.logicalTick;
  }

  setLogicalTick(nextTick: number): number {
    if (!Number.isInteger(nextTick) || nextTick < this.logicalTick) {
      throw new Error(
        `Logical tick cannot move backwards (${nextTick} < ${this.logicalTick})`
      );
    }
    this.logicalTick = nextTick;
    return this.logicalTick;
  }

  getEvents(): readonly DomainEvent[] {
    return this.events;
  }

  getProjection(): WorkbenchState {
    return this.state;
  }

  getHeadHash(): string {
    const last = this.events[this.events.length - 1];
    return last ? last.eventHash : GENESIS_EVENT_HASH;
  }

  subscribe(listener: StoreListener): () => void {
    this.listeners.add(listener);
    return () => {
      this.listeners.delete(listener);
    };
  }

  async append(
    payload: DomainEventPayload,
    metadata: AppendMetadata = {}
  ): Promise<DomainEvent> {
    const seq = this.events.length + 1;
    const tick = metadata.logicalTick ?? this.logicalTick;
    if (tick > this.logicalTick) {
      this.logicalTick = tick;
    }

    const prevEventHash = this.getHeadHash();
    const unsignedBody = {
      seq,
      logicalTick: tick,
      prevEventHash,
      metaActorId: metadata.actorId,
      metaParcelId: metadata.parcelId,
      payload
    };
    const eventHash = await sha256Canonical(unsignedBody);

    const event: DomainEvent = {
      ...payload,
      seq,
      logicalTick: tick,
      prevEventHash,
      eventHash,
      ...(metadata.actorId !== undefined ? { metaActorId: metadata.actorId } : {}),
      ...(metadata.parcelId !== undefined ? { metaParcelId: metadata.parcelId } : {})
    };

    this.events.push(event);
    this.state = reduceWorkbenchEvent(this.state, event);

    for (const listener of this.listeners) {
      listener(this.state, event);
    }

    return event;
  }

  /**
   * Deterministically rebuild state from genesis event 1..N without side effects.
   */
  replayFromGenesis(): WorkbenchState {
    let replayed = createInitialWorkbenchState();
    for (const event of this.events) {
      replayed = reduceWorkbenchEvent(replayed, event);
    }
    return replayed;
  }

  /**
   * Verify unbroken prevEventHash -> eventHash chaining and projection replay parity.
   */
  async verifyHashChainAndReplayParity(): Promise<HashChainVerificationResult> {
    let expectedPrev = GENESIS_EVENT_HASH;
    for (const event of this.events) {
      if (event.prevEventHash !== expectedPrev) {
        return {
          valid: false,
          eventCount: this.events.length,
          brokenAtSeq: event.seq,
          stateMatchesReplay: false,
          headEventHash: this.getHeadHash()
        };
      }

      const {
        seq,
        logicalTick,
        prevEventHash,
        eventHash,
        metaActorId,
        metaParcelId,
        ...payload
      } = event;
      const recomputed = await sha256Canonical({
        seq,
        logicalTick,
        prevEventHash,
        metaActorId,
        metaParcelId,
        payload
      });

      if (recomputed !== eventHash) {
        return {
          valid: false,
          eventCount: this.events.length,
          brokenAtSeq: event.seq,
          stateMatchesReplay: false,
          headEventHash: this.getHeadHash()
        };
      }
      expectedPrev = eventHash;
    }

    const replayed = this.replayFromGenesis();
    const liveDigest = await sha256Canonical(this.state);
    const replayedDigest = await sha256Canonical(replayed);

    return {
      valid: true,
      eventCount: this.events.length,
      brokenAtSeq: null,
      stateMatchesReplay: liveDigest === replayedDigest,
      headEventHash: this.getHeadHash()
    };
  }
}
