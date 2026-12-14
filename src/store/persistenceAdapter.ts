import type { DomainEvent } from '../domain/events';

export interface ArchiveSyncResult {
  readonly enabled: boolean;
  readonly persistedCount: number;
  readonly mode: 'DISABLED_IN_MEMORY_ONLY' | 'SUPABASE_ARCHIVE';
  readonly detail: string;
}

/**
 * Optional persistence boundary for archiving immutable EventStore events externally.
 * The in-memory deterministic EventStore remains the single source of truth at all times.
 */
export interface EventArchiveAdapter {
  readonly mode: ArchiveSyncResult['mode'];
  readonly enabled: boolean;
  archiveEvents(events: readonly DomainEvent[]): Promise<ArchiveSyncResult>;
}

/**
 * Default offline-first adapter: preserves 100% deterministic in-memory execution with zero network calls.
 */
export class DisabledArchiveAdapter implements EventArchiveAdapter {
  readonly mode = 'DISABLED_IN_MEMORY_ONLY' as const;
  readonly enabled = false;

  async archiveEvents(_events: readonly DomainEvent[]): Promise<ArchiveSyncResult> {
    return {
      enabled: false,
      persistedCount: 0,
      mode: this.mode,
      detail: 'External archive adapter disabled; EventStore operating in deterministic in-memory mode.'
    };
  }
}

export interface SupabaseArchiveConfig {
  readonly enabled: boolean;
  readonly supabaseUrl?: string;
  readonly anonKey?: string;
  readonly tableName?: string;
}

/**
 * Optional Supabase REST archive hook (disabled by default; requires explicit opt-in configuration).
 * Never mutates or replaces EventStore projections.
 */
export class SupabaseEventArchiveAdapter implements EventArchiveAdapter {
  readonly mode = 'SUPABASE_ARCHIVE' as const;
  readonly enabled: boolean;
  private readonly config: SupabaseArchiveConfig;

  constructor(config: SupabaseArchiveConfig = { enabled: false }) {
    this.config = config;
    this.enabled = Boolean(
      config.enabled && config.supabaseUrl && config.anonKey
    );
  }

  async archiveEvents(events: readonly DomainEvent[]): Promise<ArchiveSyncResult> {
    if (!this.enabled || !this.config.supabaseUrl || !this.config.anonKey) {
      return {
        enabled: false,
        persistedCount: 0,
        mode: this.mode,
        detail:
          'Supabase archive adapter is disabled or missing credentials; skipping external write.'
      };
    }

    const table = this.config.tableName ?? 'bhumi_chitra_events';
    const endpoint = `${this.config.supabaseUrl.replace(/\/$/, '')}/rest/v1/${table}`;
    const response = await fetch(endpoint, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        apikey: this.config.anonKey,
        Authorization: `Bearer ${this.config.anonKey}`,
        Prefer: 'resolution=ignore-duplicates'
      },
      body: JSON.stringify(
        events.map((ev) => ({
          seq: ev.seq,
          logical_tick: ev.logicalTick,
          layer: ev.layer,
          event_type: ev.type,
          prev_event_hash: ev.prevEventHash,
          event_hash: ev.eventHash,
          payload: ev
        }))
      )
    });

    if (!response.ok) {
      throw new Error(`Supabase archive failed with HTTP ${response.status}`);
    }

    return {
      enabled: true,
      persistedCount: events.length,
      mode: this.mode,
      detail: `Archived ${events.length} immutable event(s) to Supabase table ${table}.`
    };
  }
}
