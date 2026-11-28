import { MemoryStore } from './memoryStore.js';

/**
 * Supabase/Postgres backend (schema: db/schema.sql).
 *
 * Design: MemoryStore stays the hot cache for per-request state (client
 * history, telemetry) so the request path never waits on the network for
 * reads. Events, cases and bans are written through to Postgres for
 * durability and loaded back on init().
 *
 * Status: written against the supabase-js v2 API but NOT exercised by the
 * test suite yet. The hash chain assumes a single writer process; running
 * several instances needs a DB-side sequence + chain (see roadmap).
 */
export class SupabaseStore extends MemoryStore {
  constructor({ url, serviceRoleKey, client, ...rest } = {}) {
    super(rest);
    this.url = url;
    this.serviceRoleKey = serviceRoleKey;
    this.db = client ?? null;
  }

  async init() {
    if (!this.db) {
      let createClient;
      try {
        ({ createClient } = await import('@supabase/supabase-js'));
      } catch {
        throw new Error('SupabaseStore needs @supabase/supabase-js: npm install @supabase/supabase-js');
      }
      if (!this.url || !this.serviceRoleKey) throw new Error('SUPABASE_URL and SUPABASE_SERVICE_ROLE_KEY are required');
      this.db = createClient(this.url, this.serviceRoleKey, { auth: { persistSession: false } });
    }
    const { data: bans, error: banErr } = await this.db.from('ow_bans').select('*');
    if (banErr) throw banErr;
    for (const b of bans) await super.ban(b.client_key, { approvedBy: b.approved_by, caseId: b.case_id, note: b.note });

    const { data: cases, error: caseErr } = await this.db.from('ow_cases').select('data').eq('status', 'pending');
    if (caseErr) throw caseErr;
    for (const row of cases) await super.createCase(row.data);
    return this;
  }

  async appendEvent(data) {
    const event = await super.appendEvent(data);
    const { seq, ts, type, clientKey, prevHash, hash, ...rest } = event;
    const { error } = await this.db.from('ow_events').insert({
      seq,
      ts: new Date(ts).toISOString(),
      type,
      client_key: clientKey ?? null,
      prev_hash: prevHash,
      hash,
      data: rest,
    });
    if (error) this.emit('error', error);
    return event;
  }

  async eventsForClient(clientKey) {
    const { data, error } = await this.db
      .from('ow_events')
      .select('*')
      .eq('client_key', clientKey)
      .order('seq', { ascending: true });
    if (error) throw error;
    return data.map((r) => ({
      ...r.data,
      seq: r.seq,
      ts: Date.parse(r.ts),
      type: r.type,
      clientKey: r.client_key,
      prevHash: r.prev_hash,
      hash: r.hash,
    }));
  }

  async #upsertCase(c) {
    if (!c) return c;
    const { error } = await this.db.from('ow_cases').upsert({
      id: c.id,
      client_key: c.clientKey,
      status: c.status,
      created_at: new Date(c.createdAt).toISOString(),
      updated_at: new Date(c.updatedAt ?? c.createdAt).toISOString(),
      data: c,
    });
    if (error) this.emit('error', error);
    return c;
  }

  async createCase(c) {
    return this.#upsertCase(await super.createCase(c));
  }

  async updateCase(id, patch) {
    return this.#upsertCase(await super.updateCase(id, patch));
  }

  async ban(clientKey, info) {
    const record = await super.ban(clientKey, info);
    const { error } = await this.db.from('ow_bans').upsert({
      client_key: clientKey,
      approved_by: info.approvedBy,
      case_id: info.caseId ?? null,
      note: info.note ?? null,
      banned_at: new Date(record.bannedAt).toISOString(),
    });
    if (error) this.emit('error', error);
    return record;
  }

  async unban(clientKey) {
    const removed = await super.unban(clientKey);
    const { error } = await this.db.from('ow_bans').delete().eq('client_key', clientKey);
    if (error) this.emit('error', error);
    return removed;
  }
}
