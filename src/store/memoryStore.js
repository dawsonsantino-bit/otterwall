import { EventEmitter } from 'node:events';
import { canonicalJson, sha256Hex } from '../util/crypto.js';

export const GENESIS_HASH = '0'.repeat(64);

/**
 * Every stored event is linked to the previous one by a SHA-256 hash chain,
 * so any later edit or deletion of the log is detectable. This is what lets
 * an evidence report claim the timeline has not been tampered with.
 */
export function hashEvent(prevHash, body) {
  return sha256Hex(prevHash + canonicalJson(body));
}

export function verifyChain(events) {
  for (let i = 0; i < events.length; i++) {
    const { hash, prevHash, ...body } = events[i];
    if (i > 0 && prevHash !== events[i - 1].hash) return { valid: false, checked: i, brokenAt: body.seq };
    if (hashEvent(prevHash, body) !== hash) return { valid: false, checked: i, brokenAt: body.seq };
  }
  return { valid: true, checked: events.length, brokenAt: null };
}

function defaultClientState(now) {
  return {
    firstSeen: now,
    totalRequests: 0,
    requestTimes: [],
    recentPaths: [],
    cookieReturned: false,
    trapTripped: false,
    honeypotHits: 0,
  };
}

/**
 * In-memory store. Fine for development, demos and tests; also used as the
 * hot cache in front of SupabaseStore. All methods are async so a remote
 * backend can implement the same interface.
 *
 * Interface (implement these to add a backend):
 *   appendEvent(data) -> event          recentEvents({limit,type}) -> event[]
 *   eventsForClient(key) -> event[]     allEvents() -> event[]
 *   getClientState(key) / saveClientState(key, state)
 *   setTelemetry(sid, t) / getTelemetry(sid)
 *   createCase / getCase / updateCase / listCases / findOpenCaseForClient
 *   ban / unban / getBan / listBans
 */
export class MemoryStore extends EventEmitter {
  #events = [];
  #head = GENESIS_HASH;
  #seq = 0;
  #clients = new Map();
  #telemetry = new Map();
  #cases = new Map();
  #bans = new Map();

  constructor({ maxEvents = 50_000 } = {}) {
    super();
    this.maxEvents = maxEvents;
  }

  async appendEvent(data) {
    const body = { ...data, seq: ++this.#seq, ts: data.ts ?? Date.now() };
    const prevHash = this.#head;
    const event = { ...body, prevHash, hash: hashEvent(prevHash, body) };
    this.#events.push(event);
    this.#head = event.hash;
    if (this.#events.length > this.maxEvents) this.#events.shift();
    this.emit('event', event);
    return event;
  }

  async recentEvents({ limit = 100, type } = {}) {
    const src = type ? this.#events.filter((e) => e.type === type) : this.#events;
    return src.slice(-limit).reverse();
  }

  async eventsForClient(clientKey) {
    return this.#events.filter((e) => e.clientKey === clientKey);
  }

  async allEvents() {
    return [...this.#events];
  }

  async getChainHead() {
    return { seq: this.#seq, hash: this.#head };
  }

  async getClientState(clientKey) {
    if (!this.#clients.has(clientKey)) this.#clients.set(clientKey, defaultClientState(Date.now()));
    return this.#clients.get(clientKey);
  }

  async saveClientState(clientKey, state) {
    this.#clients.set(clientKey, state);
  }

  async setTelemetry(sessionId, telemetry) {
    this.#telemetry.set(sessionId, { ...telemetry, receivedAt: Date.now() });
  }

  async getTelemetry(sessionId) {
    return this.#telemetry.get(sessionId) ?? null;
  }

  async createCase(c) {
    this.#cases.set(c.id, c);
    this.emit('case', c);
    return c;
  }

  async getCase(id) {
    return this.#cases.get(id) ?? null;
  }

  async updateCase(id, patch) {
    const c = this.#cases.get(id);
    if (!c) return null;
    const updated = { ...c, ...patch, updatedAt: Date.now() };
    this.#cases.set(id, updated);
    this.emit('case', updated);
    return updated;
  }

  async listCases({ status } = {}) {
    const all = [...this.#cases.values()].sort((a, b) => b.createdAt - a.createdAt);
    return status ? all.filter((c) => c.status === status) : all;
  }

  async findOpenCaseForClient(clientKey) {
    return [...this.#cases.values()].find((c) => c.clientKey === clientKey && c.status === 'pending') ?? null;
  }

  async ban(clientKey, info) {
    const record = { clientKey, ...info, bannedAt: Date.now() };
    this.#bans.set(clientKey, record);
    return record;
  }

  async unban(clientKey) {
    return this.#bans.delete(clientKey);
  }

  async getBan(clientKey) {
    return this.#bans.get(clientKey) ?? null;
  }

  async listBans() {
    return [...this.#bans.values()];
  }
}
