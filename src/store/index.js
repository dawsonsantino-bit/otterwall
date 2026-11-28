import { MemoryStore } from './memoryStore.js';
import { SupabaseStore } from './supabaseStore.js';

export { MemoryStore, SupabaseStore };
export { verifyChain, hashEvent, GENESIS_HASH } from './memoryStore.js';

/** Build a store from environment variables. */
export async function createStoreFromEnv(env = process.env) {
  if (env.OTTERWALL_STORE === 'supabase') {
    return new SupabaseStore({ url: env.SUPABASE_URL, serviceRoleKey: env.SUPABASE_SERVICE_ROLE_KEY }).init();
  }
  return new MemoryStore();
}
