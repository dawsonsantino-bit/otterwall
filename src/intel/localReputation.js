import { cidrContains } from '../util/http.js';

/**
 * Synchronous, local IP reputation used on the request hot path. It only
 * consults lists you load yourself (your own incident history, published
 * cloud-provider IP ranges). Remote threat-intel feeds are slower and are
 * queried by the attribution module, off the request path.
 */
export function createLocalReputation({ denylist = [], datacenter = [] } = {}) {
  return {
    lookup(ip) {
      const categories = [];
      const matches = [];
      for (const cidr of denylist) {
        if (cidrContains(cidr, ip)) {
          categories.push('denylist');
          matches.push(cidr);
          break;
        }
      }
      for (const cidr of datacenter) {
        if (cidrContains(cidr, ip)) {
          categories.push('datacenter');
          matches.push(cidr);
          break;
        }
      }
      return { categories, matches };
    },
  };
}
