'use strict';

/**
 * Domain-Match Library
 *
 * Canonical implementation of "is this domain allowed by the allowlist?"
 * used by:
 *   - scripts/test-domain.js   (operator CLI: check)
 *   - scripts/allow-domain.js  (operator CLI: add)
 *
 * ⚠ DRIFT WARNING:
 * The hook at hooks/network-egress.js intentionally keeps its own inline
 * copy of this logic (search for `isDomainAllowed`) to avoid adding a
 * require dependency to that security-critical path. If you change the
 * matching rules here, update network-egress.js too, and vice versa.
 *
 * Matching rules:
 *   - Exact match against any allowlist entry → allowed
 *   - Subdomain match (e.g. `api.github.com` matches `github.com`) → allowed
 *   - Everything else → blocked
 */

/**
 * Check if a domain is allowed by an allowlist.
 *
 * @param {string} domain - domain to test (e.g. "api.vercel.com")
 * @param {string[]|Set<string>} allowlist - array or Set of allowed domains
 * @returns {boolean} true if allowed, false if blocked
 */
function isDomainAllowed(domain, allowlist) {
  if (!domain) return false;
  const d = String(domain).toLowerCase();

  const set = allowlist instanceof Set
    ? allowlist
    : new Set((allowlist || []).map(x => String(x).toLowerCase()));

  if (set.has(d)) return true;
  for (const allowed of set) {
    if (d.endsWith('.' + allowed)) return true;
  }
  return false;
}

/**
 * Find which allowlist entry matched a domain (for explanation purposes).
 * Returns the matching entry, or null if no match.
 *
 * @param {string} domain
 * @param {string[]|Set<string>} allowlist
 * @returns {string|null}
 */
function findMatchingEntry(domain, allowlist) {
  if (!domain) return null;
  const d = String(domain).toLowerCase();

  const set = allowlist instanceof Set
    ? allowlist
    : new Set((allowlist || []).map(x => String(x).toLowerCase()));

  if (set.has(d)) return d;
  for (const allowed of set) {
    if (d.endsWith('.' + allowed)) return allowed;
  }
  return null;
}

module.exports = { isDomainAllowed, findMatchingEntry };
