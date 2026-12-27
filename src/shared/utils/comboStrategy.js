/**
 * comboStrategy.js — how a change to one combo's strategy settings is merged into `settings.comboStrategies`.
 * Pure (safe for client components).
 *
 * Security: a combo's `scoreFloor` is a restriction on which models may run (NBS-49). Changing the strategy must
 * never drop it silently (CWE-636), so an entry is removed only when nothing but the default strategy is left.
 */

/**
 * @param {object} strategies current `comboStrategies` map (not modified)
 * @param {string} name combo name
 * @param {object} patch keys to set; a key set to undefined is removed
 * @returns {object} the new map
 */
export function mergeComboStrategy(strategies, name, patch) {
  const next = { ...(strategies?.[name] || {}), ...patch };
  for (const key of Object.keys(next)) if (next[key] === undefined) delete next[key];
  if (next.fallbackStrategy === "fallback" || !next.fallbackStrategy) delete next.fallbackStrategy;
  const updated = { ...(strategies || {}) };
  if (Object.keys(next).length === 0) delete updated[name];
  else updated[name] = next;
  return updated;
}
