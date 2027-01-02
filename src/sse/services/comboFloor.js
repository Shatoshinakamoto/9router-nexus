/**
 * comboFloor.js — applies a combo's minimum benchmark score (NBS-49) in a request handler. Used by the chat, image,
 * speech, search and fetch handlers so none of them can run a combo without the check.
 *
 * Inputs: the combo's name and models, the server settings, and the server environment (NEXUS_BENCH_SCORES_FILE).
 * Security: fails closed (CWE-636): a floor that can't be checked, or that no model meets, answers 503 instead of
 * running unchecked models. The scores path comes from the environment only, never from the request.
 */
import { floorCombo } from "open-sse/services/benchFloor.js";
import { errorResponse } from "open-sse/utils/error.js";
import { HTTP_STATUS } from "open-sse/config/runtimeConfig.js";
import * as log from "../utils/logger.js";

/**
 * @param {string} tag log tag ("CHAT", "IMAGE", ...)
 * @param {string} name combo name
 * @param {string[]} models the combo's models
 * @param {object} settings server settings (`comboStrategies[name].scoreFloor`)
 * @returns {{models: string[], applied: boolean, response: Response|null, allows: (model: string) => boolean}}
 *   `response` is set when the combo must stop. `allows` tells whether any other model (a judge, an adapter model)
 *   passes the same floor.
 */
export function applyComboFloor(tag, name, models, settings) {
  const raw = settings?.comboStrategies?.[name]?.scoreFloor;
  const file = process.env.NEXUS_BENCH_SCORES_FILE;
  const floored = floorCombo(models, raw, file);
  const allows = (model) => !floored.applied || floorCombo([model], raw, file).error === null;
  if (floored.error) {
    log.warn(tag, `Combo "${name}" stopped by its score floor: ${floored.error}`);
    const response = errorResponse(HTTP_STATUS.SERVICE_UNAVAILABLE, `Combo "${name}": ${floored.error}`);
    return { models: [], applied: true, response, allows };
  }
  if (floored.applied && floored.skipped.length > 0) {
    log.info(tag, `Combo "${name}" score floor skipped ${floored.skipped.map((s) => `${s.model} (${s.reason})`).join(", ")}`);
  }
  return { models: floored.models, applied: floored.applied, response: null, allows };
}
