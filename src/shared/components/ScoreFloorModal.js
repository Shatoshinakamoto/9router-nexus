"use client";

/**
 * ScoreFloorModal — sets a combo's minimum NEXUS benchmark score (NBS-49).
 *
 * Writes `scoreFloor` into the combo's strategy entry; the server checks it again on every request
 * (open-sse/services/benchFloor.js), so nothing here is a security control by itself. Keys the form does not show
 * (`models`, the pinned score ids) are kept.
 */
import { useState } from "react";
import Modal from "./Modal";
import Button from "./Button";
import Input from "./Input";
import Select from "./Select";
import Toggle from "./Toggle";
import { translate } from "@/i18n/runtime";

// The NEXUS type signatures a score can be read for, plus the Universal Score.
const TYPES = [
  ["universal", "Universal score"],
  ["t2t", "Text to text"],
  ["it2t", "Image and text to text"],
  ["a2t", "Audio to text"],
  ["t2a", "Text to audio"],
  ["t2i", "Text to image"],
  ["it2i", "Image editing"],
  ["t2v", "Text to video"],
  ["i2v", "Image to video"],
  ["t23d", "Text to 3D"],
  ["i23d", "Image to 3D"],
  ["embed", "Embeddings"],
  ["xmodal", "Cross-modal"],
].map(([value, label]) => ({ value, label }));

const VIEWS = [
  { value: "all", label: "All scores" },
  { value: "network", label: "NEXUS network runs only" },
];

const UNKNOWN = [
  { value: "skip", label: "Skip models without a score" },
  { value: "keep", label: "Keep models without a score" },
];

/**
 * @param {object} props
 * @param {() => void} props.onClose
 * @param {string} props.comboName
 * @param {object|undefined} props.floor the saved `scoreFloor`
 * @param {string} [props.defaultType] type preselected when no floor is saved
 * @param {(patch: {scoreFloor: object|undefined}) => void} props.onSave
 */
export default function ScoreFloorModal({ onClose, comboName, floor, defaultType = "t2t", onSave }) {
  const [type, setType] = useState(floor?.type || defaultType);
  const [min, setMin] = useState(String(floor?.min ?? 600));
  const [view, setView] = useState(floor?.view || "all");
  const [unknown, setUnknown] = useState(floor?.unknown || "skip");
  const [order, setOrder] = useState(floor?.order === true);
  const number = Number(min);
  const valid = min.trim() !== "" && Number.isInteger(number) && number >= 0 && number <= 1000;

  const save = (scoreFloor) => {
    onSave({ scoreFloor });
    onClose();
  };

  return (
    <Modal isOpen onClose={onClose} title={`${translate("Score floor")}: ${comboName}`}>
      <div className="flex flex-col gap-3">
        <p className="text-xs text-text-muted">
          {translate("Only models with at least this benchmark score run. Scores come from the file in NEXUS_BENCH_SCORES_FILE; without it the combo stops.")}
        </p>
        <Select label="Score" options={TYPES} value={type} onChange={(e) => setType(e.target.value)} />
        <Input label="Minimum (0 to 1000)" type="number" min={0} max={1000} value={min} onChange={(e) => setMin(e.target.value)} />
        <Select label="Which scores count" options={VIEWS} value={view} onChange={(e) => setView(e.target.value)} />
        <Select label="Models without a score" options={UNKNOWN} value={unknown} onChange={(e) => setUnknown(e.target.value)} />
        <label className="flex items-center gap-2 text-sm text-text-main">
          <Toggle checked={order} onChange={setOrder} />
          {translate("Try the best score first")}
        </label>
        <div className="flex justify-end gap-2">
          {floor && <Button variant="secondary" onClick={() => save(undefined)}>{translate("Remove floor")}</Button>}
          <Button disabled={!valid} onClick={() => save({ ...(floor || {}), type, min: number, view, unknown, order })}>
            {translate("Save")}
          </Button>
        </div>
      </div>
    </Modal>
  );
}
