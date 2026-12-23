import { useState } from "react";
import { useTranslation } from "react-i18next";
import { mergeSavedChanges, type SavedChange, type SavedField } from "../../shared/savedChanges";
import type { TrustCenterOverview } from "../types";

/** Saves over the settings as `read`; answers with them as saved now when they changed since. */
export type SaveOverRead<Input> = (read: TrustCenterOverview, input: Input) => Promise<TrustCenterOverview | undefined>;

/** How often one save goes out again when each refusal is about a setting the form does not show. */
const SAVE_ATTEMPTS = 3;

/**
 * Holds the settings a form was opened with, so a colleague's save never slips in under it. A refused save brings the
 * form up to date: what was entered stays, and `changes` names what is saved now. Every part of the Trust Center is
 * saved in one record, so a change the form does not show is no reason to stop, and the save goes out again on it.
 */
export function useOpenedSettings<T extends object>(
  opened: TrustCenterOverview,
  { values, fields, apply }: {
    values: (overview: TrustCenterOverview) => T;
    fields: (overview: TrustCenterOverview) => readonly SavedField<T>[];
    /** Puts the merged values into the form. */
    apply: (merged: T) => void;
  },
) {
  const { t } = useTranslation("trust-center");
  const [read, setRead] = useState(opened);
  const [changes, setChanges] = useState<readonly SavedChange[]>([]);
  const [error, setError] = useState("");

  async function save<Input>(draft: T, input: Input, send: SaveOverRead<Input>) {
    setChanges([]);
    setError("");
    let base = read;
    for (let attempt = 1; attempt <= SAVE_ATTEMPTS; attempt += 1) {
      const saved = await send(base, input);
      if (!saved) return;
      setRead(saved);
      const merged = mergeSavedChanges(values(read), values(saved), draft, fields(saved));
      if (merged.changes.length > 0) {
        apply(merged.draft);
        setChanges(merged.changes);
        return;
      }
      base = saved;
    }
    setError(t("failure.settings"));
  }

  return { read, changes, error, clearChanges: () => setChanges([]), save };
}
