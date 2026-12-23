import { useEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../../api";
import { translate } from "../../i18n/incidents-actions-registers";
import { ApiError } from "../../shared/apiError";
import {
  hasSavedChanges, mergeSavedChanges, RecordChangedError, type SavedChange, type SavedField,
} from "../../shared/savedChanges";
import { compareIsoInstants, parseUtcDateTime, type UtcDateTimeDraft } from "../../ui/DateTimeField";
import { formatDateTime } from "../../i18n/incidents-actions-registers";
import { focusFirstInvalid, saveOverIncident, useIncidentWrite } from "../forms/formHelpers";
import { useIncidentCacheSync } from "../queries";
import type { IncidentDetail, IncidentDetailResponse } from "../types";

export type DateProblem<Field extends string> = { field: Field; part: "date" | "time"; message: string };

/** One moment a reporting form asks for, with the moment it cannot come before. */
export type Moment<Field extends string> = {
  field: Field;
  label: string;
  draft: UtcDateTimeDraft;
  isRequired: boolean;
  notBefore?: string | null;
};

/** The moments as saved values, or the first one that is missing, unreadable, still to come or out of order. */
export function readMoments<Field extends string>(moments: Moment<Field>[]): Partial<Record<Field, string>> | DateProblem<Field> {
  const values: Partial<Record<Field, string>> = {};
  const now = new Date().toISOString();
  for (const { field, label, draft, isRequired, notBefore } of moments) {
    const parsed = parseUtcDateTime(draft, label, isRequired);
    if (parsed.kind === "invalid") return { field, part: parsed.part, message: parsed.message };
    if (parsed.kind === "empty") continue;
    if (compareIsoInstants(parsed.iso, now) > 0) return { field, part: "date", message: translate("reporting.inTheFuture") };
    if (notBefore && compareIsoInstants(parsed.iso, notBefore) < 0) {
      return { field, part: "date", message: translate("reporting.tooEarly", { date: formatDateTime(notBefore) }) };
    }
    values[field] = parsed.iso;
  }
  return values;
}

export function isDateProblem<Field extends string>(
  value: Partial<Record<Field, string>> | DateProblem<Field>,
): value is DateProblem<Field> {
  return "part" in value;
}

/** What the two reporting forms share: a draft over the incident as it was opened, saved without writing over a change unseen. */
export function useReportingForm<Draft extends object, Field extends string>({ access, current, read, fields, onSaved, onAccessChange }: {
  access: WorkspaceAccess;
  current: IncidentDetail;
  read: (incident: IncidentDetail) => Draft;
  fields: readonly SavedField<Draft>[];
  onSaved: (incident: IncidentDetail, message: string) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const [incident, setIncident] = useState(current);
  const [opened, setOpened] = useState<Draft>(() => read(current));
  const [draft, setDraft] = useState<Draft>(opened);
  const [changes, setChanges] = useState<SavedChange[]>([]);
  const [dateProblem, setDateProblem] = useState<DateProblem<Field> | null>(null);
  const [focusCount, setFocusCount] = useState(0);
  const formRef = useRef<HTMLFormElement>(null);
  const write = useIncidentWrite(onAccessChange);
  const { syncSavedIncident } = useIncidentCacheSync(access);
  const keys = fields.map(({ key }) => key);

  useEffect(() => {
    if (focusCount > 0) focusFirstInvalid(formRef);
  }, [focusCount]);

  return {
    incident,
    draft,
    changes,
    write,
    formRef,
    isDirty: hasSavedChanges(opened, draft, keys),
    patch(next: Partial<Draft>) {
      setDraft((values) => ({ ...values, ...next }));
      setDateProblem(null);
      write.clearError();
    },
    dateError: (field: Field) => (dateProblem?.field === field ? dateProblem : null),
    refuse(problem: DateProblem<Field> | null) {
      setDateProblem(problem);
      setFocusCount((count) => count + 1);
    },
    save(
      send: (read: IncidentDetail, requestId: string, signal: AbortSignal) => Promise<IncidentDetailResponse>,
      message: string,
    ) {
      setChanges([]);
      void write.run(
        (requestId, signal) => saveOverIncident(
          access, incident, (latest) => send(latest, requestId, signal), (saved) => hasSavedChanges(opened, read(saved), keys), signal,
        ),
        (response) => {
          syncSavedIncident(response.incident);
          onSaved(response.incident, message);
        },
        undefined,
        (failure) => {
          if (failure instanceof ApiError && failure.code === "invalid_timestamp_order") {
            write.setError(translate("reporting.outOfOrder"));
            return true;
          }
          if (!(failure instanceof RecordChangedError)) return false;
          const saved = failure.saved as IncidentDetail;
          const next = read(saved);
          const merged = mergeSavedChanges(opened, next, draft, fields);
          syncSavedIncident(saved);
          setIncident(saved);
          setOpened(next);
          setDraft(merged.draft);
          setChanges(merged.changes);
          return true;
        },
      );
    },
  };
}
