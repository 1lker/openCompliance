import { useTranslation } from "react-i18next";
import type { ISODateString } from "@astryxdesign/core/Calendar";
import { useCallback, useMemo, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { searchControls } from "../controls/controlSearch";
import { listControlRevisions, type Control } from "../controls/transport";
import { ApiError } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";
import { DateField } from "../ui/DateField";
import { PageFailure } from "../ui/layout";
import { controlItem, controlSearchWords } from "../ui/pickers/ControlPicker";
import { SearchPicker, type SearchAnswer } from "../ui/pickers/SearchPicker";
import { CHANGE_CONTROL_REQUIRES, changesEveryControl, meets } from "../workspace-session/capabilities";

export function canPinDocumentToControl(access?: WorkspaceAccess): boolean {
  return Boolean(access && access.workspaceId !== "demo" && meets(access, CHANGE_CONTROL_REQUIRES));
}

export function todayUtcIso(): ISODateString {
  return new Date().toISOString().slice(0, 10) as ISODateString;
}

/** Hands a pin's 401 to the page's session check; every other refusal stays in the drawer. */
export function pinAccessError(onAccessChange?: (error?: ApiError) => void) {
  return (failure: unknown): boolean => {
    if (!(failure instanceof ApiError) || failure.status !== 401) return false;
    onAccessChange?.(failure);
    return true;
  };
}

/**
 * The controls a pin may go to, found by the server as the person types. `controls` holds every control an answer
 * named so far, so the drawer can pin to the revision it saw.
 */
export function usePinControlChoices(access: WorkspaceAccess, onAccessChange?: (error?: ApiError) => void) {
  const [found, setFound] = useState<ReadonlyMap<string, Control>>(() => new Map());
  const [isDenied, setIsDenied] = useState(false);

  const search = useCallback(async (scope: WorkspaceAccess, text: string, signal: AbortSignal): Promise<SearchAnswer<Control>> => {
    const answer = await searchControls(scope, text, signal, changesEveryControl(scope) ? undefined : scope.memberId);
    setFound((current) => new Map([...current, ...answer.controls.map((control) => [control.id, control] as const)]));
    return { items: answer.controls, hasMore: answer.hasMore };
  }, []);

  const onAccessError = useCallback((failure: unknown) => {
    if (failure instanceof ApiError && failure.status === 403) setIsDenied(true);
    else onAccessChange?.(failure instanceof ApiError ? failure : undefined);
  }, [onAccessChange]);

  /** Reads the chosen controls again after a refused save, so a retry names their current revision; one that is gone goes. */
  const recheck = useCallback(async (ids: readonly string[]) => {
    const latest = await Promise.all(ids.map(async (id) => {
      try {
        const { revisions } = await listControlRevisions(access, id, null, withRequestTimeout(new AbortController().signal));
        return [id, revisions[0]] as const;
      } catch (failure) {
        return [id, failure instanceof ApiError && failure.status === 404 ? null : undefined] as const;
      }
    }));
    setFound((current) => {
      const next = new Map(current);
      for (const [id, control] of latest) {
        if (control === null || control?.retirement) next.delete(id);
        else if (control) next.set(id, control);
      }
      return next;
    });
  }, [access]);

  return { access, controls: useMemo(() => [...found.values()], [found]), search, isDenied, onAccessError, recheck };
}

export type PinControlChoices = ReturnType<typeof usePinControlChoices>;

/**
 * Shared control selector and evidence date fields for pinning a document version to controls
 * directly from Upload document or Document peek. Returns fragment children for `FormLayout`.
 */
export function ControlPinFields({
  label,
  isOptional = false,
  choices,
  selectedIds,
  onSelectIds,
  evidenceOn,
  onEvidenceOnChange,
  controlsProblem,
  evidenceOnProblem,
  showDateWhenEmpty = false,
  isDisabled = false,
}: {
  label: string;
  isOptional?: boolean;
  choices: PinControlChoices;
  selectedIds: string[];
  onSelectIds: (ids: string[]) => void;
  evidenceOn: ISODateString | undefined;
  onEvidenceOnChange: (date: ISODateString | undefined) => void;
  controlsProblem?: string | null;
  evidenceOnProblem?: string | null;
  showDateWhenEmpty?: boolean;
  isDisabled?: boolean;
}) {
  const { t } = useTranslation("evidence-connectors");
  const chosen = choices.controls.filter(({ id }) => selectedIds.includes(id));

  return (
    <>
      {choices.isDenied ? (
        <PageFailure
          kind="denied"
          announcement="status"
          title={t("evidence.controlsCannotBeRead")}
          description={t("evidence.yourRoleCannotListControlsToPin")}
        />
      ) : (
        <SearchPicker<Control>
          access={choices.access}
          label={label}
          isOptional={isOptional}
          isMultiple
          value={chosen.map(controlItem)}
          onChange={(items) => onSelectIds(items.map(({ id }) => id))}
          search={choices.search}
          toItem={controlItem}
          words={controlSearchWords}
          onAccessError={choices.onAccessError}
          status={controlsProblem ? { type: "error", message: controlsProblem } : undefined}
          isDisabled={isDisabled}
        />
      )}
      {(showDateWhenEmpty || selectedIds.length > 0) && (
        <DateField
          label={t("evidence.evidenceDate")}
          utcSuffix={false}
          labelTooltip={t("evidence.theDateOrPeriodEndThisDocument")}
          value={evidenceOn}
          onChange={onEvidenceOnChange}
          status={evidenceOnProblem ? { type: "error", message: evidenceOnProblem } : undefined}
          isDisabled={isDisabled}
        />
      )}
    </>
  );
}
