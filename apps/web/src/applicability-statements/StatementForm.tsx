import { formatCount } from "../ui/format";
import { auditText } from "../i18n/audit-review";
import { useTranslation } from "react-i18next";
import { TipTextInput } from "../ui/forms/TipTextInput";
import { useCallback, useEffect, useLayoutEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import type { Control } from "../controls/transport";
import { isValidText, trimProgramText } from "../shared/decoders";
import { SHORT_REASON_MAX, TEXT_MAX, TITLE_MAX } from "../shared/limits";
import { fieldStatus, useServerError, type FieldProblem } from "../ui/feedback";
import { ContentStack } from "../ui/layout";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { scrollDrawerToTop } from "../ui/overlay/scrollDrawerToTop";
import { ConfirmDialog } from "../ui/overlay/Dialogs";
import StatementControlCatalog, {
  useStatementControlCatalog,
  type EntryUpdate,
  type StatementControlsTab,
} from "./StatementControlCatalog";
import {
  changesApplicability, statementChange, normalizeStatement,
  type DraftEntry, type StatementField, type StatementInput,
} from "./transport";

function titleLimitMessage() { return auditText("statementTitleLimit", { limit: TITLE_MAX }); }
function rationaleError() { return auditText("rationaleLimit", { limit: formatCount(SHORT_REASON_MAX) }); }

function isValidTitle(raw: string) {
  return isValidText(trimProgramText(raw), TITLE_MAX);
}

function isValidRationale(raw: string) {
  const trimmed = trimProgramText(raw);
  return trimmed.length === 0 || isValidText(trimmed, SHORT_REASON_MAX);
}

export default function StatementForm({
  access,
  busy,
  error,
  onAccessError,
  save,
  cancel,
  isOpen = true,
}: {
  access: WorkspaceAccess;
  busy: boolean;
  error: string;
  onAccessError: (failure: unknown) => void;
  save: (input: StatementInput) => void;
  cancel: () => void;
  isOpen?: boolean;
}) {
  const { t } = useTranslation("audit-review");
  const { t: tc } = useTranslation("controls-frameworks");
  const [confirmation, setConfirmation] = useState<StatementInput>();
  const [controlsTab, setControlsTab] = useState<StatementControlsTab>("controls");
  /** The user ticked or cleared a control: the applicable controls are no longer chosen on their behalf. */
  const [selectionTouched, setSelectionTouched] = useState(false);
  const [title, setTitle] = useState("");
  const [titleEdited, setTitleEdited] = useState(false);
  const [titleTouched, setTitleTouched] = useState(false);
  const [selected, setSelected] = useState(() => new Map<string, DraftEntry>());
  const [editingId, setEditingId] = useState<string>();
  const [problem, setProblem] = useState<FieldProblem<StatementField> | null>(null);
  const serverError = useServerError(error, problem);
  const markEditedRef = useRef(serverError.edited);
  markEditedRef.current = serverError.edited;
  const catalog = useStatementControlCatalog(access, isOpen, onAccessError);
  const formRef = useRef<HTMLFormElement>(null);
  const stepContainer = useRef<HTMLDivElement>(null);
  const previousControlsTab = useRef<StatementControlsTab>(controlsTab);

  useLayoutEffect(() => {
    if (previousControlsTab.current !== controlsTab) {
      previousControlsTab.current = controlsTab;
      scrollDrawerToTop(stepContainer.current);
    }
  }, [controlsTab]);

  // A statement usually covers every applicable control: once the whole list is read, start with those
  // ticked, until the user changes the selection themselves.
  useEffect(() => {
    if (selectionTouched || !catalog.complete) return;
    const applicable = catalog.items.filter((control) => control.applicability === "applicable");
    setSelected((previous) => {
      if (previous.size === applicable.length && applicable.every(({ id }) => previous.has(id))) return previous;
      return new Map(applicable.map((control) => [
        control.id, { control, rationale: "", implementationStatus: null } satisfies DraftEntry,
      ]));
    });
  }, [catalog.complete, catalog.items, selectionTouched]);

  const pin = useCallback((control: Control) => {
    markEditedRef.current();
    setSelectionTouched(true);
    setSelected((previous) => {
      const existing = previous.get(control.id);
      return new Map(previous).set(control.id, { rationale: "", implementationStatus: null, ...existing, control });
    });
    setProblem((current) => (current?.field === "entries" ? null : current));
  }, []);

  const bulkPin = useCallback((controls: Control[]) => {
    markEditedRef.current();
    setSelectionTouched(true);
    setSelected((previous) => {
      const additions = controls.filter(({ id }) => !previous.has(id));
      if (!additions.length) return previous;
      const next = new Map(previous);
      for (const control of additions) next.set(control.id, { control, rationale: "", implementationStatus: null });
      return next;
    });
    setProblem((current) => (current?.field === "entries" ? null : current));
  }, []);

  const editEntry = useCallback((id: string, update: EntryUpdate) => {
    markEditedRef.current();
    setSelected((previous) => {
      const entry = previous.get(id);
      return entry ? new Map(previous).set(id, { ...entry, ...update }) : previous;
    });
    if (update.rationale !== undefined && isValidRationale(update.rationale)) {
      setProblem((current) => (current?.field === `rationale:${id}` ? null : current));
    }
    if (update.applicability !== undefined || update.applicabilityRationale !== undefined) {
      setProblem((current) => (current?.field === `applicability:${id}` ? null : current));
    }
  }, []);

  const blurRationale = useCallback((id: string) => {
    const entry = selected.get(id);
    if (!entry) return;
    if (!isValidRationale(entry.rationale)) {
      setProblem({ field: `rationale:${id}`, message: rationaleError() });
    } else {
      setProblem((current) => (current?.field === `rationale:${id}` ? null : current));
    }
  }, [selected]);

  const remove = useCallback((id: string) => {
    markEditedRef.current();
    setSelectionTouched(true);
    setSelected((previous) => {
      if (!previous.has(id)) return previous;
      const next = new Map(previous);
      next.delete(id);
      return next;
    });
    setEditingId((current) => (current === id ? undefined : current));
    setProblem((current) => (current?.field === `rationale:${id}` ? null : current));
  }, []);

  const bulkRemove = useCallback((ids: string[]) => {
    markEditedRef.current();
    setSelectionTouched(true);
    const removed = new Set(ids);
    setSelected((previous) => {
      const next = new Map(previous);
      for (const id of removed) next.delete(id);
      return next;
    });
    setEditingId((current) => (current && removed.has(current) ? undefined : current));
    setProblem((current) => {
      const rationaleOf = current ? /^rationale:(.+)$/.exec(current.field)?.[1] : undefined;
      return rationaleOf && removed.has(rationaleOf) ? null : current;
    });
  }, []);

  function handleTitleChange(value: string) {
    serverError.edited();
    setTitleEdited(true);
    setTitle(value);
    if (problem?.field === "title" && isValidTitle(value)) setProblem(null);
  }

  function handleTitleBlur() {
    // Ignore the focus handoff when the drawer mounts on an untouched empty Title input (D4-25).
    if (!titleEdited && title === "") return;
    setTitleTouched(true);
    if (!isValidTitle(title)) {
      setProblem({ field: "title", message: titleLimitMessage() });
    } else if (problem?.field === "title") {
      setProblem(null);
    }
  }

  const changed = [...selected.values()].filter(changesApplicability);
  const revisionNote = changed.length ? t("alsoSavesRevisions", { count: changed.length, value: formatCount(changed.length) }) : undefined;

  function commit(input: StatementInput) {
    setConfirmation(undefined);
    setProblem(null);
    serverError.submitted();
    save(input);
  }

  function submit() {
    if (busy || confirmation) return;
    const checked = normalizeStatement(title, [...selected.values()]);
    if ("error" in checked) {
      showProblem(checked.error);
      return;
    }
    for (const entry of changed) {
      const change = statementChange(entry);
      if (change.applicability === "excluded" && !isValidText(change.applicabilityRationale ?? "", TEXT_MAX)) {
        setProblem({ field: `applicability:${entry.control.id}`, message: tc("enterARationaleForExcludingThisControl") });
        setEditingId(entry.control.id);
        setControlsTab("notes");
        return;
      }
    }
    if (changed.length) setConfirmation(checked.value);
    else commit(checked.value);
  }

  function showProblem(error: FieldProblem<StatementField>) {
    setProblem(error);
    if (error.field === "title") {
      setTitleEdited(true);
      setTitleTouched(true);
      requestAnimationFrame(() => formRef.current?.querySelector<HTMLElement>("input")?.focus());
      return;
    }
    const rationaleOf = /^rationale:(.+)$/.exec(error.field)?.[1];
    if (rationaleOf) {
      setEditingId(rationaleOf);
      setControlsTab("notes");
      requestAnimationFrame(() => formRef.current?.querySelector<HTMLElement>("textarea")?.focus());
    }
  }

  const trimmedTitle = trimProgramText(title);
  const titleValid = isValidTitle(title);
  const titleError = fieldStatus(problem, "title")
    ?? ((trimmedTitle.length > 0 && !titleValid) || (titleTouched && !titleValid)
      ? { type: "error" as const, message: titleLimitMessage() }
      : undefined);

  const disabledReason = trimmedTitle.length === 0
    ? t("enterATitle")
    : !titleValid ? titleLimitMessage()
      : selected.size === 0 ? t("selectAtLeastOneControl") : undefined;

  const isDirty = title !== "" || selectionTouched;

  return (
    <FormDrawer
      isOpen={isOpen}
      title={t("newStatement")}
      size="wide"
      isFrameless
      onClose={cancel}
      onSubmit={() => void submit()}
      submitLabel={t("saveStatement")}
      inlineFooterActions
      isSubmitting={busy}
      isDirty={isDirty}
      error={serverError.shown || undefined}
      isSubmitDisabled={Boolean(disabledReason)}
      onFormChange={serverError.edited}
      formRef={formRef}
    >
      <ContentStack containerRef={stepContainer} tabIndex={-1}>
        <TipTextInput
          label={t("title")}
          labelTooltip={t("workspaceWideApplicabilityStatementSharedAcrossYourActive")}
          value={title}
          onChange={handleTitleChange}
          onBlur={handleTitleBlur}
          isRequired
          hasAutoFocus
          isDisabled={busy}
          status={titleError}
        />
        <StatementControlCatalog
          access={access}
          catalog={catalog}
          footerNote={[disabledReason, revisionNote].filter(Boolean).join(" · ")}
          selected={selected}
          editingId={editingId}
          activeTab={controlsTab}
          onTabChange={setControlsTab}
          disabled={busy}
          problem={problem}
          onAccessError={onAccessError}
          onPin={pin}
          onBulkPin={bulkPin}
          onRemove={remove}
          onBulkRemove={bulkRemove}
          onEditEntry={editEntry}
          onBlurRationale={blurRationale}
          onSelectEditing={setEditingId}
        />
        {confirmation && (
          <ConfirmDialog
            title={t("confirmStatementRevisions", { count: changed.length, value: formatCount(changed.length) })}
            description={<ContentStack>
              {changed.map((entry) => <bdi key={entry.control.id}>{entry.control.title} · {t(statementChange(entry).applicability)}</bdi>)}
            </ContentStack>}
            actionLabel={t("saveStatement")}
            actionVariant="primary"
            onClose={() => setConfirmation(undefined)}
            onConfirm={() => commit(confirmation)}
          />
        )}
      </ContentStack>
    </FormDrawer>
  );
}
