import { formatCount } from "../ui/format";
import { auditText } from "../i18n/audit-review";
import { useTranslation } from "react-i18next";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useCallback, useLayoutEffect, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import type { Control } from "../controls/transport";
import { isValidText, trimProgramText } from "../shared/decoders";
import { SHORT_REASON_MAX, TITLE_MAX } from "../shared/limits";
import { fieldStatus, useServerError, type FieldProblem } from "../ui/feedback";
import { ContentStack } from "../ui/layout";
import { FormSection } from "../ui/forms/FormSection";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { scrollDrawerToTop } from "../ui/overlay/scrollDrawerToTop";
import StatementControlCatalog, {
  useStatementControlCatalog,
  type StatementControlsTab,
} from "./StatementControlCatalog";
import {
  normalizeStatement,
  type DraftEntry, type StatementField, type StatementInput,
} from "./transport";

type Step = "details" | "controls";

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
  const [step, setStep] = useState<Step>("details");
  const [controlsTab, setControlsTab] = useState<StatementControlsTab>("controls");
  const [visitedControls, setVisitedControls] = useState(false);
  const [title, setTitle] = useState("");
  const [titleEdited, setTitleEdited] = useState(false);
  const [titleTouched, setTitleTouched] = useState(false);
  const [selected, setSelected] = useState(() => new Map<string, DraftEntry>());
  const [editingId, setEditingId] = useState<string>();
  const [problem, setProblem] = useState<FieldProblem<StatementField> | null>(null);
  const serverError = useServerError(error, problem);
  const markEditedRef = useRef(serverError.edited);
  markEditedRef.current = serverError.edited;
  const catalog = useStatementControlCatalog(access, visitedControls, onAccessError);
  const formRef = useRef<HTMLFormElement>(null);
  const stepContainer = useRef<HTMLDivElement>(null);
  const previousStep = useRef<Step>(step);
  const previousControlsTab = useRef<StatementControlsTab>(controlsTab);

  useLayoutEffect(() => {
    if (previousStep.current !== step) {
      previousStep.current = step;
      scrollDrawerToTop(stepContainer.current);
      stepContainer.current?.focus();
    }
  }, [step]);

  useLayoutEffect(() => {
    if (previousControlsTab.current !== controlsTab) {
      previousControlsTab.current = controlsTab;
      if (step === "controls") scrollDrawerToTop(stepContainer.current);
    }
  }, [controlsTab, step]);

  const pin = useCallback((control: Control) => {
    markEditedRef.current();
    setSelected((previous) => {
      const existing = previous.get(control.id);
      return new Map(previous).set(control.id, { rationale: "", implementationStatus: null, ...existing, control });
    });
    setProblem((current) => (current?.field === "entries" ? null : current));
  }, []);

  const bulkPin = useCallback((controls: Control[]) => {
    markEditedRef.current();
    setSelected((previous) => {
      const additions = controls.filter(({ id }) => !previous.has(id));
      if (!additions.length) return previous;
      const next = new Map(previous);
      for (const control of additions) next.set(control.id, { control, rationale: "", implementationStatus: null });
      return next;
    });
    setProblem((current) => (current?.field === "entries" ? null : current));
  }, []);

  const editEntry = useCallback((id: string, update: Partial<Pick<DraftEntry, "rationale" | "implementationStatus">>) => {
    markEditedRef.current();
    setSelected((previous) => {
      const entry = previous.get(id);
      return entry ? new Map(previous).set(id, { ...entry, ...update }) : previous;
    });
    if (update.rationale !== undefined && isValidRationale(update.rationale)) {
      setProblem((current) => (current?.field === `rationale:${id}` ? null : current));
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

  function continueToControls() {
    if (busy) return;
    if (!isValidTitle(title)) {
      setTitleEdited(true);
      setTitleTouched(true);
      setProblem({ field: "title", message: titleLimitMessage() });
      formRef.current?.querySelector<HTMLElement>("input")?.focus();
      return;
    }
    setProblem((current) => (current?.field === "title" ? null : current));
    setVisitedControls(true);
    setStep("controls");
  }

  function submit() {
    if (busy) return;
    const result = normalizeStatement(title, [...selected.values()]);
    if ("error" in result) {
      setProblem(result.error);
      if (result.error.field === "title") {
        setTitleEdited(true);
        setTitleTouched(true);
        setStep("details");
        requestAnimationFrame(() => formRef.current?.querySelector<HTMLElement>("input")?.focus());
        return;
      }
      const rationaleOf = /^rationale:(.+)$/.exec(result.error.field)?.[1];
      if (rationaleOf) {
        setEditingId(rationaleOf);
        setControlsTab("notes");
        requestAnimationFrame(() => formRef.current?.querySelector<HTMLElement>("textarea")?.focus());
      }
      return;
    }
    setProblem(null);
    serverError.submitted();
    save(result.value);
  }

  const trimmedTitle = trimProgramText(title);
  const titleValid = isValidTitle(title);
  const titleError = fieldStatus(problem, "title")
    ?? ((trimmedTitle.length > 0 && !titleValid) || (titleTouched && !titleValid)
      ? { type: "error" as const, message: titleLimitMessage() }
      : undefined);

  const disabledReason = step === "details"
    ? (trimmedTitle.length === 0 ? t("enterATitleToContinue") : !titleValid ? titleLimitMessage() : undefined)
    : (selected.size === 0 ? t("selectAtLeastOneControl") : undefined);

  const isDirty = title !== "" || selected.size > 0;

  return (
    <FormDrawer
      isOpen={isOpen}
      title={t("newStatement")}
      subtitle={step === "details" ? t("step1Of2Details") : t("step2Of2Controls")}
      size="wide"
      stepKey={step}
      onClose={cancel}
      onSubmit={step === "details" ? continueToControls : submit}
      submitLabel={step === "details" ? t("continue") : t("saveStatement")}
      isSubmitting={busy}
      isDirty={isDirty}
      error={serverError.shown || undefined}
      disabledReason={disabledReason}
      onFormChange={serverError.edited}
      formRef={formRef}
      onBack={step === "controls" ? () => setStep("details") : undefined}
    >
      {step === "details" ? (
        <ContentStack containerRef={stepContainer} tabIndex={-1}>
          <FormSection title={t("details")} description={t("workspaceWideApplicabilityStatementSharedAcrossYourActive")}>
            <TextInput
              label={t("title")}
              value={title}
              onChange={handleTitleChange}
              onBlur={handleTitleBlur}
              isRequired
              hasAutoFocus={!visitedControls}
              isDisabled={busy}
              status={titleError}
            />
          </FormSection>
        </ContentStack>
      ) : (
        <ContentStack containerRef={stepContainer} tabIndex={-1}>
          <FormSection title={t("controls")}>
            <StatementControlCatalog
              access={access}
              catalog={catalog}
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
          </FormSection>
        </ContentStack>
      )}
    </FormDrawer>
  );
}
