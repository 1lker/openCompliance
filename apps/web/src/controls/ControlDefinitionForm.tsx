import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import type { ISODateString } from "@astryxdesign/core/Calendar";
import { DateInput } from "@astryxdesign/core/DateInput";
import { Drawer, DrawerHeader } from "@astryxdesign/core/Drawer";
import { HStack } from "@astryxdesign/core/HStack";
import { Layout, LayoutContent } from "@astryxdesign/core/Layout";
import { NumberInput } from "@astryxdesign/core/NumberInput";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { Selector } from "@astryxdesign/core/Selector";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VStack } from "@astryxdesign/core/VStack";
import { useCallback, useEffect, useRef, useState, type FormEvent } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { AssignmentMemberSelector } from "../assignment-members/AssignmentMemberSelector";
import { isValidMemberId } from "../assignment-members/transport";
import { useFrameworkResource } from "../framework-packs/useFrameworkPacks";
import { versionLabel } from "../test-catalog/display";
import { readCatalog } from "../test-catalog/transport";
import { fieldStatus, type FieldProblem } from "../ui/feedback";
import type { EvidenceInterval } from "./evidencePeriodsTransport";
import { EVIDENCE_TYPES, INTERVAL_LABELS, isEvidenceType, NOT_SET, NOT_SET_OPTION, type EvidenceType } from "./evidenceType";
import { ControlApiError, isControlDate, type Control, type ControlDefinition, type ControlWriteResult } from "./transport";

/** The API refuses a grace window as long as the shortest period of the chosen interval. */
const GRACE_TOO_LONG = "evidence_grace_too_long";

type ControlField = "title" | "objective" | "scope" | "owner" | "rationale" | "reviewDate" | "interval" | "graceDays";

const EVIDENCE_TYPE_OPTIONS = [NOT_SET_OPTION, ...EVIDENCE_TYPES];

const INTERVAL_OPTIONS = (Object.entries(INTERVAL_LABELS) as [EvidenceInterval, string][])
  .map(([value, label]) => ({ value, label }));

function isInterval(value: string): value is EvidenceInterval {
  return value in INTERVAL_LABELS;
}

/** Evidence fields of a definition: the type and the follow-up fields it owns, none when not set. */
function evidenceFields(
  cadence: EvidenceType | null,
  rule: string | null,
  interval: EvidenceInterval | null,
  graceDays: number | null,
  assigneeMemberId: string,
): Partial<Pick<ControlDefinition,
  "evidenceCadence" | "automatedRule" | "evidenceInterval" | "evidenceGraceDays" | "evidenceAssigneeMemberId">> {
  if (!cadence) return {};
  if (cadence === "continuous_automated") return { evidenceCadence: cadence, ...(rule ? { automatedRule: rule } : {}) };
  if (cadence !== "periodic_manual") return { evidenceCadence: cadence };
  return {
    evidenceCadence: cadence,
    evidenceInterval: interval,
    ...(graceDays === null ? {} : { evidenceGraceDays: graceDays }),
    ...(assigneeMemberId ? { evidenceAssigneeMemberId: assigneeMemberId } : {}),
  };
}

function validText(value: string, limit: number) {
  return !value.includes("\0") && [...value].length <= limit;
}

function createFailure(failure: unknown, rule: string | null) {
  if (failure instanceof ControlApiError) {
    if (failure.status === 404) return "The selected owner is unavailable. Choose an active operator.";
    if (failure.code === "automated_rule_unknown") return `This release does not run ${rule ?? "that test"}. Choose one of the listed tests.`;
    if (failure.code === "exclusion_rationale_required") return "Enter a rationale for excluding this control.";
    if (failure.code === "request_id_reused") return "This request conflicts with an existing control. Edit the definition or cancel.";
    if (failure.status === 400) return "Review the control definition and try again.";
  }
  return "Could not save this control. Try again.";
}

/** The tests this release describes, every version, for an automated control to name. */
function AutomatedRuleField({ access, value, onChange, onAccessChange, isDisabled }: {
  access: WorkspaceAccess;
  value: string | null;
  onChange: (rule: string | null) => void;
  onAccessChange: (error?: ApiError) => void;
  isDisabled: boolean;
}) {
  const read = useCallback((signal: AbortSignal) => readCatalog(access, signal), [access]);
  const catalog = useFrameworkResource(read, onAccessChange);
  const options = (catalog.data?.value.entries ?? []).flatMap((entry) => entry.versions.map((version) => ({
    value: version.version,
    label: `${entry.title} · ${versionLabel(version.version)}`,
  })));
  if (catalog.status === "error" && !catalog.data) {
    return (
      <Banner status="error" role="alert" title="Could not load the tests this release runs."
        endContent={<Button type="button" label="Retry" variant="secondary" onClick={() => void catalog.load()} />} />
    );
  }
  return (
    <Selector
      label="Automated test"
      description="The test that checks this control, with its version. Leave empty when no listed test checks it."
      options={options}
      value={options.some((option) => option.value === value) ? value : null}
      placeholder={catalog.data ? "Choose a test" : "Loading tests"}
      hasClear
      isOptional
      isDisabled={isDisabled || !catalog.data}
      onChange={onChange}
    />
  );
}

export default function ControlDefinitionForm({
  access,
  initial,
  onAccessChange,
  save,
  onLoadLatest,
  onSaved,
  onCancel,
}: {
  access: WorkspaceAccess;
  initial?: Control;
  onAccessChange: (error?: ApiError) => void;
  save: (definition: ControlDefinition, requestId: string, signal: AbortSignal) => Promise<ControlWriteResult | undefined>;
  onLoadLatest?: (signal: AbortSignal) => Promise<void>;
  onSaved: (result: ControlWriteResult) => void;
  onCancel: () => void;
}) {
  const [title, setTitle] = useState(initial?.title ?? "");
  const [objective, setObjective] = useState(initial?.objective ?? "");
  const [scope, setScope] = useState(initial?.scope ?? "");
  const [ownerMemberId, setOwnerMemberId] = useState(initial?.ownerActive ? initial.ownerMemberId : "");
  const [applicability, setApplicability] = useState<ControlDefinition["applicability"]>(initial?.applicability ?? "applicable");
  const [rationale, setRationale] = useState(initial?.applicabilityRationale ?? "");
  const [reviewDate, setReviewDate] = useState(initial?.nextReviewOn as ISODateString | undefined);
  const [cadence, setCadence] = useState<EvidenceType | null>(initial?.evidenceCadence ?? null);
  const [rule, setRule] = useState<string | null>(initial?.automatedRule ?? null);
  const [interval, setEvidenceInterval] = useState<EvidenceInterval | null>(initial?.evidenceInterval ?? null);
  const [graceDays, setGraceDays] = useState<number | null>(initial?.evidenceGraceDays ?? null);
  const [graceTooLong, setGraceTooLong] = useState(false);
  const [assigneeMemberId, setAssigneeMemberId] = useState(initial?.evidenceAssigneeMemberId ?? "");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [problem, setProblem] = useState<FieldProblem<ControlField> | null>(null);
  const [conflict, setConflict] = useState(false);
  const pending = useRef(false);
  const lifetime = useRef<AbortController | null>(null);
  const prior = useRef<{ key: string; id: string } | undefined>(undefined);
  const locked = busy || conflict;

  useEffect(() => {
    const controller = new AbortController();
    lifetime.current = controller;
    return () => controller.abort();
  }, []);

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const signal = lifetime.current?.signal;
    if (!signal || signal.aborted || pending.current || conflict) return;
    const definition = {
      title: title.trim(),
      objective: objective.trim(),
      scope: scope.trim(),
      ownerMemberId,
      applicability,
      applicabilityRationale: rationale.trim() || null,
      nextReviewOn: reviewDate ?? "",
      ...evidenceFields(cadence, rule, interval, graceDays, assigneeMemberId),
    } satisfies ControlDefinition;
    if (!definition.title || !validText(definition.title, 160)) {
      setProblem({ field: "title", message: "Enter a title of up to 160 characters." });
      return;
    }
    if (!definition.objective || !validText(definition.objective, 2_000)) {
      setProblem({ field: "objective", message: "Enter an objective of up to 2,000 characters." });
      return;
    }
    if (!definition.scope || !validText(definition.scope, 2_000)) {
      setProblem({ field: "scope", message: "Enter a scope of up to 2,000 characters." });
      return;
    }
    if (!isValidMemberId(ownerMemberId)) {
      setProblem({ field: "owner", message: "Select an active operator as the control owner." });
      return;
    }
    if (applicability === "excluded" && !definition.applicabilityRationale) {
      setProblem({ field: "rationale", message: "Enter a rationale for excluding this control." });
      return;
    }
    if (!validText(definition.applicabilityRationale ?? "", 2_000)) {
      setProblem({ field: "rationale", message: "Use up to 2,000 characters for the rationale." });
      return;
    }
    if (!isControlDate(definition.nextReviewOn)) {
      setProblem({ field: "reviewDate", message: "Enter a valid next review date." });
      return;
    }
    if (cadence === "periodic_manual" && !interval) {
      setProblem({ field: "interval", message: "Choose how often evidence is collected." });
      return;
    }
    if (definition.evidenceGraceDays != null && (!Number.isInteger(definition.evidenceGraceDays) || definition.evidenceGraceDays < 0)) {
      setProblem({ field: "graceDays", message: "Enter the grace window as a whole number of days." });
      return;
    }

    setProblem(null);
    const key = JSON.stringify(definition);
    if (prior.current?.key !== key) {
      const id = Array.from(crypto.getRandomValues(new Uint8Array(16)), (byte) => byte.toString(16).padStart(2, "0")).join("");
      prior.current = { key, id };
    }
    pending.current = true;
    setBusy(true);
    setError("");
    try {
      const result = await save(definition, prior.current.id, signal);
      if (!signal.aborted && result) onSaved(result);
    } catch (failure) {
      if (signal.aborted) return;
      if (initial && failure instanceof ControlApiError && failure.status === 409 && failure.code === "revision_changed") {
        setConflict(true);
      } else if (failure instanceof ControlApiError && failure.code === GRACE_TOO_LONG) {
        setGraceTooLong(true);
      } else {
        setError(createFailure(failure, rule));
      }
    } finally {
      pending.current = false;
      if (!signal.aborted) setBusy(false);
    }
  }

  /** A new type keeps only its own follow-up values. */
  function chooseType(next: EvidenceType | null) {
    setCadence(next);
    if (next !== "continuous_automated") setRule(null);
    if (next !== "periodic_manual") {
      setEvidenceInterval(null);
      setGraceDays(null);
      setGraceTooLong(false);
      setAssigneeMemberId("");
    }
  }

  async function loadLatest() {
    const signal = lifetime.current?.signal;
    if (!signal || signal.aborted || !onLoadLatest || pending.current) return;
    pending.current = true;
    setBusy(true);
    setError("");
    try {
      await onLoadLatest(signal);
    } catch {
      if (!signal.aborted) setError("Could not load the latest revision. Try again.");
    } finally {
      pending.current = false;
      if (!signal.aborted) setBusy(false);
    }
  }

  const heading = initial ? "Edit control definition" : "New control definition";
  return (
    <Drawer isOpen onOpenChange={(open) => { if (!open && !busy) onCancel(); }} label={heading} purpose="form" side="end"
      experimental={{ isFullWidthOnMobile: true }}>
      <Layout
        header={<DrawerHeader title={heading} hasDivider onOpenChange={busy ? undefined : () => onCancel()} />}
        content={(
          <LayoutContent>
      <form noValidate onSubmit={(event) => void submit(event)} onChange={() => setError("")}>
        <VStack gap={4}>
          <TextInput label="Title" value={title} onChange={setTitle} hasAutoFocus isRequired isDisabled={locked}
            status={fieldStatus(problem, "title")} />
          <TextArea label="Objective" value={objective} onChange={setObjective} rows={3} isRequired isDisabled={locked}
            status={fieldStatus(problem, "objective")} />
          <TextArea label="Scope" value={scope} onChange={setScope} rows={3} isRequired isDisabled={locked}
            status={fieldStatus(problem, "scope")} />
          <AssignmentMemberSelector
            access={access}
            role="operator"
            label="Control owner"
            value={ownerMemberId}
            onChange={setOwnerMemberId}
            onAuthFailure={(failure) => onAccessChange(failure?.status === 404 ? undefined : failure)}
            status={fieldStatus(problem, "owner")}
            isRequired
            isDisabled={locked}
            knownPeople={initial?.owner ? [initial.owner] : undefined}
          />
          <RadioList
            label="Applicability"
            value={applicability}
            onChange={(value) => { if (value === "applicable" || value === "excluded") setApplicability(value); }}
            isDisabled={locked}
          >
            <RadioListItem value="applicable" label="Applicable" />
            <RadioListItem value="excluded" label="Excluded" />
          </RadioList>
          <TextArea
            label="Applicability rationale"
            description="Required when the control is excluded."
            value={rationale}
            onChange={setRationale}
            rows={3}
            isRequired={applicability === "excluded"}
            status={fieldStatus(problem, "rationale")}
            isDisabled={locked}
          />
          <DateInput label="Next review date" presentation="native" value={reviewDate} onChange={setReviewDate} isRequired isDisabled={locked}
            status={fieldStatus(problem, "reviewDate")} />
          <Selector
            label="Evidence type"
            description="How this control is evidenced. Changing it records a new revision."
            value={cadence ?? NOT_SET}
            onChange={(value) => chooseType(isEvidenceType(value) ? value : null)}
            options={EVIDENCE_TYPE_OPTIONS}
            width="100%"
            isDisabled={locked}
          />
          {cadence === "continuous_automated" && (
            <AutomatedRuleField access={access} value={rule} onChange={setRule} onAccessChange={onAccessChange} isDisabled={locked} />
          )}
          {cadence === "periodic_manual" && (
            <>
              <Selector
                label="Collection interval"
                description="Calendar months, quarters, half years or years."
                value={interval ?? undefined}
                onChange={(value) => setEvidenceInterval(value && isInterval(value) ? value : null)}
                options={INTERVAL_OPTIONS}
                width="100%"
                status={fieldStatus(problem, "interval")}
                isRequired
                isDisabled={locked}
              />
              <NumberInput
                label="Grace window"
                description="Days after a period starts while the previous period's evidence still counts. Leave empty for none."
                units="days"
                value={graceDays ?? undefined}
                onChange={(days) => {
                  setGraceDays(days);
                  setGraceTooLong(false);
                }}
                status={graceTooLong ? { type: "error", message: "Use fewer days than one collection period." } : fieldStatus(problem, "graceDays")}
                hasClear
                min={0}
                isIntegerOnly
                isOptional
                isDisabled={locked}
              />
              <AssignmentMemberSelector
                access={access}
                role="operator"
                label="Evidence assignee"
                description="Asked for each period's evidence. The control owner is asked when empty."
                knownPeople={initial?.evidenceAssignee ? [initial.evidenceAssignee] : undefined}
                value={assigneeMemberId}
                onChange={setAssigneeMemberId}
                onAuthFailure={(failure) => onAccessChange(failure?.status === 404 ? undefined : failure)}
                isDisabled={locked}
              />
            </>
          )}
          {conflict && (
            <Banner status="error" role="alert" title="This control has a newer revision. Load the latest revision to replace this draft before editing again." />
          )}
          {error && !problem && <Banner status="error" role="alert" title={error} />}
          <HStack gap={2} wrap="wrap">
            {conflict ? (
              <Button type="button" label="Load latest revision" variant="primary" isLoading={busy} onClick={() => void loadLatest()} />
            ) : (
              <Button type="submit" label={initial ? "Save revision" : "Save control"} variant="primary" isLoading={busy} isDisabled={busy} />
            )}
            <Button type="button" label="Cancel" variant="ghost" isDisabled={busy} onClick={onCancel} />
          </HStack>
        </VStack>
      </form>
          </LayoutContent>
        )}
      />
    </Drawer>
  );
}
