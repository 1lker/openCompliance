import { Button } from "@astryxdesign/core/Button";
import type { ISODateString } from "@astryxdesign/core/Calendar";
import { DateInput } from "@astryxdesign/core/DateInput";
import { Drawer, DrawerHeader } from "@astryxdesign/core/Drawer";
import { HStack } from "@astryxdesign/core/HStack";
import { Layout, LayoutContent } from "@astryxdesign/core/Layout";
import { NumberInput } from "@astryxdesign/core/NumberInput";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { Selector } from "@astryxdesign/core/Selector";
import { Text } from "@astryxdesign/core/Text";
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
import { INTERVAL_LABELS } from "./ControlFields";
import { categoryOptions, isEvidenceCategory, type EvidenceCategory } from "./evidenceCategory";
import type { EvidenceCadence, EvidenceInterval } from "./evidencePeriodsTransport";
import { ControlApiError, isControlDate, type Control, type ControlDefinition, type ControlWriteResult } from "./transport";

const NO_SCHEDULE = "none";
/** The API refuses a grace window as long as the shortest period of the chosen interval. */
const GRACE_TOO_LONG = "evidence_grace_too_long";

const CADENCE_OPTIONS: { value: EvidenceCadence | typeof NO_SCHEDULE; label: string; description: string }[] = [
  { value: NO_SCHEDULE, label: "No schedule", description: "Any evidence on the current revision counts" },
  { value: "continuous_automated", label: "Continuous automated check", description: "Pinned check results are the evidence" },
  { value: "periodic_manual", label: "Periodic manual evidence", description: "Someone provides evidence every period" },
  { value: "event_driven", label: "Event-driven record", description: "Evidence is recorded when the event happens" },
  { value: "one_time_design", label: "One-time design evidence", description: "Current until the control changes" },
];

const INTERVAL_OPTIONS = (Object.entries(INTERVAL_LABELS) as [EvidenceInterval, string][])
  .map(([value, label]) => ({ value, label }));

function isCadence(value: string): value is EvidenceCadence {
  return CADENCE_OPTIONS.some((option) => option.value === value && value !== NO_SCHEDULE);
}

function isInterval(value: string): value is EvidenceInterval {
  return value in INTERVAL_LABELS;
}

/** Schedule fields of a definition; a control without a schedule sends none of them. */
function evidenceSchedule(
  cadence: EvidenceCadence | null,
  interval: EvidenceInterval | null,
  graceDays: number | null,
  assigneeMemberId: string,
): Partial<Pick<ControlDefinition, "evidenceCadence" | "evidenceInterval" | "evidenceGraceDays" | "evidenceAssigneeMemberId">> {
  if (!cadence) return {};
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
    if (failure.code === "automated_rule_required") return "Choose the automated test that checks this control.";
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
      <Text as="p" role="alert">
        Could not load the tests this release runs.{" "}
        <Button type="button" label="Retry" variant="ghost" onClick={() => void catalog.load()} />
      </Text>
    );
  }
  return (
    <Selector
      label="Automated test"
      description="The test that checks this control, with its version."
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
  const [category, setCategory] = useState<EvidenceCategory | null>(initial?.evidenceCategory ?? null);
  const [rule, setRule] = useState<string | null>(initial?.automatedRule ?? null);
  const [cadence, setCadence] = useState<EvidenceCadence | null>(initial?.evidenceCadence ?? null);
  const [interval, setEvidenceInterval] = useState<EvidenceInterval | null>(initial?.evidenceInterval ?? null);
  const [graceDays, setGraceDays] = useState<number | null>(initial?.evidenceGraceDays ?? null);
  const [graceTooLong, setGraceTooLong] = useState(false);
  const [assigneeMemberId, setAssigneeMemberId] = useState(initial?.evidenceAssigneeMemberId ?? "");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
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
      evidenceCategory: category ?? undefined,
      automatedRule: category === "automated_rule" ? rule ?? undefined : undefined,
      ...evidenceSchedule(cadence, interval, graceDays, assigneeMemberId),
    } satisfies ControlDefinition;
    if (!definition.title || !validText(definition.title, 160)) {
      setError("Enter a title of up to 160 characters.");
      return;
    }
    if (!definition.objective || !validText(definition.objective, 2_000)) {
      setError("Enter an objective of up to 2,000 characters.");
      return;
    }
    if (!definition.scope || !validText(definition.scope, 2_000)) {
      setError("Enter a scope of up to 2,000 characters.");
      return;
    }
    if (!isValidMemberId(ownerMemberId)) {
      setError("Select an active operator as the control owner.");
      return;
    }
    if (applicability === "excluded" && !definition.applicabilityRationale) {
      setError("Enter a rationale for excluding this control.");
      return;
    }
    if (!validText(definition.applicabilityRationale ?? "", 2_000)) {
      setError("Use up to 2,000 characters for the rationale.");
      return;
    }
    if (!isControlDate(definition.nextReviewOn)) {
      setError("Enter a valid next review date.");
      return;
    }
    if (category === "automated_rule" && !rule) {
      setError("Choose the automated test that checks this control.");
      return;
    }
    if (cadence === "periodic_manual" && !interval) {
      setError("Choose how often evidence is collected.");
      return;
    }
    if (definition.evidenceGraceDays != null && (!Number.isInteger(definition.evidenceGraceDays) || definition.evidenceGraceDays < 0)) {
      setError("Enter the grace window as a whole number of days.");
      return;
    }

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
      <form noValidate onSubmit={(event) => void submit(event)}>
        <VStack gap={4}>
          <TextInput label="Title" value={title} onChange={setTitle} hasAutoFocus isRequired isDisabled={locked} />
          <TextArea label="Objective" value={objective} onChange={setObjective} rows={3} isRequired isDisabled={locked} />
          <TextArea label="Scope" value={scope} onChange={setScope} rows={3} isRequired isDisabled={locked} />
          <AssignmentMemberSelector
            access={access}
            role="operator"
            label="Control owner"
            value={ownerMemberId}
            onChange={setOwnerMemberId}
            onAuthFailure={(failure) => onAccessChange(failure?.status === 404 ? undefined : failure)}
            isRequired
            isDisabled={locked}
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
            isDisabled={locked}
          />
          <DateInput label="Next review date" presentation="native" value={reviewDate} onChange={setReviewDate} isRequired isDisabled={locked} />
          <Selector
            label="Evidence category"
            description="The kind of evidence this control relies on."
            options={categoryOptions}
            value={category}
            placeholder="No category"
            hasClear
            isOptional
            isDisabled={locked}
            onChange={(value) => {
              const next = isEvidenceCategory(value) ? value : null;
              setCategory(next);
              if (next !== "automated_rule") setRule(null);
            }}
          />
          {category === "automated_rule" && (
            <AutomatedRuleField access={access} value={rule} onChange={setRule} onAccessChange={onAccessChange} isDisabled={locked} />
          )}
          <Selector
            label="Evidence collection"
            description="How this control is evidenced. Changing it records a new revision."
            value={cadence ?? NO_SCHEDULE}
            onChange={(value) => setCadence(value && isCadence(value) ? value : null)}
            options={CADENCE_OPTIONS}
            width="100%"
            isDisabled={locked}
          />
          {cadence === "periodic_manual" && (
            <>
              <Selector
                label="Collection interval"
                description="Calendar months, quarters, half years or years."
                value={interval ?? undefined}
                onChange={(value) => setEvidenceInterval(value && isInterval(value) ? value : null)}
                options={INTERVAL_OPTIONS}
                width="100%"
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
                status={graceTooLong ? { type: "error", message: "Use fewer days than one collection period." } : undefined}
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
                value={assigneeMemberId}
                onChange={setAssigneeMemberId}
                onAuthFailure={(failure) => onAccessChange(failure?.status === 404 ? undefined : failure)}
                isDisabled={locked}
              />
            </>
          )}
          {conflict && (
            <Text as="p" role="alert">
              This control has a newer revision. Load the latest revision to replace this draft before editing again.
            </Text>
          )}
          {error && <Text as="p" role="alert">{error}</Text>}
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
