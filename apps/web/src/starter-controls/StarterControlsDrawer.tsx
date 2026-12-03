import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { CheckboxList, CheckboxListItem } from "@astryxdesign/core/CheckboxList";
import { Drawer, DrawerHeader } from "@astryxdesign/core/Drawer";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { FileInput } from "@astryxdesign/core/FileInput";
import { FormLayout } from "@astryxdesign/core/FormLayout";
import { HStack } from "@astryxdesign/core/HStack";
import { Layout, LayoutContent, LayoutFooter } from "@astryxdesign/core/Layout";
import { List, ListItem } from "@astryxdesign/core/List";
import { RadioList, RadioListItem } from "@astryxdesign/core/RadioList";
import { SegmentedControl, SegmentedControlItem } from "@astryxdesign/core/SegmentedControl";
import { Skeleton } from "@astryxdesign/core/Skeleton";
import { Step, Stepper } from "@astryxdesign/core/Stepper";
import { Text } from "@astryxdesign/core/Text";
import { useToast } from "@astryxdesign/core/Toast";
import { VStack } from "@astryxdesign/core/VStack";
import { useEffect, useMemo, useRef, useState } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { AssignmentMemberSelector } from "../assignment-members/AssignmentMemberSelector";
import { problemText } from "../framework-packs/ImportPackDrawer";
import { newRequestId } from "../framework-packs/transport";
import { useIsNarrow } from "../framework-packs/useFrameworkPacks";
import { bounded } from "../program-scope/useScopeRecords";
import {
  adopt, importControlList, libraryPackKey, offeredEntries, readLibrary,
  type ControlListFormat, type ControlListProblem, type OfferedEntry, type StarterLibrary,
} from "./transport";
import "./starter-controls.css";

type Mode = "starter" | "import";

const intervalText: Record<OfferedEntry["reviewInterval"], string> = {
  monthly: "Monthly review",
  quarterly: "Quarterly review",
  half_yearly: "Review every six months",
  yearly: "Yearly review",
};

const evidenceText: Record<OfferedEntry["evidenceType"], string> = {
  automated_rule: "Checked automatically",
  recurring_manual_evidence: "Recurring evidence",
  policy: "Policy",
  record: "Record",
};

const listProblemText: Record<ControlListProblem["code"], string> = {
  ...problemText,
  malformed_file: "The file is not valid JSON in the control list format",
  malformed_row: "Row does not have the title, objective, scope, review interval and requirements columns",
};

const steps = ["Frameworks", "Controls", "Owner"] as const;

export default function StarterControlsDrawer({ access, isOpen, onClose, onScopeFailure, onAccessChange }: {
  access: WorkspaceAccess;
  isOpen: boolean;
  onClose: () => void;
  onScopeFailure: (failure: unknown) => boolean;
  onAccessChange: (error?: ApiError) => void;
}) {
  const narrow = useIsNarrow();
  const showToast = useToast();
  const [mode, setMode] = useState<Mode>("starter");
  const [library, setLibrary] = useState<StarterLibrary>();
  const [loadFailed, setLoadFailed] = useState(false);
  const [attempt, setAttempt] = useState(0);
  const [step, setStep] = useState(0);
  const [packs, setPacks] = useState<string[]>([]);
  const [entryIds, setEntryIds] = useState<string[]>([]);
  const [owner, setOwner] = useState(access.memberId);
  const [format, setFormat] = useState<ControlListFormat>("csv");
  const [file, setFile] = useState<File | null>(null);
  const [problems, setProblems] = useState<ControlListProblem[]>([]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const requestId = useRef(newRequestId());
  const lifetime = useRef<AbortController | null>(null);

  useEffect(() => {
    if (!isOpen) return;
    const controller = new AbortController();
    lifetime.current = controller;
    setLoadFailed(false);
    readLibrary(access, bounded(controller.signal))
      .then((loaded) => {
        setLibrary(loaded);
        setPacks(loaded.packs.filter((pack) => pack.active).map(libraryPackKey));
      })
      .catch((failure) => {
        if (controller.signal.aborted || onScopeFailure(failure)) return;
        setLoadFailed(true);
      });
    return () => controller.abort();
  }, [access, isOpen, onScopeFailure, attempt]);

  const offered = useMemo(() => (library ? offeredEntries(library, packs) : []), [library, packs]);
  const activePacks = library?.packs.filter((pack) => pack.active) ?? [];
  const adoptedCount = library?.entries.filter((entry) => entry.status === "adopted").length ?? 0;
  const packNames = activePacks.filter((pack) => packs.includes(libraryPackKey(pack))).map((pack) => pack.name);

  function changed() {
    requestId.current = newRequestId();
    setError("");
  }

  function close() {
    setStep(0);
    setProblems([]);
    setFile(null);
    setError("");
    onClose();
  }

  function goTo(next: number) {
    if (next === 1 && step === 0) {
      setEntryIds(offered.filter((entry) => entry.status !== "not_adopted").map((entry) => entry.id));
      changed();
    }
    setStep(next);
  }

  function codesFor(entry: OfferedEntry) {
    return entry.mappings.filter((mapping) => packs.includes(libraryPackKey(mapping)))
      .flatMap((mapping) => mapping.requirements).join(", ");
  }

  async function create() {
    const signal = lifetime.current?.signal;
    if (!signal || !library || busy) return;
    setBusy(true);
    setError("");
    try {
      const adoption = await adopt(access, {
        libraryVersion: library.version, packs, entryIds, ownerMemberId: owner, requestId: requestId.current,
      }, bounded(signal));
      showToast({ body: `${adoption.created.length} controls created from the starter set.` });
      close();
    } catch (failure) {
      if (!onScopeFailure(failure)) setError("Could not create the controls. Nothing was created. Try again.");
    } finally {
      setBusy(false);
    }
  }

  async function runImport() {
    const signal = lifetime.current?.signal;
    if (!signal || !file || busy) return;
    setBusy(true);
    setError("");
    setProblems([]);
    try {
      const result = await importControlList(access, {
        format, content: await file.text(), ownerMemberId: owner, requestId: requestId.current,
      }, bounded(signal));
      if ("problems" in result) {
        setProblems(result.problems);
        requestId.current = newRequestId();
      } else {
        showToast({ body: `${result.adoption.created.length} controls imported.` });
        close();
      }
    } catch (failure) {
      if (!onScopeFailure(failure)) setError("Could not import the list. Nothing was created. Try again.");
    } finally {
      setBusy(false);
    }
  }

  const ownerPicker = (
    <AssignmentMemberSelector access={access} role="operator" label="Owner" value={owner}
      description="Owns every created control. You can change owners on each control later."
      onChange={(value) => { setOwner(value); changed(); }} onAuthFailure={onAccessChange} isRequired isDisabled={busy}
      width="100%" />
  );

  const starterContent = !library ? (
    loadFailed ? (
      <Banner status="error" role="alert" title="Could not load the starter set."
        endContent={<Button label="Retry" variant="secondary" onClick={() => setAttempt((value) => value + 1)} />} />
    ) : (
      <VStack gap={3} role="status" aria-label="Loading the starter set">
        <Skeleton height={24} width="60%" />
        <Skeleton height={96} />
      </VStack>
    )
  ) : activePacks.length === 0 ? (
    <EmptyState headingLevel={3} title="Activate a framework first"
      description="Starter controls are mapped to the frameworks active in this workspace. Activate one on this page, then come back." />
  ) : (
    <VStack gap={4}>
      <Stepper activeStep={step} label="Add starter controls" orientation={narrow ? "vertical" : "horizontal"} density="compact"
        onStepClick={(index) => { if (index < step) setStep(index); }}>
        {steps.map((label, index) => (
          <Step key={label} step={index} label={label} isDisabled={index > step} />
        ))}
      </Stepper>
      {step === 0 && (
        <CheckboxList label="Frameworks" value={packs} isDisabled={busy}
          description="Controls are mapped to the requirements of the frameworks you choose."
          onChange={(value) => { setPacks(value); changed(); }}>
          {library.packs.map((pack) => (
            <CheckboxListItem key={libraryPackKey(pack)} value={libraryPackKey(pack)} label={pack.name}
              isDisabled={!pack.active} description={pack.active ? `${pack.edition} edition` : "Not active. Activate it on this page to include it."} />
          ))}
        </CheckboxList>
      )}
      {step === 1 && (
        <VStack gap={3}>
          <HStack gap={2} wrap="wrap" vAlign="center" className="starter-count-row">
            <Text role="status" className="starter-count">{entryIds.length} of {offered.length} selected</Text>
            <Button label="Select all" variant="ghost" size="sm" isDisabled={busy}
              onClick={() => { setEntryIds(offered.map((entry) => entry.id)); changed(); }} />
            <Button label="Clear" variant="ghost" size="sm" isDisabled={busy}
              onClick={() => { setEntryIds([]); changed(); }} />
          </HStack>
          {adoptedCount > 0 && (
            <Text type="supporting">
              {adoptedCount === 1 ? "1 starter control is already in this workspace and is not offered again."
                : `${adoptedCount} starter controls are already in this workspace and are not offered again.`}
            </Text>
          )}
          {offered.length === 0 ? (
            <EmptyState headingLevel={3} title="Nothing left to add"
              description="Every starter control for these frameworks is already in this workspace." />
          ) : (
            <CheckboxList label="Starter controls" isLabelHidden value={entryIds} hasDividers isDisabled={busy}
              onChange={(value) => { setEntryIds(value); changed(); }}>
              {offered.map((entry) => (
                <CheckboxListItem key={entry.id} value={entry.id} label={entry.title}
                  description={(
                    <VStack gap={1}>
                      <Text type="supporting">{entry.objective}</Text>
                      <Text type="supporting">
                        {[intervalText[entry.reviewInterval], evidenceText[entry.evidenceType],
                          entry.status === "not_adopted" ? "Not adopted before" : ""].filter(Boolean).join(" · ")}
                      </Text>
                      <Text type="supporting" className="starter-codes">{codesFor(entry)}</Text>
                    </VStack>
                  )} />
              ))}
            </CheckboxList>
          )}
        </VStack>
      )}
      {step === 2 && (
        <VStack gap={4}>
          {ownerPicker}
          <Text as="p">
            Creates {entryIds.length} controls mapped to {packNames.join(" and ")}.
            {offered.length - entryIds.length === 1
              ? " The one you did not select is recorded as not adopted, so its requirements stay visible as gaps."
              : offered.length > entryIds.length
                ? ` The ${offered.length - entryIds.length} you did not select are recorded as not adopted, so their requirements stay visible as gaps.`
                : ""}
          </Text>
        </VStack>
      )}
    </VStack>
  );

  const importContent = (
    <VStack gap={4}>
      <RadioList label="File format" value={format} orientation="horizontal" isDisabled={busy}
        onChange={(value) => { setFormat(value === "json" ? "json" : "csv"); setProblems([]); changed(); }}>
        <RadioListItem value="csv" label="CSV" />
        <RadioListItem value="json" label="JSON" />
      </RadioList>
      <FileInput label="File" value={file} accept={format === "csv" ? ".csv,text/csv" : ".json,application/json"}
        description={format === "csv"
          ? "Columns: title, objective, scope, review interval (monthly, quarterly, half_yearly or yearly), requirement codes separated by semicolons. A header row is optional."
          : "An object with formatVersion 1 and a controls list."}
        onChange={(value) => { setFile(Array.isArray(value) ? value[0] ?? null : value); setProblems([]); changed(); }} />
      {ownerPicker}
      {problems.length > 0 && (
        <Banner status="error" role="alert" title={`${problems.length} problems found. Nothing was imported.`} collapsible={false}>
          <List aria-label="Problems" hasDividers>
            {problems.map((problem, index) => (
              <ListItem key={index} label={listProblemText[problem.code]}
                description={[problem.line ? `Line ${problem.line}` : "", problem.identifier ?? ""].filter(Boolean).join(" · ")} />
            ))}
          </List>
        </Banner>
      )}
    </VStack>
  );

  const missing = mode === "import"
    ? (!file ? "Choose a file to import." : !owner ? "Choose an owner." : "")
    : step === 0 ? (packs.length === 0 ? "Choose at least one framework." : "")
      : step === 1 ? (entryIds.length === 0 ? "Select at least one control." : "")
        : !owner ? "Choose an owner." : "";
  const ready = mode === "import" || (library !== undefined && activePacks.length > 0);

  return (
    <Drawer isOpen={isOpen} onOpenChange={(open) => { if (!open) close(); }} label="Add starter controls" purpose="form"
      width="40rem" experimental={{ isFullWidthOnMobile: true }}>
      <Layout
        header={<DrawerHeader title="Add starter controls"
          subtitle="Start from a reviewed set mapped to your active frameworks, or import your own list. Every control can be edited afterwards."
          onOpenChange={(open) => { if (!open) close(); }} />}
        content={(
          <LayoutContent>
            <FormLayout defaultOptionality="required">
              {error && <Banner status="error" role="alert" title={error} />}
              <SegmentedControl label="Start from" value={mode} isDisabled={busy}
                onChange={(value) => { setMode(value === "import" ? "import" : "starter"); changed(); }}>
                <SegmentedControlItem value="starter" label="Starter set" />
                <SegmentedControlItem value="import" label="Import a list" />
              </SegmentedControl>
              {mode === "starter" ? starterContent : importContent}
            </FormLayout>
          </LayoutContent>
        )}
        footer={(
          <LayoutFooter hasDivider>
            <HStack gap={2} wrap="wrap" vAlign="center">
              {mode === "import" ? (
                <Button label="Import controls" variant="primary" isLoading={busy} isDisabled={busy || missing !== ""}
                  onClick={() => void runImport()} />
              ) : step < 2 ? (
                <Button label="Continue" variant="primary" isDisabled={!ready || missing !== "" || offered.length === 0}
                  onClick={() => goTo(step + 1)} />
              ) : (
                <Button label={`Create ${entryIds.length} controls`} variant="primary" isLoading={busy}
                  isDisabled={busy || missing !== ""} onClick={() => void create()} />
              )}
              {mode === "starter" && step > 0 && <Button label="Back" variant="secondary" isDisabled={busy} onClick={() => setStep(step - 1)} />}
              <Button label="Cancel" variant="ghost" isDisabled={busy} onClick={close} />
              {ready && missing && <Text type="supporting">{missing}</Text>}
            </HStack>
          </LayoutFooter>
        )}
      />
    </Drawer>
  );
}
