import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Divider } from "@astryxdesign/core/Divider";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { HStack } from "@astryxdesign/core/HStack";
import { Selector } from "@astryxdesign/core/Selector";
import { Spinner } from "@astryxdesign/core/Spinner";
import { pixel, proportional, Table } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useEffect, useLayoutEffect, useRef, useState } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { WorkspacePending } from "../WorkspaceFeedback";
import { DateText } from "../ui/DateText";
import { ADOPT_STARTER_CONTROLS_REQUIRES, changesControl, meets } from "../workspace-session/capabilities";
import { useActionToast } from "../ui/feedback";
import ControlDefinitionForm from "./ControlDefinitionForm";
import ControlDetailSection, { type ControlDetailPanel, useStaleControlPins } from "./ControlDetailSection";
import { MemberPerson } from "../people/useMemberPeople";
import { applicabilityLabel, NextReview } from "./ControlFields";
import { controlsSearch, evidenceTypeFilterOptions, evidenceTypeLabel, parseEvidenceTypeFilter } from "./evidenceType";
import { parseReviewFilter, reviewStateLabels } from "./reviewFilter";
import type { Control } from "./transport";
import { useControlRegister } from "./useControlRegister";

/** The page header's "New control" button; cancelling the form returns focus to it. */
export const NEW_CONTROL_BUTTON_ID = "new-control";

function controlCount(shown: number, more: boolean) {
  const noun = shown === 1 ? "control" : "controls";
  return more ? `${shown} ${noun} shown, more to load` : `${shown} ${noun}`;
}

export default function ControlRegister({
  access,
  search,
  createRequest,
  onAddStarter,
  onNavigateSearch,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  search: string;
  /** Counts presses of the page header's "New control"; each new value opens the form. */
  createRequest: number;
  /** Opens the starter controls flow, which the empty register offers. */
  onAddStarter: () => void;
  onNavigateSearch: (nextSearch: string, options?: { replace?: boolean }) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const evidenceType = parseEvidenceTypeFilter(search);
  const reviewFilter = parseReviewFilter(search);
  const filtered = Boolean(evidenceType || reviewFilter);
  const { state, findControl, paging, filtering, receiptRefresh, refreshReplayed, loadOlder, save, revise, loadLatest, rememberControl, handleHistoryError, staleSince, relisting, retryRelist, retry } =
    useControlRegister(access, onAccessChange, evidenceType, reviewFilter);
  const [form, setForm] = useState<"new" | Control>();
  const [selectedId, setSelectedId] = useState<string>();
  const stalePins = useStaleControlPins();
  const [panels, setPanels] = useState<ReadonlySet<ControlDetailPanel>>(() => new Set());
  const toast = useActionToast();
  const seenCreateRequest = useRef(createRequest);
  const editControl = useRef<HTMLButtonElement>(null);
  const detailHeading = useRef<HTMLHeadingElement>(null);
  const pendingFocus = useRef<"new" | "edit" | "detail" | undefined>(undefined);
  const editing = form === "new" ? undefined : form;
  const selected = findControl(selectedId);

  function openDetail(control: Control) {
    if (control.id !== selectedId) {
      if (editing) setForm(undefined);
      setPanels(new Set());
    }
    setSelectedId(control.id);
    if (control.id === selectedId && detailHeading.current) {
      detailHeading.current.focus();
    } else {
      pendingFocus.current = "detail";
    }
  }

  async function reloadSelectedControl(signal: AbortSignal) {
    if (!selected) return;
    const latest = await loadLatest(selected, signal);
    if (latest && !signal.aborted) detailHeading.current?.focus();
  }

  function loadSavedControl(receipt: Control) {
    void refreshReplayed(receipt, (current) => {
      toast.done(receipt.revision === 1 ? "Control saved." : "Control revision saved.");
      openDetail(current);
    });
  }

  useEffect(() => {
    if (createRequest === seenCreateRequest.current) return;
    seenCreateRequest.current = createRequest;
    setForm("new");
  }, [createRequest]);

  useLayoutEffect(() => {
    const target = pendingFocus.current;
    const element = target === "detail" ? detailHeading.current
      : target === "edit" ? editControl.current
      : target === "new" ? document.getElementById(NEW_CONTROL_BUTTON_ID)
      : null;
    if (element) {
      pendingFocus.current = undefined;
      element.focus();
    }
  }, [form, receiptRefresh, selected]);

  if (state.kind === "loading") return <WorkspacePending view="controls" />;
  if (state.kind === "unavailable") {
    return <EmptyState title="Controls unavailable" headingLevel={2} description="Controls are unavailable in this workspace scope." />;
  }
  if (state.kind === "error") {
    return <Banner status="error" role="alert" title="Could not load controls" endContent={<Button label="Retry" onClick={retry} />} />;
  }
  if (receiptRefresh) {
    const failed = receiptRefresh.kind === "error";
    return (
      <Banner
        status={failed ? "warning" : "info"}
        role={failed ? "alert" : "status"}
        title={`Revision ${receiptRefresh.receipt.revision} was saved`}
        description={failed ? "Could not load the current revision. Retry to continue." : "Loading the current revision."}
        endContent={failed ? (
          <Button label="Retry loading current revision" onClick={() => loadSavedControl(receiptRefresh.receipt)} />
        ) : undefined}
      />
    );
  }
  if (state.kind !== "ready") return null;

  return (
    <VStack gap={5} style={{ overflowWrap: "anywhere" }}>
      {staleSince && (
        <Banner
          status="warning"
          role="status"
          title="The list could not be refreshed"
          description={<>Showing results loaded at <DateText value={staleSince} withTime />.</>}
          endContent={<Button label="Retry" variant="secondary" isLoading={relisting} onClick={retryRelist} />}
        />
      )}
      {form && (
        <ControlDefinitionForm
          key={editing ? `${editing.id}:${editing.revision}` : "new"}
          access={access}
          initial={editing}
          onAccessChange={onAccessChange}
          save={editing ? (definition, requestId, signal) => revise(editing, definition, requestId, signal) : save}
          onLoadLatest={editing ? async (signal) => {
            const latest = await loadLatest(editing, signal);
            if (!signal.aborted && latest) setForm(latest);
          } : undefined}
          onSaved={({ status, control }) => {
            setForm(undefined);
            if (status === 200) {
              setPanels((previous) => new Set([...previous].filter((panel) => panel !== "history")));
              loadSavedControl(control);
            } else {
              toast.done(editing ? "Control revision saved." : "Control saved.");
              openDetail(control);
            }
          }}
          onCancel={() => {
            pendingFocus.current = editing ? "edit" : "new";
            setForm(undefined);
          }}
        />
      )}
      {(state.controls.length > 0 || filtered) && (
        <HStack gap={3} wrap="wrap" vAlign="end">
          {reviewFilter && (
            <HStack gap={2} wrap="wrap" vAlign="center">
              <Text type="body">
                {reviewFilter.owner === access.memberId ? "Your controls" : "Controls"} with {reviewStateLabels[reviewFilter.review]}
              </Text>
              <Button label="Clear filters" variant="secondary" onClick={() => onNavigateSearch(controlsSearch(undefined))} />
            </HStack>
          )}
          <Selector
            label="Evidence type"
            options={evidenceTypeFilterOptions}
            value={evidenceType ?? null}
            placeholder="All types"
            hasClear
            isOptional
            onChange={(value) => onNavigateSearch(controlsSearch(value, reviewFilter))}
          />
          <Text type="supporting" role="status">{filtering ? "Loading controls" : controlCount(state.controls.length, Boolean(state.nextBefore))}</Text>
        </HStack>
      )}
      {filtering ? (
        <Spinner label="Loading controls" />
      ) : state.controls.length ? (
        <VStack as="section" aria-label="Control definitions" gap={3}>
          <Table
            aria-label="Control definitions"
            data={state.controls}
            idKey="id"
            density="compact"
            columns={[
              {
                key: "title",
                header: "Control",
                width: proportional(1, { minWidth: 148 }),
                renderCell: (control) => (
                  <Button
                    label={control.title}
                    aria-current={control.id === selectedId ? "true" : undefined}
                    variant="ghost"
                    onClick={() => openDetail(control)}
                  />
                ),
              },
              { key: "owner", header: "Owner", width: proportional(1, { minWidth: 132 }), renderCell: (control) => <MemberPerson person={control.owner} operator={control.ownerActive} /> },
              {
                key: "evidenceType",
                header: "Evidence type",
                width: pixel(160),
                renderCell: (control) => (
                  <Text type="body" color={control.evidenceCadence ? undefined : "secondary"}>{evidenceTypeLabel(control.evidenceCadence)}</Text>
                ),
              },
              { key: "applicability", header: "Applicability", width: pixel(112), renderCell: applicabilityLabel },
              {
                key: "nextReview",
                header: "Next review",
                width: pixel(132),
                renderCell: (control) => <NextReview control={control} />,
              },
            ]}
          />
          {paging === "error" && <Banner status="error" role="alert" title="Could not load older controls." />}
          {state.nextBefore && (
            <VStack hAlign="start">
              <Button
                label={paging === "error" ? "Retry loading older controls" : "Load older controls"}
                variant="secondary"
                isLoading={paging === "loading"}
                onClick={() => void loadOlder()}
              />
            </VStack>
          )}
        </VStack>
      ) : filtered ? (
        <EmptyState
          title="No controls match"
          headingLevel={2}
          description={reviewFilter ? "No control matches these filters." : "No control has this evidence type."}
          actions={<Button label="Clear filters" variant="secondary" onClick={() => onNavigateSearch(controlsSearch(undefined))} />}
        />
      ) : !form && (
        <EmptyState title="No controls yet" headingLevel={2}
          description="Start from a reviewed set mapped to your frameworks, or create a control to record its owner, scope and next review date."
          actions={meets(access, ADOPT_STARTER_CONTROLS_REQUIRES)
            ? <Button label="Add starter controls" variant="secondary" onClick={(event) => { event.currentTarget.focus(); onAddStarter(); }} />
            : undefined} />
      )}
      {selected && !editing && (
        <>
          <Divider />
          <ControlDetailSection
            access={access}
            control={selected}
            headingRef={detailHeading}
            panels={panels}
            setPanels={setPanels}
            stalePins={stalePins}
            onAccessError={handleHistoryError}
            onReloadControl={reloadSelectedControl}
            onControlChange={(change) => { if (selected) rememberControl({ ...selected, ...change }); }}
            editAction={changesControl(access, selected) ? (
              <Button
                ref={editControl}
                label="Edit control"
                variant="secondary"
                isDisabled={Boolean(form)}
                onClick={() => setForm(selected)}
              />
            ) : undefined}
          />
        </>
      )}
    </VStack>
  );
}
