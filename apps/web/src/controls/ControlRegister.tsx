import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { Pagination } from "@astryxdesign/core/Pagination";
import { Selector } from "@astryxdesign/core/Selector";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { MemberPerson } from "../people/useMemberPeople";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { FilterBar, InlineFacts, InlineRow, ItemLines, Page, RegisterTable } from "../ui/layout";
import { personName } from "../ui/personName";
import { isPlainLinkClick } from "../ui/plainLinkClick";
import { WorkspacePending } from "../WorkspaceFeedback";
import { ADOPT_STARTER_CONTROLS_REQUIRES, meets } from "../workspace-session/capabilities";
import type { NavigateSearchOptions } from "../workspace-session/useWorkspaceNavigation";
import ControlDefinitionForm from "./ControlDefinitionForm";
import { applicabilityLabel, ControlEvidenceState, NextReview } from "./ControlFields";
import ControlPeek from "./ControlPeek";
import { RequestEvidenceDrawer } from "./EvidenceRequestForm";
import { evidenceTypeFilterOptions, evidenceTypeLabel } from "./evidenceType";
import {
  APPLICABILITY_OPTIONS,
  capSearchQuery,
  controlsCountText,
  controlsRegisterFrom,
  controlsRegisterHref,
  controlsRegisterSearch,
  hasActiveFilters,
  isControlApplicability,
  parseControlsRegisterRoute,
  parseControlSort,
  parseEvidenceTypeValue,
  SORT_OPTIONS,
  toListFilters,
  type ControlsRegisterRoute,
} from "./registerRoute";
import { isReviewState, REVIEW_FILTER_OPTIONS } from "./reviewFilter";
import { SavedRevisionNotice } from "./SavedRevisionNotice";
import type { Control } from "./transport";
import { useControlRegister, usePeekedControl } from "./useControlRegister";

/** The page header's "New control" button; cancelling the form returns focus to it. */
export const NEW_CONTROL_BUTTON_ID = "new-control";

function ownerSummary(control: Control): string {
  if (control.owner) return personName(control.owner);
  return control.ownerActive ? "Unknown member" : "No longer an operator";
}

function samePeek(left: ControlsRegisterRoute["peek"], right: ControlsRegisterRoute["peek"]): boolean {
  if (left === right) return true;
  if (!left || !right || left.kind !== right.kind) return false;
  return left.kind === "invalid" || (right.kind === "valid" && left.id === right.id);
}

function sameRegisterRoute(left: ControlsRegisterRoute | null, right: ControlsRegisterRoute): boolean {
  return left !== null
    && left.q === right.q
    && left.owner === right.owner
    && left.review === right.review
    && left.applicability === right.applicability
    && left.evidence === right.evidence
    && left.sort === right.sort
    && left.page === right.page
    && samePeek(left.peek, right.peek);
}

export default function ControlRegister({
  access,
  search,
  verifyingNavigation,
  createRequest,
  onAddStarter,
  onNavigateSearch,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  search: string;
  verifyingNavigation: boolean;
  /** Counts presses of the page header's "New control"; each new value opens the form. */
  createRequest: number;
  /** Opens the starter controls flow, which the empty register offers. */
  onAddStarter: () => void;
  onNavigateSearch: (nextSearch: string, options?: NavigateSearchOptions) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const requested = useMemo(() => parseControlsRegisterRoute(search), [search]);
  const [verifiedRoute, setVerifiedRoute] = useState<ControlsRegisterRoute | null>(
    verifyingNavigation ? null : requested,
  );
  if (!verifyingNavigation && !sameRegisterRoute(verifiedRoute, requested)) {
    setVerifiedRoute(requested);
  }
  const route = verifiedRoute ?? requested;
  const listFilters = useMemo(() => (verifiedRoute ? toListFilters(verifiedRoute) : null), [verifiedRoute]);
  const filtered = hasActiveFilters(route);
  const {
    state,
    findControl,
    filtering,
    receiptRefresh,
    refreshReplayed,
    save,
    revise,
    loadLatest,
    handleHistoryError,
    staleSince,
    relisting,
    retryRelist,
    retry,
  } = useControlRegister(access, onAccessChange, listFilters);

  const [form, setForm] = useState<"new" | Control>();
  const [requestingEvidence, setRequestingEvidence] = useState<Control>();
  const toast = useActionToast();
  const seenCreateRequest = useRef(createRequest);
  const pendingFocus = useRef<"new" | undefined>(undefined);
  const editing = form === "new" ? undefined : form;

  const peekRoute = verifiedRoute?.peek;
  const peekId = peekRoute?.kind === "valid" ? peekRoute.id : undefined;
  const inListPeek = findControl(peekId);
  const peekState = usePeekedControl(access, peekRoute, inListPeek, verifiedRoute !== null && state.kind === "ready", onAccessChange);

  const navigateRoute = useCallback(
    (next: ControlsRegisterRoute, replace: boolean) => {
      onNavigateSearch(controlsRegisterSearch(next), { replace, settled: true });
    },
    [onNavigateSearch],
  );

  function updateFilters(patch: Partial<Pick<ControlsRegisterRoute, "q" | "owner" | "review" | "applicability" | "evidence" | "sort">>) {
    navigateRoute({ ...route, ...patch, page: 1 }, true);
  }

  function clearFilters() {
    navigateRoute({ q: "", page: 1 }, true);
  }

  function openPeek(controlId: string, replace = peekRoute !== undefined) {
    navigateRoute({ ...route, peek: { kind: "valid", id: controlId } }, replace);
  }

  function closePeek() {
    onNavigateSearch(controlsRegisterSearch({ ...route, peek: undefined }), { unwindPeek: true, settled: true });
  }

  function loadSavedControl(receipt: Control, isCreate: boolean) {
    void refreshReplayed(receipt, (current) => {
      toast.done(isCreate ? "Control saved." : "Control revision saved.");
      openPeek(current.id, peekRoute !== undefined);
    });
  }

  useEffect(() => {
    if (createRequest === seenCreateRequest.current) return;
    seenCreateRequest.current = createRequest;
    setRequestingEvidence(undefined);
    setForm("new");
  }, [createRequest]);

  useLayoutEffect(() => {
    if (pendingFocus.current !== "new" || form) return;
    const button = document.getElementById(NEW_CONTROL_BUTTON_ID);
    if (button) {
      pendingFocus.current = undefined;
      button.focus();
    }
  }, [form]);

  const controls = state.kind === "ready" ? state.controls : [];
  const owners = state.kind === "ready" ? state.owners : [];
  const ownerOptions = useMemo(() => {
    const list = owners.map((person) => ({ value: person.id, label: personName(person) }));
    if (route.owner && !list.some((option) => option.value === route.owner)) {
      list.unshift({
        value: route.owner,
        label: route.owner === access.memberId ? "Your controls" : "Selected owner",
      });
    }
    return list;
  }, [owners, route.owner, access.memberId]);

  const peekIndex = peekId ? controls.findIndex((control) => control.id === peekId) : -1;
  const previousControl = peekIndex > 0 ? controls[peekIndex - 1] : undefined;
  const nextControl = peekIndex >= 0 && peekIndex < controls.length - 1 ? controls[peekIndex + 1] : undefined;

  if (!verifiedRoute || state.kind === "loading") {
    return (
      <Page type="register">
        <WorkspacePending view="controls" />
      </Page>
    );
  }
  if (state.kind === "unavailable") {
    return (
      <Page type="register">
        <EmptyState title="Controls unavailable" headingLevel={2} description="Controls are unavailable in this workspace scope." />
      </Page>
    );
  }
  if (state.kind === "error") {
    return (
      <Page type="register">
        <Banner status="error" role="alert" title="Could not load controls" endContent={<Button label="Retry" variant="secondary" onClick={retry} />} />
      </Page>
    );
  }
  if (receiptRefresh) {
    return (
      <Page type="register">
        <SavedRevisionNotice
          receipt={receiptRefresh.receipt}
          failed={receiptRefresh.kind === "error"}
          onRetry={() => loadSavedControl(receiptRefresh.receipt, receiptRefresh.receipt.revision === 1)}
        />
      </Page>
    );
  }
  if (state.kind !== "ready") return null;

  const from = controlsRegisterFrom(route);
  const titleLink = (control: Control) => (
    <Link
      href={controlsRegisterHref({ ...route, peek: { kind: "valid", id: control.id } })}
      aria-current={control.id === peekId ? "true" : undefined}
      onClick={(event) => {
        if (!isPlainLinkClick(event)) return;
        event.preventDefault();
        openPeek(control.id, peekRoute !== undefined);
      }}
    >
      {control.title}
    </Link>
  );

  const narrowColumns: TableColumn<Control>[] = [
    {
      key: "title",
      header: "Control",
      width: proportional(1),
      renderCell: (control) => (
        <ItemLines
          lead={titleLink(control)}
          supporting={(
            <InlineFacts
              items={[
                ownerSummary(control),
                applicabilityLabel(control),
                evidenceTypeLabel(control.evidenceCadence),
              ]}
            />
          )}
        >
          <InlineRow>
            <ControlEvidenceState control={control} />
            <NextReview control={control} />
          </InlineRow>
        </ItemLines>
      ),
    },
  ];

  const columns: TableColumn<Control>[] = [
    {
      key: "title",
      header: "Control",
      width: proportional(2.5, { minWidth: 0 }),
      renderCell: (control) => (
        <ItemLines
          lead={titleLink(control)}
          supporting={evidenceTypeLabel(control.evidenceCadence)}
        />
      ),
    },
    {
      key: "owner",
      header: "Owner",
      width: proportional(1.9, { minWidth: 0 }),
      renderCell: (control) => <MemberPerson person={control.owner} operator={control.ownerActive} />,
    },
    {
      key: "applicability",
      header: "Applicability",
      width: proportional(1.5, { minWidth: 0 }),
      renderCell: (control) => <Text>{applicabilityLabel(control)}</Text>,
    },
    {
      key: "evidence",
      header: "Evidence",
      width: proportional(2.1, { minWidth: 0 }),
      renderCell: (control) => <ControlEvidenceState control={control} />,
    },
    {
      key: "nextReview",
      header: "Next review",
      width: proportional(2, { minWidth: 0 }),
      renderCell: (control) => <NextReview control={control} />,
    },
  ];

  const showToolbar = controls.length > 0 || filtered || route.page > 1 || Boolean(route.sort);
  const countLabel = filtering
    ? "Loading controls"
    : controlsCountText(controls.length, route.page, state.hasMore, route.sort);

  const toolbar = showToolbar ? (
    <FilterBar label="Filter controls" count={countLabel}>
      <TextInput
        label="Search controls"
        isLabelHidden
        type="search"
        enterKeyHint="search"
        startIcon="search"
        placeholder="Search controls"
        hasClear
        value={route.q}
        onChange={(value) => updateFilters({ q: capSearchQuery(value) })}
      />
      <Selector
        label="Owner"
        isLabelHidden
        options={ownerOptions}
        value={route.owner ?? null}
        placeholder="All owners"
        hasClear
        isOptional
        onChange={(value) => updateFilters({ owner: value ?? undefined })}
      />
      <Selector
        label="Review"
        isLabelHidden
        options={REVIEW_FILTER_OPTIONS}
        value={route.review ?? null}
        placeholder="Any review"
        hasClear
        isOptional
        onChange={(value) => updateFilters({ review: isReviewState(value) ? value : undefined })}
      />
      <Selector
        label="Applicability"
        isLabelHidden
        options={APPLICABILITY_OPTIONS}
        value={route.applicability ?? null}
        placeholder="All applicability"
        hasClear
        isOptional
        onChange={(value) => updateFilters({ applicability: isControlApplicability(value) ? value : undefined })}
      />
      <Selector
        label="Evidence type"
        isLabelHidden
        options={evidenceTypeFilterOptions}
        value={route.evidence ?? null}
        placeholder="All types"
        hasClear
        isOptional
        onChange={(value) => updateFilters({ evidence: parseEvidenceTypeValue(value) })}
      />
      <Selector
        label="Sort"
        isLabelHidden
        options={SORT_OPTIONS}
        value={route.sort ?? null}
        placeholder="Newest first"
        hasClear
        isOptional
        onChange={(value) => updateFilters({ sort: parseControlSort(value) })}
      />
      {filtered && controls.length > 0 && <Button label="Clear filters" variant="ghost" onClick={clearFilters} />}
    </FilterBar>
  ) : undefined;

  const notice = staleSince ? (
    <Banner
      status="warning"
      role="status"
      title="The list could not be refreshed"
      description={<>Showing results loaded at <DateText value={staleSince} withTime />.</>}
      endContent={<Button label="Retry" variant="secondary" isLoading={relisting} onClick={retryRelist} />}
    />
  ) : undefined;

  const overlays = (
    <>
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
            const wasCreate = !editing;
            setForm(undefined);
            if (status === 200) {
              loadSavedControl(control, wasCreate);
            } else {
              toast.done(wasCreate ? "Control saved." : "Control revision saved.");
              openPeek(control.id, peekRoute !== undefined);
            }
          }}
          onCancel={() => {
            if (!editing) pendingFocus.current = "new";
            setForm(undefined);
          }}
        />
      )}
      {requestingEvidence && (
        <RequestEvidenceDrawer
          key={requestingEvidence.id}
          access={access}
          control={requestingEvidence}
          onClose={() => setRequestingEvidence(undefined)}
          onReloadControl={async (signal) => {
            const latest = await loadLatest(requestingEvidence, signal);
            if (!signal.aborted && latest) setRequestingEvidence(latest);
            return latest;
          }}
          onAccessError={handleHistoryError}
        />
      )}
      {peekState.kind !== "closed" && !form && !requestingEvidence && (
        <ControlPeek
          access={access}
          peek={peekState}
          from={from}
          focusKey={peekId ?? null}
          onPrevious={previousControl ? () => openPeek(previousControl.id, true) : undefined}
          onNext={nextControl ? () => openPeek(nextControl.id, true) : undefined}
          hasNavigation={peekIndex >= 0 && controls.length > 1}
          onClose={closePeek}
          onEdit={(control) => setForm(control)}
          onRequestEvidence={(control) => setRequestingEvidence(control)}
        />
      )}
    </>
  );

  return (
    <Page type="register" toolbar={toolbar} notice={notice} overlays={overlays}>
      {controls.length > 0 ? (
        <RegisterTable
          kind="records"
          aria-label="Control definitions"
          aria-busy={filtering}
          data={controls}
          idKey="id"
          columns={columns}
          narrowColumns={narrowColumns}
          pagination={(route.page > 1 || state.hasMore) ? (
            <Pagination
              variant="none"
              label="Controls pages"
              page={route.page}
              hasMore={state.hasMore}
              isDisabled={filtering}
              onChange={() => undefined}
              getPageHref={(target) => controlsRegisterHref({ ...route, page: target, peek: undefined })}
            />
          ) : undefined}
        />
      ) : route.page > 1 ? (
        <EmptyState
          title="No controls on this page"
          headingLevel={2}
          description="The controls changed since this page was read; they start again on the first page."
          actions={<Link href={controlsRegisterHref({ ...route, page: 1, peek: undefined })}>Go to the first page</Link>}
        />
      ) : filtered ? (
        <EmptyState
          title="No controls match"
          headingLevel={2}
          description="Change or clear the search and filters to see more controls."
          actions={<Button label="Clear filters" variant="secondary" onClick={clearFilters} />}
        />
      ) : !form ? (
        <EmptyState
          title="No controls yet"
          headingLevel={2}
          description="Start from a reviewed set mapped to your frameworks, or create a control to record its owner, scope and next review date."
          actions={meets(access, ADOPT_STARTER_CONTROLS_REQUIRES)
            ? <Button label="Add starter controls" variant="secondary" onClick={(event) => { event.currentTarget.focus(); onAddStarter(); }} />
            : undefined}
        />
      ) : null}
    </Page>
  );
}
