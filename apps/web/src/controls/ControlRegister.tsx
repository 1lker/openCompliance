import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { HStack } from "@astryxdesign/core/HStack";
import { useMediaQuery } from "@astryxdesign/core/hooks";
import { Link } from "@astryxdesign/core/Link";
import { Pagination } from "@astryxdesign/core/Pagination";
import { Selector } from "@astryxdesign/core/Selector";
import { proportional, Table, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VStack } from "@astryxdesign/core/VStack";
import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { MemberPerson } from "../people/useMemberPeople";
import { DateText } from "../ui/DateText";
import { Fact } from "../ui/Fact";
import { useActionToast } from "../ui/feedback";
import { personName } from "../ui/personName";
import { WorkspacePending } from "../WorkspaceFeedback";
import { TITLE_MAX } from "../vendors/catalog";
import { ADOPT_STARTER_CONTROLS_REQUIRES, meets } from "../workspace-session/capabilities";
import ControlDefinitionForm from "./ControlDefinitionForm";
import { applicabilityLabel, ControlEvidenceState, NextReview } from "./ControlFields";
import ControlPeek from "./ControlPeek";
import { RequestEvidenceDrawer } from "./EvidenceRequestForm";
import { evidenceTypeFilterOptions, evidenceTypeLabel } from "./evidenceType";
import {
  APPLICABILITY_OPTIONS,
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

/** Below 640 px a register row stacks into three layers (DESIGN.md 4.3, 4.8). */
const NARROW_QUERY = "(width < 40rem)";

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
  onNavigateSearch: (nextSearch: string, options?: { replace?: boolean; settled?: boolean }) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const narrow = useMediaQuery(NARROW_QUERY);
  const requested = useMemo(() => parseControlsRegisterRoute(search), [search]);
  // Filters, page, and peek follow the URL once its navigation is verified.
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

  function openPeek(controlId: string, replace = false) {
    navigateRoute({ ...route, peek: { kind: "valid", id: controlId } }, replace);
  }

  function closePeek() {
    navigateRoute({ ...route, peek: undefined }, true);
  }

  function loadSavedControl(receipt: Control, isCreate: boolean) {
    void refreshReplayed(receipt, (current) => {
      toast.done(isCreate ? "Control saved." : "Control revision saved.");
      openPeek(current.id, !isCreate && peekId === current.id);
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

  if (!verifiedRoute || state.kind === "loading") return <WorkspacePending view="controls" />;
  if (state.kind === "unavailable") {
    return <EmptyState title="Controls unavailable" headingLevel={2} description="Controls are unavailable in this workspace scope." />;
  }
  if (state.kind === "error") {
    return <Banner status="error" role="alert" title="Could not load controls" endContent={<Button label="Retry" variant="secondary" onClick={retry} />} />;
  }
  if (receiptRefresh) {
    return (
      <SavedRevisionNotice
        receipt={receiptRefresh.receipt}
        failed={receiptRefresh.kind === "error"}
        onRetry={() => loadSavedControl(receiptRefresh.receipt, receiptRefresh.receipt.revision === 1)}
      />
    );
  }
  if (state.kind !== "ready") return null;

  const from = controlsRegisterFrom(route);
  const titleLink = (control: Control) => (
    <Link
      href={controlsRegisterHref({ ...route, peek: { kind: "valid", id: control.id } })}
      aria-current={control.id === peekId ? "true" : undefined}
    >
      {control.title}
    </Link>
  );

  const columns: TableColumn<Control>[] = narrow
    ? [
      {
        key: "title",
        header: "Control",
        width: proportional(1),
        renderCell: (control) => (
          <VStack gap={1}>
            {titleLink(control)}
            <Text type="supporting" color="secondary" className="oc-facts-line">
              <Fact>{ownerSummary(control)}</Fact>
              <Fact>{applicabilityLabel(control)}</Fact>
              <Fact>{evidenceTypeLabel(control.evidenceCadence)}</Fact>
            </Text>
            <HStack gap={3} wrap="wrap" vAlign="center">
              <ControlEvidenceState control={control} />
              <NextReview control={control} />
            </HStack>
          </VStack>
        ),
      },
    ]
    : [
      {
        key: "title",
        header: "Control",
        width: proportional(2.5, { minWidth: 0 }),
        renderCell: (control) => (
          <VStack gap={0.5}>
            {titleLink(control)}
            <Text type="supporting" color="secondary">{evidenceTypeLabel(control.evidenceCadence)}</Text>
          </VStack>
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
        renderCell: (control) => <Text type="body">{applicabilityLabel(control)}</Text>,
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

  return (
    <VStack gap={4}>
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
            const wasCreate = !editing;
            setForm(undefined);
            if (status === 200) {
              loadSavedControl(control, wasCreate);
            } else {
              toast.done(wasCreate ? "Control saved." : "Control revision saved.");
              openPeek(control.id, !wasCreate && peekId === control.id);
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
      {showToolbar && (
        <HStack gap={3} wrap="wrap" vAlign="center" justify="between" role="search" aria-label="Filter controls">
          <HStack gap={2} wrap="wrap" vAlign="center">
            <TextInput
              label="Search controls"
              isLabelHidden
              type="search"
              enterKeyHint="search"
              startIcon="search"
              placeholder="Search controls"
              maxLength={TITLE_MAX}
              hasClear
              width={narrow ? "100%" : undefined}
              value={route.q}
              onChange={(value) => updateFilters({ q: value })}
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
          </HStack>
          <Text type="supporting" color="secondary" role="status" hasTabularNumbers>{countLabel}</Text>
        </HStack>
      )}
      {controls.length > 0 ? (
        <VStack as="section" aria-label="Control definitions" gap={3}>
          <Table
            aria-label="Control definitions"
            aria-busy={filtering}
            data={controls}
            idKey="id"
            density="compact"
            dividers="rows"
            hasHover
            verticalAlign="middle"
            columns={columns}
          />
          {(route.page > 1 || state.hasMore) && (
            <Pagination
              variant="none"
              label="Controls pages"
              page={route.page}
              hasMore={state.hasMore}
              isDisabled={filtering}
              onChange={() => undefined}
              getPageHref={(target) => controlsRegisterHref({ ...route, page: target, peek: undefined })}
            />
          )}
        </VStack>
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
      ) : !form && (
        <EmptyState
          title="No controls yet"
          headingLevel={2}
          description="Start from a reviewed set mapped to your frameworks, or create a control to record its owner, scope and next review date."
          actions={meets(access, ADOPT_STARTER_CONTROLS_REQUIRES)
            ? <Button label="Add starter controls" variant="secondary" onClick={(event) => { event.currentTarget.focus(); onAddStarter(); }} />
            : undefined}
        />
      )}
      {peekState.kind !== "closed" && !form && !requestingEvidence && (
        <ControlPeek
          access={access}
          peek={peekState}
          from={from}
          previousControl={previousControl ? { id: previousControl.id, title: previousControl.title } : undefined}
          nextControl={nextControl ? { id: nextControl.id, title: nextControl.title } : undefined}
          onClose={closePeek}
          onStep={(id) => openPeek(id, true)}
          onEdit={(control) => setForm(control)}
          onRequestEvidence={(control) => setRequestingEvidence(control)}
        />
      )}
    </VStack>
  );
}
