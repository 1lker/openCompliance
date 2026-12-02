import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Code } from "@astryxdesign/core/Code";
import { Divider } from "@astryxdesign/core/Divider";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { Icon } from "@astryxdesign/core/Icon";
import { Link } from "@astryxdesign/core/Link";
import { List, ListItem } from "@astryxdesign/core/List";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { pixel, proportional, Table } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { Theme } from "@astryxdesign/core/theme";
import { VStack } from "@astryxdesign/core/VStack";
import { useCallback, useEffect, useRef, useState, type MouseEvent, type ReactNode, type Ref } from "react";
import { ApiError, loadChecks, loadSession, type Check, type Evidence, type WorkspaceAccess } from "./api";
import { AppearanceMenu, useAppearance } from "./appearance";
import AuditorReview, { type ConfirmedReview404, type ReviewNotFoundScope } from "./AuditorReview";
import { EvidenceExportAction, useWorkspaceSignOut, WorkspaceSignOut } from "./EvidenceAccess";
import GitHubConnection from "./GitHubConnection";
import GitHubSchedule from "./GitHubSchedule";
import Roadmap from "./Roadmap";
import WorkspaceOverview, { CheckResult, CheckTimestamp, evidenceHref } from "./WorkspaceOverview";
import WorkspaceShell, { views } from "./WorkspaceShell";
import WorkspaceSignIn from "./WorkspaceSignIn";
import { WorkspaceEntryPending, WorkspacePending } from "./WorkspaceFeedback";

type WorkspaceState =
  | { kind: "loading" }
  | { kind: "ready"; evidence: Evidence; loadedAt: string; stale?: boolean }
  | { kind: "sign_in" }
  | { kind: "denied" }
  | { kind: "error" };

type VerifiedReview404 = ConfirmedReview404 & {
  workspaceId: string;
  memberId: string;
  role: WorkspaceAccess["role"];
  checkId: string;
};

function parseView(search: string) {
  const requestedView = new URLSearchParams(search).get("view");
  return requestedView === "evidence" || requestedView === "roadmap" || requestedView === "github"
    ? requestedView
    : "overview";
}

function focusNarrowDetail(heading: HTMLHeadingElement | null) {
  if (!window.matchMedia("(min-width: 48rem)").matches) heading?.focus();
}

function CheckTable({
  checks,
  selectedId,
  selectedButtonRef,
  onSelect,
}: {
  checks: Check[];
  selectedId: string;
  selectedButtonRef: Ref<HTMLButtonElement>;
  onSelect: (check: Check) => void;
}) {
  return (
    <VStack as="section" gap={0} aria-labelledby="checks-heading" className="evidence-list-panel">
      <div className="evidence-list-header">
        <Heading level={2} id="checks-heading">Checks</Heading>
      </div>
      <Table
        aria-labelledby="checks-heading"
        data={checks}
        idKey="id"
        density="compact"
        columns={[
          {
            key: "title",
            header: "Check",
            width: proportional(1, { minWidth: 112 }),
            renderCell: (check) => (
              <Button
                aria-current={check.id === selectedId || undefined}
                aria-controls="check-detail"
                label={`${check.title} ${check.repository}`}
                variant={check.id === selectedId ? "secondary" : "ghost"}
                width="100%"
                className="check-trigger"
                ref={check.id === selectedId ? selectedButtonRef : undefined}
                onClick={() => onSelect(check)}
              >
                <Text
                  type="label"
                  weight="semibold"
                  color={check.id === selectedId ? "accent" : "primary"}
                  display="block"
                >
                  {check.title}
                </Text>{" "}
                <Text
                  type="supporting"
                  color={check.id === selectedId ? "primary" : "secondary"}
                  display="block"
                  className="check-trigger-repo"
                >
                  {check.repository}
                </Text>
              </Button>
            ),
          },
          {
            key: "status",
            header: "Status",
            width: pixel(184),
            renderCell: (check) => <CheckResult status={check.status} />,
          },
        ]}
      />
    </VStack>
  );
}

function CheckDetail({
  check,
  access,
  confirmedReview404,
  headingRef,
  onBack,
  onEvidenceSynced,
  onReviewNotFound,
  onAccessChange,
}: {
  check: Check;
  access?: WorkspaceAccess;
  confirmedReview404?: ConfirmedReview404;
  headingRef: Ref<HTMLHeadingElement>;
  onBack: () => void;
  onEvidenceSynced?: (evidence: Check) => void;
  onReviewNotFound?: (checkId: string, scope: ReviewNotFoundScope) => void;
  onAccessChange?: (error?: ApiError) => void;
}) {
  const canReviewCheck = access !== undefined && (access.role === "operator" || access.role === "reviewer");
  return (
    <VStack as="article" id="check-detail" aria-labelledby="selected-check" gap={6} className="evidence-detail-sheet">
      <VStack as="header" gap={2}>
        <Heading level={2} id="selected-check" tabIndex={-1} ref={headingRef}>
          {check.title}
        </Heading>
        <HStack gap={2} wrap="wrap" vAlign="center">
          <CheckResult status={check.status} />
          <Code color="secondary" className="evidence-check-id">{check.id}</Code>
        </HStack>
        <Text as="p" color="secondary">{check.description}</Text>
        <Button
          label="Back to checks"
          variant="ghost"
          icon={<Icon icon="chevronLeft" />}
          className="back-to-checks"
          onClick={onBack}
        />
      </VStack>

      <div className="evidence-metadata-panel">
        <MetadataList label={{ position: "top" }} orientation="horizontal">
          <MetadataListItem label="Repository"><Code>{check.repository}</Code></MetadataListItem>
          <MetadataListItem label="Checked"><CheckTimestamp value={check.checkedAt} /></MetadataListItem>
        </MetadataList>
      </div>

      <Divider />

      <VStack as="section" gap={2} aria-labelledby="rule-heading">
        <Heading level={3} id="rule-heading">Rule</Heading>
        <Text as="p">{check.rule}</Text>
      </VStack>

      <VStack as="section" gap={2} aria-labelledby="observation-heading">
        <Heading level={3} id="observation-heading">Observations</Heading>
        {check.observations.length ? (
          <List density="compact" hasDividers edge="flush" listStyle="decimal">
            {check.observations.map((observation) => (
              <ListItem
                key={observation.id}
                label={<Text type="label" weight="semibold">{observation.label}</Text>}
                description={
                  <VStack as="span" gap={1}>
                    <Text color="secondary">
                      <span className="observation-detail">{observation.detail}</span>
                    </Text>
                    <Text type="supporting" color="secondary">
                      <CheckTimestamp value={observation.recordedAt} />
                    </Text>
                    <Text type="supporting">
                      <Text type="supporting" weight="semibold">Source</Text>{" "}
                      <bdi>{observation.source}</bdi>
                    </Text>
                  </VStack>
                }
              />
            ))}
          </List>
        ) : (
          <Text as="p" color="secondary">No observations were recorded for this check.</Text>
        )}
      </VStack>

      {canReviewCheck && onAccessChange && onEvidenceSynced && onReviewNotFound && (
        <>
          <Divider />
          <AuditorReview
            key={`${access.workspaceId}:${access.memberId}:${access.role}:${check.id}`}
            checkId={check.id}
            access={access}
            confirmed404={confirmedReview404}
            onEvidenceSynced={onEvidenceSynced}
            onReviewNotFound={onReviewNotFound}
            onAccessChange={onAccessChange}
          />
        </>
      )}
    </VStack>
  );
}

function EvidenceWorkspace({
  checks,
  check,
  access,
  confirmedReview404,
  openDetail,
  restoreSelectionFocus,
  onFocusRestored,
  onSelect,
  onEvidenceSynced,
  onReviewNotFound,
  onAccessChange,
}: {
  checks: Check[];
  check: Check;
  access?: WorkspaceAccess;
  confirmedReview404?: ConfirmedReview404;
  openDetail: boolean;
  restoreSelectionFocus: boolean;
  onFocusRestored: () => void;
  onSelect: (check: Check) => void;
  onEvidenceSynced: (evidence: Check) => void;
  onReviewNotFound: (checkId: string, scope: ReviewNotFoundScope) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const focusOnMount = useRef(openDetail);
  const headingRef = useRef<HTMLHeadingElement>(null);
  const selectedButtonRef = useRef<HTMLButtonElement>(null);

  useEffect(() => {
    if (restoreSelectionFocus) {
      if (window.matchMedia("(min-width: 48rem)").matches) {
        selectedButtonRef.current?.focus();
      } else {
        headingRef.current?.focus();
      }
      onFocusRestored();
      return;
    }
    if (focusOnMount.current) focusNarrowDetail(headingRef.current);
  }, [onFocusRestored, restoreSelectionFocus]);

  return (
    <>
      <div className="evidence-layout">
        <CheckTable
          checks={checks}
          selectedId={check.id}
          selectedButtonRef={selectedButtonRef}
          onSelect={(selected) => {
            onSelect(selected);
            window.requestAnimationFrame(() => focusNarrowDetail(headingRef.current));
          }}
        />
        <CheckDetail
          check={check}
          access={access}
          confirmedReview404={confirmedReview404}
          headingRef={headingRef}
          onBack={() => selectedButtonRef.current?.focus()}
          onEvidenceSynced={onEvidenceSynced}
          onReviewNotFound={onReviewNotFound}
          onAccessChange={onAccessChange}
        />
      </div>
    </>
  );
}

function accessFailure(error: unknown): WorkspaceState {
  if (error instanceof ApiError && error.status === 401) return { kind: "sign_in" };
  if (error instanceof ApiError && error.status === 403) return { kind: "denied" };
  return { kind: "error" };
}

function sameAccess(current: WorkspaceAccess, next: WorkspaceAccess) {
  return current.workspaceId === next.workspaceId && current.memberId === next.memberId
    && current.role === next.role;
}

function monitorSession(
  onResult: (access: WorkspaceAccess) => void,
  onFailure: (error: unknown) => void,
  checkImmediately = false,
) {
  const controller = new AbortController();
  let checking = false;

  async function revalidate() {
    if (checking || controller.signal.aborted) return;
    checking = true;
    try {
      const access = await loadSession(AbortSignal.any([controller.signal, AbortSignal.timeout(5_000)]));
      if (!controller.signal.aborted) onResult(access);
    } catch (error) {
      if (!controller.signal.aborted) onFailure(error);
    } finally {
      checking = false;
    }
  }

  const onFocus = () => void revalidate();
  const onVisible = () => {
    if (!document.hidden) onFocus();
  };
  const interval = window.setInterval(onFocus, 15_000);
  window.addEventListener("focus", onFocus);
  document.addEventListener("visibilitychange", onVisible);
  if (checkImmediately) onFocus();
  return () => {
    controller.abort();
    window.clearInterval(interval);
    window.removeEventListener("focus", onFocus);
    document.removeEventListener("visibilitychange", onVisible);
  };
}

function WorkspaceApp({
  appearanceMenu,
  railAppearanceMenu,
  collapsedAppearanceMenu,
}: {
  appearanceMenu: ReactNode;
  railAppearanceMenu: ReactNode;
  collapsedAppearanceMenu: ReactNode;
}) {
  const [search, setSearch] = useState(() => window.location.search);
  const [state, setState] = useState<WorkspaceState>({ kind: "loading" });
  const [access, setAccess] = useState<WorkspaceAccess>();
  const [sessionResolved, setSessionResolved] = useState(false);
  const [attempt, setAttempt] = useState(0);
  const [navRevision, setNavRevision] = useState(0);
  const [verifiedNavRevision, setVerifiedNavRevision] = useState(0);
  const [restoreSelectionFocus, setRestoreSelectionFocus] = useState(false);
  const [reviewedByCheckId, setReviewedByCheckId] = useState<Record<string, Check>>({});
  const [verifiedReview404, setVerifiedReview404] = useState<VerifiedReview404>();
  const scopeRevision = useRef(0);
  const searchRef = useRef(search);
  searchRef.current = search;
  const navRevisionRef = useRef(navRevision);
  navRevisionRef.current = navRevision;
  const verifiedNavRevisionRef = useRef(verifiedNavRevision);
  verifiedNavRevisionRef.current = verifiedNavRevision;
  const params = new URLSearchParams(search);
  const view = parseView(search);
  const checkView = view === "overview" || view === "evidence";
  const checkViewRef = useRef(checkView);
  checkViewRef.current = checkView;
  const hasProtectedScope = access !== undefined
    || (state.kind === "ready" && state.evidence.access != null);
  const hasProtectedScopeRef = useRef(hasProtectedScope);
  hasProtectedScopeRef.current = hasProtectedScope;
  const verifyingNavigation = checkView && state.kind === "ready"
    && hasProtectedScope && verifiedNavRevision !== navRevision;
  const clearSelectionFocus = useCallback(() => setRestoreSelectionFocus(false), []);

  const discardScope = useCallback((state: WorkspaceState) => {
    scopeRevision.current += 1;
    setReviewedByCheckId({});
    setVerifiedReview404(undefined);
    setAccess(undefined);
    setSessionResolved(true);
    setVerifiedNavRevision(navRevisionRef.current);
    setState(state);
  }, []);
  const refresh = useCallback(() => {
    setState((current) => current.kind === "ready" ? current : { kind: "loading" });
    setAttempt((value) => value + 1);
  }, []);
  const endSession = useCallback(() => discardScope({ kind: "sign_in" }), [discardScope]);
  const sessionKey = access
    ? JSON.stringify([access.workspaceId, access.memberId, access.role])
    : undefined;
  const signOutState = useWorkspaceSignOut(endSession, sessionKey);

  const commitSearch = useCallback((nextSearch: string) => {
    if (nextSearch === searchRef.current) return;
    searchRef.current = nextSearch;
    setSearch(nextSearch);
    if (!hasProtectedScopeRef.current) return;
    const nextView = parseView(nextSearch);
    const nextCheckView = nextView === "overview" || nextView === "evidence";
    if (!nextCheckView || !checkViewRef.current) {
      setState((current) => current.kind === "ready" ? { kind: "loading" } : current);
    }
    setNavRevision((value) => value + 1);
  }, []);

  useEffect(() => {
    const onHistory = () => commitSearch(window.location.search);
    window.addEventListener("popstate", onHistory);
    return () => window.removeEventListener("popstate", onHistory);
  }, [commitSearch]);

  function navigate(event: MouseEvent) {
    if (event.defaultPrevented || event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
    const link = event.currentTarget instanceof HTMLAnchorElement ? event.currentTarget
      : event.target instanceof Element ? event.target.closest<HTMLAnchorElement>("a[href]") : null;
    if (!link || link.hasAttribute("download") || (link.target && link.target !== "_self")) return;
    const destination = new URL(link.href);
    if (destination.origin !== window.location.origin || destination.pathname !== "/" || destination.hash) return;
    const requested = destination.searchParams.get("view");
    if (requested !== null && requested !== "evidence" && requested !== "roadmap" && requested !== "github") return;
    event.preventDefault();
    if (destination.search === window.location.search) return;
    window.history.pushState(null, "", destination.pathname + destination.search);
    commitSearch(destination.search);
  }

  const onFailure = useCallback((error: unknown) => {
    const failure = accessFailure(error);
    if (failure.kind === "sign_in" || failure.kind === "denied") {
      discardScope(failure);
    } else {
      setSessionResolved(true);
      setState((current) => current.kind === "ready" ? { ...current, stale: true } : failure);
    }
  }, [discardScope]);
  const onScheduleAccessChange = useCallback((error?: ApiError) => {
    if (error) onFailure(error);
    else {
      discardScope({ kind: "loading" });
      setAttempt((value) => value + 1);
    }
  }, [discardScope, onFailure]);
  const workspaceId = access?.workspaceId;
  const memberId = access?.memberId;
  const role = access?.role;
  const syncReviewedEvidence = useCallback((evidence: Check) => {
    setReviewedByCheckId((current) =>
      current[evidence.id] === evidence ? current : { ...current, [evidence.id]: evidence },
    );
  }, []);
  const handleReviewNotFound = useCallback((targetCheckId: string, scope: ReviewNotFoundScope) => {
    setReviewedByCheckId((current) => {
      if (!(targetCheckId in current)) return current;
      const next = { ...current };
      delete next[targetCheckId];
      return next;
    });
    const targetNavRevision = navRevisionRef.current + 1;
    navRevisionRef.current = targetNavRevision;
    if (workspaceId && memberId && role) {
      setVerifiedReview404({
        ...scope,
        workspaceId,
        memberId,
        role,
        checkId: targetCheckId,
        navRevision: targetNavRevision,
      });
    } else {
      setVerifiedReview404(undefined);
    }
    setNavRevision(targetNavRevision);
  }, [workspaceId, memberId, role]);

  useEffect(() => {
    if (!checkView) return;
    const controller = new AbortController();
    const revision = scopeRevision.current;
    const startedNav = navRevision;
    const active = () => !controller.signal.aborted && revision === scopeRevision.current;
    const signal = AbortSignal.any([controller.signal, AbortSignal.timeout(10_000)]);
    void loadChecks(signal).then(
      (evidence) => {
        if (!active()) return;
        setReviewedByCheckId({});
        setAccess((current) => current && evidence.access && sameAccess(current, evidence.access) ? current : evidence.access ?? undefined);
        setSessionResolved(true);
        setVerifiedNavRevision((current) => Math.max(current, startedNav));
        setState({ kind: "ready", evidence, loadedAt: new Date().toISOString() });
      },
      (error: unknown) => {
        if (!active()) return;
        const failure = accessFailure(error);
        if (failure.kind === "sign_in" || failure.kind === "denied") {
          discardScope(failure);
        } else {
          setSessionResolved(true);
          setState((current) => current.kind === "ready" && verifiedNavRevisionRef.current >= startedNav
            ? { ...current, stale: true }
            : failure);
        }
      },
    );
    return () => controller.abort();
  }, [checkView, attempt, navRevision, discardScope]);

  useEffect(() => {
    if (checkView && !access) return;
    const revision = scopeRevision.current;
    return monitorSession(
      (next) => {
        if (revision !== scopeRevision.current) return;
        setSessionResolved(true);
        if (access && sameAccess(access, next)) return;
        scopeRevision.current += 1;
        setReviewedByCheckId({});
        setVerifiedReview404(undefined);
        setAccess(next);
        setState({ kind: "loading" });
        setAttempt((value) => value + 1);
      },
      (error) => {
        if (revision !== scopeRevision.current) return;
        if (!checkView && !access) {
          setSessionResolved(true);
        } else if (error instanceof ApiError && error.status === 404) {
          discardScope({ kind: "loading" });
          setAttempt((value) => value + 1);
        } else {
          onFailure(error);
        }
      },
      !checkView,
    );
  }, [checkView, access, discardScope, onFailure]);

  const requestedId = view === "evidence" ? params.get("check") : null;
  const rawChecks = state.kind === "ready" ? state.evidence.checks : [];
  const checks = rawChecks.map((entry) => reviewedByCheckId[entry.id] ?? entry);
  const requested = checks.find((entry) => entry.id === requestedId);
  const selected = requestedId === null ? checks[0] : requested;
  const confirmedReview404: ConfirmedReview404 | undefined =
    verifiedReview404
    && access
    && selected
    && verifiedReview404.workspaceId === access.workspaceId
    && verifiedReview404.memberId === access.memberId
    && verifiedReview404.role === access.role
    && verifiedReview404.checkId === selected.id
    && verifiedReview404.navRevision === navRevision
      ? (verifiedReview404.kind === "review"
          ? { kind: "review", navRevision: verifiedReview404.navRevision }
          : { kind: "snapshot", digest: verifiedReview404.digest, navRevision: verifiedReview404.navRevision })
      : undefined;

  useEffect(() => {
    if (restoreSelectionFocus && !verifyingNavigation && state.kind !== "loading" && (view !== "evidence" || !selected)) {
      setRestoreSelectionFocus(false);
    }
  }, [restoreSelectionFocus, verifyingNavigation, state.kind, view, selected]);

  if ((!sessionResolved || (checkView && state.kind === "loading")) && !access) {
    return <WorkspaceEntryPending appearanceMenu={appearanceMenu} />;
  }
  if (checkView && state.kind === "sign_in") {
    return <WorkspaceSignIn view={view} onSuccess={refresh} appearanceMenu={appearanceMenu} />;
  }
  let content: ReactNode;
  if (view === "roadmap") {
    content = <Roadmap />;
  } else if (view === "github") {
    content = (
      <>
        <Link href={views.evidence.href} hasUnderline>Back to evidence</Link>
        <GitHubConnection />
      </>
    );
  } else if (state.kind === "loading" || verifyingNavigation) {
    content = <WorkspacePending view={view} />;
  } else if (state.kind === "denied") {
    content = <Banner status="warning" role="alert"
      title={<Heading level={2}>Evidence access unavailable</Heading>}
      description="You do not have permission to view these checks." />;
  } else if (state.kind === "error") {
    content = <Banner status="error" role="alert"
      title={<Heading level={2}>Could not load evidence</Heading>}
      description="The checks could not be retrieved. Try again."
      endContent={<Button label="Retry" onClick={refresh} />} />;
  } else if (view === "evidence" && requestedId !== null && !requested) {
    content = <EmptyState title="Check unavailable" description="This check could not be found in the current workspace."
      headingLevel={2} actions={<Link href={views.evidence.href} hasUnderline>Back to checks</Link>} />;
  } else if (view === "evidence" && selected) {
    content = <EvidenceWorkspace
      checks={checks}
      check={selected}
      access={access}
      confirmedReview404={confirmedReview404}
      openDetail={requested !== undefined}
      restoreSelectionFocus={restoreSelectionFocus}
      onFocusRestored={clearSelectionFocus}
      onEvidenceSynced={syncReviewedEvidence}
      onReviewNotFound={handleReviewNotFound}
      onAccessChange={onScheduleAccessChange}
      onSelect={(check) => {
        const href = evidenceHref(check.id);
        const nextSearch = new URL(href, window.location.origin).search;
        if (nextSearch === searchRef.current) {
          if (hasProtectedScopeRef.current) {
            setRestoreSelectionFocus(true);
            setNavRevision((value) => value + 1);
          }
          return;
        }
        window.history.replaceState(null, "", href);
        setRestoreSelectionFocus(true);
        commitSearch(nextSearch);
      }} />;
  } else {
    content = (
      <>
        {checks.length > 0 ? <WorkspaceOverview checks={checks} /> : (
          <EmptyState title="No checks yet" description="Recorded check results will appear here." headingLevel={2} />
        )}
        {view === "overview" && access?.role === "operator" && (
          <GitHubSchedule
            key={JSON.stringify([access.workspaceId, access.memberId])}
            access={access}
            onAccessChange={onScheduleAccessChange}
          />
        )}
      </>
    );
  }

  return (
    <div className="workspace-app" onClick={navigate}>
      <WorkspaceShell
        view={view}
        access={access}
        appearanceMenu={appearanceMenu}
        railAppearanceMenu={railAppearanceMenu}
        collapsedAppearanceMenu={collapsedAppearanceMenu}
        signOutControl={access && (
          <WorkspaceSignOut busy={signOutState.busy} onSignOut={() => void signOutState.signOut()} />
        )}
        collapsedSignOutControl={access && (
          <WorkspaceSignOut busy={signOutState.busy} onSignOut={() => void signOutState.signOut()} isCompact />
        )}
        onNavigate={navigate}
        actions={access && view === "evidence" && selected && !verifyingNavigation ? (
          <EvidenceExportAction
            key={`${sessionKey}:${selected.id}`}
            access={access}
            checkId={selected.id}
            bundleAvailable={selected.bundleAvailable === true}
            onEnd={endSession}
          />
        ) : undefined}
      >
        {signOutState.error && (
          <Banner status="error" role="alert" title={signOutState.error} />
        )}
        {checkView && state.kind === "ready" && state.stale && !verifyingNavigation && (
          <Banner status="warning" role="status" title="Workspace data could not be refreshed"
            description={<>Showing results loaded at <CheckTimestamp value={state.loadedAt} />.</>}
            endContent={<Button label="Retry" onClick={refresh} />} />
        )}
        {content}
      </WorkspaceShell>
    </div>
  );
}

export default function App() {
  const { appearance, setAppearance, theme } = useAppearance();
  return (
    <Theme theme={theme} mode={appearance.mode}>
      <WorkspaceApp
        appearanceMenu={<AppearanceMenu appearance={appearance} onChange={setAppearance} />}
        railAppearanceMenu={
          <AppearanceMenu
            appearance={appearance}
            onChange={setAppearance}
            alignment="start"
            placement="above"
            showIcon
            className="workspace-rail-utility-button"
          />
        }
        collapsedAppearanceMenu={
          <AppearanceMenu
            appearance={appearance}
            onChange={setAppearance}
            alignment="start"
            placement="end"
            className="workspace-rail-icon-button"
            isIconOnly
          />
        }
      />
    </Theme>
  );
}
