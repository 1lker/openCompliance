import { Trans, useTranslation } from "react-i18next";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { EmptyState as OcEmptyState } from "../ui/states/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useCallback, useEffect, useMemo, useRef, useState, type MouseEvent, type ReactNode } from "react";
import type { WorkspaceAccess } from "../api";
import ControlPeekById from "../controls/ControlPeekById";
import { personInSentence } from "../program-scope/ScopeRecords";
import { ApiError } from "../shared/apiError";
import { REGISTER_PAGE_SIZE, TITLE_MAX } from "../shared/limits";
import { createRequestId } from "../shared/requestId";
import { withRequestTimeout } from "../shared/timeouts";
import { DateText } from "../ui/DateText";
import { useRecordTitle } from "../ui/documentTitle";
import { useActionToast } from "../ui/feedback";
import { formatCount, formatDateTime } from "../ui/format";
import {
  ContentStack,
  FilterBar,
  FilterFooter,
  InlineFacts,
  Page,
  PageFailure,
  RegisterTable,
  RowSummary,
  type ViewTab,
  ViewTabs,
} from "../ui/layout";
import { PageHostProvider } from "../ui/layout/PageHostContext";
import type { MarkRef } from "../ui/marks/manifest";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { Pager } from "../ui/states";
import { PageSkeleton } from "../ui/states/PageSkeleton";
import type { NavigateSearchOptions } from "../workspace-session/useWorkspaceNavigation";
import { WorkspacePending } from "../WorkspaceFeedback";
import { useStatementRegister } from "./queries";
import {
  parseStatementRoute,
  statementListHref,
  statementListSearch,
  statementPageHref,
  statementPageSearch,
  statementPeekHref,
  statementPeekSearch,
  withStatementPeek,
} from "./route";
import StatementDetail from "./StatementDetail";
import StatementForm from "./StatementForm";
import StatementPeek from "./StatementPeek";
import { createStatement, type Statement, type StatementEntry, type StatementInput } from "./transport";
import { PageUnavailable } from "../routes/ViewUnavailable";

export type ApplicabilityStatementsRoutes = {
  listHref: () => string;
  listSearch: () => string;
  peekHref: (id: string) => string;
  peekSearch: (id: string) => string;
  pageHref: (id: string) => string;
  pageSearch: (id: string) => string;
};

export type ApplicabilityStatementsHost = {
  title: string;
  /** The framework the list sits under; the Frameworks tab names none. */
  mark?: MarkRef;
  emptyDescription: string;
  /** The screen's own trail; without one the host's area breadcrumbs stand alone. */
  breadcrumbs?: ReactNode;
  listDocumentTitle: string;
  detailListLabel: string;
  routes: ApplicabilityStatementsRoutes;
  /** The page's tabs; the list draws them in one row with its search and count at the right end. */
  tabs?: { label: string; items: readonly ViewTab[]; currentId: string };
};

const STANDALONE_ROUTES: ApplicabilityStatementsRoutes = {
  listHref: statementListHref,
  listSearch: statementListSearch,
  peekHref: statementPeekHref,
  peekSearch: statementPeekSearch,
  pageHref: statementPageHref,
  pageSearch: statementPageSearch,
};

function isPlainLeftClick(event: MouseEvent) {
  return event.button === 0 && !event.metaKey && !event.ctrlKey && !event.shiftKey && !event.altKey;
}

function sanitizeStatementSearch(value: string): string {
  return value.replace(/\0/g, "").slice(0, TITLE_MAX);
}

function parseStatementSearch(search: string): string {
  return sanitizeStatementSearch(new URLSearchParams(search).get("q") ?? "").trim();
}

function withSearchParam(raw: string, query: string): string {
  if (!query) return raw;
  const queryStart = raw.indexOf("?");
  const base = queryStart >= 0 ? raw.slice(0, queryStart) : raw;
  const existing = queryStart >= 0 ? raw.slice(queryStart + 1) : "";
  const params = new URLSearchParams(existing);
  params.set("q", query);
  return `${base}?${params}`;
}

function statementMatchesSearch(statement: Statement, needle: string): boolean {
  if (!needle) return true;
  return [
    statement.title,
    formatDateTime(statement.createdAt),
    statement.createdAt.slice(0, 10),
    statement.createdBy?.displayName,
  ].some((field) => field !== undefined && field.toLowerCase().includes(needle));
}

export default function ApplicabilityStatements({
  access, search, onNavigateSearch, onAccessChange, host,
}: {
  access: WorkspaceAccess;
  search: string;
  onNavigateSearch: (nextSearch: string, options?: NavigateSearchOptions) => void;
  onAccessChange: (error?: ApiError) => void;
  host?: ApplicabilityStatementsHost;
}) {
  const { t } = useTranslation("audit-review");
  const route = useMemo(() => parseStatementRoute(search), [search]);
  const urlQuery = useMemo(() => parseStatementSearch(search), [search]);
  const register = useStatementRegister(access, onAccessChange, route.kind === "list");
  const routes = host?.routes ?? STANDALONE_ROUTES;
  const [formOpen, setFormOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [searchDraft, setSearchDraft] = useState(urlQuery);
  const [controlPeekContext, setControlPeekContext] = useState<{
    controlId: string;
    revision: number;
    statementId: string;
    statementTitle: string;
  } | null>(null);
  const toast = useActionToast();
  const pending = useRef(false);
  const requests = useRef(new Map<string, string>());
  const lastCommittedQueryRef = useRef(urlQuery);
  const activeControlPeekId =
    route.kind === "list" && !formOpen && route.peek?.kind === "control" ? route.peek.id : null;
  const prevControlPeekIdRef = useRef<string | null>(activeControlPeekId);

  const searchInputRef = useCallback((input: HTMLInputElement | null) => {
    if (input) input.maxLength = TITLE_MAX;
  }, []);

  useEffect(() => {
    const previous = prevControlPeekIdRef.current;
    prevControlPeekIdRef.current = activeControlPeekId;
    if (previous !== null && previous !== activeControlPeekId) {
      setControlPeekContext((current) =>
        current && current.controlId !== activeControlPeekId ? null : current,
      );
    }
  }, [activeControlPeekId]);

  useEffect(() => {
    if (urlQuery !== lastCommittedQueryRef.current) {
      lastCommittedQueryRef.current = urlQuery;
      setSearchDraft(urlQuery);
    }
  }, [urlQuery]);

  useRecordTitle(route.kind === "list" ? host?.listDocumentTitle : undefined);

  /** The tabs row (tabs.md, toolbar.md): the host's tabs with the list's search and count at its right end. */
  function withTabsRow(page: ReactNode, end?: ReactNode) {
    if (!host?.tabs && !end) return page;
    return (
      <PageHostProvider
        areaTabs={(
          <ViewTabs label={host?.tabs?.label ?? t("applicabilityStatements")} tabs={host?.tabs?.items ?? []}
            currentId={host?.tabs?.currentId ?? ""} end={end} />
        )}
      >
        {page}
      </PageHostProvider>
    );
  }

  if (route.kind === "record") {
    const cached = route.statementId ? register.findCached(route.statementId) : undefined;
    return (
      <StatementDetail
        key={route.statementId ?? "invalid"}
        access={access}
        statementId={route.statementId}
        initialStatement={cached}
        listHref={host ? routes.listHref() : undefined}
        listLabel={host?.detailListLabel}
        search={search}
        controlPeekId={route.controlPeekId}
        onNavigateSearch={onNavigateSearch}
        onAccessChange={onAccessChange}
      />
    );
  }

  async function save(input: StatementInput) {
    const signal = register.mutationSignal();
    if (!signal || signal.aborted || pending.current || !formOpen) return;
    pending.current = true;
    setBusy(true);
    setError("");
    const key = JSON.stringify(input);
    let requestId = requests.current.get(key);
    if (!requestId) {
      requestId = createRequestId();
      requests.current.set(key, requestId);
    }
    try {
      const saved = await createStatement(access, input, requestId, withRequestTimeout(signal));
      if (signal.aborted) return;
      requests.current.delete(key);
      register.remember(saved);
      setFormOpen(false);
      toast.done(t("statementSaved"));
      onNavigateSearch(routes.pageSearch(saved.id), { settled: true });
    } catch (failure) {
      if (signal.aborted || register.rejectScope(failure)) return;
      if (failure instanceof ApiError && failure.status === 409 && failure.code === "request_id_reused") {
        requests.current.delete(key);
        setError(t("thisRequestConflictsWithAnExistingStatementTry"));
      } else if (failure instanceof ApiError && failure.status === 413) {
        setError(t("statementTooLarge"));
      } else if (failure instanceof ApiError && failure.code === "revision_changed") {
        setError(t("statementControlChanged"));
      } else {
        setError(t("couldNotSaveTheStatementTryAgain"));
      }
    } finally {
      if (!signal.aborted) {
        pending.current = false;
        setBusy(false);
      }
    }
  }

  const routePeek = route.peek;
  const committedQuery = searchDraft.trim();
  const needle = committedQuery.toLowerCase();
  const syncQueryToUrl = Boolean(host);
  const resolvedTitle = host?.title ?? t("applicabilityStatements");

  function listSearchWithQuery(query: string): string {
    return syncQueryToUrl ? withSearchParam(routes.listSearch(), query) : routes.listSearch();
  }

  function peekSearchWithQuery(id: string, query: string): string {
    return syncQueryToUrl ? withSearchParam(routes.peekSearch(id), query) : routes.peekSearch(id);
  }

  function controlPeekSearchWithQuery(controlId: string, query: string): string {
    return withStatementPeek(listSearchWithQuery(query), `control:${controlId}`);
  }

  function peekHrefWithQuery(id: string, query: string): string {
    return syncQueryToUrl ? withSearchParam(routes.peekHref(id), query) : routes.peekHref(id);
  }

  function handleSearchChange(value: string) {
    const next = sanitizeStatementSearch(value);
    setSearchDraft(next);
    const trimmed = next.trim();
    if (!syncQueryToUrl) return;
    lastCommittedQueryRef.current = trimmed;
    const hasQueryParam = new URLSearchParams(search).has("q");
    if (trimmed === urlQuery && (trimmed !== "" || !hasQueryParam)) return;
    const nextSearch = routePeek?.kind === "statement"
      ? peekSearchWithQuery(routePeek.id, trimmed)
      : routePeek?.kind === "control"
        ? controlPeekSearchWithQuery(routePeek.id, trimmed)
        : listSearchWithQuery(trimmed);
    onNavigateSearch(nextSearch, { replace: true, settled: true });
  }

  function clearSearch() {
    handleSearchChange("");
  }

  function openForm() {
    setError("");
    // DESIGN.md 1.6: two drawers are never visible at once.
    if (routePeek) onNavigateSearch(listSearchWithQuery(committedQuery), { unwindPeek: true, settled: true });
    setFormOpen(true);
  }

  function openPeek(id: string) {
    onNavigateSearch(peekSearchWithQuery(id, committedQuery), { replace: Boolean(routePeek), settled: true });
  }

  function openControlFromPeek(entry: StatementEntry, statement: Statement) {
    setControlPeekContext({
      controlId: entry.controlId,
      revision: entry.controlRevision,
      statementId: statement.id,
      statementTitle: statement.title,
    });
    onNavigateSearch(controlPeekSearchWithQuery(entry.controlId, committedQuery), { replace: true, settled: true });
  }

  function stepPeek(id: string) {
    onNavigateSearch(peekSearchWithQuery(id, committedQuery), { replace: true, settled: true });
  }

  function closePeek() {
    onNavigateSearch(listSearchWithQuery(committedQuery), { unwindPeek: true, settled: true });
  }

  function openRecord(id: string) {
    onNavigateSearch(routes.pageSearch(id), { settled: true });
  }

  if (register.unavailable) {
    return withTabsRow(
      <Page
        type="register"
        title={resolvedTitle}
        mark={host?.mark}
        breadcrumbs={host?.breadcrumbs}
      >
        <PageUnavailable />
      </Page>,
    );
  }

  if (register.loading && !register.data) {
    if (host) {
      return withTabsRow(
        <Page
          type="register"
          title={resolvedTitle}
          mark={host.mark}
          breadcrumbs={host.breadcrumbs}
          primaryAction={<Button data-create-action="true" label={t("newStatement")} variant="primary" isDisabled />}
        >
          <PageSkeleton kind="register" label={t("loadingApplicabilityStatements")} rows={5} />
        </Page>,
      );
    }
    return <WorkspacePending view="applicability-statements" />;
  }

  const items = register.data?.items ?? [];
  const visibleItems = needle ? items.filter((item) => statementMatchesSearch(item, needle)) : items;
  const isPaged = register.page > 1 || register.hasMore;
  const countText = needle
    ? isPaged
      ? t("pageStatements", { shown: formatCount(visibleItems.length), total: formatCount(items.length) })
      : t("statementRange", { shown: formatCount(visibleItems.length), count: items.length, total: formatCount(items.length) })
    : t("statementCount", { count: items.length, total: formatCount(items.length) });
  const activePeek = !formOpen ? routePeek : null;
  const activeControlContext = activePeek?.kind === "control" && controlPeekContext?.controlId === activePeek.id
    ? controlPeekContext
    : null;
  const peekId = activePeek?.kind === "statement" ? activePeek.id : null;
  const currentStatementId = peekId ?? activeControlContext?.statementId ?? null;
  const peekInitial = peekId ? register.findCached(peekId) : undefined;
  const peekIndex = peekId ? visibleItems.findIndex((item) => item.id === peekId) : -1;
  const previousId = peekIndex > 0 ? visibleItems[peekIndex - 1]?.id : undefined;
  const nextId = peekIndex >= 0 && peekIndex < visibleItems.length - 1 ? visibleItems[peekIndex + 1]?.id : undefined;

  /** Title over how many controls and who recorded it; when it was recorded, at the end of the meta line. */
  const summary = (statement: Statement, opensPage: boolean) => (
    <RowSummary
      title={(
        <Link
          href={opensPage ? routes.pageHref(statement.id) : peekHrefWithQuery(statement.id, committedQuery)}
          aria-current={currentStatementId === statement.id ? "true" : undefined}
          onClick={(event) => {
            if (!isPlainLeftClick(event)) return;
            event.preventDefault();
            if (opensPage) openRecord(statement.id);
            else openPeek(statement.id);
          }}
        >
          {statement.title}
        </Link>
      )}
      meta={(
        <InlineFacts
          items={[
            t("controlCount", { count: statement.entryCount, total: formatCount(statement.entryCount) }),
            personInSentence(statement.createdBy ?? statement.createdByMemberId),
          ]}
        />
      )}
      date={<><Trans ns="audit-review" i18nKey="recordedOn" components={{ date: <DateText value={statement.createdAt} withTime /> }} /></>}
      columns={[
        { key: "controls", size: "short", content: formatCount(statement.entryCount) },
        { key: "author", size: "person", content: personInSentence(statement.createdBy ?? statement.createdByMemberId) },
        { key: "recorded", size: "time", content: <DateText value={statement.createdAt} withTime /> },
      ]}
    />
  );

  // The columns' names, in the order `summary` gives them; the phone's stacked rows say them in words.
  const factHeaders = [
    { key: "controls", label: t("controls") },
    { key: "author", label: t("recordedBy") },
    { key: "recorded", label: t("recorded") },
  ];

  // On a phone the row opens the statement's page; wider, its peek.
  const narrowColumns: TableColumn<Statement>[] = [{
    key: "statement", header: t("statement"), width: proportional(1), renderCell: (statement) => summary(statement, true),
  }];
  const columns: TableColumn<Statement>[] = [{
    key: "statement", header: t("statement"), width: proportional(1), renderCell: (statement) => summary(statement, false),
  }];

  const overlays = (
    <>
      <OverlayPresence
        value={activePeek?.kind === "statement"
          ? {
            kind: "statement" as const,
            peekId: activePeek.id,
            peekInitial,
            previousId,
            nextId,
            hasNavigation: peekIndex >= 0 && visibleItems.length > 1,
          }
          : activePeek?.kind === "control"
            ? {
              kind: "control" as const,
              controlId: activePeek.id,
              revision: activeControlContext?.revision,
              originLabel: activeControlContext?.statementTitle ?? resolvedTitle,
            }
            : null}
      >
        {(active) => (
          active.kind === "statement" ? (
            <StatementPeek
              access={access}
              statementId={active.peekId}
              initialStatement={active.peekInitial}
              recordHref={routes.pageHref}
              onClose={closePeek}
              onPrevious={active.previousId ? () => stepPeek(active.previousId!) : undefined}
              onNext={active.nextId ? () => stepPeek(active.nextId!) : undefined}
              hasNavigation={active.hasNavigation}
              onOpenRecord={openRecord}
              onOpenControl={openControlFromPeek}
              onAccessChange={onAccessChange}
              onScopeError={register.rejectScope}
            />
          ) : (
            <ControlPeekById
              access={access}
              controlId={active.controlId}
              revision={active.revision}
              originLabel={active.originLabel}
              focusKey={`control:${active.controlId}`}
              onClose={closePeek}
            />
          )
        )}
      </OverlayPresence>
      <OverlayPresence value={formOpen}>
        <StatementForm
          access={access}
          busy={busy}
          error={error}
          onAccessError={register.rejectScope}
          save={(input) => void save(input)}
          cancel={() => setFormOpen(false)}
        />
      </OverlayPresence>
    </>
  );

  const pagination = isPaged ? (
    <Pager
      label={t("applicabilityStatementPages")}
      page={register.page}
      pageSize={REGISTER_PAGE_SIZE}
      itemCount={items.length}
      hasMore={register.hasMore}
      isDisabled={!register.settled}
      onChange={register.goTo}
    />
  ) : undefined;

  const hasList = Boolean(register.data) && (items.length > 0 || register.page > 1);
  const filters = hasList ? (
    <FilterBar label={t("filterApplicabilityStatements")} count={countText}>
      <TextInput
        ref={searchInputRef}
        label={t("searchApplicabilityStatements")}
        isLabelHidden
        placeholder={t("searchStatements")}
        type="search"
        enterKeyHint="search"
        startIcon="search"
        hasClear
        value={searchDraft}
        onChange={handleSearchChange}
      />
    </FilterBar>
  ) : undefined;

  return withTabsRow(
    <Page
      type="register"
      title={resolvedTitle}
      mark={host?.mark}
      breadcrumbs={host?.breadcrumbs}
      // A failed first read keeps the action in its place, disabled beside the error, so the header does not jump.
      primaryAction={(
        <Button data-create-action="true" label={t("newStatement")} variant="primary" isDisabled={!register.data || register.loading} onClick={openForm} />
      )}
      notice={register.failure ? (
        <PageFailure
          kind={register.data ? "refresh" : "load"}
          announcement="alert"
          title={register.data
            ? (register.page === 1 ? t("couldNotRefreshApplicabilityStatements") : t("couldNotLoadOlderApplicabilityStatements"))
            : t("couldNotLoadApplicabilityStatements")}
          description={register.data && !register.loadedAt ? t("showingTheLastLoadedPage") : undefined}
          loadedAt={register.data ? register.loadedAt : undefined}
          onRetry={register.retry}
        />
      ) : undefined}
      overlays={overlays}
    >
      {register.data && (
        items.length > 0 || register.page > 1 ? (
          <ContentStack>
            {visibleItems.length > 0 || !needle ? (
              <RegisterTable
                kind="records"
                aria-label={t("applicabilityStatements")}
                data={visibleItems}
                columns={columns}
                narrowColumns={narrowColumns}
                factHeaders={factHeaders}
                isOneColumnList
                idKey="id"
                pagination={pagination}
              />
            ) : (
              <>
                <OcEmptyState variant="no-results"
                  headingLevel={2}
                  hint={isPaged
                    ? t("noStatementsOnThisPageMatchYourSearch")
                    : t("changeOrClearTheSearchToSeeMore")}
                  action={<Button label={t("clearSearch")} variant="secondary" onClick={clearSearch} />}>
                  {t("noApplicabilityStatementsMatch")}
                </OcEmptyState>
                {pagination}
              </>
            )}
            {!isPaged && <FilterFooter total={items.length} matching={visibleItems.length}
              onClear={visibleItems.length ? clearSearch : undefined} />}
          </ContentStack>
        ) : (
          <EmptyState
            title={t("noApplicabilityStatementsYet")}
            headingLevel={2}
            description={host?.emptyDescription ?? t("useNewStatementToRecordWhichControlsApply")}
          />
        )
      )}
    </Page>,
    filters,
  );
}
