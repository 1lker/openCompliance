import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { Pagination } from "@astryxdesign/core/Pagination";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useCallback, useEffect, useMemo, useRef, useState, type MouseEvent, type ReactNode } from "react";
import type { WorkspaceAccess } from "../api";
import ControlPeekById from "../controls/ControlPeekById";
import { personInSentence } from "../program-scope/ScopeRecords";
import { ApiError } from "../shared/apiError";
import { TITLE_MAX } from "../shared/limits";
import { createRequestId } from "../shared/requestId";
import { withRequestTimeout } from "../shared/timeouts";
import { DateText } from "../ui/DateText";
import { useRecordTitle } from "../ui/documentTitle";
import { useActionToast } from "../ui/feedback";
import { formatDateTime } from "../ui/format";
import { ContentStack, FilterBar, InlineFact, InlineFacts, ItemLines, Page, PageFailure, RegisterTable } from "../ui/layout";
import type { MarkRef } from "../ui/marks/manifest";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { Person, UNKNOWN_MEMBER_LABEL } from "../ui/Person";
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

export const WORKSPACE_APPLICABILITY_DESCRIPTION =
  "Workspace-wide applicability statements shared across your active frameworks.";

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
  description: string;
  emptyDescription: string;
  /** The screen's own trail; without one the host's area breadcrumbs stand alone. */
  breadcrumbs?: ReactNode;
  listDocumentTitle: string;
  detailListLabel: string;
  routes: ApplicabilityStatementsRoutes;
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
      toast.done("Statement saved.");
      onNavigateSearch(routes.pageSearch(saved.id), { settled: true });
    } catch (failure) {
      if (signal.aborted || register.rejectScope(failure)) return;
      if (failure instanceof ApiError && failure.status === 409 && failure.code === "request_id_reused") {
        requests.current.delete(key);
        setError("This request conflicts with an existing statement. Try saving again.");
      } else {
        setError("Could not save the statement. Try again.");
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
  const resolvedTitle = host?.title ?? "Applicability statements";
  const resolvedDescription = host?.description ?? WORKSPACE_APPLICABILITY_DESCRIPTION;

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
    return (
      <Page
        type="register"
        title={resolvedTitle}
        mark={host?.mark}
        description={resolvedDescription}
        breadcrumbs={host?.breadcrumbs}
      >
        <EmptyState
          title="Applicability statements unavailable"
          description="Recheck access to reload, or ask a workspace administrator to confirm your access."
          headingLevel={2}
          actions={<Button label="Recheck access" variant="secondary" onClick={() => onAccessChange()} />}
        />
      </Page>
    );
  }

  if (register.loading && !register.data) {
    if (host) {
      return (
        <Page
          type="register"
          title={resolvedTitle}
          mark={host.mark}
          description={resolvedDescription}
          breadcrumbs={host.breadcrumbs}
          primaryAction={<Button label="New statement" variant="primary" isDisabled />}
        >
          <PageSkeleton kind="register" label="Loading applicability statements" rows={5} />
        </Page>
      );
    }
    return <WorkspacePending view="applicability-statements" />;
  }

  const items = register.data?.items ?? [];
  const visibleItems = needle ? items.filter((item) => statementMatchesSearch(item, needle)) : items;
  const isPaged = register.page > 1 || register.hasMore;
  const countText = needle
    ? isPaged
      ? `${visibleItems.length} of ${items.length} on this page`
      : `${visibleItems.length} of ${items.length} ${items.length === 1 ? "statement" : "statements"}`
    : isPaged
      ? `Showing ${items.length} ${items.length === 1 ? "statement" : "statements"}`
      : `${items.length} ${items.length === 1 ? "statement" : "statements"}`;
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

  const narrowColumns: TableColumn<Statement>[] = [{
    key: "statement",
    header: "Statement",
    width: proportional(1),
    renderCell: (statement) => (
      <ItemLines
        lead={(
          <Link
            href={routes.pageHref(statement.id)}
            hasUnderline
            aria-current={currentStatementId === statement.id ? "true" : undefined}
            onClick={(event) => {
              if (!isPlainLeftClick(event)) return;
              event.preventDefault();
              openRecord(statement.id);
            }}
          >
            {statement.title}
          </Link>
        )}
        supporting={(
          <InlineFacts>
            <InlineFact>{statement.entryCount} {statement.entryCount === 1 ? "control" : "controls"}</InlineFact>
            <InlineFact>{personInSentence(statement.createdBy ?? statement.createdByMemberId)}</InlineFact>
            <InlineFact><DateText value={statement.createdAt} withTime /></InlineFact>
          </InlineFacts>
        )}
      />
    ),
  }];

  const columns: TableColumn<Statement>[] = [
    {
      key: "statement",
      header: "Statement",
      width: proportional(2),
      renderCell: (statement) => (
        <Link
          href={peekHrefWithQuery(statement.id, committedQuery)}
          hasUnderline
          aria-current={currentStatementId === statement.id ? "true" : undefined}
          onClick={(event) => {
            if (!isPlainLeftClick(event)) return;
            event.preventDefault();
            openPeek(statement.id);
          }}
        >
          {statement.title}
        </Link>
      ),
    },
    {
      key: "controls",
      header: "Controls",
      width: proportional(1),
      renderCell: (statement) => (
        <Text hasTabularNumbers>{statement.entryCount} {statement.entryCount === 1 ? "control" : "controls"}</Text>
      ),
    },
    {
      key: "author",
      header: "Recorded by",
      width: proportional(1),
      renderCell: (statement) => (
        statement.createdBy
          ? <Person person={statement.createdBy} />
          : <Text color="secondary">{UNKNOWN_MEMBER_LABEL}</Text>
      ),
    },
    {
      key: "recorded",
      header: "Recorded",
      width: proportional(1),
      renderCell: (statement) => (
        <Text><DateText value={statement.createdAt} withTime /></Text>
      ),
    },
  ];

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
    <Pagination
      variant="none"
      label="Applicability statement pages"
      page={register.page}
      hasMore={register.hasMore}
      isDisabled={!register.settled}
      onChange={register.goTo}
    />
  ) : undefined;

  return (
    <Page
      type="register"
      title={resolvedTitle}
      mark={host?.mark}
      description={resolvedDescription}
      breadcrumbs={host?.breadcrumbs}
      primaryAction={register.data ? (
        <Button label="New statement" variant="primary" isDisabled={register.loading} onClick={openForm} />
      ) : undefined}
      notice={register.failure ? (
        <PageFailure
          kind={register.data ? "refresh" : "load"}
          announcement="alert"
          title={register.data
            ? (register.page === 1 ? "Could not refresh applicability statements." : "Could not load older applicability statements.")
            : "Could not load applicability statements."}
          description={register.data && !register.loadedAt ? "Showing the last loaded page." : undefined}
          loadedAt={register.data ? register.loadedAt : undefined}
          onRetry={register.retry}
        />
      ) : undefined}
      overlays={overlays}
    >
      {register.data && (
        items.length > 0 || register.page > 1 ? (
          <ContentStack>
            <FilterBar label="Filter applicability statements" count={countText}>
              <TextInput
                ref={searchInputRef}
                label="Search applicability statements"
                isLabelHidden
                placeholder="Search statements"
                type="search"
                enterKeyHint="search"
                startIcon="search"
                hasClear
                value={searchDraft}
                onChange={handleSearchChange}
              />
            </FilterBar>
            {visibleItems.length > 0 || !needle ? (
              <RegisterTable
                kind="records"
                aria-label="Applicability statements"
                data={visibleItems}
                columns={columns}
                narrowColumns={narrowColumns}
                idKey="id"
                pagination={pagination}
              />
            ) : (
              <>
                <EmptyState
                  isCompact
                  headingLevel={2}
                  title="No applicability statements match"
                  description={isPaged
                    ? "No statements on this page match your search. Change or clear the search, or check another page."
                    : "Change or clear the search to see more statements."}
                  actions={<Button label="Clear search" variant="secondary" onClick={clearSearch} />}
                />
                {pagination}
              </>
            )}
          </ContentStack>
        ) : (
          <EmptyState
            title="No applicability statements yet"
            headingLevel={2}
            description={host?.emptyDescription ?? "Use New statement to record which controls apply to the program and why others are excluded."}
          />
        )
      )}
    </Page>
  );
}
