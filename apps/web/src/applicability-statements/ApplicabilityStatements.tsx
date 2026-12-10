import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { Pagination } from "@astryxdesign/core/Pagination";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { useMemo, useRef, useState, type MouseEvent, type ReactNode } from "react";
import type { WorkspaceAccess } from "../api";
import { personInSentence } from "../program-scope/ScopeRecords";
import { ApiError } from "../shared/apiError";
import { createRequestId } from "../shared/requestId";
import { withRequestTimeout } from "../shared/timeouts";
import { DateText } from "../ui/DateText";
import { useRecordTitle } from "../ui/documentTitle";
import { useActionToast } from "../ui/feedback";
import { InlineFact, InlineFacts, ItemLines, Page, PageFailure, RegisterTable } from "../ui/layout";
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
} from "./route";
import StatementDetail from "./StatementDetail";
import StatementForm from "./StatementForm";
import StatementPeek from "./StatementPeek";
import { createStatement, type Statement, type StatementInput } from "./transport";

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
  mark: MarkRef;
  description: string;
  emptyDescription: string;
  breadcrumbs: ReactNode;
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
  const register = useStatementRegister(access, onAccessChange, route.kind === "list");
  const routes = host?.routes ?? STANDALONE_ROUTES;
  const [formOpen, setFormOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const toast = useActionToast();
  const pending = useRef(false);
  const requests = useRef(new Map<string, string>());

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

  const routePeekId = route.peekId;

  function openForm() {
    setError("");
    // DESIGN.md 1.6: two drawers are never visible at once.
    if (routePeekId) onNavigateSearch(routes.listSearch(), { unwindPeek: true, settled: true });
    setFormOpen(true);
  }

  function openPeek(id: string) {
    onNavigateSearch(routes.peekSearch(id), { replace: Boolean(routePeekId), settled: true });
  }

  function stepPeek(id: string) {
    onNavigateSearch(routes.peekSearch(id), { replace: true, settled: true });
  }

  function closePeek() {
    onNavigateSearch(routes.listSearch(), { unwindPeek: true, settled: true });
  }

  function openRecord(id: string) {
    onNavigateSearch(routes.pageSearch(id), { settled: true });
  }

  if (register.unavailable) {
    return (
      <Page
        type="register"
        title={host?.title}
        mark={host?.mark}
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
          title={host.title}
          mark={host.mark}
          breadcrumbs={host.breadcrumbs}
        >
          <PageSkeleton kind="register" label="Loading applicability statements" rows={5} />
        </Page>
      );
    }
    return <WorkspacePending view="applicability-statements" />;
  }

  const items = register.data?.items ?? [];
  const peekId = !formOpen ? route.peekId : null;
  const peekInitial = peekId ? register.findCached(peekId) : undefined;
  const peekIndex = peekId ? items.findIndex((item) => item.id === peekId) : -1;
  const previousId = peekIndex > 0 ? items[peekIndex - 1]?.id : undefined;
  const nextId = peekIndex >= 0 && peekIndex < items.length - 1 ? items[peekIndex + 1]?.id : undefined;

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
            aria-current={peekId === statement.id ? "true" : undefined}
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
          href={routes.peekHref(statement.id)}
          hasUnderline
          aria-current={peekId === statement.id ? "true" : undefined}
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
      <OverlayPresence value={peekId ? { peekId, peekInitial, previousId, nextId, hasNavigation: peekIndex >= 0 && items.length > 1 } : null}>
        {(active) => (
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
            onAccessChange={onAccessChange}
            onScopeError={register.rejectScope}
          />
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

  return (
    <Page
      type="register"
      title={host?.title}
      mark={host?.mark}
      description={host?.description}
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
          <RegisterTable
            kind="records"
            aria-label="Applicability statements"
            data={items}
            columns={columns}
            narrowColumns={narrowColumns}
            idKey="id"
            pagination={(register.page > 1 || register.hasMore) ? (
              <Pagination
                variant="none"
                label="Applicability statement pages"
                page={register.page}
                hasMore={register.hasMore}
                isDisabled={!register.settled}
                onChange={register.goTo}
              />
            ) : undefined}
          />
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
