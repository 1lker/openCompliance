import { Banner } from "@astryxdesign/core/Banner";
import { BreadcrumbItem, Breadcrumbs } from "@astryxdesign/core/Breadcrumbs";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { Pagination } from "@astryxdesign/core/Pagination";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { useMemo, useRef, useState, type MouseEvent } from "react";
import type { WorkspaceAccess } from "../api";
import { useStatementRegister } from "../applicability-statements/queries";
import { parseStatementRoute } from "../applicability-statements/route";
import StatementDetail from "../applicability-statements/StatementDetail";
import StatementForm from "../applicability-statements/StatementForm";
import StatementPeek from "../applicability-statements/StatementPeek";
import { createStatement, type Statement, type StatementInput } from "../applicability-statements/transport";
import { personInSentence } from "../program-scope/ScopeRecords";
import { workspaceHref } from "../routes/paths";
import { ApiError } from "../shared/apiError";
import { createRequestId } from "../shared/requestId";
import { withRequestTimeout } from "../shared/timeouts";
import { DateText } from "../ui/DateText";
import { useRecordTitle } from "../ui/documentTitle";
import { useActionToast } from "../ui/feedback";
import { InlineFact, InlineFacts, ItemLines, Page, RegisterTable } from "../ui/layout";
import { Person, UNKNOWN_MEMBER_LABEL } from "../ui/Person";
import { PageSkeleton } from "../ui/states/PageSkeleton";
import type { NavigateSearchOptions } from "../workspace-session/useWorkspaceNavigation";
import { packKey, type PackKey, type PackSummary } from "./transport";

const PEEK_PREFIX = "statement:";

function isPlainLeftClick(event: MouseEvent) {
  return event.button === 0 && !event.metaKey && !event.ctrlKey && !event.shiftKey && !event.altKey;
}

export function frameworkApplicabilityHref(pack: PackKey): string {
  return workspaceHref("frameworks", {
    pack: packKey(pack),
    tab: "applicability",
  });
}

function frameworkApplicabilitySearch(pack: PackKey): string {
  return `?${new URLSearchParams({
    view: "frameworks",
    pack: packKey(pack),
    tab: "applicability",
  })}`;
}

function frameworkStatementPeekHref(pack: PackKey, id: string): string {
  return workspaceHref("frameworks", {
    pack: packKey(pack),
    tab: "applicability",
    peek: `${PEEK_PREFIX}${id}`,
  });
}

function frameworkStatementPeekSearch(pack: PackKey, id: string): string {
  return `?${new URLSearchParams({
    view: "frameworks",
    pack: packKey(pack),
    tab: "applicability",
    peek: `${PEEK_PREFIX}${id}`,
  })}`;
}

function frameworkStatementPageHref(pack: PackKey, id: string): string {
  return workspaceHref("frameworks", {
    pack: packKey(pack),
    tab: "applicability",
    statement: id,
  });
}

function frameworkStatementPageSearch(pack: PackKey, id: string): string {
  return `?${new URLSearchParams({
    view: "frameworks",
    pack: packKey(pack),
    tab: "applicability",
    statement: id,
  })}`;
}

/**
 * Per-framework Applicability tab for active non-ISO frameworks (IAN-601, SPEC §6.4.1).
 * Keeps statement creation, peek, and full record pages inside `/frameworks?pack=<key>&tab=applicability`.
 */
export default function FrameworkApplicabilitySection({
  access,
  pack,
  search,
  onNavigateSearch,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  pack: PackSummary;
  search: string;
  onNavigateSearch: (nextSearch: string, options?: NavigateSearchOptions) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const route = useMemo(() => parseStatementRoute(search), [search]);
  const register = useStatementRegister(access, onAccessChange, route.kind === "list");
  const [formOpen, setFormOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const toast = useActionToast();
  const pending = useRef(false);
  const requests = useRef(new Map<string, string>());

  useRecordTitle(route.kind === "list" ? `Applicability · ${pack.name}` : undefined);

  if (route.kind === "record") {
    const cached = route.statementId ? register.findCached(route.statementId) : undefined;
    return (
      <StatementDetail
        key={route.statementId ?? "invalid"}
        access={access}
        statementId={route.statementId}
        initialStatement={cached}
        listHref={frameworkApplicabilityHref(pack)}
        listLabel="Applicability"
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
      onNavigateSearch(frameworkStatementPageSearch(pack, saved.id), { settled: true });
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
    if (routePeekId) onNavigateSearch(frameworkApplicabilitySearch(pack), { unwindPeek: true, settled: true });
    setFormOpen(true);
  }

  function openPeek(id: string) {
    onNavigateSearch(frameworkStatementPeekSearch(pack, id), { replace: Boolean(routePeekId), settled: true });
  }

  function stepPeek(id: string) {
    onNavigateSearch(frameworkStatementPeekSearch(pack, id), { replace: true, settled: true });
  }

  function closePeek() {
    onNavigateSearch(frameworkApplicabilitySearch(pack), { unwindPeek: true, settled: true });
  }

  function openRecord(id: string) {
    onNavigateSearch(frameworkStatementPageSearch(pack, id), { settled: true });
  }

  const breadcrumbs = (
    <Breadcrumbs label="Framework navigation">
      <BreadcrumbItem href={workspaceHref("frameworks")}>Frameworks</BreadcrumbItem>
      <BreadcrumbItem isCurrent>{pack.name}</BreadcrumbItem>
    </Breadcrumbs>
  );

  if (register.unavailable) {
    return (
      <Page
        type="register"
        title={pack.name}
        mark={{ kind: "framework", id: pack.framework }}
        breadcrumbs={breadcrumbs}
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
    return (
      <Page
        type="register"
        title={pack.name}
        mark={{ kind: "framework", id: pack.framework }}
        breadcrumbs={breadcrumbs}
      >
        <PageSkeleton kind="register" label="Loading applicability statements" rows={5} />
      </Page>
    );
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
            href={frameworkStatementPageHref(pack, statement.id)}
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
          href={frameworkStatementPeekHref(pack, statement.id)}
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
      {peekId && (
        <StatementPeek
          access={access}
          statementId={peekId}
          initialStatement={peekInitial}
          recordHref={(id) => frameworkStatementPageHref(pack, id)}
          onClose={closePeek}
          onPrevious={previousId ? () => stepPeek(previousId) : undefined}
          onNext={nextId ? () => stepPeek(nextId) : undefined}
          hasNavigation={peekIndex >= 0 && items.length > 1}
          onOpenRecord={openRecord}
          onAccessChange={onAccessChange}
          onScopeError={register.rejectScope}
        />
      )}
      {formOpen && (
        <StatementForm
          access={access}
          busy={busy}
          error={error}
          onAccessError={register.rejectScope}
          save={(input) => void save(input)}
          cancel={() => setFormOpen(false)}
        />
      )}
    </>
  );

  return (
    <Page
      type="register"
      title={pack.name}
      mark={{ kind: "framework", id: pack.framework }}
      description="Statements of which controls apply, and why the others are excluded."
      breadcrumbs={breadcrumbs}
      primaryAction={register.data ? (
        <Button label="New statement" variant="primary" isDisabled={register.loading} onClick={openForm} />
      ) : undefined}
      notice={register.failure ? (
        <Banner
          status="error"
          role="alert"
          title="Could not load applicability statements."
          description={register.data ? "Showing the last loaded page." : undefined}
          endContent={<Button label="Retry" variant="secondary" onClick={register.retry} />}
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
            description="Use New statement to record which controls apply to the program and why others are excluded."
          />
        )
      )}
    </Page>
  );
}
