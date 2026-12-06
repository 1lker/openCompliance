import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { Link } from "@astryxdesign/core/Link";
import { Pagination } from "@astryxdesign/core/Pagination";
import { proportional, Table, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useMemo, useRef, useState, type MouseEvent } from "react";
import type { ApiError, WorkspaceAccess } from "../api";
import { ControlApiError } from "../controls/transport";
import { useIsNarrow } from "../my-work/useIsNarrow";
import { personInSentence } from "../program-scope/ScopeRecords";
import { bounded } from "../program-scope/useScopeRecords";
import { DateText } from "../ui/DateText";
import { Fact } from "../ui/Fact";
import { useActionToast } from "../ui/feedback";
import { PageHeaderActions } from "../ui/PageHeader";
import { Person, UNKNOWN_MEMBER_LABEL } from "../ui/Person";
import { WorkspacePending } from "../WorkspaceFeedback";
import { useStatementRegister } from "./queries";
import {
  parseStatementRoute, statementListSearch, statementPageHref, statementPageSearch, statementPeekHref, statementPeekSearch,
} from "./route";
import StatementDetail from "./StatementDetail";
import StatementForm from "./StatementForm";
import StatementPeek from "./StatementPeek";
import { createStatement, type Statement, type StatementInput } from "./transport";

function isPlainLeftClick(event: MouseEvent) {
  return event.button === 0 && !event.metaKey && !event.ctrlKey && !event.shiftKey && !event.altKey;
}

export default function ApplicabilityStatements({
  access, search, onNavigateSearch, onAccessChange,
}: {
  access: WorkspaceAccess;
  search: string;
  onNavigateSearch: (nextSearch: string, options?: { replace?: boolean; settled?: boolean }) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const route = useMemo(() => parseStatementRoute(search), [search]);
  const register = useStatementRegister(access, onAccessChange, route.kind === "list");
  const narrow = useIsNarrow();
  const [formOpen, setFormOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const toast = useActionToast();
  const pending = useRef(false);
  const requests = useRef(new Map<string, string>());

  if (route.kind === "record") {
    const cached = route.statementId ? register.findCached(route.statementId) : undefined;
    return (
      <StatementDetail
        key={route.statementId ?? "invalid"}
        access={access}
        statementId={route.statementId}
        initialStatement={cached}
        narrow={narrow}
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
      requestId = Array.from(crypto.getRandomValues(new Uint8Array(16)), (byte) => byte.toString(16).padStart(2, "0")).join("");
      requests.current.set(key, requestId);
    }
    try {
      const saved = await createStatement(access, input, requestId, bounded(signal));
      if (signal.aborted) return;
      requests.current.delete(key);
      register.remember(saved);
      setFormOpen(false);
      toast.done("Statement saved.");
      onNavigateSearch(statementPageSearch(saved.id), { settled: true });
    } catch (failure) {
      if (signal.aborted || register.rejectScope(failure)) return;
      if (failure instanceof ControlApiError && failure.status === 409 && failure.code === "request_id_reused") {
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
    if (routePeekId) onNavigateSearch(statementListSearch(), { replace: true, settled: true });
    setFormOpen(true);
  }

  function openPeek(id: string) {
    onNavigateSearch(statementPeekSearch(id), { settled: true });
  }

  function closePeek() {
    onNavigateSearch(statementListSearch(), { replace: true, settled: true });
  }

  function openRecord(id: string) {
    onNavigateSearch(statementPageSearch(id), { settled: true });
  }

  if (register.unavailable) {
    return (
      <EmptyState
        title="Applicability statements unavailable"
        headingLevel={2}
        actions={<Button label="Recheck access" variant="secondary" onClick={() => onAccessChange()} />}
      />
    );
  }

  if (register.loading && !register.data) {
    return <WorkspacePending view="applicability-statements" />;
  }

  const items = register.data?.items ?? [];
  const peekId = !formOpen ? route.peekId : null;
  const peekInitial = peekId ? register.findCached(peekId) : undefined;

  const columns: TableColumn<Statement>[] = narrow
    ? [{
      key: "statement",
      header: "Statement",
      width: proportional(1),
      renderCell: (statement) => (
        <VStack gap={1}>
          <Link
            href={statementPageHref(statement.id)}
            hasUnderline
            onClick={(event) => {
              if (!isPlainLeftClick(event)) return;
              event.preventDefault();
              openRecord(statement.id);
            }}
          >
            {statement.title}
          </Link>
          <Text type="supporting" color="secondary" className="oc-facts-line">
            <Fact>{statement.entryCount} {statement.entryCount === 1 ? "control" : "controls"}</Fact>
            <Fact>{personInSentence(statement.createdBy ?? statement.createdByMemberId)}</Fact>
            <Fact><DateText value={statement.createdAt} withTime /></Fact>
          </Text>
        </VStack>
      ),
    }]
    : [
      {
        key: "statement",
        header: "Statement",
        width: proportional(2),
        renderCell: (statement) => (
          <Link
            href={statementPeekHref(statement.id)}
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

  return (
    <VStack gap={4}>
      {register.data && (
        <PageHeaderActions>
          <Button label="New statement" variant="primary" isDisabled={register.loading} onClick={openForm} />
        </PageHeaderActions>
      )}
      {register.failure && (
        <Banner
          status="error"
          role="alert"
          title="Could not load applicability statements."
          description={register.data ? "Showing the last loaded page." : undefined}
          endContent={<Button label="Retry" variant="secondary" onClick={register.retry} />}
        />
      )}
      {register.data && (
        items.length > 0 || register.page > 1 ? (
          <VStack gap={3} className="oc-whole-times">
            <Table
              aria-label="Applicability statements"
              data={items}
              columns={columns}
              idKey="id"
              density="compact"
              dividers="rows"
              hasHover
              verticalAlign="middle"
            />
            {(register.page > 1 || register.hasMore) && (
              <Pagination
                variant="none"
                label="Applicability statement pages"
                page={register.page}
                hasMore={register.hasMore}
                isDisabled={!register.settled}
                onChange={register.goTo}
              />
            )}
          </VStack>
        ) : (
          <EmptyState
            title="No applicability statements yet"
            headingLevel={2}
            description="Use New statement to record which controls apply to the program and why others are excluded."
          />
        )
      )}
      {peekId && (
        <StatementPeek
          key={peekId}
          access={access}
          statementId={peekId}
          initialStatement={peekInitial}
          narrow={narrow}
          onClose={closePeek}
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
    </VStack>
  );
}
