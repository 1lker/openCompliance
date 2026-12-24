import { overflowLabels, formatCount } from "../i18n/incidents-actions-registers";
import { Trans, useTranslation } from "react-i18next";
import { Button } from "@astryxdesign/core/Button";
import { Collapsible } from "@astryxdesign/core/Collapsible";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Link } from "@astryxdesign/core/Link";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import type { WorkspaceAccess } from "../api";
import { controlHref } from "../controls/links";
import { isTransientFailure } from "../data/queryClient";
import { ApiError } from "../shared/apiError";
import { isOneOf } from "../shared/decoders";
import { TITLE_MAX } from "../shared/limits";
import { DateText } from "../ui/DateText";
import { useDebouncedSearch } from "../ui/forms/useDebouncedSearch";
import { useActionToast } from "../ui/feedback";
import { WrittenText } from "../ui/WrittenText";
import { DueText } from "../ui/status/DueText";
import { Actions, EmptyState, Facts, InlineFacts, InlineRow, FilterBar, FilterSelector, ItemLines, PageFailure, Region, RegisterTable, TableRowButton, TightStack } from "../ui/layout";
import { InfoDrawer } from "../ui/overlay/InfoDrawer";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import { Person } from "../ui/Person";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { RegisterLifecycle } from "../i18n/RegisterLifecycle";
import { useRegisterApproval } from "./RegisterApproval";
import RegisterDrawer from "./RegisterDrawer";
import RegisterSuggestions, { suggestingKinds } from "./RegisterSuggestions";
import { refreshRegister, registerPage, registers, registerSuggestions, statuses, statusOptions, suggestionsKey, type Kind, type Revision, type Suggestion } from "./registerApi";
import type { Iso27001NavigateOptions, Iso27001Route } from "./route";
import { PeekNotFound } from "../ui/states";
import { lacksViewCapability, reachesSection } from "../workspace-session/capabilities";

/** The heading a register is announced by when the tab opens it from its list of clauses. */
export const REGISTER_HEADING_ID = "isms-register";

type Props = {
  access: WorkspaceAccess;
  kind: Kind;
  route: Iso27001Route;
  onNavigate: (next: Partial<Iso27001Route>, options?: Iso27001NavigateOptions) => void;
  onAccessChange: (error?: ApiError) => void;
};

function Paging({ page, more, setPage }: { page: number; more: boolean; setPage: (page: number) => void }) {
  const { t } = useTranslation("incidents-actions-registers");
  if (!page && !more) return null;
  return (
    <Actions>
      <Button variant="secondary" label={t("previous")} isDisabled={!page} onClick={() => setPage(page - 1)} />
      <Text>{t("page", { value: formatCount(page + 1) })}</Text>
      <Button variant="secondary" label={t("next")} isDisabled={!more} onClick={() => setPage(page + 1)} />
    </Actions>
  );
}

function Snapshot({ record, previous, current, opensControls }: { record: Revision; previous?: Revision; current: boolean; opensControls: boolean }) {
  const { t } = useTranslation("incidents-actions-registers");
  const labels = registers[record.kind];
  const fields = (
    <TightStack>
      <Facts placement="stack">
        {!current && <MetadataListItem label={labels.title}>{record.title}</MetadataListItem>}
        <MetadataListItem label={t("owner")}><Person person={record.owner} inline /></MetadataListItem>
        <MetadataListItem label={t("status")}><RegisterLifecycle kind="record" state={record.status} /></MetadataListItem>
        <MetadataListItem label={t("nextReview")}>
          <DueText date={record.reviewOn} state={record.overdue ? "overdue" : "none"} />
        </MetadataListItem>
        <MetadataListItem label={t("linkedControls")}>
          {record.controls.length ? (
            <TightStack>
              {record.controls.map(control => opensControls
                ? <Link key={control.id} href={controlHref(control.id)}>{control.title}</Link>
                : <Text key={control.id}>{control.title}</Text>)}
            </TightStack>
          ) : t("none")}
        </MetadataListItem>
      </Facts>
      <Facts placement="stack">
        <MetadataListItem label={labels.details}><WrittenText>{record.details}</WrittenText></MetadataListItem>
        <MetadataListItem label={labels.response}><WrittenText>{record.response}</WrittenText></MetadataListItem>
      </Facts>
    </TightStack>
  );
  const action = record.reviewNote ? t("reviewAction") : record.revision === 1 ? t("created") : t("editedStatus");
  return (
    <PeekBlock title={t("revisionAction", { revision: formatCount(record.revision), action })}>
      <InlineFacts><Person person={record.actor} inline /><DateText value={record.recordedAt} withTime /></InlineFacts>
      {record.reviewNote && <WrittenText>{record.reviewNote}</WrittenText>}
      {previous && (
        <TightStack>
          {previous.title !== record.title && <Text>{t("changeSummary", { label: labels.title, before: previous.title, after: record.title })}</Text>}
          {previous.details !== record.details && <WrittenText>{t("changeSummary", { label: labels.details, before: previous.details, after: record.details })}</WrittenText>}
          {previous.response !== record.response && <WrittenText>{t("changeSummary", { label: labels.response, before: previous.response, after: record.response })}</WrittenText>}
          {previous.owner.id !== record.owner.id && (
            <InlineRow><Text>{t("owner")}</Text><Person person={previous.owner} inline /><Text>→</Text><Person person={record.owner} inline /></InlineRow>
          )}
          {previous.status !== record.status && (
            <InlineRow><RegisterLifecycle kind="record" state={previous.status} /><Text>→</Text><RegisterLifecycle kind="record" state={record.status} /></InlineRow>
          )}
          {previous.reviewOn !== record.reviewOn && (
            <Text>{t("reviewPrefix")} <DateText value={previous.reviewOn} /> → <DateText value={record.reviewOn} /></Text>
          )}
          {JSON.stringify(previous.controls) !== JSON.stringify(record.controls) && (
            <Text>{t("controlsPrefix")} {previous.controls.map(c => c.title).join(", ") || t("none")} → {record.controls.map(c => c.title).join(", ") || t("none")}</Text>
          )}
        </TightStack>
      )}
      {!current ? (
        <Collapsible defaultIsOpen={false} trigger={<Text as="span">{t("showFullRevision")}</Text>}>
          {fields}
        </Collapsible>
      ) : fields}
    </PeekBlock>
  );
}

function History({ access, kind, id, page, setPage, onClose, onEdit }: {
  page: number; setPage: (page: number) => void;
  access: WorkspaceAccess; kind: Kind; id: string; onClose: () => void;
  onEdit?: (record: Revision, review: boolean) => void;
}) {
  const { t } = useTranslation("incidents-actions-registers");
  const query = useQuery(registerPage(access, kind, page, { history: id }));
  const retain = query.data && isTransientFailure(query.error);
  const current = !page && !query.isError && query.data?.records[0];
  return (
    <InfoDrawer isOpen title={current ? current.title : t("revisionHistory")} subtitle={registers[kind].label}
      onClose={onClose} footer={current && onEdit ? (
        <>
          <Button label={t("editAction")} variant="secondary" onClick={() => onEdit(current, false)} />
          <Button label={t("reviewAction")} variant="primary" onClick={() => onEdit(current, true)} />
        </>
      ) : undefined}>
      {retain && <PageFailure kind="refresh" title={t("couldNotRefreshRevisionHistory")}
        loadedAt={query.dataUpdatedAt} isRetrying={query.isRefetching} onRetry={() => void query.refetch()} />}
      {query.error instanceof ApiError && query.error.status === 404 ? (
        <PeekNotFound title={t("recordNotFound")} description={t("thisRecordIsUnavailableInThisWorkspace")} />
      ) : query.isError && !retain ? (
        <PageFailure kind="load" title={t("couldNotLoadRevisionHistory")} onRetry={() => void query.refetch()} />
      ) : !query.data ? <RegionSkeleton label={t("loadingRevisionHistory")} rows={3} /> : (
        <>
          {query.data.records.map((record, index, records) => (
            <Snapshot key={record.revision} record={record} previous={records[index + 1]} current={!page && !index}
              opensControls={!lacksViewCapability(access, "controls")} />
          ))}
          <Paging page={page} more={query.data.hasMore} setPage={setPage} />
        </>
      )}
    </InfoDrawer>
  );
}

/** One ISMS register as its own view of the clauses tab: its records, its filters and what it suggests adding. */
export default function Registers(props: Props) {
  const { access, kind } = props;
  return <Register key={[access.workspaceId, access.memberId, kind].join(":")} {...props} />;
}

function Register({ access, kind, route, onNavigate, onAccessChange }: Props) {
  const { t } = useTranslation("incidents-actions-registers");
  const page = route.page ?? 0;
  const setPage = (page: number) => onNavigate({ page });
  const filter = (next: Partial<Iso27001Route>) => onNavigate({ ...next, page: 0, peek: null }, true);
  const search = useDebouncedSearch(route.q ?? "", q => filter({ q: q || null }), {
    discardOn: [page, route.state, route.peek].join(":"),
  });
  const selected = route.peek ?? null;
  const [form, setForm] = useState<{ record: Revision | null; review: boolean; suggestion?: Suggestion } | null>(null);
  const client = useQueryClient();
  const toast = useActionToast();
  const status = isOneOf(statuses, route.state) ? route.state : null;
  const options = registerPage(access, kind, page, {
    ...(route.q ? { q: route.q } : {}), ...(status ? { status } : {}),
  });
  const query = useQuery(options);
  const canManage = reachesSection(access, "manageIsmsRegisters");
  const suggests = suggestingKinds.includes(kind) && canManage;
  const suggested = useQuery({ ...registerSuggestions(access, kind), enabled: suggests });
  const hasSuggestions = Boolean(suggested.data?.some(suggestion => !suggestion.dismissed));
  const retain = query.data && isTransientFailure(query.error);
  const labels = registers[kind];
  const approval = useRegisterApproval({ access, kind, isReady: Boolean(query.data), onAccessChange, onOpenRecord: id => onNavigate({ peek: id, historyPage: 0 }) });
  const filtered = Boolean(route.q || status);
  // A register with no record has nothing to search or filter, so its toolbar waits for the first record. Once shown
  // it stays, so a search that is cleared or a last record that is retired never takes the field away mid-use.
  const [hasToolbar, setHasToolbar] = useState(filtered);
  if (!hasToolbar && (filtered || page > 0 || Boolean(query.data?.records.length))) setHasToolbar(true);
  const add = canManage && (
    <Button label={t("add", { noun: labels.noun })} variant="secondary" onClick={() => setForm({ record: null, review: false })} />
  );
  const title = (record: Revision) => <TableRowButton label={record.title} onClick={() => onNavigate({ peek: record.id, historyPage: 0 })} />;
  const columns: TableColumn<Revision>[] = [
    { key: "title", header: labels.title, width: proportional(2, { minWidth: 0 }), renderCell: title },
    { key: "owner", header: t("owner"), width: proportional(1.1, { minWidth: 0 }), renderCell: r => <Person person={r.owner} inline /> },
    { key: "status", header: t("status"), width: proportional(1, { minWidth: 0 }), renderCell: r => <RegisterLifecycle kind="record" state={r.status} /> },
    { key: "date", header: t("nextReview"), width: proportional(1.3, { minWidth: 0 }), renderCell: r => <DueText date={r.reviewOn} state={r.overdue ? "overdue" : "none"} /> },
    { key: "revision", header: t("revisionColumn"), width: proportional(0.7, { minWidth: 0 }), renderCell: r => <Text>{formatCount(r.revision)}</Text> },
  ];
  const narrow: TableColumn<Revision>[] = [{
    key: "title", header: labels.title, width: proportional(1, { minWidth: 0 }),
    renderCell: r => (
      <ItemLines lead={title(r)} body={(
        <TightStack>
          <Person person={r.owner} inline />
          <RegisterLifecycle kind="record" state={r.status} />
          <InlineRow><Trans ns="incidents-actions-registers" i18nKey="nextReviewDate" components={{ date: <DueText date={r.reviewOn} state={r.overdue ? "overdue" : "none"} /> }} /></InlineRow>
        </TightStack>
      )} />
    ),
  }];

  return (
    <Region title={labels.label} headingId={REGISTER_HEADING_ID} isFocusTarget actions={<>{add}{approval.action}</>} menu={approval.menu}>
      {hasToolbar && (
        <FilterBar overflowLabels={overflowLabels} label={t("registerFilters")}>
          <TextInput label={t("searchTitles")} isLabelHidden placeholder={t("searchTitles")} type="search" startIcon="search" hasClear value={search.draft}
            onChange={value => search.onChange(Array.from(value).slice(0, TITLE_MAX).join(""))}
            onKeyDown={search.onKeyDown} />
          <FilterSelector label={t("status")} isLabelHidden defaultValue="all" options={[{ value: "all", label: t("allStatuses") }, ...statusOptions]}
            value={status ?? "all"} onChange={value => filter({ q: search.takeCommittedDraft() || null, state: isOneOf(statuses, value) ? value : null })} />
        </FilterBar>
      )}
      {approval.status}
      {retain && <PageFailure kind="refresh" title={t("couldNotRefreshTheRegister")}
        loadedAt={query.dataUpdatedAt} isRetrying={query.isRefetching} onRetry={() => void query.refetch()} />}
      {query.isError && !retain ? (
        <PageFailure kind="load" title={t("couldNotLoadTheRegister")} onRetry={() => void query.refetch()} />
      ) : !query.data ? <RegionSkeleton label={t("loadingRegister")} rows={3} /> : (
        <>
          <RegisterTable kind="records" aria-label={labels.label} data={query.data.records} idKey="id"
            columns={columns} narrowColumns={narrow} emptyState={filtered ? (
              <EmptyState variant="no-results" placement="region"
                action={<Button label={t("clearFilters")} variant="secondary" onClick={() => filter({ q: null, state: null })} />}>
                {t("noMatchingRecords")}</EmptyState>
            ) : (
              <EmptyState variant="first-use" placement="region" hint={!canManage ? undefined : hasSuggestions
                ? t("startFromASuggestionBelowOrUse", { noun: labels.noun })
                : t("useAddToSetAReviewDate", { noun: labels.noun })}>
                {t("noRecordsYet")}</EmptyState>
            )} />
          <Paging page={page} more={query.data.hasMore} setPage={setPage} />
        </>
      )}
      {suggests && (
        <RegisterSuggestions access={access} kind={kind} onAccessChange={onAccessChange}
          onAdd={suggestion => setForm({ record: null, review: false, suggestion })} />
      )}
      <OverlayPresence value={form ? null : selected}>
        {id => <History key={id} access={access} kind={kind} id={id}
          page={route.historyPage ?? 0} setPage={historyPage => onNavigate({ historyPage }, true)}
          onClose={() => onNavigate({ peek: null }, { unwindPeek: true })}
          onEdit={canManage ? (record, review) => setForm({ record, review }) : undefined} />}
      </OverlayPresence>
      <OverlayPresence value={form}>
        {active => <RegisterDrawer access={access} kind={kind} existing={active.record} review={active.review}
          suggestion={active.suggestion} onAccessChange={onAccessChange} onClose={() => setForm(null)}
          onSaved={id => {
            refreshRegister(client, access, kind, id);
            if (active.suggestion) void client.invalidateQueries({ queryKey: suggestionsKey(access, kind) });
            setForm(null);
            if (!selected) onNavigate({ peek: id, historyPage: 0 });
            toast.done(active.review ? t("reviewRecorded") : t("recordSaved"));
          }} />}
      </OverlayPresence>
    </Region>
  );
}
