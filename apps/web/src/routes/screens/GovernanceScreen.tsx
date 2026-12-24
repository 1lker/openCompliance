import { Icon } from "@astryxdesign/core/Icon";
import { Button } from "@astryxdesign/core/Button";
import { Link } from "@astryxdesign/core/Link";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../../api";
import { kinds, listKey, records, statuses, tabParams, tabs, type Filters, type Kind, type Revision } from "../../governance/api";
import Editor from "../../governance/Editor";
import { ImpactLevel } from "../../governance/ProcessRecord";
import { Detail, linkedTitles, ReviewDate, RiskLevel, Status } from "../../governance/Record";
import { isProgramRecordId } from "../../program-scope/transport";
import { ApiError } from "../../shared/apiError";
import { formatMinutes } from "../../shared/duration";
import { isValidId } from "../../shared/decoders";
import { REGISTER_PAGE_SIZE, TITLE_MAX } from "../../shared/limits";
import { useIsNarrow } from "../../ui/breakpoints";
import { useActionToast } from "../../ui/feedback";
import { useDebouncedSearch } from "../../ui/forms/useDebouncedSearch";
import {
  AreaNav, EmptyState, FilterBar, FilterSelector, InlineFacts, NarrowFilters, Page, PageFailure, RecordPages,
  RegisterTable, RowSummary, type RowColumn,
} from "../../ui/layout";
import { OverlayPresence } from "../../ui/overlay/OverlayPresence";
import { personInSentence } from "../../program-scope/ScopeRecords";
import { PersonCell } from "../../ui/layout/RowFacts";
import { Person, PersonFact, personName } from "../../ui/Person";
import { isPlainLinkClick } from "../../ui/plainLinkClick";
import { RegionSkeleton } from "../../ui/states/PageSkeleton";
import { meets } from "../../workspace-session/capabilities";
import { WorkspacePending } from "../../WorkspaceFeedback";
import { workspaceHref } from "../paths";
import { isSharedByAll } from "../../ui/listDisplay";
import { useOwnPageHeader, useWorkspaceRoute } from "../workspaceRouteContext";

export default function GovernanceScreen() {
  const { access, sessionKey, search, verifyingNavigation } = useWorkspaceRoute();
  useOwnPageHeader(Boolean(access) && !verifyingNavigation);
  if (!access || verifyingNavigation) return <WorkspacePending view="governance" />;
  const params = new URLSearchParams(search);
  const kind = kinds.find(name => tabs[name] === params.get("tab")) ?? "obligation";
  return <Register key={sessionKey + kind} access={access} kind={kind} params={params} />;
}

const dues = ["overdue", "upcoming", "unscheduled"];

function Register({ access, kind, params }: { access: WorkspaceAccess; kind: Kind; params: URLSearchParams }) {
  const { t } = useTranslation(undefined, { keyPrefix: "governance" });
  const { t: g } = useTranslation("policies-risks-checks", { keyPrefix: "registers" });
  const { onNavigateSearch, onAccessChange } = useWorkspaceRoute();
  const client = useQueryClient();
  const toast = useActionToast();
  const narrow = useIsNarrow();
  const ai = kind === "ai_system";
  const process = kind === "process";
  const q = Array.from(params.get("q")?.trim() ?? "").slice(0, TITLE_MAX).join("");
  const number = Number(params.get("page"));
  const page = Number.isInteger(number) && number > 0 && number <= 4294967295 ? number : 1;
  const selected = params.get("peek");
  const peek = isProgramRecordId(selected) ? selected : null;
  const record = params.get("record");
  const engagement = record ? params.get("engagement") || undefined : undefined;
  const owner = params.get("owner");
  const canEdit = meets(access, "program_management:workspace") && !engagement;
  const filters: Filters = {
    owner: isValidId(owner) ? owner : undefined,
    status: statuses[kind].find(value => params.get("status") === value),
    due: canEdit ? dues.find(value => params.get("due") === value) : undefined,
  };
  const [form, setForm] = useState<Revision | null | undefined>();
  const query = useQuery({ ...records(access, kind, page, q, undefined, filters), enabled: !record });
  function list(nextPage = page, search = q, facets = filters) {
    const next = new URLSearchParams(tabParams(kind));
    if (search) next.set("q", search);
    if (nextPage > 1) next.set("page", String(nextPage));
    for (const [key, value] of Object.entries(facets)) if (value) next.set(key, value);
    return next;
  }
  function navigate(next: URLSearchParams, replace = true) {
    next.set("view", "governance");
    onNavigateSearch("?" + next, { replace, settled: true, unwindPeek: Boolean(peek && !next.has("peek")) });
  }
  function select(id: string, full: boolean) {
    const next = list();
    next.set(full ? "record" : "peek", id);
    if (engagement) next.set("engagement", engagement);
    return next;
  }
  const search = useDebouncedSearch(q, value => navigate(list(1, value)), { discardOn: [page, peek, record].join(":") });
  function saved(id: string) {
    setForm(undefined);
    void client.invalidateQueries({ queryKey: listKey(access, kind) });
    void client.invalidateQueries({ queryKey: records(access, kind, 1, "", id).queryKey, exact: true });
    if (!form) navigate(select(id, narrow), false);
    toast.done(t("saved"));
  }
  const editor = canEdit && <OverlayPresence value={form === undefined ? null : { existing: form }}>
    {({ existing }) => <Editor access={access} kind={kind} existing={existing} onSaved={saved}
      onAccessChange={onAccessChange} onClose={() => setForm(undefined)} />}
  </OverlayPresence>;
  const rows = query.data?.items ?? [];
  const peekIndex = rows.findIndex(row => row.id === peek);
  /** The peek's arrow to the row `step` places away, or none past either end of the page. */
  const stepTo = (step: 1 | -1) => {
    const row = peekIndex < 0 ? undefined : rows[peekIndex + step];
    return row && (() => navigate(select(row.id, false)));
  };
  // One panel stays open while its arrows change the record, as in the other registers.
  const detail = (id: string, full: boolean) => <Detail key={full ? id : "peek"} id={id} full={full} access={access} kind={kind}
    onEdit={canEdit ? setForm : undefined} onClose={() => navigate(list())}
    onPrevious={stepTo(-1)} onNext={stepTo(1)} hasNavigation={peekIndex >= 0 && rows.length > 1} back={workspaceHref("governance", list())}
    href={workspaceHref("governance", select(id, true))} engagement={engagement} />;
  if (record) return <>{detail(record, true)}{editor}</>;
  // Every record in the same status (all "Active"): the chip would repeat on every row, so the rows leave it out.
  const statusShared = isSharedByAll(rows, (r) => r.details?.status);
  const target = (minutes?: number | null) => (minutes == null ? g("process.notSet") : formatMinutes(minutes));
  const columns: TableColumn<Revision>[] = [{
    key: "title", header: t("name_" + kind), width: proportional(1, { minWidth: 0 }),
    renderCell: r => {
      const source = ai ? r.provider : r.source;
      const person = <Person person={r.owner} inline />;
      const due = <ReviewDate record={r} compact />;
      const facts: RowColumn[] = [
        ...(process ? [
          { key: "impactLevel", size: "short" as const, content: <ImpactLevel record={r} /> },
          { key: "tolerable", size: "short" as const, content: target(r.details?.tolerableMinutes) },
          { key: "recoveryTime", size: "short" as const, content: target(r.details?.recoveryTimeMinutes) },
          { key: "recoveryPoint", size: "short" as const, content: target(r.details?.recoveryPointMinutes) },
        ] : [{ key: "source", size: "reason" as const, content: source }]),
        ...(ai ? [{ key: "risk", size: "short" as const, content: <RiskLevel record={r} /> }] : []),
        { key: "owner", size: "person", content: r.owner ? <PersonCell person={r.owner} label={personInSentence(r.owner)} /> : person },
        { key: "review", size: "date", content: <ReviewDate record={r} /> },
      ];
      const links = r.links.length ? linkedTitles(r.links, ai ? "risks" : "controls") : t("none");
      if (canEdit && !process) facts.push({ key: "links", size: "reason", content: <InlineFacts>{links}</InlineFacts> });
      return <RowSummary
        title={<Link href={workspaceHref("governance", select(r.id, narrow))} aria-current={peek === r.id ? "true" : undefined}
          onClick={event => {
            if (narrow || !isPlainLinkClick(event)) return;
            event.preventDefault();
            navigate(select(r.id, false), Boolean(peek));
          }}>{r.title}</Link>}
        columns={facts} statusSize={statusShared ? "none" : undefined} status={statusShared ? undefined : <Status record={r} />} date={due}
        meta={process ? <InlineFacts>
          <ImpactLevel record={r} />{g("process.tolerableShort", { time: formatMinutes(r.details?.tolerableMinutes ?? 0) })}<PersonFact person={r.owner} />
        </InlineFacts> : <InlineFacts>{source}{ai && <RiskLevel record={r} />}<PersonFact person={r.owner} />{canEdit && !narrow && links}</InlineFacts>} />;
    },
  }];
  // The columns' names, in the order `facts` gives them.
  const factHeaders = [
    ...(process ? [
      { key: "impactLevel", label: g("process.impactLevel") }, { key: "tolerable", label: g("process.tolerableColumn") },
      { key: "recoveryTime", label: g("process.rto") }, { key: "recoveryPoint", label: g("process.rpo") },
    ] : [{ key: "source", label: t(ai ? "provider" : "source") }]),
    ...(ai ? [{ key: "risk", label: t("riskCategory") }] : []),
    { key: "owner", label: t("owner") },
    { key: "review", label: g("nextReview") },
    ...(canEdit && !process ? [{ key: "links", label: t(ai ? "risks" : "controls") }] : []),
  ];
  const filtered = q || page > 1 || Object.values(filters).some(Boolean);
  // Nothing recorded, or nothing shared with the reader: there is nothing to search, so the list starts under the tabs.
  const hasNothing = !filtered && query.data?.items.length === 0;
  function facet(key: keyof Pick<Filters, "owner" | "status" | "due">, options: { value: string; label: string }[]) {
    const label = key === "owner" ? t("owner") : g(key);
    return <FilterSelector label={label} isLabelHidden placeholder={label} hasClear
      value={filters[key] ?? null} options={options}
      onChange={value => navigate(list(1, q, { ...filters, [key]: value || undefined }))} />;
  }
  const facets = <>
    {facet("owner", (query.data?.owners ?? []).map(person => ({ value: person.id, label: personName(person) })))}
    {facet("status", statuses[kind].map(value => ({ value, label: g(value) })))}
    {canEdit && facet("due", dues.map(value => ({ value, label: g(value) })))}
  </>;
  return (
    <Page type="register" title={t("title")}
      primaryAction={canEdit && <Button data-create-action="true" label={t("add_" + kind)} variant="primary" icon={<Icon icon="oc:add" />} onClick={() => setForm(null)} />}
      tabs={<AreaNav label={t("title")} currentId={kind} items={kinds.map(id => ({ id, label: t(id), href: workspaceHref("governance", tabParams(id)) }))} />}>
      {!hasNothing && <FilterBar label={t("search_" + kind)}>
        <TextInput label={t("search_" + kind)} isLabelHidden placeholder={t("search_" + kind)}
          type="search" enterKeyHint="search" startIcon="search" hasClear value={search.draft}
          onChange={value => search.onChange(Array.from(value).slice(0, TITLE_MAX).join(""))} onKeyDown={search.onKeyDown} />
        {narrow ? <NarrowFilters activeCount={Object.values(filters).filter(Boolean).length}>{facets}</NarrowFilters> : facets}
      </FilterBar>}
      {query.isError ? <PageFailure kind="load" title={query.error instanceof ApiError && query.error.status === 403 ? g("denied") : t("load")}
        onRetry={() => void query.refetch()} />
        : !query.data ? <RegionSkeleton label={t("loading")} rows={4} /> : (
          <RegisterTable kind="records" aria-label={t(kind)} data={query.data.items} idKey="id" columns={columns} factHeaders={factHeaders} isOneColumnList
            pagination={<RecordPages label={t(kind)} page={page} hasMore={query.data.hasMore} isDisabled={query.isFetching}
              pageSize={REGISTER_PAGE_SIZE} itemCount={query.data.items.length} onChange={target => navigate(list(target))} />}
            emptyState={filtered ? (
              <EmptyState variant="no-results" placement="region"
                action={<Button variant="secondary" label={g("clear")} onClick={() => navigate(list(1, "", {}))} />}>
                {t("noResults")}
              </EmptyState>
            ) : <EmptyState variant="first-use" hint={canEdit ? t("hint_" + kind) : undefined}>{canEdit ? t("empty_" + kind) : g("unshared_" + kind)}</EmptyState>} />
        )}
      <OverlayPresence value={form === undefined ? peek : null}>{id => detail(id, false)}</OverlayPresence>
      {editor}
    </Page>
  );
}
