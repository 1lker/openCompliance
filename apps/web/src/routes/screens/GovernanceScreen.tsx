import { Icon } from "@astryxdesign/core/Icon";
import { Button } from "@astryxdesign/core/Button";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { proportional, type TableColumn } from "@astryxdesign/core/Table";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../../api";
import { controlHref } from "../../controls/links";
import { listKey, records, type Kind, type Revision } from "../../governance/api";
import Editor from "../../governance/Editor";
import { isProgramRecordId } from "../../program-scope/transport";
import { riskRecordHref } from "../../risk-register/route";
import { ApiError } from "../../shared/apiError";
import { REGISTER_PAGE_SIZE, TITLE_MAX } from "../../shared/limits";
import { DateText } from "../../ui/DateText";
import { useActionToast } from "../../ui/feedback";
import { useDebouncedSearch } from "../../ui/forms/useDebouncedSearch";
import {
  AreaNav, EmptyState, Facts, FilterBar, InlineFacts, ItemLines, Page, PageFailure, RecordPages,
  RegisterTable, TableRowButton, TextLink, TightStack,
} from "../../ui/layout";
import { OverlayPresence } from "../../ui/overlay/OverlayPresence";
import { PeekBlock } from "../../ui/overlay/PeekBlock";
import { PeekPanel } from "../../ui/overlay/PeekPanel";
import { Person } from "../../ui/Person";
import { PeekSkeleton, RegionSkeleton } from "../../ui/states/PageSkeleton";
import { WrittenText } from "../../ui/WrittenText";
import { WorkspacePending } from "../../WorkspaceFeedback";
import { workspaceHref } from "../paths";
import { useOwnPageHeader, useWorkspaceRoute } from "../workspaceRouteContext";

export default function GovernanceScreen() {
  const { access, sessionKey, search, verifyingNavigation } = useWorkspaceRoute();
  useOwnPageHeader(Boolean(access) && !verifyingNavigation);
  if (!access || verifyingNavigation) return <WorkspacePending view="governance" />;
  const params = new URLSearchParams(search);
  const kind = params.get("tab") === "ai-systems" ? "ai_system" : "obligation";
  return <Register key={sessionKey + kind} access={access} kind={kind} params={params} />;
}

function Register({ access, kind, params }: { access: WorkspaceAccess; kind: Kind; params: URLSearchParams }) {
  const { t } = useTranslation(undefined, { keyPrefix: "governance" });
  const { onNavigateSearch, onAccessChange } = useWorkspaceRoute();
  const client = useQueryClient();
  const toast = useActionToast();
  const ai = kind === "ai_system";
  const q = Array.from(params.get("q")?.trim() ?? "").slice(0, TITLE_MAX).join("");
  const number = Number(params.get("page"));
  const page = Number.isInteger(number) && number > 0 && number <= 4294967295 ? number : 1;
  const selected = params.get("peek");
  const peek = isProgramRecordId(selected) ? selected : null;
  const [form, setForm] = useState<Revision | null | undefined>();
  const query = useQuery(records(access, kind, page, q));
  function navigate(nextPage: number, search: string, id?: string, replace = true) {
    const next = new URLSearchParams({ view: "governance" });
    if (ai) next.set("tab", "ai-systems");
    if (search) next.set("q", search);
    if (nextPage > 1) next.set("page", String(nextPage));
    if (id) next.set("peek", id);
    onNavigateSearch("?" + next, { replace, settled: true, unwindPeek: Boolean(peek && !id) });
  }
  const search = useDebouncedSearch(q, value => navigate(1, value), { discardOn: [page, peek].join(":") });
  const title = (r: Revision) => (
    <TableRowButton label={r.title} selected={peek === r.id} onClick={() => navigate(page, q, r.id, Boolean(peek))} />
  );
  const linkLabel = t(ai ? "risks" : "controls");
  const columns: TableColumn<Revision>[] = [
    { key: "title", header: t("name_" + kind), width: proportional(2, { minWidth: 0 }), renderCell: title },
    { key: "source", header: t(ai ? "provider" : "source"), width: proportional(1.5, { minWidth: 0 }),
      renderCell: r => <Text>{ai ? r.provider : r.source}</Text> },
  ];
  if (ai) columns.push({ key: "risk", header: t("riskCategory"), width: proportional(1.2, { minWidth: 0 }),
    renderCell: r => <Text>{r.riskCategory}</Text> });
  columns.push(
    { key: "owner", header: t("owner"), width: proportional(1, { minWidth: 0 }), renderCell: r => <Person person={r.owner} inline /> },
    { key: "links", header: linkLabel, width: proportional(2.2, { minWidth: 0 }),
      renderCell: r => <Links record={r} /> },
  );
  const narrow: TableColumn<Revision>[] = [{
    key: "title", header: t("name_" + kind), width: proportional(1, { minWidth: 0 }),
    renderCell: r => <ItemLines lead={title(r)} supporting={<InlineFacts>
      {ai ? r.provider : r.source}{ai && r.riskCategory}<Person person={r.owner} inline />
    </InlineFacts>} />,
  }];
  function saved(id: string) {
    setForm(undefined);
    void client.invalidateQueries({ queryKey: listKey(access, kind) });
    void client.invalidateQueries({ queryKey: records(access, kind, 1, "", id).queryKey, exact: true });
    if (!form) navigate(1, "", id, false);
    toast.done(t("saved"));
  }
  return (
    <Page type="register" title={t("title")}
      primaryAction={<Button label={t("add_" + kind)} variant="primary" icon={<Icon icon="oc:add" />} onClick={() => setForm(null)} />}
      tabs={<AreaNav label={t("title")} currentId={kind} items={[
        { id: "obligation", label: t("obligation"), href: workspaceHref("governance") },
        { id: "ai_system", label: t("ai_system"), href: workspaceHref("governance", { tab: "ai-systems" }) },
      ]} />}>
      <FilterBar label={t("search_" + kind)}>
        <TextInput label={t("search_" + kind)} isLabelHidden placeholder={t("search_" + kind)}
          type="search" enterKeyHint="search" startIcon="search" hasClear value={search.draft}
          onChange={value => search.onChange(Array.from(value).slice(0, TITLE_MAX).join(""))} onKeyDown={search.onKeyDown} />
      </FilterBar>
      {query.isError ? <PageFailure kind="load" title={t("load")} onRetry={() => void query.refetch()} />
        : !query.data ? <RegionSkeleton label={t("loading")} rows={4} /> : (
          <RegisterTable kind="records" aria-label={t(kind)} data={query.data.items} idKey="id"
            columns={columns} narrowColumns={narrow}
            pagination={<RecordPages label={t(kind)} page={page} hasMore={query.data.hasMore} isDisabled={query.isFetching}
              pageSize={REGISTER_PAGE_SIZE} itemCount={query.data.items.length} onChange={target => navigate(target, q)} />}
            emptyState={q || page > 1 ? (
              <EmptyState variant="no-results" placement="region"
                action={<Button variant="secondary" label={t("clear")} onClick={() => navigate(1, "")} />}>
                {t("noResults")}
              </EmptyState>
            ) : <EmptyState variant="first-use" placement="region" hint={t("hint_" + kind)}>{t("empty_" + kind)}</EmptyState>} />
        )}
      <OverlayPresence value={form === undefined ? peek : null}>
        {id => <Detail key={id} id={id} access={access} kind={kind} onEdit={setForm} onClose={() => navigate(page, q)} />}
      </OverlayPresence>
      <OverlayPresence value={form === undefined ? null : { existing: form }}>
        {({ existing }) => <Editor access={access} kind={kind} existing={existing} onSaved={saved}
          onAccessChange={onAccessChange} onClose={() => setForm(undefined)} />}
      </OverlayPresence>
    </Page>
  );
}

function Links({ record }: { record: Revision }) {
  const { t } = useTranslation();
  const href = record.kind === "ai_system" ? riskRecordHref : controlHref;
  return record.links.length ? (
    <TightStack>{record.links.map(link => <TextLink key={link.id} href={href(link.id)}>{link.title}</TextLink>)}</TightStack>
  ) : <Text color="secondary">{t("governance.none")}</Text>;
}

function Detail({ id, access, kind, onClose, onEdit }: {
  id: string; access: WorkspaceAccess; kind: Kind; onClose: () => void; onEdit: (record: Revision) => void;
}) {
  const { t } = useTranslation(undefined, { keyPrefix: "governance" });
  const query = useQuery(records(access, kind, 1, "", id));
  const record = query.isError ? undefined : query.data?.items[0];
  const ai = kind === "ai_system";
  return (
    <PeekPanel isOpen title={record?.title ?? t("name_" + kind)} onClose={onClose}
      footer={record && <Button variant="primary" label={t("edit")} onClick={() => onEdit(record)} />}>
      {query.isError ? <PageFailure kind="load"
        title={t(query.error instanceof ApiError && query.error.status === 404 ? "missing" : "load")}
        onRetry={() => void query.refetch()} /> : !record ? <PeekSkeleton label={t("loading")} /> : (
        <>
          <Facts placement="peek">
            <MetadataListItem label={t(ai ? "provider" : "source")}>{ai ? record.provider : record.source}</MetadataListItem>
            {ai && <MetadataListItem label={t("riskCategory")}>{record.riskCategory}</MetadataListItem>}
            <MetadataListItem label={t("owner")}><Person person={record.owner} inline /></MetadataListItem>
            <MetadataListItem label={t("updated")}><InlineFacts>
              <DateText value={record.recordedAt} /><Person person={record.actor} inline />
            </InlineFacts></MetadataListItem>
          </Facts>
          <PeekBlock title={t(ai ? "purpose" : "requirement")}>
            <WrittenText>{record.purpose ?? record.requirement ?? ""}</WrittenText>
          </PeekBlock>
          {ai && <PeekBlock title={t("dataUsed")}><WrittenText>{record.dataUsed ?? ""}</WrittenText></PeekBlock>}
          <PeekBlock title={t(ai ? "risks" : "controls")}><Links record={record} /></PeekBlock>
        </>
      )}
    </PeekPanel>
  );
}
