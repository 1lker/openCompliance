import { Button } from "@astryxdesign/core/Button";
import { Collapsible } from "@astryxdesign/core/Collapsible";
import { EmptyState } from "@astryxdesign/core/EmptyState";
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
import { useActionToast } from "../ui/feedback";
import { Actions, FilterBar, FilterSelector, ItemLines, PageFailure, Region, RegisterTable, TableRowButton, TightStack } from "../ui/layout";
import { InfoDrawer } from "../ui/overlay/InfoDrawer";
import { OverlayPresence } from "../ui/overlay/OverlayPresence";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import { Person } from "../ui/Person";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { LifecycleText } from "../ui/status/LifecycleText";
import RegisterDrawer from "./RegisterDrawer";
import { kinds, refreshRegister, registerPage, registers, statuses, statusOptions, type Kind, type Revision } from "./registerApi";
import type { Iso27001Route } from "./route";

type Props = {
  access: WorkspaceAccess;
  canManage: boolean;
  route: Iso27001Route;
  onNavigate: (next: Partial<Iso27001Route>, replace?: boolean) => void;
  onAccessChange: (error?: ApiError) => void;
};

function Paging({ page, more, setPage }: { page: number; more: boolean; setPage: (page: number) => void }) {
  if (!page && !more) return null;
  return (
    <Actions>
      <Button variant="secondary" label="Previous" isDisabled={!page} onClick={() => setPage(page - 1)} />
      <Text>Page {page + 1}</Text>
      <Button variant="secondary" label="Next" isDisabled={!more} onClick={() => setPage(page + 1)} />
    </Actions>
  );
}

function Snapshot({ record, previous, current }: { record: Revision; previous?: Revision; current: boolean }) {
  const labels = registers[record.kind];
  const fields = (
    <TightStack>
      <Text weight="semibold">{record.title}</Text>
      <LifecycleText kind="record" state={record.status} />
      <Text>Owner · <Person person={record.owner} inline /></Text>
      <Text>Next review · <DateText value={record.reviewOn} /></Text>
      <Text weight="semibold">{labels.details}</Text>
      <Text>{record.details}</Text>
      <Text weight="semibold">{labels.response}</Text>
      <Text>{record.response}</Text>
      <Text weight="semibold">Linked controls</Text>
      {!record.controls.length && <Text color="secondary">No linked controls</Text>}
      {record.controls.map(control => <Link key={control.id} href={controlHref(control.id)}>{control.title}</Link>)}
    </TightStack>
  );
  const action = record.reviewNote ? "Review" : record.revision === 1 ? "Created" : "Edited";
  return (
    <PeekBlock title={"Revision " + record.revision + " · " + action}>
      <Text><Person person={record.actor} inline /> · <DateText value={record.recordedAt} withTime /></Text>
      {record.reviewNote && <Text>{record.reviewNote}</Text>}
      {previous && (
        <TightStack>
          {previous.title !== record.title && <Text>{labels.title} · {previous.title} → {record.title}</Text>}
          {previous.details !== record.details && <Text>{labels.details} · {previous.details} → {record.details}</Text>}
          {previous.response !== record.response && <Text>{labels.response} · {previous.response} → {record.response}</Text>}
          {previous.owner.id !== record.owner.id && (
            <Text>Owner · <Person person={previous.owner} inline /> → <Person person={record.owner} inline /></Text>
          )}
          {previous.status !== record.status && (
            <Text><LifecycleText kind="record" state={previous.status} /> → <LifecycleText kind="record" state={record.status} /></Text>
          )}
          {previous.reviewOn !== record.reviewOn && (
            <Text>Next review · <DateText value={previous.reviewOn} /> → <DateText value={record.reviewOn} /></Text>
          )}
          {JSON.stringify(previous.controls) !== JSON.stringify(record.controls) && (
            <Text>Controls · {previous.controls.map(c => c.title).join(", ") || "None"} → {record.controls.map(c => c.title).join(", ") || "None"}</Text>
          )}
        </TightStack>
      )}
      {previous && !current ? (
        <Collapsible defaultIsOpen={false} trigger={<Text as="span">Show full revision</Text>}>
          {fields}
        </Collapsible>
      ) : fields}
    </PeekBlock>
  );
}

function History({ access, kind, id, onClose, onEdit }: {
  access: WorkspaceAccess; kind: Kind; id: string; onClose: () => void;
  onEdit?: (record: Revision, review: boolean) => void;
}) {
  const [page, setPage] = useState(0);
  const query = useQuery(registerPage(access, kind, page, { history: id }));
  const retain = query.data && isTransientFailure(query.error);
  const current = !page && !query.isError && query.data?.records[0];
  return (
    <InfoDrawer isOpen title={current ? current.title : "Revision history"} subtitle={registers[kind].label}
      onClose={onClose} footer={current && onEdit ? (
        <>
          <Button label="Edit" variant="secondary" onClick={() => onEdit(current, false)} />
          <Button label="Review" variant="primary" onClick={() => onEdit(current, true)} />
        </>
      ) : undefined}>
      {retain && <PageFailure kind="refresh" title="Could not refresh revision history"
        loadedAt={query.dataUpdatedAt} isRetrying={query.isRefetching} onRetry={() => void query.refetch()} />}
      {query.error instanceof ApiError && query.error.status === 404 ? (
        <EmptyState isCompact headingLevel={3} title="Record not found" description="This record is unavailable in this workspace." />
      ) : query.isError && !retain ? (
        <PageFailure kind="load" title="Could not load revision history" onRetry={() => void query.refetch()} />
      ) : !query.data ? <RegionSkeleton label="Loading revision history" rows={3} /> : (
        <>
          {query.data.records.map((record, index, records) => (
            <Snapshot key={record.revision} record={record} previous={records[index + 1]} current={!page && !index} />
          ))}
          <Paging page={page} more={query.data.hasMore} setPage={setPage} />
        </>
      )}
    </InfoDrawer>
  );
}

export default function Registers(props: Props) {
  const { route, access } = props;
  if (!props.canManage) return null;
  const kind = isOneOf(kinds, route.register) ? route.register : "context";
  return <Register key={[access.workspaceId, access.memberId, kind, route.state, route.q].join(":")} {...props} kind={kind} />;
}

function Register({ access, kind, route, canManage, onNavigate, onAccessChange }: Props & { kind: Kind }) {
  const [page, setPage] = useState(0);
  const [search, setSearch] = useState(route.q ?? "");
  const [selected, setSelected] = useState<string | null>(null);
  const [form, setForm] = useState<{ record: Revision | null; review: boolean } | null>(null);
  const client = useQueryClient();
  const toast = useActionToast();
  const status = isOneOf(statuses, route.state) ? route.state : null;
  const options = registerPage(access, kind, page, {
    ...(route.q ? { q: route.q } : {}), ...(status ? { status } : {}),
  });
  const query = useQuery(options);
  const retain = query.data && isTransientFailure(query.error);
  const labels = registers[kind];
  const filtered = Boolean(route.q || status);
  const add = canManage ? (
    <Button label={"Add " + labels.noun} variant="secondary" onClick={() => setForm({ record: null, review: false })} />
  ) : undefined;
  const title = (record: Revision) => <TableRowButton label={record.title} onClick={() => setSelected(record.id)} />;
  const columns: TableColumn<Revision>[] = [
    { key: "title", header: labels.title, width: proportional(2, { minWidth: 0 }), renderCell: title },
    { key: "owner", header: "Owner", width: proportional(1.3, { minWidth: 0 }), renderCell: r => <Person person={r.owner} inline /> },
    { key: "status", header: "Status", width: proportional(1, { minWidth: 0 }), renderCell: r => <LifecycleText kind="record" state={r.status} /> },
    { key: "date", header: "Next review", width: proportional(1, { minWidth: 0 }), renderCell: r => <DateText value={r.reviewOn} /> },
    { key: "revision", header: "Revision", width: proportional(0.8, { minWidth: 0 }), renderCell: r => <Text>{r.revision}</Text> },
  ];
  const narrow: TableColumn<Revision>[] = [{
    key: "title", header: labels.title, width: proportional(1, { minWidth: 0 }),
    renderCell: r => (
      <ItemLines lead={title(r)} body={(
        <TightStack>
          <Person person={r.owner} inline />
          <LifecycleText kind="record" state={r.status} />
          <Text>Next review · <DateText value={r.reviewOn} /></Text>
        </TightStack>
      )} />
    ),
  }];

  return (
    <Region title="ISMS registers" actions={add}>
      <FilterBar label="Register filters">
        <FilterSelector isScope label="Register" options={kinds.map(value => ({ value, label: registers[value].label }))}
          value={kind} onChange={value => {
            if (isOneOf(kinds, value)) onNavigate({ register: value, q: null, state: null });
          }} />
        <TextInput label="Search titles" value={search} onChange={value => setSearch(Array.from(value).slice(0, TITLE_MAX).join(""))}
          onKeyDown={event => { if (event.key === "Enter") onNavigate({ q: search.trim() || null }, true); }} />
        <Button label="Search" variant="secondary" onClick={() => onNavigate({ q: search.trim() || null }, true)} />
        <FilterSelector label="Status" defaultValue="all" options={[{ value: "all", label: "All statuses" }, ...statusOptions]}
          value={status ?? "all"} onChange={value => onNavigate({ state: isOneOf(statuses, value) ? value : null }, true)} />
      </FilterBar>
      {retain && <PageFailure kind="refresh" title="Could not refresh the register"
        loadedAt={query.dataUpdatedAt} isRetrying={query.isRefetching} onRetry={() => void query.refetch()} />}
      {query.isError && !retain ? (
        <PageFailure kind="load" title="Could not load the register" onRetry={() => void query.refetch()} />
      ) : !query.data ? <RegionSkeleton label="Loading register" rows={3} /> : (
        <>
          <RegisterTable kind="records" aria-label={labels.label} data={query.data.records} idKey="id"
            columns={columns} narrowColumns={narrow} emptyState={(
              <EmptyState isCompact headingLevel={3} title={filtered ? "No matching records" : "No records yet"}
                description={filtered ? "Try a different title or status." : "Add the first " + labels.noun + " and set its next review date."}
                actions={filtered ? <Button label="Clear filters" onClick={() => onNavigate({ q: null, state: null }, true)} /> : undefined} />
            )} />
          <Paging page={page} more={query.data.hasMore} setPage={setPage} />
        </>
      )}
      <OverlayPresence value={selected}>
        {id => <History key={id} access={access} kind={kind} id={id} onClose={() => setSelected(null)}
          onEdit={canManage ? (record, review) => { setSelected(null); setForm({ record, review }); } : undefined} />}
      </OverlayPresence>
      <OverlayPresence value={form}>
        {active => <RegisterDrawer access={access} kind={kind} existing={active.record} review={active.review}
          onAccessChange={onAccessChange} onClose={() => setForm(null)}
          onSaved={id => {
            refreshRegister(client, access, kind, id);
            setForm(null);
            setSelected(id);
            toast.done(active.review ? "Review recorded" : "Record saved");
          }} />}
      </OverlayPresence>
    </Region>
  );
}
