import { Button } from "@astryxdesign/core/Button";
import { HStack } from "@astryxdesign/core/HStack";
import { Icon } from "@astryxdesign/core/Icon";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import type { QueryKey } from "@tanstack/react-query";
import { useState, type ReactNode } from "react";
import { useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../../api";
import { ControlScopeError } from "../../controls/transport";
import { usePagedRecordsQuery } from "../../data/usePagedRecordsQuery";
import { sameMemberScope } from "../../shared/access";
import { EmptyState } from "../states/EmptyState";
import { Notice } from "../states/Notice";
import { useDebouncedSearch } from "../forms/useDebouncedSearch";
import { FormDialog } from "../overlay/Dialogs";
import { AreaNav } from "./AreaNav";
import { ListRow, RowGoEnd, Rows } from "./Rows";

export type PanelSection<Id extends string = string> = {
  id: Id;
  label: string;
  endContent?: ReactNode;
};

type SectionLink = PanelSection & {
  href: string;
  onSelect: () => void;
};

type RecordPage = {
  access: Parameters<typeof sameMemberScope>[0];
  records: { id: string; label: string }[];
  next?: string | null;
};

type RecordSource = {
  access: WorkspaceAccess;
  queryKey: (access: WorkspaceAccess, search: string) => QueryKey;
  id: string;
  switchLabel: string;
  onAccessChange: () => void;
  read: (search: string, cursor: string | null, signal: AbortSignal) => Promise<RecordPage>;
  href: (id: string) => string;
};

function RecordSwitcher({ source, close }: { source: RecordSource; close: () => void }) {
  const { t } = useTranslation("recordNavigation");
  const [search, setSearch] = useState("");
  const box = useDebouncedSearch(search, setSearch);
  const { access, queryKey, read, onAccessChange } = source;
  const query = usePagedRecordsQuery(
    queryKey(access, search),
    async (cursor, signal) => {
      const page = await read(search, cursor, signal);
      if (!sameMemberScope(page.access, access)) throw new ControlScopeError();
      return { items: page.records, nextBefore: page.next ?? null };
    },
    (failure) => {
      // The workspace handles HTTP session failures. Only a changed response scope needs forwarding.
      if (failure instanceof ControlScopeError) onAccessChange();
    },
    // Engagement IDs are UUIDs. Keep the register order instead of comparing numeric IDs.
    { serverOrder: true },
  );
  const records = query.page?.items ?? [];
  return (
    <FormDialog title={source.switchLabel} onClose={close} isDirty={false} useFormLayout={false} footer={null}>
      <TextInput type="search" label={t("search")} startIcon="search" hasClear hasAutoFocus
        value={box.draft} onChange={box.onChange} onKeyDown={box.onKeyDown} />
      {query.status === "unavailable" && <Notice status="warning" title={t("unavailable")} />}
      {query.status === "loading" && !query.page && <Text color="secondary">{t("loading")}</Text>}
      {query.status === "error" && (
        <Notice status="error" title={t("failed")}
          action={<Button variant="secondary" label={t("retry")} onClick={() => query.load()} />} />
      )}
      {query.status === "ready" && records.length === 0 && <EmptyState variant="no-results">{t("empty")}</EmptyState>}
      {records.length > 0 && (
        <Rows kind="links" aria-label={source.switchLabel}>
          {records.map((record) => record.id === source.id ? (
            <ListRow key={record.id} title={record.label} status={<Text color="secondary">{t("current")}</Text>} />
          ) : (
            <ListRow key={record.id} title={record.label} href={source.href(record.id)} status={<RowGoEnd />} />
          ))}
        </Rows>
      )}
      {query.hasNext && (
        <Button variant="secondary" label={t("more")} isDisabled={query.busy}
          onClick={() => query.load(query.page?.nextBefore)} />
      )}
    </FormDialog>
  );
}

/** A record's sections as tabs under its title, and the button that opens another record on the same section. */
export function RecordNavigation({ sections, current, label, source }: {
  sections: readonly SectionLink[];
  current: string;
  label: string;
  source: RecordSource;
}) {
  const [open, setOpen] = useState(false);
  const select = (id: string) => sections.find((section) => section.id === id)?.onSelect();
  return (
    <>
      <HStack gap={2} align="center" className="oc-record-navigation">
        <AreaNav label={label} items={sections} currentId={current} onSelect={select} />
        <Button label={source.switchLabel} tooltip={source.switchLabel} variant="ghost" isIconOnly
          icon={<Icon icon="arrowsUpDown" size="sm" />} onClick={() => setOpen(true)} />
      </HStack>
      {open && <RecordSwitcher source={source} close={() => setOpen(false)} />}
    </>
  );
}
