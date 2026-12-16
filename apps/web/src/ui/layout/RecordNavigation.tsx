import { Button } from "@astryxdesign/core/Button";
import { DropdownMenu, DropdownMenuItem } from "@astryxdesign/core/DropdownMenu";
import { HStack } from "@astryxdesign/core/HStack";
import { Icon } from "@astryxdesign/core/Icon";
import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VStack } from "@astryxdesign/core/VStack";
import { useInfiniteQuery, type InfiniteData } from "@tanstack/react-query";
import { createContext, useContext, useLayoutEffect, useState, type MouseEvent, type ReactNode } from "react";
import { createPortal } from "react-dom";
import { useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../../api";
import { sameMemberScope, sessionScopeKey } from "../../shared/access";
import { isAuthError, type ApiError } from "../../shared/apiError";
import { withRequestTimeout } from "../../shared/timeouts";
import { useDebouncedSearch } from "../forms/useDebouncedSearch";
import type { OcIconName } from "../icons";
import { FormDialog } from "../overlay/Dialogs";
import { isPlainLinkClick } from "../plainLinkClick";
import { ListRow, RowGoEnd, Rows } from "./Rows";

// Portal the live section list so counts, permissions and callbacks stay in the record's React tree.
export const RecordPanelContext = createContext<{
  target: HTMLElement | null;
  register: (key: string | null) => void;
} | null>(null);

export function useRecordPanel(key: string | null) {
  const context = useContext(RecordPanelContext);
  const register = context?.register;
  useLayoutEffect(() => {
    if (!key || !register) return;
    register(key);
    return () => register(null);
  }, [key, register]);
  return context?.target;
}

export type PanelSection<Id extends string = string> = {
  id: Id;
  label: string;
  icon?: OcIconName;
  endContent?: ReactNode;
};

type SectionLink = PanelSection & {
  href: string;
  onSelect?: () => void;
};

type RecordPage = {
  access: Parameters<typeof sameMemberScope>[0];
  records: { id: string; label: string }[];
  next?: string | null;
};

type RecordSource = {
  access: WorkspaceAccess;
  kind: string;
  id: string;
  switchLabel: string;
  onAccessChange: (error?: ApiError) => void;
  read: (search: string, cursor: string | null, signal: AbortSignal) => Promise<RecordPage>;
  href: (id: string) => string;
};

function RecordSwitcher({ source, close }: { source: RecordSource; close: () => void }) {
  const { t } = useTranslation("recordNavigation");
  const [search, setSearch] = useState("");
  const box = useDebouncedSearch(search, setSearch);
  const { access, kind, read, onAccessChange } = source;
  const queryKey = ["record-switcher", ...sessionScopeKey(access), kind, search] as const;
  const query = useInfiniteQuery<RecordPage, Error, InfiniteData<RecordPage, string | null>, typeof queryKey, string | null>({
    queryKey,
    initialPageParam: null,
    getNextPageParam: (page) => page.next,
    gcTime: 0,
    retry: false,
    queryFn: async ({ pageParam, signal }) => {
      try {
        const page = await read(search, pageParam, withRequestTimeout(signal));
        if (!sameMemberScope(page.access, access)) {
          onAccessChange();
          throw new Error("Record scope changed");
        }
        return page;
      } catch (error) {
        if (!signal.aborted && isAuthError(error)) onAccessChange(error);
        throw error;
      }
    },
  });
  const records = query.data?.pages.flatMap((page) => page.records) ?? [];
  return (
    <FormDialog title={source.switchLabel} onClose={close} isDirty={false} useFormLayout={false} footer={null}>
      <TextInput type="search" label={t("search")} startIcon="search" hasClear hasAutoFocus
        value={box.draft} onChange={box.onChange} onKeyDown={box.onKeyDown} />
      {query.isPending ? <Text color="secondary">{t("loading")}</Text> : query.isError ? (
        <VStack gap={2}>
          <Text color="secondary">{t("failed")}</Text>
          <Button variant="secondary" label={t("retry")} onClick={() => void query.refetch()} />
        </VStack>
      ) : records.length === 0 ? <Text color="secondary">{t("empty")}</Text> : (
        <>
          <Rows kind="links" aria-label={source.switchLabel}>
            {records.map((record) => record.id === source.id ? (
              <ListRow key={record.id} title={record.label} status={<Text color="secondary">{t("current")}</Text>} />
            ) : (
              <ListRow key={record.id} title={record.label} href={source.href(record.id)} status={<RowGoEnd />} />
            ))}
          </Rows>
          {query.hasNextPage && (
            <Button variant="secondary" label={t("more")} isDisabled={query.isFetchingNextPage}
              onClick={() => void query.fetchNextPage()} />
          )}
        </>
      )}
    </FormDialog>
  );
}

export function RecordNavigation({ target, title, back, sections, current, label, source }: {
  target?: HTMLElement | null;
  title: string;
  back: { label: string; href: string };
  sections: readonly SectionLink[];
  current: string;
  label: string;
  source: RecordSource;
}) {
  const [open, setOpen] = useState(false);
  const selected = sections.find((section) => section.id === current);
  const follow = (section: SectionLink) => (event: MouseEvent) => {
    if (!section.onSelect || !isPlainLinkClick(event)) return;
    event.preventDefault();
    section.onSelect();
  };
  const switcher = (
    <Button label={target ? title : source.switchLabel} aria-label={target ? `${source.switchLabel}, ${title}` : source.switchLabel}
      tooltip={target ? undefined : source.switchLabel} variant="secondary" isIconOnly={!target}
      icon={<Icon icon="arrowsUpDown" size="sm" />} onClick={() => setOpen(true)} />
  );
  return (
    <>
      {target ? createPortal(
        <nav id="oc-section-panel-title" aria-label={label} className="oc-panel-groups">
          <VStack gap={2}>
            <a className="oc-panel-link" href={back.href}>
              <Icon icon="oc:goBack" size="sm" color="inherit" />
              {back.label}
            </a>
            {switcher}
          </VStack>
          <ul className="oc-panel-list">
            {sections.map((section) => (
              <li key={section.id}>
                <a className="oc-panel-link" href={section.href} onClick={follow(section)}
                  aria-current={current === section.id ? "page" : undefined}>
                  {section.icon && <Icon icon={section.icon} size="sm" color="inherit" />}
                  <span className="oc-panel-link-label" title={section.label}>{section.label}</span>
                  {section.endContent}
                </a>
              </li>
            ))}
          </ul>
        </nav>, target,
      ) : (
        <HStack gap={2} align="center">
          <DropdownMenu button={{ label: selected?.label ?? label, "aria-label": label, variant: "secondary" }}>
            {sections.map((section) => (
              <DropdownMenuItem key={section.id} label={section.label} href={section.href}
                aria-current={current === section.id ? "page" : undefined}
                endContent={section.endContent} onClick={follow(section)} />
            ))}
          </DropdownMenu>
          {switcher}
        </HStack>
      )}
      {open && <RecordSwitcher source={source} close={() => setOpen(false)} />}
    </>
  );
}
