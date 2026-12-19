import { ChevronUp, Link2 } from "lucide-react";
import { RowActionButton } from "../../ui/RowAction";
import { useTranslation } from "react-i18next";
import { Text } from "@astryxdesign/core/Text";
import { Token } from "@astryxdesign/core/Token";
import { useCallback, useEffect, useId, useMemo, useRef, useState } from "react";
import { ApiError, type WorkspaceAccess } from "../../api";
import { listControlsPage } from "../../controls/transport";
import { classificationLabels, listDocuments } from "../../evidence-documents/transport";
import { listScopeEntries } from "../../program-scope/transport";
import { listRisks } from "../../risk-register/transport";
import {
  ContentStack,
  InlineRow,
  ItemLines,
  RowWithAction,
  TightStack,
  TokenList,
} from "../../ui/layout";
import {
  RecordPicker,
  type PickerColumns,
  type PickerRecord,
} from "../../ui/pickers/RecordPicker";
import { MAX_LINKED_SELECTIONS } from "./formHelpers";
import { Notice } from "../../ui/states";

export type LinkedOption = {
  id: string;
  label: string;
  detail?: string;
};

type PageResult = {
  items: LinkedOption[];
  nextToken: string | null;
};

function mergeOptions(existing: readonly LinkedOption[], incoming: readonly LinkedOption[]): LinkedOption[] {
  const byId = new Map<string, LinkedOption>();
  for (const item of existing) byId.set(item.id, item);
  for (const item of incoming) byId.set(item.id, item);
  return [...byId.values()];
}

export function sameLinkedIds(left: readonly LinkedOption[], right: readonly LinkedOption[]): boolean {
  if (left.length !== right.length) return false;
  const a = [...new Set(left.map((item) => item.id))].sort();
  const b = [...new Set(right.map((item) => item.id))].sort();
  return a.length === b.length && a.every((id, index) => id === b[index]);
}

function LinkedRecordPicker({
  label,
  buttonLabel,
  hideLabel,
  noun,
  kindLabel,
  recordHeader,
  description,
  searchDescription,
  selected,
  onChange,
  loadPage,
  onAccessChange,
  isDisabled = false,
  error: externalError,
}: {
  label: string;
  buttonLabel: string;
  hideLabel: string;
  noun: string;
  kindLabel: string;
  recordHeader: string;
  description?: string;
  searchDescription: string;
  selected: readonly LinkedOption[];
  onChange: (next: LinkedOption[]) => void;
  loadPage: (token: string | null, search: string, signal: AbortSignal) => Promise<PageResult>;
  onAccessChange: (error?: ApiError) => void;
  isDisabled?: boolean;
  error?: string;
}) {
  const { t } = useTranslation("incidents-actions-registers");
  const [open, setOpen] = useState(false);
  const [loaded, setLoaded] = useState<LinkedOption[]>([]);
  const [nextToken, setNextToken] = useState<string | null>(null);
  const [search, setSearch] = useState("");
  const [loading, setLoading] = useState(false);
  const [loadingMore, setLoadingMore] = useState(false);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [retryState, setRetryState] = useState<{ token: string | null; append: boolean }>({ token: null, append: false });
  const controllerRef = useRef<AbortController | null>(null);
  const pickerRef = useRef<HTMLDivElement>(null);
  const panelId = useId();
  const headingId = useId();

  useEffect(() => () => controllerRef.current?.abort(), []);

  useEffect(() => {
    if (!open) return;
    const frame = requestAnimationFrame(() => {
      pickerRef.current?.querySelector<HTMLInputElement>('input[type="search"]')?.focus();
    });
    return () => cancelAnimationFrame(frame);
  }, [open]);

  const fetchPage = useCallback(async (token: string | null, query: string, append: boolean) => {
    controllerRef.current?.abort();
    const controller = new AbortController();
    controllerRef.current = controller;
    setRetryState({ token, append });
    if (append) {
      setLoadingMore(true);
    } else {
      setLoading(true);
    }
    setLoadError(null);
    try {
      const page = await loadPage(token, query, controller.signal);
      if (controller.signal.aborted) return;
      setLoaded((current) => (append ? mergeOptions(current, page.items) : page.items));
      setNextToken(page.nextToken);
    } catch (failure: unknown) {
      if (controller.signal.aborted) return;
      if (failure instanceof ApiError && failure.status === 401) {
        onAccessChange(failure);
        return;
      }
      setLoadError(append ? t("couldNotLoadMore", { noun }) : t("couldNotLoad", { noun }));
    } finally {
      if (!controller.signal.aborted) {
        setLoading(false);
        setLoadingMore(false);
      }
    }
  }, [loadPage, noun, onAccessChange, t]);

  function toggleOpen() {
    if (open) {
      controllerRef.current?.abort();
      setOpen(false);
      return;
    }
    setOpen(true);
    void fetchPage(null, search, false);
  }

  function handleSearch(nextQuery: string) {
    setSearch(nextQuery);
    setNextToken(null);
    void fetchPage(null, nextQuery, false);
  }

  const allKnown = useMemo(() => mergeOptions(selected, loaded), [loaded, selected]);
  const byId = useMemo(() => new Map(allKnown.map((item) => [item.id, item])), [allKnown]);
  const selectedKeys = useMemo(() => new Set(selected.map((item) => item.id)), [selected]);

  const pickerRecords: PickerRecord[] = useMemo(
    () => loaded.map((item) => ({
      key: item.id,
      title: item.label,
      kind: item.detail ?? kindLabel,
    })),
    [kindLabel, loaded],
  );

  const columns: PickerColumns = useMemo(
    () => ({ record: recordHeader, result: null, date: null }),
    [recordHeader],
  );

  function handleToggle(record: PickerRecord, checked: boolean) {
    if (checked) {
      if (selected.length >= MAX_LINKED_SELECTIONS || selectedKeys.has(record.key)) return;
      const option = byId.get(record.key) ?? { id: record.key, label: record.title };
      onChange([...selected, option]);
    } else {
      onChange(selected.filter((item) => item.id !== record.key));
    }
  }

  function handleToggleAll(rows: PickerRecord[], checked: boolean) {
    if (checked) {
      const room = Math.max(MAX_LINKED_SELECTIONS - selected.length, 0);
      const additions: LinkedOption[] = [];
      for (const row of rows) {
        if (additions.length >= room) break;
        if (selectedKeys.has(row.key)) continue;
        additions.push(byId.get(row.key) ?? { id: row.key, label: row.title });
      }
      if (additions.length > 0) onChange([...selected, ...additions]);
    } else {
      const removed = new Set(rows.map((row) => row.key));
      onChange(selected.filter((item) => !removed.has(item.id)));
    }
  }

  return (
    <TightStack>
      <RowWithAction
        summary={(
          <ItemLines>
            <InlineRow>
              <Text id={headingId} type="label">{label}</Text>
              <Text type="supporting" color="secondary">{t("optional")}</Text>
            </InlineRow>
            {description && <Text type="supporting" color="secondary">{description}</Text>}
          </ItemLines>
        )}
        action={(
          <RowActionButton
            rowIcon={open ? ChevronUp : Link2}
            type="button"
            label={open ? hideLabel : buttonLabel}
            variant="secondary"
            aria-expanded={open}
            aria-controls={open ? panelId : undefined}
            isDisabled={isDisabled}
            onClick={toggleOpen}
          />
        )}
      />
      {selected.length > 0 && (
        <TokenList aria-label={t("selected", { noun })}>
          {selected.map((item) => (
            <Token
              key={item.id}
              label={item.label}
              isDisabled={isDisabled}
              onRemove={() => onChange(selected.filter((entry) => entry.id !== item.id))}
            />
          ))}
        </TokenList>
      )}
      {externalError && <Notice status="error" title={externalError} />}
      {open && (
        <ContentStack id={panelId} containerRef={pickerRef} role="group" aria-labelledby={headingId}>
          <RecordPicker
            label={label}
            columns={columns}
            records={pickerRecords}
            selectedKeys={selectedKeys}
            count={selected.length}
            limit={MAX_LINKED_SELECTIONS}
            onToggle={handleToggle}
            onToggleAll={handleToggleAll}
            search={search}
            onSearch={handleSearch}
            searchLabel={t("searchRecords", { noun })}
            searchDescription={searchDescription}
            loading={loading}
            error={loadError ?? undefined}
            onRetry={() => void fetchPage(retryState.token, search, retryState.append)}
            hasMore={nextToken !== null}
            loadingMore={loadingMore}
            onLoadMore={() => {
              if (!loadingMore && nextToken !== null) void fetchPage(nextToken, search, true);
            }}
            isDisabled={isDisabled}
            emptyText={t("noRecordedInThisWorkspace", { noun })}
            noMatchText={t("noMatchThisSearch", { noun })}
          />
        </ContentStack>
      )}
    </TightStack>
  );
}

/** Read-only affected systems selector backed by the existing Program scope API with server-side search. */
export function AffectedSystemsField({
  access,
  selected,
  onChange,
  onAccessChange,
  isDisabled,
  error,
}: {
  access: WorkspaceAccess;
  selected: readonly LinkedOption[];
  onChange: (next: LinkedOption[]) => void;
  onAccessChange: (error?: ApiError) => void;
  isDisabled?: boolean;
  error?: string;
}) {
  const { t } = useTranslation("incidents-actions-registers");
  const loadPage = useCallback(async (token: string | null, search: string, signal: AbortSignal): Promise<PageResult> => {
    const page = await listScopeEntries(access, token, signal, { search });
    return {
      items: page.items.map((entry) => ({
        id: entry.id,
        label: entry.name,
        detail: t(`scope_${entry.kind}`),
      })),
      nextToken: page.nextBefore,
    };
  }, [access, t]);

  return (
    <LinkedRecordPicker
      label={t("affectedSystems")}
      buttonLabel={t("chooseAffectedSystems")}
      hideLabel={t("hideAffectedSystems")}
      noun={t("scopeEntries")}
      kindLabel={t("scopeEntry")}
      recordHeader={t("scopeEntry")}
      description={t("systemsEntitiesOrEnvironmentsFromProgramScope")}
      searchDescription={t("pressEnterToSearchScopeEntries")}
      selected={selected}
      onChange={onChange}
      loadPage={loadPage}
      onAccessChange={onAccessChange}
      isDisabled={isDisabled}
      error={error}
    />
  );
}

/** Read-only controls selector backed by the existing Controls API with server-side search. */
export function LinkedControlsField({
  access,
  selected,
  onChange,
  onAccessChange,
  isDisabled,
  error,
}: {
  access: WorkspaceAccess;
  selected: readonly LinkedOption[];
  onChange: (next: LinkedOption[]) => void;
  onAccessChange: (error?: ApiError) => void;
  isDisabled?: boolean;
  error?: string;
}) {
  const { t } = useTranslation("incidents-actions-registers");
  const loadPage = useCallback(async (token: string | null, search: string, signal: AbortSignal): Promise<PageResult> => {
    const pageNum = token ? Number(token) : 1;
    const page = await listControlsPage(access, { q: search, page: pageNum }, signal);
    return {
      items: page.controls.map((control) => ({
        id: control.id,
        label: control.title,
        detail: control.externalCode ? t("controlCode", { externalCode: control.externalCode }) : t("controlLabel"),
      })),
      nextToken: page.hasMore ? String(pageNum + 1) : null,
    };
  }, [access, t]);

  return (
    <LinkedRecordPicker
      label={t("linkedControls")}
      buttonLabel={t("chooseControls")}
      hideLabel={t("hideControls")}
      noun={t("controlsNoun")}
      kindLabel={t("controlLabel")}
      recordHeader={t("controlLabel")}
      searchDescription={t("pressEnterToSearchControls")}
      selected={selected}
      onChange={onChange}
      loadPage={loadPage}
      onAccessChange={onAccessChange}
      isDisabled={isDisabled}
      error={error}
    />
  );
}

/** Read-only risks selector backed by the existing Risk register API with server-side search. */
export function LinkedRisksField({
  access,
  selected,
  onChange,
  onAccessChange,
  isDisabled,
  error,
}: {
  access: WorkspaceAccess;
  selected: readonly LinkedOption[];
  onChange: (next: LinkedOption[]) => void;
  onAccessChange: (error?: ApiError) => void;
  isDisabled?: boolean;
  error?: string;
}) {
  const { t } = useTranslation("incidents-actions-registers");
  const loadPage = useCallback(async (token: string | null, search: string, signal: AbortSignal): Promise<PageResult> => {
    const page = await listRisks(access, token, signal, search);
    return {
      items: page.items.map((risk) => ({
        id: risk.id,
        label: risk.title,
      })),
      nextToken: page.nextBefore,
    };
  }, [access]);

  return (
    <LinkedRecordPicker
      label={t("linkedRisks")}
      buttonLabel={t("chooseRisks")}
      hideLabel={t("hideRisks")}
      noun={t("risksNoun")}
      kindLabel={t("riskLabel")}
      recordHeader={t("riskLabel")}
      searchDescription={t("pressEnterToSearchRisks")}
      selected={selected}
      onChange={onChange}
      loadPage={loadPage}
      onAccessChange={onAccessChange}
      isDisabled={isDisabled}
      error={error}
    />
  );
}

/** Read-only evidence documents selector backed by the existing Evidence documents API with server-side search. */
export function LinkedDocumentsField({
  selected,
  onChange,
  onAccessChange,
  isDisabled,
  error,
}: {
  selected: readonly LinkedOption[];
  onChange: (next: LinkedOption[]) => void;
  onAccessChange: (error?: ApiError) => void;
  isDisabled?: boolean;
  error?: string;
}) {
  const { t } = useTranslation("incidents-actions-registers");
  const loadPage = useCallback(async (token: string | null, search: string, signal: AbortSignal): Promise<PageResult> => {
    const page = await listDocuments({ search, classification: null }, token, signal);
    return {
      items: page.documents.map((doc) => ({
        id: doc.id,
        label: doc.title,
        detail: classificationLabels[doc.classification],
      })),
      nextToken: page.nextBefore,
    };
  }, []);

  return (
    <LinkedRecordPicker
      label={t("linkedEvidenceDocuments")}
      buttonLabel={t("chooseEvidenceDocuments")}
      hideLabel={t("hideEvidenceDocuments")}
      noun={t("evidenceDocuments")}
      kindLabel={t("evidenceDocument")}
      recordHeader={t("documentLabel")}
      searchDescription={t("pressEnterToSearchEvidenceDocuments")}
      selected={selected}
      onChange={onChange}
      loadPage={loadPage}
      onAccessChange={onAccessChange}
      isDisabled={isDisabled}
      error={error}
    />
  );
}
