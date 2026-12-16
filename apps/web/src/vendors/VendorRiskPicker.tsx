import { useTranslation } from "react-i18next";
import { Text } from "@astryxdesign/core/Text";
import {
  Typeahead,
  TypeaheadItem,
  type BaseTypeaheadHandle,
  type BaseTypeaheadMenu,
  type SearchableItem,
  type SearchSource,
  type TypeaheadStatus,
} from "@astryxdesign/core/Typeahead";
import { useEffect, useMemo, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { isScopeFailure } from "../program-scope/useScopeRecords";
import { listRisks, type Risk } from "../risk-register/transport";
import { sessionScopeKey } from "../shared/access";
import { ApiError } from "../shared/apiError";
import { SEARCH_DEBOUNCE_MS, TITLE_MAX } from "../shared/limits";
import { withRequestTimeout } from "../shared/timeouts";
import { PageFailure, TightStack } from "../ui/layout";
import { meets, viewRequirements } from "../workspace-session/capabilities";

type RiskItem = SearchableItem;

/** The menu shows every risk a server answer holds; it never drops some of them unseen. */
const EVERY_RESULT = Number.POSITIVE_INFINITY;

function toRiskItem(risk: Pick<Risk, "id" | "title">): RiskItem {
  return { id: risk.id, label: risk.title };
}

/**
 * Server-backed searchable risk picker for vendor review findings, following the shared
 * `ControlPicker` contract: queries `GET /api/program/risks?q=...`, shows all returned page rows
 * with a hint when `nextBefore` signals more matches, forwards scope failures to `onAccessChange`,
 * and surfaces retryable load failures instead of hiding them behind an empty search message.
 */
export function VendorRiskPicker({
  access,
  label,
  value,
  isDisabled,
  onChange,
  onAccessChange,
}: {
  access: WorkspaceAccess;
  label: string;
  value: string;
  isDisabled: boolean;
  onChange: (riskId: string) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { t: tVendor } = useTranslation("vendors");
  const riskRequirement = viewRequirements["risk-register"]?.requires;
  const canReadRisks = riskRequirement !== undefined && meets(access, riskRequirement);
  const [selected, setSelected] = useState<RiskItem | null>(null);
  const [failed, setFailed] = useState(false);
  const [nobody, setNobody] = useState(false);
  const [hasMore, setHasMore] = useState(false);
  const cacheRef = useRef<Map<string, RiskItem>>(new Map());
  const controllerRef = useRef<AbortController | null>(null);
  const inputRef = useRef<HTMLInputElement>(null);
  const handleRef = useRef<BaseTypeaheadHandle>(null);
  const latest = useRef({ access, canReadRisks, onAccessChange });
  latest.current = { access, canReadRisks, onAccessChange };
  const scopeKey = JSON.stringify(sessionScopeKey(access));

  useEffect(() => {
    const cache = cacheRef.current;
    return () => {
      controllerRef.current?.abort();
      controllerRef.current = null;
      cache.clear();
      setSelected(null);
      setFailed(false);
      setNobody(false);
      setHasMore(false);
    };
  }, [scopeKey]);

  const source = useMemo<SearchSource<RiskItem>>(() => {
    const cancel = () => {
      controllerRef.current?.abort();
      controllerRef.current = null;
    };
    const read = async (text: string): Promise<RiskItem[]> => {
      if (!latest.current.canReadRisks) return [];
      cancel();
      const trimmed = text.trim();
      if ([...trimmed].length > TITLE_MAX) {
        setFailed(false);
        setHasMore(false);
        return [];
      }
      const own = new AbortController();
      controllerRef.current = own;
      try {
        const page = await listRisks(latest.current.access, null, withRequestTimeout(own.signal), trimmed);
        if (own.signal.aborted) return [];
        setFailed(false);
        setHasMore(page.nextBefore !== null);
        if (trimmed === "" || page.items.length > 0) setNobody(page.items.length === 0);
        const items = page.items.map(toRiskItem);
        for (const item of items) cacheRef.current.set(item.id, item);
        return items;
      } catch (failure: unknown) {
        if (own.signal.aborted) return [];
        if (isScopeFailure(failure)) {
          latest.current.onAccessChange(failure instanceof ApiError ? failure : undefined);
          return [];
        }
        setFailed(true);
        if (text === "") return [];
        handleRef.current?.close();
        throw failure;
      } finally {
        if (controllerRef.current === own) controllerRef.current = null;
      }
    };
    return {
      bootstrap: () => read(""),
      search: (text: string) => read(text),
    };
  }, [scopeKey]);

  if (!canReadRisks) return null;

  const currentItem = value
    ? (selected?.id === value ? selected : cacheRef.current.get(value) ?? { id: value, label: tVendor("riskId", { id: value }) })
    : null;

  const status: TypeaheadStatus | undefined = nobody && !failed
    ? { type: "warning", message: tVendor("noRisks") }
    : undefined;

  const menu: BaseTypeaheadMenu = {
    role: "listbox",
    render: ({ listbox, isEmptySearch }) => (
      <>
        {listbox}
        {hasMore && !isEmptySearch && (
          <TightStack>
            <Text as="p" type="supporting" color="secondary">
              {tVendor("moreRisks")}
            </Text>
          </TightStack>
        )}
      </>
    ),
  };

  return (
    <TightStack>
      <Typeahead<RiskItem>
        ref={inputRef}
        handleRef={handleRef}
        label={label}
        isOptional
        placeholder={tVendor("searchRisks")}
        searchSource={source}
        value={currentItem}
        onChange={(item) => {
          setSelected(item);
          onChange(item?.id ?? "");
        }}
        hasEntriesOnFocus
        hasClear
        maxMenuItems={EVERY_RESULT}
        debounceMs={SEARCH_DEBOUNCE_MS}
        startIcon="search"
        isDisabled={isDisabled}
        status={status}
        emptySearchText={tVendor("noMatchingRisks")}
        menu={menu}
        renderItem={(item) => <TypeaheadItem item={item} />}
      />
      {failed && (
        <PageFailure
          kind="load"
          title={tVendor("couldNotLoadRisks")}
          onRetry={() => {
            inputRef.current?.focus();
            handleRef.current?.open();
          }}
        />
      )}
    </TightStack>
  );
}
