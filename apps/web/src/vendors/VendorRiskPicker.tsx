import { Typeahead, TypeaheadItem, type SearchableItem, type SearchSource } from "@astryxdesign/core/Typeahead";
import { useEffect, useMemo, useRef, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { listRisks, type Risk } from "../risk-register/transport";
import { isAuthError, type ApiError } from "../shared/apiError";
import { meets, viewRequirements } from "../workspace-session/capabilities";

type RiskItem = SearchableItem;

function toRiskItem(risk: Pick<Risk, "id" | "title">): RiskItem {
  return { id: risk.id, label: risk.title };
}

/**
 * Server-backed searchable risk picker for vendor review findings.
 * Queries `GET /api/program/risks?q=...` across all pages rather than loading only page 1 into a static Selector.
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
  const riskRequirement = viewRequirements["risk-register"]?.requires;
  const canReadRisks = riskRequirement !== undefined && meets(access, riskRequirement);
  const [selected, setSelected] = useState<RiskItem | null>(null);
  const cacheRef = useRef<Map<string, RiskItem>>(new Map());
  const controllerRef = useRef<AbortController | null>(null);
  const onAccessChangeRef = useRef(onAccessChange);
  onAccessChangeRef.current = onAccessChange;

  useEffect(() => () => controllerRef.current?.abort(), []);

  const source = useMemo<SearchSource<RiskItem>>(() => {
    const cancel = () => {
      controllerRef.current?.abort();
      controllerRef.current = null;
    };
    const fetchPage = async (query: string): Promise<RiskItem[]> => {
      if (!canReadRisks) return [];
      cancel();
      const controller = new AbortController();
      controllerRef.current = controller;
      try {
        const page = await listRisks(access, null, controller.signal, query);
        const items = page.items.map(toRiskItem);
        for (const item of items) cacheRef.current.set(item.id, item);
        return items;
      } catch (failure: unknown) {
        if (controller.signal.aborted) return [];
        if (isAuthError(failure)) onAccessChangeRef.current(failure);
        return [];
      } finally {
        if (controllerRef.current === controller) controllerRef.current = null;
      }
    };
    return {
      bootstrap: () => fetchPage(""),
      search: (query: string) => fetchPage(query),
      cancel,
    };
  }, [access, canReadRisks]);

  if (!canReadRisks) return null;

  const currentItem = value
    ? (selected?.id === value ? selected : cacheRef.current.get(value) ?? { id: value, label: `Risk ${value}` })
    : null;

  return (
    <Typeahead<RiskItem>
      label={label}
      isOptional
      placeholder="Search risks"
      searchSource={source}
      value={currentItem}
      onChange={(item) => {
        setSelected(item);
        onChange(item?.id ?? "");
      }}
      hasEntriesOnFocus
      hasClear
      startIcon="search"
      isDisabled={isDisabled}
      emptySearchText="No matching risks"
      renderItem={(item) => <TypeaheadItem item={item} />}
    />
  );
}
