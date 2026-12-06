import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { HStack } from "@astryxdesign/core/HStack";
import { MultiSelector } from "@astryxdesign/core/MultiSelector";
import { Skeleton } from "@astryxdesign/core/Skeleton";
import { Text } from "@astryxdesign/core/Text";
import { Token } from "@astryxdesign/core/Token";
import { VStack } from "@astryxdesign/core/VStack";
import { useCallback, useEffect, useRef, useState } from "react";
import { ApiError, type WorkspaceAccess } from "../../api";
import { listControls } from "../../controls/transport";
import { classificationLabels, listDocuments } from "../../evidence-documents/transport";
import { listScopeEntries, scopeKinds } from "../../program-scope/transport";
import { listRisks } from "../../risk-register/transport";

export type LinkedOption = {
  id: string;
  label: string;
  detail?: string;
};

type PageResult = {
  items: LinkedOption[];
  nextBefore: string | null;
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
  noun,
  description,
  selected,
  onChange,
  loadPage,
  onAccessChange,
  isDisabled = false,
}: {
  label: string;
  buttonLabel: string;
  noun: string;
  description?: string;
  selected: readonly LinkedOption[];
  onChange: (next: LinkedOption[]) => void;
  loadPage: (before: string | null, signal: AbortSignal) => Promise<PageResult>;
  onAccessChange: (error?: ApiError) => void;
  isDisabled?: boolean;
}) {
  const [activated, setActivated] = useState(false);
  const [loaded, setLoaded] = useState<LinkedOption[]>([]);
  const [nextBefore, setNextBefore] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [loadingMore, setLoadingMore] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const controllerRef = useRef<AbortController | null>(null);

  useEffect(() => () => controllerRef.current?.abort(), []);

  const fetchMore = useCallback(async (before: string | null) => {
    controllerRef.current?.abort();
    const controller = new AbortController();
    controllerRef.current = controller;
    if (before === null) setLoading(true);
    else setLoadingMore(true);
    setError(null);
    try {
      const page = await loadPage(before, controller.signal);
      if (controller.signal.aborted) return;
      setLoaded((current) => (before === null ? page.items : mergeOptions(current, page.items)));
      setNextBefore(page.nextBefore);
    } catch (failure: unknown) {
      if (controller.signal.aborted) return;
      if (failure instanceof ApiError && failure.status === 401) {
        onAccessChange(failure);
        return;
      }
      setError(`Could not load ${noun}.`);
    } finally {
      if (!controller.signal.aborted) {
        setLoading(false);
        setLoadingMore(false);
      }
    }
  }, [loadPage, noun, onAccessChange]);

  function openChoices() {
    setActivated(true);
    void fetchMore(null);
  }

  const allOptions = mergeOptions(selected, loaded);
  const selectedIds = selected.map((item) => item.id);
  const byId = new Map(allOptions.map((item) => [item.id, item]));

  return (
    <VStack gap={2} hAlign="stretch">
      <VStack gap={0.5}>
        <Text type="label">{label} (Optional)</Text>
        {description && <Text type="supporting" color="secondary">{description}</Text>}
      </VStack>
      {selected.length > 0 && (
        <HStack gap={1.5} wrap="wrap" vAlign="center">
          {selected.map((item) => (
            <Token
              key={item.id}
              label={item.label}
              isDisabled={isDisabled}
              onRemove={() => onChange(selected.filter((entry) => entry.id !== item.id))}
            />
          ))}
        </HStack>
      )}
      {!activated ? (
        <HStack>
          <Button
            type="button"
            label={buttonLabel}
            variant="secondary"
            size="sm"
            isDisabled={isDisabled}
            onClick={openChoices}
          />
        </HStack>
      ) : (
        <VStack gap={2} hAlign="stretch">
          {error && (
            <Banner
              status="error"
              role="alert"
              title={error}
              endContent={(
                <Button
                  type="button"
                  label="Retry"
                  variant="secondary"
                  isDisabled={isDisabled}
                  onClick={() => void fetchMore(null)}
                />
              )}
            />
          )}
          {loading ? (
            <Skeleton width="100%" height="var(--spacing-10)" />
          ) : allOptions.length === 0 ? (
            !error && <Text type="supporting" color="secondary">No {noun} recorded in this workspace.</Text>
          ) : (
            <MultiSelector
              label={label}
              isLabelHidden
              placeholder={`Select ${noun}`}
              options={allOptions.map((item) => ({
                value: item.id,
                label: item.label,
                ...(item.detail ? { description: item.detail } : {}),
              }))}
              value={selectedIds}
              onChange={(ids) => {
                const next = ids.map((id) => byId.get(id)).filter((item): item is LinkedOption => item !== undefined);
                onChange(next);
              }}
              hasClear
              isDisabled={isDisabled}
            />
          )}
          {nextBefore && !loading && (
            <HStack>
              <Button
                type="button"
                label={`Load more ${noun}`}
                variant="secondary"
                size="sm"
                isLoading={loadingMore}
                isDisabled={isDisabled || loadingMore}
                onClick={() => void fetchMore(nextBefore)}
              />
            </HStack>
          )}
        </VStack>
      )}
    </VStack>
  );
}

/** Read-only affected systems selector backed by the existing Program scope API. */
export function AffectedSystemsField({
  access,
  selected,
  onChange,
  onAccessChange,
  isDisabled,
}: {
  access: WorkspaceAccess;
  selected: readonly LinkedOption[];
  onChange: (next: LinkedOption[]) => void;
  onAccessChange: (error?: ApiError) => void;
  isDisabled?: boolean;
}) {
  const loadPage = useCallback(async (before: string | null, signal: AbortSignal): Promise<PageResult> => {
    const page = await listScopeEntries(access, before, signal);
    return {
      items: page.items.map((entry) => ({
        id: entry.id,
        label: entry.name,
        detail: scopeKinds[entry.kind],
      })),
      nextBefore: page.nextBefore,
    };
  }, [access]);

  return (
    <LinkedRecordPicker
      label="Affected systems"
      buttonLabel="Choose affected systems"
      noun="scope entries"
      description="Systems, entities, or environments from Program scope."
      selected={selected}
      onChange={onChange}
      loadPage={loadPage}
      onAccessChange={onAccessChange}
      isDisabled={isDisabled}
    />
  );
}

/** Read-only controls selector backed by the existing Controls API. */
export function LinkedControlsField({
  access,
  selected,
  onChange,
  onAccessChange,
  isDisabled,
}: {
  access: WorkspaceAccess;
  selected: readonly LinkedOption[];
  onChange: (next: LinkedOption[]) => void;
  onAccessChange: (error?: ApiError) => void;
  isDisabled?: boolean;
}) {
  const loadPage = useCallback(async (before: string | null, signal: AbortSignal): Promise<PageResult> => {
    const page = await listControls(access, before, signal);
    return {
      items: page.controls.map((control) => ({
        id: control.id,
        label: control.title,
        detail: control.externalCode ?? undefined,
      })),
      nextBefore: page.nextBefore,
    };
  }, [access]);

  return (
    <LinkedRecordPicker
      label="Linked controls"
      buttonLabel="Choose controls"
      noun="controls"
      selected={selected}
      onChange={onChange}
      loadPage={loadPage}
      onAccessChange={onAccessChange}
      isDisabled={isDisabled}
    />
  );
}

/** Read-only risks selector backed by the existing Risk register API. */
export function LinkedRisksField({
  access,
  selected,
  onChange,
  onAccessChange,
  isDisabled,
}: {
  access: WorkspaceAccess;
  selected: readonly LinkedOption[];
  onChange: (next: LinkedOption[]) => void;
  onAccessChange: (error?: ApiError) => void;
  isDisabled?: boolean;
}) {
  const loadPage = useCallback(async (before: string | null, signal: AbortSignal): Promise<PageResult> => {
    const page = await listRisks(access, before, signal);
    return {
      items: page.items.map((risk) => ({
        id: risk.id,
        label: risk.title,
      })),
      nextBefore: page.nextBefore,
    };
  }, [access]);

  return (
    <LinkedRecordPicker
      label="Linked risks"
      buttonLabel="Choose risks"
      noun="risks"
      selected={selected}
      onChange={onChange}
      loadPage={loadPage}
      onAccessChange={onAccessChange}
      isDisabled={isDisabled}
    />
  );
}

/** Read-only evidence documents selector backed by the existing Evidence documents API. */
export function LinkedDocumentsField({
  selected,
  onChange,
  onAccessChange,
  isDisabled,
}: {
  selected: readonly LinkedOption[];
  onChange: (next: LinkedOption[]) => void;
  onAccessChange: (error?: ApiError) => void;
  isDisabled?: boolean;
}) {
  const loadPage = useCallback(async (before: string | null, signal: AbortSignal): Promise<PageResult> => {
    const page = await listDocuments({ search: "", classification: null }, before, signal);
    return {
      items: page.documents.map((doc) => ({
        id: doc.id,
        label: doc.title,
        detail: classificationLabels[doc.classification],
      })),
      nextBefore: page.nextBefore,
    };
  }, []);

  return (
    <LinkedRecordPicker
      label="Linked evidence documents"
      buttonLabel="Choose evidence documents"
      noun="evidence documents"
      selected={selected}
      onChange={onChange}
      loadPage={loadPage}
      onAccessChange={onAccessChange}
      isDisabled={isDisabled}
    />
  );
}
