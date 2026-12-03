import { Button } from "@astryxdesign/core/Button";
import { Heading } from "@astryxdesign/core/Heading";
import { HStack } from "@astryxdesign/core/HStack";
import { List, ListItem } from "@astryxdesign/core/List";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useCallback, useState } from "react";
import type { WorkspaceAccess } from "../api";
import { listControlChoices } from "../controls/controlChoices";
import OlderControlRevisions from "../controls/OlderControlRevisions";
import type { Control } from "../controls/transport";
import { ScopePageActions } from "../program-scope/ScopeRecords";
import { useScopeRecords } from "../program-scope/useScopeRecords";
import { applicabilityLabels, statementLimit, type DraftEntry } from "./transport";

const plainText = { whiteSpace: "pre-wrap", overflowWrap: "anywhere" } as const;

type CatalogProps = {
  access: WorkspaceAccess;
  selected: ReadonlyMap<string, DraftEntry>;
  disabled: boolean;
  onAccessError: (failure: unknown) => void;
  onPin: (control: Control) => void;
  onBulkPin: (controls: Control[]) => void;
};

function ControlPreview({ current, already, disabled, access, onPin, onAccessError }: {
  current: Control; already?: DraftEntry; disabled: boolean; access: WorkspaceAccess;
  onPin: (control: Control) => void; onAccessError: (failure: unknown) => void;
}) {
  const [selected, setSelected] = useState(current);
  const [older, setOlder] = useState(false);

  return (
    <VStack as="section" aria-label="Control preview" gap={2}>
      {current.revision > 1 && (
        <VStack hAlign="start">
          <Button type="button" label={older ? "Hide older control revisions" : "View older control revisions"}
            aria-expanded={older} aria-controls={older ? "statement-control-revisions" : undefined} variant="ghost"
            isDisabled={disabled} onClick={() => setOlder((open) => !open)} />
        </VStack>
      )}
      {older && (
        <OlderControlRevisions id="statement-control-revisions" access={access} control={current} selected={selected}
          onSelect={setSelected} onAccessError={onAccessError} disabled={disabled} />
      )}
      <Text weight="semibold">{selected.title}</Text>
      <Text type="supporting">Control revision {selected.revision}</Text>
      <MetadataList label={{ position: "top" }}>
        <MetadataListItem label="Objective"><Text style={plainText}>{selected.objective}</Text></MetadataListItem>
        <MetadataListItem label="Scope"><Text style={plainText}>{selected.scope}</Text></MetadataListItem>
        <MetadataListItem label="Source applicability">{applicabilityLabels[selected.applicability]}</MetadataListItem>
        {selected.applicabilityRationale && (
          <MetadataListItem label="Control rationale"><Text style={plainText}>{selected.applicabilityRationale}</Text></MetadataListItem>
        )}
      </MetadataList>
      <VStack hAlign="start">
        <Button type="button" label={already ? "Replace control revision" : "Add control revision"}
          isDisabled={disabled || already?.control.revision === selected.revision} onClick={() => onPin(selected)} />
      </VStack>
    </VStack>
  );
}

function ControlPage({ before, previous, next, access, selected, disabled, onAccessError, onPin, onBulkPin }: CatalogProps & {
  before: string | null; previous?: () => void; next: (cursor: string) => void;
}) {
  const read = useCallback((_cursor: string | null, signal: AbortSignal) =>
    listControlChoices(access, before, signal), [access, before]);
  const catalog = useScopeRecords(read, onAccessError);
  const [reviewId, setReviewId] = useState<string>();
  const available = catalog.page?.items ?? [];
  const unselected = available.filter((control) => !selected.has(control.id));
  const nextBefore = catalog.page?.nextBefore;

  return (
    <VStack gap={2}>
      <HStack gap={2} wrap="wrap">
        <Button type="button" label="Add visible controls" variant="secondary" onClick={() => onBulkPin(unselected)}
          isDisabled={disabled || !unselected.length || selected.size + unselected.length > statementLimit} />
        {previous && <Button type="button" label="Previous control page" variant="ghost" isDisabled={disabled} onClick={previous} />}
        {nextBefore && <Button type="button" label="Next control page" variant="ghost" isDisabled={disabled} onClick={() => next(nextBefore)} />}
      </HStack>
      <ScopePageActions label="controls" status={catalog.status} hasOlder={false} disabled={disabled} load={() => void catalog.load()} />
      {catalog.page && !available.length && <Text as="p" color="secondary">No controls available.</Text>}
      {available.length > 0 && (
        <List aria-label="Available controls" density="compact" hasDividers>
          {available.map((control) => {
            const pinned = selected.get(control.id);
            return (
              <ListItem key={control.id} label={<Text weight="semibold">{control.title}</Text>} description={(
                <VStack gap={2} hAlign="start">
                  <Text type="supporting">Control {control.id} · Revision {control.revision}
                    {pinned && ` · Selected revision ${pinned.control.revision}`}</Text>
                  <Button type="button" label={`Review ${control.title} (control ${control.id})`} variant="ghost"
                    aria-expanded={reviewId === control.id} isDisabled={disabled}
                    onClick={() => setReviewId((active) => active === control.id ? undefined : control.id)} />
                  {reviewId === control.id && (
                    <ControlPreview access={access} current={control} already={pinned}
                      disabled={disabled || (!pinned && selected.size >= statementLimit)} onAccessError={onAccessError}
                      onPin={(snapshot) => { onPin(snapshot); setReviewId(undefined); }} />
                  )}
                </VStack>
              )} />
            );
          })}
        </List>
      )}
    </VStack>
  );
}

export default function StatementControlCatalog(props: CatalogProps) {
  const [pages, setPages] = useState<Array<string | null>>([null]);
  const before = pages.at(-1) ?? null;
  return (
    <VStack as="section" aria-labelledby="statement-control-catalog-heading" gap={2}>
      <Heading id="statement-control-catalog-heading" level={3}>Available controls</Heading>
      <ControlPage key={before ?? "first"} {...props} before={before}
        previous={pages.length > 1 ? () => setPages((current) => current.slice(0, -1)) : undefined}
        next={(cursor) => setPages((current) => [...current, cursor])} />
    </VStack>
  );
}
