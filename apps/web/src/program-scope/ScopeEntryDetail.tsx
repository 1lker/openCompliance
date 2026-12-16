import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { ListItem } from "@astryxdesign/core/List";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { Text } from "@astryxdesign/core/Text";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../api";
import { meets } from "../workspace-session/capabilities";
import ScopeEntryControlEvidence from "../scoped-control-evidence/ScopeEntryControlEvidence";
import { useRecordTitle } from "../ui/documentTitle";
import { ContentStack, Facts, InlineFact, InlineFacts, PageFailure, Rows, TightStack } from "../ui/layout";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import { PeekPanel } from "../ui/overlay/PeekPanel";
import { PeekSkeleton } from "../ui/states/PageSkeleton";
import { CheckTimestamp } from "../WorkspaceOverview";
import { personInSentence } from "./ScopeRecords";
import { heldPeriods, NeverInScope, neverInScopeRetiredOn, ScopeDates, ScopeDay, ScopeLifecycle } from "./ScopeStatus";
import { scopeKinds, type ScopeDetail, type ScopePeriod, type ScopeRegisterEntry, type ScopeRevision } from "./transport";

export type DetailState =
  | { status: "loading" }
  | { status: "error" }
  | { status: "missing" }
  | { status: "ready"; detail: ScopeDetail; revisions: ScopeRevision[] };

/** The newest period that held a day in scope, or that none did; the periods below list every one. */
function InScope({ entry, periods }: Pick<ScopeDetail, "entry" | "periods">) {
  const [held] = heldPeriods(periods);
  if (held) return <ScopeDates from={held.inScopeFrom} retiredOn={held.retiredOn} />;
  const never = neverInScopeRetiredOn(entry.inScopeFrom, entry.retiredOn);
  return never ? <NeverInScope retiredOn={never} /> : <ScopeDates from={entry.inScopeFrom} retiredOn={entry.retiredOn} />;
}

/** One in-scope period: date range, supporting provenance line, and optional reason (at most three layers). */
function PeriodItem({ period }: { period: ScopePeriod }) {
  const retired = Boolean(period.retiredOn && period.retiredAt && period.retiredByMemberId);
  const reason = period.entryReason && period.retirementReason
    ? `Entry: ${period.entryReason} Retirement: ${period.retirementReason}`
    : period.retirementReason ?? period.entryReason;

  return (
    <ListItem
      label={<ScopeDates from={period.inScopeFrom} retiredOn={period.retiredOn} />}
      description={(
        <TightStack>
          <InlineFacts>
            <InlineFact>
              Entered by <bdi>{personInSentence(period.enteredBy ?? period.enteredByMemberId)}</bdi> on{" "}
              <CheckTimestamp value={period.enteredAt} />
            </InlineFact>
            {retired && period.retiredOn && (
              <InlineFact>Out of scope from <ScopeDay value={period.retiredOn} /></InlineFact>
            )}
            {retired && period.retiredAt && period.retiredByMemberId && (
              <InlineFact>
                Retired by <bdi>{personInSentence(period.retiredBy ?? period.retiredByMemberId)}</bdi> on{" "}
                <CheckTimestamp value={period.retiredAt} />
              </InlineFact>
            )}
          </InlineFacts>
          {reason && <Text color="primary">{reason}</Text>}
        </TightStack>
      )}
    />
  );
}

function Loaded({ access, state: { detail: { entry, periods, firstDayCorrections }, revisions } }: {
  access: WorkspaceAccess;
  state: Extract<DetailState, { status: "ready" }>;
}) {
  useRecordTitle(entry.name);
  const { t } = useTranslation();
  return (
    <>
      <ContentStack>
        <Facts placement="peek">
          <MetadataListItem label="In scope">
            <InScope entry={entry} periods={periods} />
          </MetadataListItem>
          <MetadataListItem label="Linked">
            {entry.linkedControls} {entry.linkedControls === 1 ? "control" : "controls"} · {entry.linkedRisks}{" "}
            {entry.linkedRisks === 1 ? "risk" : "risks"} (current revisions)
          </MetadataListItem>
          <MetadataListItem label="Revision">
            Revision {entry.revision} · <bdi>{personInSentence(entry.revisedBy ?? entry.revisedByMemberId)}</bdi> ·{" "}
            <CheckTimestamp value={entry.revisedAt} />
          </MetadataListItem>
        </Facts>
        <PeekBlock title={t("scopeReturn.descriptionTitle")}>
          <Text as="p">{entry.description}</Text>
        </PeekBlock>
      </ContentStack>
      <PeekBlock title="In-scope periods">
        <Rows aria-label="In-scope periods">
          {periods.map((period) => <PeriodItem key={period.id} period={period} />)}
        </Rows>
      </PeekBlock>
      {firstDayCorrections.length > 0 && (
        <PeekBlock title="First-day corrections">
          <Rows aria-label="First-day corrections">
            {firstDayCorrections.map((correction) => (
              <ListItem
                key={correction.id}
                label={(
                  <>
                    <ScopeDay value={correction.previousInScopeFrom} />{" → "}
                    <ScopeDay value={correction.inScopeFrom} />
                  </>
                )}
                description={(
                  <TightStack>
                    <InlineFacts>
                      <InlineFact>
                        Corrected by <bdi>{personInSentence(correction.correctedBy ?? correction.correctedByMemberId)}</bdi> on{" "}
                        <CheckTimestamp value={correction.correctedAt} />
                      </InlineFact>
                    </InlineFacts>
                    <Text color="primary">{correction.reason}</Text>
                  </TightStack>
                )}
              />
            ))}
          </Rows>
        </PeekBlock>
      )}
      {revisions.length > 1 && (
        <PeekBlock title="History">
          <Rows aria-label="History">
            {revisions.map((revision) => (
              <ListItem
                key={revision.revision}
                label={revision.name}
                description={(
                  <TightStack>
                    <InlineFacts>
                      <InlineFact><bdi>{personInSentence(revision.revisedBy ?? revision.revisedByMemberId)}</bdi></InlineFact>
                      <InlineFact><CheckTimestamp value={revision.revisedAt} /></InlineFact>
                      <InlineFact>Revision {revision.revision}</InlineFact>
                    </InlineFacts>
                    <Text color="primary">{revision.description}</Text>
                  </TightStack>
                )}
              />
            ))}
          </Rows>
        </PeekBlock>
      )}
      <ScopeEntryControlEvidence access={access} scopeEntryId={entry.id} />
    </>
  );
}

/** Light-record peek holding the entire scope entry: lifecycle, facts, in-scope periods, history, control evidence and actions. */
export default function ScopeEntryDetail({
  access, isOpen, focusKey, state, preview, busy, onClose, onPrevious, onNext, hasNavigation, onEdit, onCorrectFirstDay, onReenter, onRetire, onRetry,
}: {
  access: WorkspaceAccess;
  isOpen: boolean;
  focusKey?: string | null;
  state: DetailState;
  preview?: ScopeRegisterEntry;
  busy: boolean;
  onClose: () => void;
  onPrevious?: () => void;
  onNext?: () => void;
  hasNavigation?: boolean;
  onEdit: () => void;
  onCorrectFirstDay: () => void;
  onReenter: () => void;
  onRetire: () => void;
  onRetry: () => void;
}) {
  const ready = state.status === "ready" ? state : undefined;
  const entry = ready?.detail.entry ?? preview;
  const currentHeader = state.status === "missing"
    ? { title: "Scope entry", subtitle: undefined }
    : { title: entry?.name ?? "Scope entry", subtitle: entry ? scopeKinds[entry.kind] : undefined };
  // Keep the entry's header text while the drawer finishes its closing transition.
  const [lastHeader, setLastHeader] = useState<{ title: string; subtitle?: string }>(currentHeader);
  if (isOpen && (lastHeader.title !== currentHeader.title || lastHeader.subtitle !== currentHeader.subtitle)) {
    setLastHeader(currentHeader);
  }
  const header = isOpen ? currentHeader : lastHeader;
  const { t } = useTranslation();
  const canRetire = ready?.detail.entry.status === "active";

  return (
    <PeekPanel
      title={header.title}
      subtitle={header.subtitle}
      status={isOpen && ready ? <ScopeLifecycle entry={ready.detail.entry} /> : undefined}
      isOpen={isOpen}
      isBusy={busy}
      wholeTimes
      focusKey={focusKey}
      onClose={onClose}
      onPrevious={onPrevious}
      onNext={onNext}
      hasNavigation={hasNavigation}
      headerEndContent={isOpen && ready ? (
        <MoreMenu
          label={`More actions for ${ready.detail.entry.name}`}
          alignment="end"
          isDisabled={busy}
          items={[
            {
              id: "correct-first-day",
              label: "Correct first day in scope",
              onClick: onCorrectFirstDay,
              isDisabled: !ready.detail.firstPeriod,
            },
            ...(ready.detail.entry.status === "retired" && meets(access, "program_management:workspace")
              ? [{ id: "reenter", label: t("scopeReturn.action"), onClick: onReenter }]
              : []),
            {
              id: "retire",
              label: "Retire entry",
              variant: "destructive",
              onClick: onRetire,
              isDisabled: !canRetire,
              description: canRetire ? undefined : "Only an entry in scope with no retirement date can be retired.",
            },
          ]}
        />
      ) : undefined}
      footer={isOpen && ready ? (
        <Button label="Edit" variant="primary" isDisabled={busy} onClick={onEdit} />
      ) : undefined}
    >
      {isOpen && state.status === "loading" && (
        <PeekSkeleton label="Loading scope entry" />
      )}
      {isOpen && state.status === "error" && (
        <PageFailure
          kind="load"
          headingLevel={3}
          accessibilityLevel={2}
          title="Could not load this scope entry."
          onRetry={onRetry}
        />
      )}
      {isOpen && state.status === "missing" && (
        <EmptyState
          isCompact
          headingLevel={3}
          title="Scope entry not found"
          description="It does not exist in this workspace. Choose an entry from the register."
        />
      )}
      {isOpen && ready && <Loaded access={access} state={ready} />}
    </PeekPanel>
  );
}
