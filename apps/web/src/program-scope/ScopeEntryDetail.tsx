import { Trans, useTranslation } from "react-i18next";
import { formatInlineCount } from "../i18n/workspaceAdmin";
import { Button } from "@astryxdesign/core/Button";
import { ListItem } from "@astryxdesign/core/List";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { MoreMenu } from "@astryxdesign/core/MoreMenu";
import { Text } from "@astryxdesign/core/Text";
import { useState } from "react";
import type { WorkspaceAccess } from "../api";
import { MANAGE_CONTROL_REQUIRES, meets } from "../workspace-session/capabilities";
import ScopeEntryControlEvidence from "../scoped-control-evidence/ScopeEntryControlEvidence";
import { viewerDay } from "../ui/format";
import { DateText } from "../ui/DateText";
import { useRecordTitle } from "../ui/documentTitle";
import { ContentStack, Facts, InlineFact, InlineFacts, InlineRow, PageFailure, Rows, TightStack } from "../ui/layout";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import { PeekPanel } from "../ui/overlay/PeekPanel";
import { PeekSkeleton } from "../ui/states/PageSkeleton";
import { CheckTimestamp } from "../WorkspaceOverview";
import { personInSentence } from "./ScopeRecords";
import { heldPeriods, NeverInScope, neverInScopeRetiredOn, ScopeDates, ScopeDay, ScopeLifecycle } from "./ScopeStatus";
import { scopeKinds, type ScopeDetail, type ScopePeriod, type ScopeRegisterEntry, type ScopeRevision } from "./transport";
import { PeekNotFound } from "../ui/states";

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
  const { t } = useTranslation("workspace-admin");
  const sameDay = viewerDay(period.enteredAt) === period.inScopeFrom;
  const retired = Boolean(period.retiredOn && period.retiredAt && period.retiredByMemberId);
  const reason = period.entryReason && period.retirementReason
    ? t("scope.reasons", { entry: period.entryReason, retirement: period.retirementReason })
    : period.retirementReason ?? period.entryReason;

  return (
    <ListItem
      label={<ScopeDates from={period.inScopeFrom} retiredOn={period.retiredOn} />}
      description={(
        <TightStack>
          <InlineFacts>
            <InlineFact>
              <Trans ns="workspace-admin" i18nKey={sameDay ? "scope.enteredAtTime" : "scope.enteredBy"} components={{
                person: <bdi>{personInSentence(period.enteredBy ?? period.enteredByMemberId)}</bdi>,
                date: sameDay ? <DateText value={period.enteredAt} timeOnly /> : <CheckTimestamp value={period.enteredAt} />,
              }} />
            </InlineFact>
            {retired && period.retiredOn && (
              <InlineFact><Trans ns="workspace-admin" i18nKey="scope.outFrom" components={{ date: <ScopeDay value={period.retiredOn} /> }} /></InlineFact>
            )}
            {retired && period.retiredAt && period.retiredByMemberId && (
              <InlineFact>
                <Trans ns="workspace-admin" i18nKey="scope.retiredBy" components={{
                  person: <bdi>{personInSentence(period.retiredBy ?? period.retiredByMemberId)}</bdi>,
                  date: <CheckTimestamp value={period.retiredAt} />,
                }} />
              </InlineFact>
            )}
          </InlineFacts>
          {reason && <Text color="primary">{reason}</Text>}
        </TightStack>
      )}
    />
  );
}

function Loaded({ access, onLink, state: { detail: { entry, periods, firstDayCorrections }, revisions } }: {
  access: WorkspaceAccess;
  onLink: () => void;
  state: Extract<DetailState, { status: "ready" }>;
}) {
  const { t } = useTranslation("workspace-admin");
  useRecordTitle(entry.name);
  const controls = entry.linkedControls ? t("scope.controls", { count: entry.linkedControls, value: formatInlineCount(entry.linkedControls) }) : "";
  const risks = entry.linkedRisks ? t("scope.risks", { count: entry.linkedRisks, value: formatInlineCount(entry.linkedRisks) }) : "";
  const canLink = (entry.status === "active" || entry.status === "retiring") && meets(access, MANAGE_CONTROL_REQUIRES);
  const revisionShown = (revisions.length > 1 && revisions.some((item) => item.revision === entry.revision)) || periods.some((period) =>
    period.enteredByMemberId === entry.revisedByMemberId && period.enteredAt === entry.revisedAt);

  const { t: tRoot } = useTranslation();
  return (
    <>
      <ContentStack>
        <Facts placement="peek">
          {periods.length !== 1 && (
            <MetadataListItem label={t("scope.inScope")}>
              <InScope entry={entry} periods={periods} />
            </MetadataListItem>
          )}
          <MetadataListItem label={t("scope.linked")}>
            <InlineRow>
              <Text>{controls && risks ? t("scope.linkedCounts", { controls, risks }) : controls || risks || t("scope.link.empty")}</Text>
              {canLink && <Button variant="secondary" label={t("scope.link.title")} onClick={onLink} />}
            </InlineRow>
          </MetadataListItem>
          {entry.revision > 1 && (
            <MetadataListItem label={t("scope.revision")}>
              {formatInlineCount(entry.revision)}
              {!revisionShown && (
                <> · <bdi>{personInSentence(entry.revisedBy ?? entry.revisedByMemberId)}</bdi> · <CheckTimestamp value={entry.revisedAt} /></>
              )}
            </MetadataListItem>
          )}
        </Facts>
        <PeekBlock title={tRoot("scopeReturn.descriptionTitle")}>
          <Text as="p">{entry.description}</Text>
        </PeekBlock>
      </ContentStack>
      <PeekBlock title={t("scope.periods")}>
        <Rows aria-label={t("scope.periods")}>
          {periods.map((period) => <PeriodItem key={period.id} period={period} />)}
        </Rows>
      </PeekBlock>
      {firstDayCorrections.length > 0 && (
        <PeekBlock title={t("scope.corrections")}>
          <Rows aria-label={t("scope.corrections")}>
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
                        <Trans ns="workspace-admin" i18nKey="scope.correctedBy" components={{
                          person: <bdi>{personInSentence(correction.correctedBy ?? correction.correctedByMemberId)}</bdi>,
                          date: <CheckTimestamp value={correction.correctedAt} />,
                        }} />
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
        <PeekBlock title={t("scope.history")}>
          <Rows aria-label={t("scope.history")}>
            {revisions.map((revision) => (
              <ListItem
                key={revision.revision}
                label={revision.name}
                description={(
                  <TightStack>
                    <InlineFacts>
                      <InlineFact><bdi>{personInSentence(revision.revisedBy ?? revision.revisedByMemberId)}</bdi></InlineFact>
                      <InlineFact><CheckTimestamp value={revision.revisedAt} /></InlineFact>
                      <InlineFact>{t("scope.revisionNumber", { value: formatInlineCount(revision.revision) })}</InlineFact>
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
  access, isOpen, focusKey, state, preview, busy, onClose, onPrevious, onNext, hasNavigation, onLink, onEdit, onCorrectFirstDay, onReenter, onRetire, onRetry,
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
  onLink: () => void;
  onEdit: () => void;
  onCorrectFirstDay: () => void;
  onReenter: () => void;
  onRetire: () => void;
  onRetry: () => void;
}) {
  const { t } = useTranslation("workspace-admin");
  const ready = state.status === "ready" ? state : undefined;
  const entry = ready?.detail.entry ?? preview;
  const currentHeader = state.status === "missing"
    ? { title: t("scope.entry"), subtitle: undefined }
    : { title: entry?.name ?? t("scope.entry"), subtitle: entry ? scopeKinds[entry.kind] : undefined };
  // Keep the entry's header text while the drawer finishes its closing transition.
  const [lastHeader, setLastHeader] = useState<{ title: string; subtitle?: string }>(currentHeader);
  if (isOpen && (lastHeader.title !== currentHeader.title || lastHeader.subtitle !== currentHeader.subtitle)) {
    setLastHeader(currentHeader);
  }
  const header = isOpen ? currentHeader : lastHeader;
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
          label={t("scope.more", { name: ready.detail.entry.name })}
          alignment="end"
          isDisabled={busy}
          items={[
            {
              id: "correct-first-day",
              label: t("scope.correct"),
              onClick: onCorrectFirstDay,
              isDisabled: !ready.detail.firstPeriod,
            },
            ...(ready.detail.entry.status === "retired" && meets(access, "program_management:workspace")
              ? [{ id: "reenter", label: t("translation:scopeReturn.action"), onClick: onReenter }]
              : []),
            {
              id: "retire",
              label: t("scope.retire"),
              variant: "destructive",
              onClick: onRetire,
              isDisabled: !canRetire,
              description: canRetire ? undefined : t("scope.retireDisabled"),
            },
          ]}
        />
      ) : undefined}
      footer={isOpen && ready ? (
        <Button label={t("scope.edit")} variant="primary" isDisabled={busy} onClick={onEdit} />
      ) : undefined}
    >
      {isOpen && state.status === "loading" && (
        <PeekSkeleton label={t("scope.loadingEntry")} />
      )}
      {isOpen && state.status === "error" && (
        <PageFailure
          kind="load"
          headingLevel={3}
          accessibilityLevel={2}
          title={t("scope.loadEntryFailed")}
          onRetry={onRetry}
        />
      )}
      {isOpen && state.status === "missing" && (
        <PeekNotFound title={t("scope.notFound")} description={t("scope.notFoundHint")} />
      )}
      {isOpen && ready && <Loaded access={access} onLink={onLink} state={ready} />}
    </PeekPanel>
  );
}
