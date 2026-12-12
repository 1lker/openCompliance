import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Code } from "@astryxdesign/core/Code";
import { ListItem } from "@astryxdesign/core/List";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { checkSubjectText, SelfReportedSubject } from "../evidence/CheckSourceFacts";
import { BreakAtSeparators } from "../ui/BreakAtSeparators";
import { DateText } from "../ui/DateText";
import { Actions, ContentStack, Facts, InlineFacts, InlineRow, Rows } from "../ui/layout";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { CheckResultBadge } from "../ui/status/CheckResultBadge";
import type { CheckCursor, CheckSummary, EvidencePreview } from "./evidenceTransport";

export type CheckLinkDrawerStage = "choose" | "confirm" | "stale-evidence" | "stale-control";

/**
 * Shared two-step check-linking drawer used by both Evidence items and Linked checks (`C4-34`).
 * Keeps `Back` in the drawer footer (`secondaryActions`), marks checks already linked, and keeps
 * raw SHA-256 fingerprints in the receipt reader instead of routine confirmation forms.
 */
export function CheckLinkDrawer({
  isOpen,
  subtitle,
  stage,
  choices,
  preview,
  linkedCheckIds,
  isCheckLinked,
  busy,
  loading,
  error,
  onSelectCheck,
  onLoadOlder,
  onRetryChoices,
  onBack,
  onConfirm,
  onChooseAgain,
  onReloadControl,
  onClose,
}: {
  isOpen: boolean;
  subtitle?: string;
  stage: CheckLinkDrawerStage;
  choices?: { checks: CheckSummary[]; nextCursor: CheckCursor | null };
  preview?: EvidencePreview;
  linkedCheckIds?: ReadonlySet<string>;
  isCheckLinked?: (check: CheckSummary) => boolean;
  busy: boolean;
  loading?: boolean;
  error?: string;
  onSelectCheck: (checkId: string) => void;
  onLoadOlder: (cursor: CheckCursor) => void;
  onRetryChoices: () => void;
  onBack: () => void;
  onConfirm: () => void;
  onChooseAgain?: () => void;
  onReloadControl?: () => void;
  onClose: () => void;
}) {
  const isWorking = busy || Boolean(loading);
  const stepSubtitle = stage === "choose"
    ? (subtitle ? `${subtitle} · Step 1 of 2` : "Step 1 of 2 · Choose a check")
    : stage === "confirm"
      ? (subtitle ? `${subtitle} · Step 2 of 2` : "Step 2 of 2 · Confirm check")
      : stage === "stale-control"
        ? "Control revision changed"
        : "Check revision changed";

  return (
    <FormDrawer
      isOpen={isOpen}
      title="Link check"
      subtitle={stepSubtitle}
      size="wide"
      onClose={onClose}
      cancelLabel="Cancel"
      secondaryActions={stage === "confirm" ? (
        <Button label="Back" variant="ghost" isDisabled={isWorking} onClick={onBack} />
      ) : undefined}
      onSubmit={stage === "confirm" && preview ? onConfirm : undefined}
      submitLabel={stage === "confirm" ? "Link check" : undefined}
      isSubmitting={stage === "confirm" && busy}
      isDirty={false}
      error={error || undefined}
    >
      {stage === "choose" && (
        <ContentStack>
          {loading && !choices && (
            <RegionSkeleton label="Loading check evidence" rows={3} />
          )}
          {choices?.checks.length ? (
            <Rows aria-label="Available checks">
              {choices.checks.map((check) => {
                const alreadyLinked = isCheckLinked
                  ? isCheckLinked(check)
                  : (linkedCheckIds?.has(check.id) ?? false);
                return (
                  <ListItem
                    key={check.id}
                    label={check.title}
                    onClick={alreadyLinked ? undefined : () => onSelectCheck(check.id)}
                    isDisabled={isWorking || alreadyLinked}
                    description={(
                      <InlineFacts
                        items={[
                          checkSubjectText(check),
                          <DateText key="at" value={check.checkedAt} withTime />,
                        ]}
                      />
                    )}
                    endContent={(
                      <InlineRow>
                        {alreadyLinked && <Text type="supporting" color="secondary">Linked</Text>}
                        <CheckResultBadge result={check.status} />
                      </InlineRow>
                    )}
                  />
                );
              })}
            </Rows>
          ) : choices && !choices.nextCursor && (
            <Text as="p" color="secondary">No checks available to link.</Text>
          )}
          {choices?.nextCursor && (
            <Actions>
              <Button
                label="Load older checks"
                variant="secondary"
                isDisabled={isWorking}
                onClick={() => onLoadOlder(choices.nextCursor!)}
              />
            </Actions>
          )}
          {!choices && error && (
            <Actions>
              <Button label="Retry" variant="secondary" onClick={onRetryChoices} />
            </Actions>
          )}
        </ContentStack>
      )}
      {stage === "confirm" && preview && (
        <Facts placement="stack">
          <MetadataListItem label="Check">{preview.title}</MetadataListItem>
          {preview.selfReported ? (
            <SelfReportedSubject subject={preview.repository} source={preview.selfReported} />
          ) : (
            <MetadataListItem label="Repository">
              <Code size="inherit">
                <bdi><BreakAtSeparators value={preview.repository} /></bdi>
              </Code>
            </MetadataListItem>
          )}
          <MetadataListItem label="Check result">
            <CheckResultBadge result={preview.status} />
          </MetadataListItem>
          <MetadataListItem label="Checked">
            <DateText value={preview.checkedAt} withTime />
          </MetadataListItem>
        </Facts>
      )}
      {stage === "stale-evidence" && (
        <Banner
          status="warning"
          role="alert"
          title="The check changed before it could be linked."
          endContent={onChooseAgain ? (
            <Button label="Choose check again" variant="secondary" onClick={onChooseAgain} />
          ) : undefined}
        />
      )}
      {stage === "stale-control" && (
        <Banner
          status="warning"
          role="alert"
          title="Reload the current control revision before choosing a check again."
          endContent={onReloadControl ? (
            <Button
              label="Reload control revision"
              variant="secondary"
              isLoading={busy}
              isDisabled={busy}
              onClick={onReloadControl}
            />
          ) : undefined}
        />
      )}
    </FormDrawer>
  );
}
