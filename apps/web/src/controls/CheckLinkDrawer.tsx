import { useTranslation } from "react-i18next";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { ListItem } from "@astryxdesign/core/List";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { checkSubjectText, SelfReportedSubject } from "../evidence/CheckSourceFacts";
import { testTitle } from "../i18n/testTitles";
import { BreakAtSeparators } from "../ui/BreakAtSeparators";
import { DateText } from "../ui/DateText";
import { Actions, ContentStack, Facts, InlineFacts, InlineRow, MachineText, Rows } from "../ui/layout";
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
  const { t } = useTranslation("controls-frameworks");
  const isWorking = busy || Boolean(loading);
  const stepSubtitle = stage === "choose"
    ? (subtitle ? t("firstLinkStep", { value: subtitle }) : t("step1Of2ChooseACheck"))
    : stage === "confirm"
      ? (subtitle ? t("secondLinkStep", { value: subtitle }) : t("step2Of2ConfirmCheck"))
      : stage === "stale-control"
        ? t("controlRevisionChanged")
        : t("checkRevisionChanged");

  return (
    <FormDrawer
      isOpen={isOpen}
      title={t("linkCheck")}
      subtitle={stepSubtitle}
      size="wide"
      onClose={onClose}
      cancelLabel={t("cancel")}
      stepKey={stage}
      onBack={stage === "confirm" ? onBack : undefined}
      isBackDisabled={stage === "confirm" ? isWorking : undefined}
      onSubmit={stage === "confirm" && preview ? onConfirm : undefined}
      submitLabel={stage === "confirm" ? t("linkCheck") : undefined}
      isSubmitting={stage === "confirm" && busy}
      isDirty={false}
      error={error || undefined}
    >
      {stage === "choose" && (
        <ContentStack>
          {loading && !choices && (
            <RegionSkeleton label={t("loadingCheckEvidence")} rows={3} />
          )}
          {choices?.checks.length ? (
            <Rows aria-label={t("availableChecks")}>
              {choices.checks.map((check) => {
                const alreadyLinked = isCheckLinked
                  ? isCheckLinked(check)
                  : (linkedCheckIds?.has(check.id) ?? false);
                return (
                  <ListItem
                    key={check.id}
                    label={testTitle(check.title)}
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
                        {alreadyLinked && <Text type="supporting" color="secondary">{t("linked")}</Text>}
                        <CheckResultBadge result={check.status} />
                      </InlineRow>
                    )}
                  />
                );
              })}
            </Rows>
          ) : choices && !choices.nextCursor && (
            <Text as="p" color="secondary">{t("noChecksAvailableToLink")}</Text>
          )}
          {choices?.nextCursor && (
            <Actions>
              <Button
                label={t("loadOlderChecks")}
                variant="secondary"
                isDisabled={isWorking}
                onClick={() => onLoadOlder(choices.nextCursor!)}
              />
            </Actions>
          )}
          {!choices && error && (
            <Actions>
              <Button label={t("retry")} variant="secondary" onClick={onRetryChoices} />
            </Actions>
          )}
        </ContentStack>
      )}
      {stage === "confirm" && preview && (
        <Facts placement="stack">
          <MetadataListItem label={t("check")}>{preview.title}</MetadataListItem>
          {preview.selfReported ? (
            <SelfReportedSubject subject={preview.repository} source={preview.selfReported} />
          ) : (
            <MetadataListItem label={t("repository")}>
              <MachineText>
                <bdi><BreakAtSeparators value={preview.repository} /></bdi>
              </MachineText>
            </MetadataListItem>
          )}
          <MetadataListItem label={t("checkResult")}>
            <CheckResultBadge result={preview.status} />
          </MetadataListItem>
          <MetadataListItem label={t("checked")}>
            <DateText value={preview.checkedAt} withTime />
          </MetadataListItem>
        </Facts>
      )}
      {stage === "stale-evidence" && (
        <Banner
          status="warning"
          role="alert"
          title={t("theCheckChangedBeforeItCouldBeLinked")}
          endContent={onChooseAgain ? (
            <Button label={t("chooseCheckAgain")} variant="secondary" onClick={onChooseAgain} />
          ) : undefined}
        />
      )}
      {stage === "stale-control" && (
        <Banner
          status="warning"
          role="alert"
          title={t("reloadTheCurrentControlRevisionBeforeChoosingA")}
          endContent={onReloadControl ? (
            <Button
              label={t("reloadControlRevision")}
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
