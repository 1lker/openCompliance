import { useTranslation } from "react-i18next";
import { translate } from "../i18n/controlsFrameworks";
import { testTitle } from "../i18n/testTitles";
import { ListItem } from "@astryxdesign/core/List";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { SelfReportedSubject, sourceNoun } from "../evidence/CheckSourceFacts";
import { observationDetail } from "../evidence/observationDetail";
import { observationIdentifierItems } from "../evidence/observationIdentifiers";
import { MemberPerson } from "../people/useMemberPeople";
import { DateText } from "../ui/DateText";
import { Identifier } from "../ui/Identifier";
import { ContentStack, Facts, InlineFacts, PageFailure, Rows, TightStack } from "../ui/layout";
import { InfoDrawer } from "../ui/overlay/InfoDrawer";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import { PeekSkeleton } from "../ui/states/PageSkeleton";
import { CheckResultBadge } from "../ui/status/CheckResultBadge";
import { WrittenText } from "../ui/WrittenText";
import type { PinnedReceiptErrorKind, PinnedReceiptState } from "./usePinnedEvidenceReceipt";

export type ControlRevisionContext = {
  isHistoric: boolean;
  summary: string;
  detail?: string;
};

export function describeControlRevisionContext(
  linkRevision: number,
  viewedRevision: number,
  latestRevision: number,
): ControlRevisionContext {
  const effectiveLatest = Math.max(latestRevision, viewedRevision, linkRevision);
  const linkIsHistoric = linkRevision < effectiveLatest;
  const viewIsHistoric = viewedRevision < effectiveLatest;

  if (linkIsHistoric && viewIsHistoric) {
    return {
      isHistoric: true,
      summary: translate("historicControlRevisionOpenedFromRevision1Current", { value: viewedRevision, second: effectiveLatest }),
      detail: translate("pinnedToHistoricControlRevision1OpenedFrom", { value: linkRevision, second: viewedRevision, third: effectiveLatest }),
    };
  }

  if (linkIsHistoric) {
    return {
      isHistoric: true,
      summary: translate("historicControlRevisionCurrentRevision1", { value: effectiveLatest }),
      detail: translate("pinnedToHistoricControlRevision1CurrentControl", { value: linkRevision, second: effectiveLatest }),
    };
  }

  if (viewIsHistoric) {
    return {
      isHistoric: true,
      summary: translate("currentControlRevisionOpenedFromHistoricRevision1", { value: viewedRevision }),
      detail: translate("pinnedToCurrentControlRevision1OpenedFrom", { value: linkRevision, second: viewedRevision }),
    };
  }

  return {
    isHistoric: false,
    summary: translate("currentControlRevision"),
  };
}

function errorMessage(errorKind: PinnedReceiptErrorKind): { title: string; description: string } {
  if (errorKind === "not_found") {
    return {
      title: translate("pinnedEvidenceReceiptUnavailable"),
      description: translate("theRetainedCheckSnapshotCouldNotBeFound"),
    };
  }
  if (errorKind === "integrity_mismatch") {
    return {
      title: translate("pinnedEvidenceReceiptCouldNotBeVerified"),
      description: translate("theReturnedCheckSnapshotDidNotMatchThe"),
    };
  }
  return {
    title: translate("couldNotLoadPinnedEvidenceReceipt"),
    description: translate("retryLoadingTheRetainedCheckSnapshotOrClose"),
  };
}

export default function PinnedEvidenceReceiptReader({
  state,
  viewedControlRevision,
  latestControlRevision,
  onRetry,
  onClose,
}: {
  state: PinnedReceiptState;
  viewedControlRevision: number;
  latestControlRevision: number;
  onRetry: () => void;
  onClose: () => void;
}) {
  const { t } = useTranslation("controls-frameworks");
  const link = state.kind === "closed" ? undefined : state.link;
  const revisionContext = link
    ? describeControlRevisionContext(link.controlRevision, viewedControlRevision, latestControlRevision)
    : undefined;
  const failure = state.kind === "error" ? errorMessage(state.errorKind) : undefined;
  const recorded = state.kind === "ready" ? state.receipt.evidence.title : link?.checkTitle;
  const subtitle = recorded && testTitle(recorded);

  return (
    <InfoDrawer
      title={t("pinnedEvidenceReceipt")}
      subtitle={subtitle}
      isOpen={state.kind !== "closed"}
      onClose={onClose}
    >
      {state.kind === "loading" && (
        <ContentStack aria-busy>
          <Text as="p" type="supporting" color="secondary">
            {t("loadingPinnedEvidenceReceipt")}
          </Text>
          <PeekSkeleton label={t("loadingPinnedEvidenceReceipt")} />
        </ContentStack>
      )}

      {state.kind === "error" && failure && (
        <PageFailure
          kind="load"
          title={failure.title}
          description={failure.description}
          onRetry={onRetry}
        />
      )}

      {state.kind === "ready" && link && revisionContext && (
        <>
            <Facts placement="peek">
              <MetadataListItem label={t("checkResult")}>
                <CheckResultBadge result={link.result} />
              </MetadataListItem>
              <MetadataListItem label={t("checked")}>
                <DateText value={link.checkedAt} withTime />
              </MetadataListItem>
              <MetadataListItem label={t("linked")}>
                <DateText value={link.linkedAt} withTime />
              </MetadataListItem>
              <MetadataListItem label={t("linkedBy")}>
                <MemberPerson person={link.linkedBy} inline />
              </MetadataListItem>
              <MetadataListItem label={t("controlRevision")}>
                {revisionContext.isHistoric ? (
                  <TightStack>
                    <Text as="span">{link.controlRevision}</Text>
                    <Text as="span" type="supporting" color="secondary">
                      {revisionContext.summary}
                    </Text>
                  </TightStack>
                ) : (
                  <Text as="span">{link.controlRevision} {t("currentText")}</Text>
                )}
              </MetadataListItem>
              {state.receipt.evidence.selfReported ? (
                <SelfReportedSubject
                  subject={state.receipt.evidence.repository}
                  source={state.receipt.evidence.selfReported}
                />
              ) : (
                <MetadataListItem label={sourceNoun(state.receipt.evidence.source).label}>
                  {sourceNoun(state.receipt.evidence.source).identifier
                    ? <Identifier value={state.receipt.evidence.repository} label={t("repositoryIdentifier")} isWhole />
                    : <Text as="span"><bdi>{state.receipt.evidence.source?.targetName ?? state.receipt.evidence.repository}</bdi></Text>}
                </MetadataListItem>
              )}
            </Facts>

          <PeekBlock title={t("summary")}>
            <TightStack>
              <WrittenText as="p" color="secondary">
                {state.receipt.evidence.description}
              </WrittenText>
              {revisionContext.isHistoric && revisionContext.detail && (
                <Text as="p" color="secondary">
                  {revisionContext.detail}
                </Text>
              )}
            </TightStack>
          </PeekBlock>

          <PeekBlock title={t("rule")}>
            <WrittenText as="p">{state.receipt.evidence.rule}</WrittenText>
          </PeekBlock>

          <PeekBlock title={t("observations")}>
            {state.receipt.evidence.observations.length > 0 ? (
              <Rows
                listStyle="decimal"
                aria-label={t("recordedObservations")}
              >
                {state.receipt.evidence.observations.map((observation) => (
                  <ListItem
                    key={observation.id}
                    align="start"
                    label={<Text as="span" weight="semibold">{observation.label}</Text>}
                    description={(
                      <TightStack as="span">
                        <InlineFacts
                          items={[
                            <DateText key="time" value={observation.recordedAt} withTime />,
                            <>{t("source")} <bdi>{observation.source}</bdi></>,
                          ]}
                        />
                        <WrittenText as="span" color="secondary">
                          {observationDetail(observation.detail)}
                        </WrittenText>
                      </TightStack>
                    )}
                  />
                ))}
              </Rows>
            ) : (
              <Text as="p" color="secondary">
                {t("noObservationsWereRecordedForThisCheck")}
              </Text>
            )}
          </PeekBlock>

          <PeekBlock title={t("details")}>
            <Facts placement="peek">
              <MetadataListItem label={t("check")}>
                <Identifier value={state.receipt.evidence.id} label={t("checkIdentifier")} />
              </MetadataListItem>
              <MetadataListItem label={t("revisionFingerprint")}>
                <Identifier
                  value={state.receipt.evidenceRevisionDigest}
                  label={t("revisionFingerprintText")}
                />
              </MetadataListItem>
              {state.receipt.captureDigest && (
                <MetadataListItem label={t("captureFingerprint")}>
                  <Identifier
                    value={state.receipt.captureDigest}
                    label={t("captureFingerprintText")}
                  />
                </MetadataListItem>
              )}
              {observationIdentifierItems(state.receipt.evidence.observations)}
            </Facts>
          </PeekBlock>
        </>
      )}
    </InfoDrawer>
  );
}
