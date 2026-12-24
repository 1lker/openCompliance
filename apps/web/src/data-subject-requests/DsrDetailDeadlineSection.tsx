import { Heading } from "@astryxdesign/core/Heading";
import { ListItem } from "@astryxdesign/core/List";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Trans, useTranslation } from "react-i18next";
import { formatInlineCount, translate } from "../i18n/privacy";
import { DateText } from "../ui/DateText";
import {
  ContentStack,
  Facts,
  InlineFact,
  InlineFacts,
  ItemLines,
  Region,
  Rows,
  TightStack,
} from "../ui/layout";
import { personName } from "../ui/Person";
import { StatusMark } from "../ui/status/StatusMark";
import { WrittenText } from "../ui/WrittenText";
import { isDsrClosed } from "./format";
import { DSR_SECTION_IDS } from "./sections";
import type { DataSubjectRequestDetail, DsrClockPause } from "./types";

function pauseSummaryText(request: DataSubjectRequestDetail): string {
  const totalPauses = request.pauses.length;
  if (request.clockPaused) {
    const completedPauses = request.pauses.filter((pause) => pause.resumedOn !== null).length;
    if (request.totalPausedDays > 0) {
      return translate("dsr.pausedPriorDays", { count: request.totalPausedDays, value: formatInlineCount(request.totalPausedDays) });
    }
    if (completedPauses > 0) {
      return translate("dsr.pausedPrior", { count: completedPauses, value: formatInlineCount(completedPauses) });
    }
    return translate("dsr.pausedNow");
  }
  if (totalPauses === 0) return translate("dsr.none");
  if (request.totalPausedDays === 0) {
    return translate("dsr.pauses", { count: totalPauses, value: formatInlineCount(totalPauses) });
  }
  return translate("dsr.daysPaused", { count: request.totalPausedDays, value: formatInlineCount(request.totalPausedDays) });
}

function PauseEntry({ pause }: { pause: DsrClockPause }) {
  const { t } = useTranslation("privacy");
  const isActive = pause.resumedOn === null;
  const duration = isActive
    ? t("dsr.activePause")
    : t("dsr.days", { count: pause.pausedDays, value: formatInlineCount(pause.pausedDays) });

  return (
    <ListItem
      label={(
        <StatusMark
          form={isActive ? "progress" : "done"}
          label={t("dsr.verificationWait")}
          detail={duration}
        />
      )}
      description={(
        <ItemLines>
          <InlineFacts>
            <InlineFact>
              <Trans ns="privacy" i18nKey="dsr.pauseDate" components={{ date: <DateText value={pause.pausedOn} /> }} />
            </InlineFact>
            <InlineFact>
              {pause.resumedOn ? <Trans ns="privacy" i18nKey="dsr.resumeDate" components={{ date: <DateText value={pause.resumedOn} /> }} /> : t("dsr.notResumed")}
            </InlineFact>
            {pause.pausedBy && <InlineFact>{personName(pause.pausedBy)}</InlineFact>}
          </InlineFacts>
          {pause.note && <WrittenText>{pause.note}</WrittenText>}
        </ItemLines>
      )}
    />
  );
}

/** The deadline as it stood when the request was closed, when it is not the one the request ends with. */
function hasOtherDeadlineAtClose(request: DataSubjectRequestDetail): boolean {
  return isDsrClosed(request)
    && Boolean(request.effectiveDueOnAtClose)
    && request.effectiveDueOnAtClose !== request.effectiveDueOn;
}

/** Whether the section says more than the day the request came in, which the panel at the top of the page already gives. */
export function hasDeadlineRecord(request: DataSubjectRequestDetail): boolean {
  return request.answeredLate
    || request.extensionApplied
    || request.clockPaused
    || request.pauses.length > 0
    || request.initialDueOn !== request.effectiveDueOn
    || hasOtherDeadlineAtClose(request);
}

export type DsrDetailDeadlineSectionProps = {
  request: DataSubjectRequestDetail;
};

/**
 * Deadline & statutory clock section on the DSR record page (unframed, aligned on the content line).
 * Shows receipt date, initial due date, calendar rule summary, Art. 12(3) extension record,
 * identity-verification pause log, and permanent late mark. The page shows it only when `hasDeadlineRecord`.
 */
export function DsrDetailDeadlineSection({ request }: DsrDetailDeadlineSectionProps) {
  const { t } = useTranslation("privacy");
  const closed = isDsrClosed(request);
  const dueDateForDisplay = closed && request.effectiveDueOnAtClose
    ? request.effectiveDueOnAtClose
    : request.effectiveDueOn;
  const meta = request.clockPaused
    ? t("dsr.clockPausedForVerification")
    : request.extensionApplied
      ? t("dsr.extendedMonths", { count: request.extensionMonths, value: formatInlineCount(request.extensionMonths) })
      : t("dsr.oneMonth");

  const showInitialDue = request.initialDueOn !== request.effectiveDueOn;
  const showPauses = request.clockPaused || request.pauses.length > 0;
  const showDeadlineAtClose = hasOtherDeadlineAtClose(request);

  return (
    <Region title={t("dsr.deadlineAndClock")} headingId={DSR_SECTION_IDS.deadline} isFocusTarget meta={meta}>
      <ContentStack>
        {request.answeredLate && (
          <StatusMark
            form="attention"
            label={t("dsr.permanentlyLate")}
            detail={request.respondedOn
              ? <Trans
                ns="privacy"
                i18nKey="dsr.respondedLate"
                components={{ response: <DateText value={request.respondedOn} />, due: <DateText value={dueDateForDisplay} /> }}
              />
              : t("dsr.lateResponse")}
          />
        )}

        <Facts placement="page">
          <MetadataListItem label={t("dsr.receivedOn")}>
            <DateText value={request.receivedOn} />
          </MetadataListItem>
          {showInitialDue && (
            <MetadataListItem label={t("dsr.initialDue")}>
              <DateText value={request.initialDueOn} />
            </MetadataListItem>
          )}
          {request.extensionApplied && (
            <MetadataListItem label={t("dsr.extension")}>
              {t("dsr.extraMonths", { count: request.extensionMonths, value: formatInlineCount(request.extensionMonths) })}
            </MetadataListItem>
          )}
          {showPauses && (
            <MetadataListItem label={t("dsr.verificationPauses")}>
              {pauseSummaryText(request)}
            </MetadataListItem>
          )}
          {showDeadlineAtClose && request.effectiveDueOnAtClose && (
            <MetadataListItem label={t("dsr.deadlineAtClose")}>
              <DateText value={request.effectiveDueOnAtClose} />
            </MetadataListItem>
          )}
        </Facts>

        {request.extensionApplied && (
          <TightStack>
            <Heading level={3}>{t("dsr.extensionRecord")}</Heading>
            <Facts placement="page">
              <MetadataListItem label={t("dsr.additionalPeriod")}>
                {t("dsr.calendarMonths", { count: request.extensionMonths, value: formatInlineCount(request.extensionMonths) })}
              </MetadataListItem>
              {request.extensionNotifiedOn && (
                <MetadataListItem label={t("dsr.notifiedOn")}>
                  <DateText value={request.extensionNotifiedOn} />
                </MetadataListItem>
              )}
              {request.extendedDueOn && (
                <MetadataListItem label={t("dsr.extendedDue")}>
                  <DateText value={request.extendedDueOn} />
                </MetadataListItem>
              )}
              {request.extensionReason && (
                <MetadataListItem label={t("dsr.reason")}>
                  <WrittenText>{request.extensionReason}</WrittenText>
                </MetadataListItem>
              )}
            </Facts>
          </TightStack>
        )}

        {request.pauses.length > 0 && (
          <TightStack>
            <Heading level={3}>{t("dsr.pauseLog")}</Heading>
            <Rows kind="log" aria-label={t("dsr.identityPauses")}>
              {request.pauses.map((pause) => (
                <PauseEntry key={pause.id} pause={pause} />
              ))}
            </Rows>
          </TightStack>
        )}
      </ContentStack>
    </Region>
  );
}
