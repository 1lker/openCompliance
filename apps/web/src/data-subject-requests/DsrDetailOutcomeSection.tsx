import { Button } from "@astryxdesign/core/Button";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { DateText } from "../ui/DateText";
import { Identifier } from "../ui/Identifier";
import { ContentStack, Facts, Region } from "../ui/layout";
import { Person } from "../ui/Person";
import { StatusMark } from "../ui/status/StatusMark";
import { WrittenText } from "../ui/WrittenText";
import { DsrOutcomeText } from "./DsrStatus";
import { openSystemTaskCount } from "./format";
import type { DataSubjectRequestDetail } from "./types";

const DIGEST_LIKE = /^(sha256:|[0-9a-f]{32,})/i;

export type DsrDetailOutcomeSectionProps = {
  request: DataSubjectRequestDetail;
  canManage: boolean;
  showHeadingAction: boolean;
  onRecordResponse: () => void;
};

/**
 * Outcome & response section (unframed, aligned on the left content line): final outcome,
 * response date, permanent timeliness result, refusal reason and legal basis, and evidence reference.
 */
export function DsrDetailOutcomeSection({
  request,
  canManage,
  showHeadingAction,
  onRecordResponse,
}: DsrDetailOutcomeSectionProps) {
  const closed = request.outcome !== null;
  const openTasks = openSystemTaskCount(request);
  const blocked = request.clockPaused || openTasks > 0;
  const meta = closed
    ? request.answeredLate
      ? "Closed late"
      : "Closed on time"
    : "Open";

  const actions = canManage && !closed && !blocked && showHeadingAction ? (
    <Button
      label="Record response"
      variant="secondary"
      onClick={onRecordResponse}
    />
  ) : undefined;

  return (
    <Region title="Outcome and response" meta={meta} actions={actions}>
      {!closed || !request.outcome ? (
        <EmptyState
          isCompact
          headingLevel={3}
          title="No response recorded yet"
          description={
            request.clockPaused
              ? "Resume the identity-verification pause before recording the final response."
              : openTasks > 0
                ? openTasks === 1
                  ? "Close the remaining open system remediation task before recording the final response."
                  : `Close all ${openTasks} open system remediation tasks before recording the final response.`
                : canManage
                  ? "Record the outcome, response date, and evidence reference once the requester has been answered."
                  : "No final response has been recorded for this request yet."
          }
          actions={canManage && !blocked && !showHeadingAction
            ? <Button label="Record response" variant="secondary" onClick={onRecordResponse} />
            : undefined}
        />
      ) : (
        <ContentStack>
          <Facts placement="page">
            <MetadataListItem label="Outcome">
              <DsrOutcomeText outcome={request.outcome} />
            </MetadataListItem>
            <MetadataListItem label="Response date">
              {request.respondedOn ? <DateText value={request.respondedOn} /> : "Not recorded"}
            </MetadataListItem>
            <MetadataListItem label="Timeliness">
              <StatusMark
                form={request.answeredLate ? "attention" : "done"}
                label={request.answeredLate ? "Answered late" : "Answered on time"}
              />
            </MetadataListItem>
            <MetadataListItem label="Closed by">
              <Person person={request.closedBy} />
            </MetadataListItem>
            <MetadataListItem label="Evidence reference">
              {request.responseEvidenceRef ? (
                DIGEST_LIKE.test(request.responseEvidenceRef) ? (
                  <Identifier value={request.responseEvidenceRef} label="response evidence reference" />
                ) : (
                  <Text>{request.responseEvidenceRef}</Text>
                )
              ) : (
                <Text color="secondary">None recorded</Text>
              )}
            </MetadataListItem>
          </Facts>

          {request.outcome === "refused" && (request.refusalReason || request.refusalLegalBasis) && (
            <Facts placement="peek">
              {request.refusalLegalBasis && (
                <MetadataListItem label="Legal basis">
                  {request.refusalLegalBasis}
                </MetadataListItem>
              )}
              {request.refusalReason && (
                <MetadataListItem label="Refusal reason">
                  <WrittenText>{request.refusalReason}</WrittenText>
                </MetadataListItem>
              )}
            </Facts>
          )}
        </ContentStack>
      )}
    </Region>
  );
}
