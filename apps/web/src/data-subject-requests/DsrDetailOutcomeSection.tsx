import { Button } from "@astryxdesign/core/Button";
import { Divider } from "@astryxdesign/core/Divider";
import { EmptyState } from "@astryxdesign/core/EmptyState";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { ActionRegion } from "../ui/ActionRegion";
import { DateText } from "../ui/DateText";
import { Identifier } from "../ui/Identifier";
import { Panel } from "../ui/Panel";
import { Person } from "../ui/Person";
import { StatusMark } from "../ui/status/StatusMark";
import { WrittenText } from "../ui/WrittenText";
import { DsrOutcomeText } from "./DsrStatus";
import type { DataSubjectRequestDetail } from "./types";

const DIGEST_LIKE = /^(sha256:|[0-9a-f]{32,})/i;

export type DsrDetailOutcomeSectionProps = {
  request: DataSubjectRequestDetail;
  canManage: boolean;
  narrow: boolean;
  showHeadingAction: boolean;
  onRecordResponse: () => void;
};

/**
 * Outcome & response section: final outcome, response date, permanent timeliness result,
 * refusal reason and legal basis (when refused), and response evidence reference.
 */
export function DsrDetailOutcomeSection({
  request,
  canManage,
  narrow,
  showHeadingAction,
  onRecordResponse,
}: DsrDetailOutcomeSectionProps) {
  const closed = request.outcome !== null;
  const meta = closed
    ? request.answeredLate
      ? "Closed late"
      : "Closed on time"
    : "Open";

  const actions = canManage && !closed && showHeadingAction ? (
    <Button
      label="Record response"
      variant="secondary"
      isDisabled={request.clockPaused}
      onClick={onRecordResponse}
    />
  ) : undefined;

  return (
    <ActionRegion title="Outcome and response" meta={meta} actions={actions}>
      <Panel>
        {!closed || !request.outcome ? (
          <EmptyState
            isCompact
            headingLevel={3}
            title="No response recorded yet"
            description={
              request.clockPaused
                ? "Resume the identity-verification pause before recording the final response."
                : canManage
                  ? "Record the outcome, response date, and evidence reference once the requester has been answered."
                  : "No final response has been recorded for this request yet."
            }
            actions={canManage && !request.clockPaused
              ? <Button label="Record response" variant="secondary" onClick={onRecordResponse} />
              : undefined}
          />
        ) : (
          <VStack gap={4}>
            <MetadataList
              orientation={narrow ? "vertical" : "horizontal"}
              columns={narrow ? undefined : "multi"}
              label={narrow ? { position: "top" } : undefined}
            >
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
                    <Text type="body">{request.responseEvidenceRef}</Text>
                  )
                ) : (
                  <Text type="body" color="secondary">None recorded</Text>
                )}
              </MetadataListItem>
            </MetadataList>

            {request.outcome === "refused" && (request.refusalReason || request.refusalLegalBasis) && (
              <>
                <Divider />
                <MetadataList orientation="vertical" label={{ position: narrow ? "top" : "start" }}>
                  {request.refusalLegalBasis && (
                    <MetadataListItem label="Legal basis">
                      {request.refusalLegalBasis}
                    </MetadataListItem>
                  )}
                  {request.refusalReason && (
                    <MetadataListItem label="Refusal reason">
                      <WrittenText type="body">{request.refusalReason}</WrittenText>
                    </MetadataListItem>
                  )}
                </MetadataList>
              </>
            )}
          </VStack>
        )}
      </Panel>
    </ActionRegion>
  );
}
