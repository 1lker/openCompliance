import { Code } from "@astryxdesign/core/Code";
import { Link } from "@astryxdesign/core/Link";
import { Fragment } from "react";
import { Text } from "@astryxdesign/core/Text";
import { type MemberViewer, useMemberPeople } from "../people/useMemberPeople";
import { BreakAtSeparators } from "../ui/BreakAtSeparators";
import { DividerRows, IndentedRow, TightStack, TimelineEntry } from "../ui/layout";
import { WrittenText } from "../ui/WrittenText";
import { CheckTimestamp } from "../WorkspaceOverview";
import { safeExternalReferenceHref } from "./selectors";
import type { FollowUpResponse } from "./types";

export function FollowUpResponseList({ responses, viewer }: { responses: FollowUpResponse[]; viewer: MemberViewer }) {
  const people = useMemberPeople(viewer);
  if (responses.length === 0) return null;
  return (
    <IndentedRow>
      <DividerRows kind="log" aria-label="Responses to this follow-up">
        {responses.map((response) => {
          const safeHref = response.sourceReference
            ? safeExternalReferenceHref(response.sourceReference)
            : undefined;
          return (
            <TimelineEntry
              key={response.id}
              title="Operator response"
              meta={[
                <Fragment key="by">{people(response.author)}</Fragment>,
                <CheckTimestamp key="at" value={response.recordedAt} />,
              ]}
            >
              <TightStack>
                <WrittenText as="p">{response.note}</WrittenText>
                {response.sourceReference && (
                  <Text as="p" type="supporting" color="secondary">
                    Source reference:{" "}
                    {safeHref ? (
                      <Link
                        href={safeHref}
                        target="_blank"
                        rel="noopener noreferrer"
                        hasUnderline
                      >
                        <BreakAtSeparators value={response.sourceReference} />
                      </Link>
                    ) : (
                      <Code size="inherit">
                        <BreakAtSeparators value={response.sourceReference} />
                      </Code>
                    )}
                  </Text>
                )}
              </TightStack>
            </TimelineEntry>
          );
        })}
      </DividerRows>
    </IndentedRow>
  );
}
