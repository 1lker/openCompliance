import { Code } from "@astryxdesign/core/Code";
import { Link } from "@astryxdesign/core/Link";
import { ListItem } from "@astryxdesign/core/List";
import { Text } from "@astryxdesign/core/Text";
import { type MemberViewer, useMemberPeople } from "../people/useMemberPeople";
import { BreakAtSeparators } from "../ui/BreakAtSeparators";
import { IndentedRow, InlineRow, Rows, TightStack } from "../ui/layout";
import { WrittenText } from "../ui/WrittenText";
import { CheckTimestamp } from "../WorkspaceOverview";
import { safeExternalReferenceHref } from "./selectors";
import type { FollowUpResponse } from "./types";

export function FollowUpResponseList({ responses, viewer }: { responses: FollowUpResponse[]; viewer: MemberViewer }) {
  const people = useMemberPeople(viewer);
  if (responses.length === 0) return null;
  return (
    <IndentedRow>
      <Rows kind="log">
        {responses.map((response) => {
          const safeHref = response.sourceReference
            ? safeExternalReferenceHref(response.sourceReference)
            : undefined;
          return (
            <ListItem
              key={response.id}
              align="start"
              label={
                <InlineRow>
                  <Text as="span" type="label" weight="semibold">Operator response</Text>
                  {people(response.author)}
                  <Text as="span" type="supporting" color="secondary" hasTabularNumbers>
                    <CheckTimestamp value={response.recordedAt} />
                  </Text>
                </InlineRow>
              }
              description={
                <TightStack as="span">
                  <WrittenText as="span" color="primary">
                    {response.note}
                  </WrittenText>
                  {response.sourceReference && (
                    <Text as="span" type="supporting" color="secondary">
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
              }
            />
          );
        })}
      </Rows>
    </IndentedRow>
  );
}
