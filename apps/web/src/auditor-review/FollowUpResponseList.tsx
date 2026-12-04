import { Code } from "@astryxdesign/core/Code";
import { HStack } from "@astryxdesign/core/HStack";
import { Link } from "@astryxdesign/core/Link";
import { List, ListItem } from "@astryxdesign/core/List";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { type MemberViewer, useMemberPeople } from "../people/useMemberPeople";
import { CheckTimestamp } from "../WorkspaceOverview";
import { safeExternalReferenceHref } from "./selectors";
import type { FollowUpResponse } from "./types";

export function FollowUpResponseList({ responses, viewer }: { responses: FollowUpResponse[]; viewer: MemberViewer }) {
  const people = useMemberPeople(viewer);
  if (responses.length === 0) return null;
  return (
    <div className="auditor-followup-responses">
      <List density="compact" hasDividers edge="flush">
        {responses.map((response) => {
          const safeHref = response.sourceReference
            ? safeExternalReferenceHref(response.sourceReference)
            : undefined;
          return (
            <ListItem
              key={response.id}
              align="start"
              label={
                <HStack as="span" gap={2} wrap="wrap" vAlign="center">
                  <Text as="span" type="label" weight="semibold">Operator response</Text>
                  {people(response.authorMemberId)}
                  <Text as="span" type="supporting" color="secondary" hasTabularNumbers>
                    <CheckTimestamp value={response.recordedAt} />
                  </Text>
                </HStack>
              }
              description={
                <VStack as="span" gap={1}>
                  <Text as="span" color="primary" className="auditor-prose">
                    {response.note}
                  </Text>
                  {response.sourceReference && (
                    <Text as="span" type="supporting" color="secondary">
                      Source reference:{" "}
                      {safeHref ? (
                        <Link
                          href={safeHref}
                          target="_blank"
                          rel="noopener noreferrer"
                          hasUnderline
                          className="auditor-source-link"
                        >
                          {response.sourceReference}
                        </Link>
                      ) : (
                        <Code size="inherit" className="auditor-source-code">
                          {response.sourceReference}
                        </Code>
                      )}
                    </Text>
                  )}
                </VStack>
              }
            />
          );
        })}
      </List>
    </div>
  );
}
