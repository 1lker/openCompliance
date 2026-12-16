import { useTranslation } from "react-i18next";
import { Fragment } from "react";
import { Text } from "@astryxdesign/core/Text";
import { type MemberViewer, useMemberPeople } from "../people/useMemberPeople";
import { BreakAtSeparators } from "../ui/BreakAtSeparators";
import { DividerRows, IndentedRow, MachineText, TightStack, TimelineEntry } from "../ui/layout";
import { WrittenText } from "../ui/WrittenText";
import { CheckTimestamp } from "../WorkspaceOverview";
import { safeExternalReferenceHref } from "./selectors";
import type { FollowUpResponse } from "./types";
import { TextLink } from "../ui/layout/TextLink";

export function FollowUpResponseList({ responses, viewer }: { responses: FollowUpResponse[]; viewer: MemberViewer }) {
  const { t } = useTranslation("audit-review");
  const people = useMemberPeople(viewer);
  if (responses.length === 0) return null;
  return (
    <IndentedRow>
      <DividerRows kind="log" aria-label={t("responsesToThisFollowUp")}>
        {responses.map((response) => {
          const safeHref = response.sourceReference
            ? safeExternalReferenceHref(response.sourceReference)
            : undefined;
          return (
            <TimelineEntry
              key={response.id}
              title={t("operatorResponse")}
              meta={[
                <Fragment key="by">{people(response.author)}</Fragment>,
                <CheckTimestamp key="at" value={response.recordedAt} />,
              ]}
            >
              <TightStack>
                <WrittenText as="p">{response.note}</WrittenText>
                {response.sourceReference && (
                  <Text as="p" type="supporting" color="secondary">
                    {t("sourceReference")}{" "}
                    {safeHref ? (
                      <TextLink
                        href={safeHref}
                        target="_blank"
                        rel="noopener noreferrer"
                      >
                        <BreakAtSeparators value={response.sourceReference} />
                      </TextLink>
                    ) : (
                      <MachineText type="supporting" color="secondary">
                        <BreakAtSeparators value={response.sourceReference} />
                      </MachineText>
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
