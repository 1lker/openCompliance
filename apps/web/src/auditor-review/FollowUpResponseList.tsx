import { useTranslation } from "react-i18next";
import { Fragment } from "react";
import { Text } from "@astryxdesign/core/Text";
import { type MemberViewer, useMemberPeople } from "../people/useMemberPeople";
import { DividerRows, IndentedRow, TightStack, TimelineEntry } from "../ui/layout";
import { ReferenceText } from "../ui/ReferenceText";
import { WrittenText } from "../ui/WrittenText";
import { CheckTimestamp } from "../WorkspaceOverview";
import type { FollowUpResponse } from "./types";

export function FollowUpResponseList({ responses, viewer }: { responses: FollowUpResponse[]; viewer: MemberViewer }) {
  const { t } = useTranslation("audit-review");
  const people = useMemberPeople(viewer);
  if (responses.length === 0) return null;
  return (
    <IndentedRow>
      <DividerRows kind="log" aria-label={t("responsesToThisFollowUp")}>
        {responses.map((response) => {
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
                    <ReferenceText value={response.sourceReference} type="supporting" color="secondary" />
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
