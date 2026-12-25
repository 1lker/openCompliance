import { Button } from "@astryxdesign/core/Button";
import { CheckboxList, CheckboxListItem } from "@astryxdesign/core/CheckboxList";
import { Heading } from "@astryxdesign/core/Heading";
import { Text } from "@astryxdesign/core/Text";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import { useIsNarrow } from "../ui/breakpoints";
import { DescriptionTip } from "../ui/DescriptionTip";
import { formatCount } from "../ui/format";
import { Actions, ContentStack, InlineRow, TightStack } from "../ui/layout";
import { WrittenText } from "../ui/WrittenText";
import { personName } from "../ui/personName";
import type { CarriedRequest } from "./carryOver";

/** The requests of the earlier engagement a new one asks again. All are chosen until the operator leaves some out. */
export function CarriedRequestsSection({ requests, chosen, disabled, onChange }: {
  requests: readonly CarriedRequest[];
  chosen: readonly string[];
  disabled: boolean;
  onChange: (ids: string[]) => void;
}) {
  const { t: auditT } = useTranslation("audit-engagements");
  const narrow = useIsNarrow();
  const [open, setOpen] = useState(false);

  /** The owner a request starts with; the summary under the earlier audit names those who can no longer answer. */
  function ownerLine({ owner, ownerAnswers }: CarriedRequest) {
    return owner && ownerAnswers ? auditT("ownerName", { name: personName(owner) }) : auditT("noOwner");
  }

  return (
    <ContentStack as="section" aria-labelledby="engagement-requests-heading">
      <InlineRow justify="between" {...(!narrow && { wrap: "nowrap", fill: "start" })}>
        <TightStack>
          <InlineRow>
            <Heading id="engagement-requests-heading" level={3} accessibilityLevel={2}>{auditT("requests")}</Heading>
            <DescriptionTip title={auditT("requests")} description={auditT("theNewAuditTeamReadsTheirTextsAsTheyStand")} />
          </InlineRow>
          <Text as="p" color="secondary">
            {auditT("chosenOfTotalAskedAgain", { chosen: formatCount(chosen.length), total: formatCount(requests.length) })}
          </Text>
        </TightStack>
        <Actions stretchBelow="narrow">
          <Button
            type="button"
            label={open ? auditT("hideRequests") : auditT("chooseRequests")}
            variant="secondary"
            aria-expanded={open}
            aria-controls={open ? "create-engagement-request-choices" : undefined}
            isDisabled={disabled}
            onClick={() => setOpen((shown) => !shown)}
          />
        </Actions>
      </InlineRow>
      {open && (
        <ContentStack id="create-engagement-request-choices">
          <InlineRow>
            <Button label={auditT("selectAll")} variant="ghost" isDisabled={disabled || chosen.length === requests.length}
              onClick={() => onChange(requests.map(({ id }) => id))} />
            <Button label={auditT("clear")} variant="ghost" isDisabled={disabled || chosen.length === 0}
              onClick={() => onChange([])} />
          </InlineRow>
          <CheckboxList label={auditT("requests")} isLabelHidden isDisabled={disabled} value={[...chosen]} onChange={onChange}>
            {requests.map((request) => (
              <CheckboxListItem key={request.id} value={request.id} align="first-line"
                label={<Text as="span" weight="semibold" dir="auto">{request.title}</Text>}
                description={(
                  <TightStack>
                    {request.detail && <WrittenText color="secondary" dir="auto">{request.detail}</WrittenText>}
                    <Text type="supporting" color="secondary">{ownerLine(request)}</Text>
                  </TightStack>
                )} />
            ))}
          </CheckboxList>
        </ContentStack>
      )}
    </ContentStack>
  );
}
