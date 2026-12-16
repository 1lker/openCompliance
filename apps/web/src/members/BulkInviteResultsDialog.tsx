import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { CheckboxInput } from "@astryxdesign/core/CheckboxInput";
import { Text } from "@astryxdesign/core/Text";
import { useState } from "react";
import { ItemLines, SecretCard, TightStack } from "../ui/layout";
import { OneTimeValueField } from "../ui/OneTimeValueField";
import { InfoDialog } from "../ui/overlay/Dialogs";
import { signInLink } from "../workspace-session/signInLink";
import type { InvitedPerson } from "./bulkInvite";
import type { OneTimeCode } from "./transport";

const COPY_FAILED_MESSAGE = "Could not copy the link. Select it and copy it manually.";

/** What happened to one person of a bulk invitation. */
export type BulkInviteOutcome =
  | { person: InvitedPerson; kind: "emailed" }
  | { person: InvitedPerson; kind: "link"; code: OneTimeCode; emailFailure?: string }
  | { person: InvitedPerson; kind: "added" }
  | { person: InvitedPerson; kind: "failed"; message: string }
  | { person: InvitedPerson; kind: "not_tried" };

function plural(count: number, one: string, many: string) {
  return `${count} ${count === 1 ? one : many}`;
}

/**
 * The result of adding several people at once: who was emailed their invitation, whose link must be sent by hand
 * (shown here once), and who was not added, with why.
 */
export default function BulkInviteResultsDialog({ outcomes, onClose }: { outcomes: BulkInviteOutcome[]; onClose: () => void }) {
  const [stored, setStored] = useState(false);
  const added = outcomes.filter((outcome) => outcome.kind !== "failed" && outcome.kind !== "not_tried");
  const emailed = outcomes.filter((outcome) => outcome.kind === "emailed");
  const links = outcomes.flatMap((outcome) => outcome.kind === "link" ? [outcome] : []);
  const failed = outcomes.flatMap((outcome) => outcome.kind === "failed" ? [outcome] : []);
  const notTried = outcomes.filter((outcome) => outcome.kind === "not_tried");
  const mustStore = links.length > 0;
  return (
    <InfoDialog
      title={`${plural(added.length, "member", "members")} added`}
      purpose="required"
      hasHeaderClose={false}
      onClose={() => undefined}
      footer={<Button label="Done" variant={!mustStore || stored ? "primary" : "secondary"} isDisabled={mustStore && !stored} onClick={onClose} />}
    >
      {emailed.length > 0 && (
        <Text as="p" color="secondary">
          {plural(emailed.length, "invitation was", "invitations were")} emailed.
        </Text>
      )}
      {failed.length + notTried.length > 0 && (
        <TightStack>
          <Text as="p" weight="medium">Not added</Text>
          <ItemLines>
            {failed.map((outcome) => (
              <Text key={outcome.person.email} type="supporting"><bdi>{outcome.person.email}</bdi>: {outcome.message}</Text>
            ))}
            {notTried.map((outcome) => (
              <Text key={outcome.person.email} type="supporting"><bdi>{outcome.person.email}</bdi>: Not tried. Add them again.</Text>
            ))}
          </ItemLines>
        </TightStack>
      )}
      {mustStore && (
        <>
          <Banner
            status="warning"
            title={links.length === 1 ? "This link is shown only once" : "These links are shown only once"}
            description="Send each person their link through a private channel. Each link works once, for 7 days."
          />
          {links.map((outcome) => (
            <SecretCard key={outcome.person.email}>
              <OneTimeValueField
                value={signInLink(outcome.code.code)}
                label={`Invitation link for ${outcome.person.name} (${outcome.person.email})`}
                copyLabel="Copy link"
                copiedAnnouncement="Link copied"
                copyFailedMessage={COPY_FAILED_MESSAGE}
              />
              {outcome.emailFailure && <Text type="supporting" color="secondary">{outcome.emailFailure}</Text>}
            </SecretCard>
          ))}
          <CheckboxInput label={links.length === 1 ? "I copied this link" : "I copied these links"} value={stored} onChange={setStored} />
        </>
      )}
    </InfoDialog>
  );
}
