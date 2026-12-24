import { useTranslation } from "react-i18next";
import { formatInlineCount } from "../i18n/workspaceAdmin";
import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { CheckboxInput } from "@astryxdesign/core/CheckboxInput";
import { Text } from "@astryxdesign/core/Text";
import { useState } from "react";
import { ItemLines, SecretCard, TightStack } from "../ui/layout";
import { OneTimeValueField } from "../ui/OneTimeValueField";
import { InfoDialog } from "../ui/overlay/Dialogs";
import { signInLink } from "../workspace-session/signInLink";
import { LocalAddressBanner } from "./LocalAddressBanner";
import type { InvitedPerson } from "./bulkInvite";
import type { OneTimeCode } from "./transport";

/** What happened to one person of a bulk invitation. */
export type BulkInviteOutcome =
  | { person: InvitedPerson; kind: "emailed" }
  | { person: InvitedPerson; kind: "link"; code: OneTimeCode; emailFailureKey?: string }
  | { person: InvitedPerson; kind: "added" }
  | { person: InvitedPerson; kind: "failed"; messageKey: string }
  | { person: InvitedPerson; kind: "not_tried" };

/**
 * The result of adding several people at once: who was emailed their invitation, whose link must be sent by hand
 * (shown here once), and who was not added, with why.
 */
export default function BulkInviteResultsDialog({ outcomes, onClose }: { outcomes: BulkInviteOutcome[]; onClose: () => void }) {
  const { t } = useTranslation("workspace-admin");
  const [stored, setStored] = useState(false);
  const added = outcomes.filter((outcome) => outcome.kind !== "failed" && outcome.kind !== "not_tried");
  const emailed = outcomes.filter((outcome) => outcome.kind === "emailed");
  const links = outcomes.flatMap((outcome) => outcome.kind === "link" ? [outcome] : []);
  const failed = outcomes.flatMap((outcome) => outcome.kind === "failed" ? [outcome] : []);
  const notTried = outcomes.filter((outcome) => outcome.kind === "not_tried");
  const mustStore = links.length > 0;
  return (
    <InfoDialog
      title={t("members.bulk.added", { count: added.length, value: formatInlineCount(added.length) })}
      purpose="required"
      hasHeaderClose={false}
      onClose={() => undefined}
      footer={<Button label={t("members.done")} variant={!mustStore || stored ? "primary" : "secondary"} isDisabled={mustStore && !stored} onClick={onClose} />}
      confirmation={mustStore && <CheckboxInput label={t("members.bulk.copied", { count: links.length })} value={stored} onChange={setStored} />}
    >
      {emailed.length > 0 && (
        <Text as="p" color="secondary">
          {t("members.bulk.emailed", { count: emailed.length, value: formatInlineCount(emailed.length) })}
        </Text>
      )}
      {failed.length + notTried.length > 0 && (
        <TightStack>
          <Text as="p" weight="medium">{t("members.bulk.notAdded")}</Text>
          <ItemLines>
            {failed.map((outcome) => (
              <Text key={outcome.person.email} type="supporting"><bdi>{outcome.person.email}</bdi>: {t(outcome.messageKey)}</Text>
            ))}
            {notTried.map((outcome) => (
              <Text key={outcome.person.email} type="supporting"><bdi>{outcome.person.email}</bdi>: {t("members.bulk.notTried")}</Text>
            ))}
          </ItemLines>
        </TightStack>
      )}
      {mustStore && (
        <>
          <Banner
            status="warning"
            title={t("members.bulk.linkOnce", { count: links.length })}
            description={t("members.bulk.sendHint")}
          />
          <LocalAddressBanner />
          {links.map((outcome) => (
            <SecretCard key={outcome.person.email}>
              <OneTimeValueField
                value={signInLink(outcome.code.code)}
                label={t("members.bulk.address", { name: outcome.person.name, email: outcome.person.email })}
                copyLabel={t("members.copyLink")}
                copiedAnnouncement={t("members.linkCopied")}
                copyFailedMessage={t("members.copyFailure")}
              />
              {outcome.emailFailureKey && <Text type="supporting" color="secondary">{t(outcome.emailFailureKey)}</Text>}
            </SecretCard>
          ))}
        </>
      )}
    </InfoDialog>
  );
}
