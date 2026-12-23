import { useTranslation } from "react-i18next";
import { InlineFacts, ListRow, Rows } from "../ui/layout";
import { accountRisk } from "./accountRisk";
import { accountLabel, memberRole, systemName } from "./accountText";
import type { AccessReview, AccessReviewAccount } from "./transport";

/** The accounts one decision is about to cover, each with what it holds and what is not known about it. */
export function DecidedAccounts({ review, accounts }: { review: AccessReview; accounts: readonly AccessReviewAccount[] }) {
  const { t } = useTranslation("access-reviews");
  const isMembers = review.source === "workspace_members";
  return (
    <Rows kind="log" aria-label={t("accounts")}>
      {accounts.map((account) => (
        <ListRow key={account.id} wrapMeta
          title={accountLabel(review, account)}
          meta={(
            <InlineFacts items={[
              account.provider && systemName(account.provider),
              account.role && <bdi>{isMembers ? memberRole(account.role) : account.role}</bdi>,
              account.groups?.length ? <bdi>{account.groups.join(", ")}</bdi> : null,
              ...accountRisk(account, review).missing.map(({ text }) => text),
            ]} />
          )}
        />
      ))}
    </Rows>
  );
}
