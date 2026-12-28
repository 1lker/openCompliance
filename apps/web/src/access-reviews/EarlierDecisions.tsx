import { useTranslation } from "react-i18next";
import { DateText } from "../ui/DateText";
import { InlineFacts } from "../ui/layout";
import { personFact } from "../ui/Person";
import { departureText } from "./accountRisk";
import type { AccessDecision, AccessReviewAccount } from "./transport";

/** Each decision's name in `access-reviews`; a service account gets a new responsible person instead of a change. */
export function decisionKey(decision: AccessDecision, account: AccessReviewAccount): string {
  if (decision === "change") return account.serviceAccount ? "reassign" : "change";
  return decision === "revoke" ? "remove" : "keep";
}

/** The decisions on an account that a later one replaced, oldest first, each with its reason, who made it and when. */
export function EarlierDecisions({ account }: { account: AccessReviewAccount }) {
  const { t } = useTranslation("access-reviews");
  return account.earlierDecisions.map((earlier) => (
    <InlineFacts key={earlier.decidedAt} items={[
      t("earlierDecision", { decision: t(decisionKey(earlier.decision, account)) }),
      earlier.reason && <bdi>{earlier.reason}</bdi>,
      t("decidedByPerson", { person: personFact(earlier.decidedBy) }),
      <DateText value={earlier.decidedAt} />,
      departureText(earlier),
    ]} />
  ));
}
