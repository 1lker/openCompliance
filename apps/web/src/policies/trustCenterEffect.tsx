import { Text } from "@astryxdesign/core/Text";
import { useTranslation } from "react-i18next";
import { i18n } from "../i18n";
import { translate } from "../i18n/policiesRisksChecks";
import type { Policy } from "./transport";

type Published = Pick<Policy, "title" | "trustCenter">;

/** What the record says about the policy's place on the public Trust Center. */
export const TRUST_CENTER_FACT = {
  automatic: "policies.trustCenter.automatic",
  manual: "policies.trustCenter.manual",
  waiting: "policies.trustCenter.waiting",
  hidden_automatic: "policies.trustCenter.hidden",
  hidden_manual: "policies.trustCenter.hidden",
} as const;
const EFFECT = {
  automatic: "policies.trustCenter.approveAutomatic",
  manual: "policies.trustCenter.approveManual",
  waiting: "policies.trustCenter.approveWaiting",
  hidden_automatic: "policies.trustCenter.approveHidden",
  // Visitors don't see it now either, and this revision waits in the same way.
  hidden_manual: "policies.trustCenter.approveWaiting",
} as const;
const BATCH_EFFECT = {
  automatic: "policies.trustCenter.batchAutomatic",
  manual: "policies.trustCenter.batchManual",
  waiting: "policies.trustCenter.batchWaiting",
  hidden_automatic: "policies.trustCenter.batchHidden",
} as const;

/** What visitors of the public Trust Center see once this revision takes effect; nothing for a policy it does not show. */
export function TrustCenterEffect({ policy }: { policy: Pick<Policy, "trustCenter"> }) {
  const { t } = useTranslation("policies-risks-checks");
  if (!policy.trustCenter) return null;
  return (
    <Text as="p" color="secondary">
      {t(EFFECT[policy.trustCenter])}
    </Text>
  );
}

/** The same for revisions that take effect together, one sentence for each way of publishing among them. */
export function trustCenterEffects(policies: readonly Published[]): string[] {
  const list = new Intl.ListFormat(i18n.language);
  return (["automatic", "hidden_automatic", "manual", "waiting"] as const).flatMap((way) => {
    const titles = policies
      .filter(({ trustCenter }) => (trustCenter === "hidden_manual" ? "waiting" : trustCenter) === way)
      .map((policy) => policy.title);
    return titles.length > 0 ? [translate(BATCH_EFFECT[way], { titles: list.format(titles) })] : [];
  });
}
