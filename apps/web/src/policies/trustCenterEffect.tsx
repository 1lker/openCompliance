import { Text } from "@astryxdesign/core/Text";
import { useTranslation } from "react-i18next";
import { i18n } from "../i18n";
import { translate } from "../i18n/policiesRisksChecks";
import type { Policy } from "./transport";

type Published = Pick<Policy, "title" | "trustCenter">;

const EFFECT = {
  automatic: "policies.trustCenter.approveAutomatic",
  manual: "policies.trustCenter.approveManual",
  waiting: "policies.trustCenter.approveWaiting",
} as const;
const BATCH_EFFECT = {
  automatic: "policies.trustCenter.batchAutomatic",
  manual: "policies.trustCenter.batchManual",
  waiting: "policies.trustCenter.batchWaiting",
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
  return (["automatic", "manual", "waiting"] as const).flatMap((way) => {
    const titles = policies.filter((policy) => policy.trustCenter === way).map((policy) => policy.title);
    return titles.length > 0 ? [translate(BATCH_EFFECT[way], { titles: list.format(titles) })] : [];
  });
}
