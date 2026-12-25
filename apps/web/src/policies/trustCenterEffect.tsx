import { Text } from "@astryxdesign/core/Text";
import { useTranslation } from "react-i18next";
import { i18n } from "../i18n";
import { translate } from "../i18n/policiesRisksChecks";
import type { Policy } from "./transport";

type Published = Pick<Policy, "title" | "trustCenter">;

/** What visitors of the public Trust Center see once this revision takes effect; nothing for a policy it does not show. */
export function TrustCenterEffect({ policy }: { policy: Pick<Policy, "trustCenter"> }) {
  const { t } = useTranslation("policies-risks-checks");
  if (!policy.trustCenter) return null;
  return (
    <Text as="p" color="secondary">
      {t(policy.trustCenter === "automatic" ? "policies.trustCenter.approveAutomatic" : "policies.trustCenter.approveManual")}
    </Text>
  );
}

/** The same for revisions that take effect together, one sentence for each way of publishing among them. */
export function trustCenterEffects(policies: readonly Published[]): string[] {
  const named = (way: Policy["trustCenter"]) => policies.filter((policy) => policy.trustCenter === way).map((policy) => policy.title);
  const list = (titles: string[]) => new Intl.ListFormat(i18n.language).format(titles);
  const automatic = named("automatic");
  const manual = named("manual");
  return [
    ...(automatic.length > 0 ? [translate("policies.trustCenter.batchAutomatic", { titles: list(automatic) })] : []),
    ...(manual.length > 0 ? [translate("policies.trustCenter.batchManual", { titles: list(manual) })] : []),
  ];
}
