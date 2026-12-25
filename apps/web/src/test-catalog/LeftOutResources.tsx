import { useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../api";
import { assetHref } from "../assets/route";
import { DateText } from "../ui/DateText";
import { InlineFacts } from "../ui/layout";
import { DecisionGroup } from "../ui/layout/DecisionRows";
import { ProofRow } from "../ui/layout/ProofRows";
import { personName } from "../ui/Person";
import { WrittenText } from "../ui/WrittenText";
import { lacksViewCapability } from "../workspace-session/capabilities";
import type { LeftOutResource } from "./applicability";

/** How many rows show before the rest is one press away. */
const PREVIEW_ROWS = 5;

/**
 * What a test did not judge because a member left it out, counted apart from its results: each resource with the
 * reason and who decided. An auditor reads the same, without the way to the asset, and beside a redacted copy without
 * the name and the reason.
 */
export function LeftOutResources({ resources, access }: { resources: readonly LeftOutResource[]; access?: WorkspaceAccess }) {
  const { t } = useTranslation("security-operations");
  if (resources.length === 0) return null;
  const opensAssets = access?.role === "operator" && !lacksViewCapability(access, "assets");
  return (
    <DecisionGroup title={t("applicability.leftOut")} count={resources.length} hint={t("applicability.leftOutHint")} preview={PREVIEW_ROWS}>
      {resources.map((resource) => (
        <ProofRow
          key={resource.assetId}
          tone="idle"
          title={resource.name}
          detail={<InlineFacts items={[resource.service, resource.region].filter(Boolean)} />}
          body={resource.reason && <WrittenText as="p">{resource.reason}</WrittenText>}
          state={<InlineFacts items={[personName(resource.decidedBy), <DateText key="at" value={resource.decidedAt} />]} />}
          href={opensAssets ? assetHref(resource.assetId, null) : undefined}
        />
      ))}
    </DecisionGroup>
  );
}
