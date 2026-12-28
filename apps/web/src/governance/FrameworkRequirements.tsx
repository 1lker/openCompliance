import { Text } from "@astryxdesign/core/Text";
import { useQueries } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../api";
import { listControlRequirements, requirementKey, type ControlRequirement } from "../controls/controlRequirementTransport";
import { frameworkGroup } from "../framework-packs/frameworkFamilies";
import { packHref } from "../framework-packs/pack-display";
import { sessionScopeKey } from "../shared/access";
import { CommaList, InlineFacts, PageFailure, RequirementCode, TextLink } from "../ui/layout";
import { RecordText } from "../ui/layout/RecordTexts";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import type { Named } from "./api";

// Resolve live mappings on the operator record only. A shared revision grants no access to a control.
export function FrameworkRequirements({ access, controls }: { access: WorkspaceAccess; controls: Named[] }) {
  const { t } = useTranslation("controls-frameworks");
  const reads = useQueries({
    queries: controls.map(control => ({
      queryKey: ["governance", ...sessionScopeKey(access), "requirements", control.id],
      queryFn: ({ signal }: { signal: AbortSignal }) => listControlRequirements(access, control.id, signal),
      staleTime: 0,
    })),
  });
  if (!reads.length) return null;
  const groups = new Map<string, { name: string; items: Map<string, ControlRequirement> }>();
  for (const read of reads) {
    if (read.isError) return <RecordText label={t("frameworkRequirements")}><PageFailure kind="load"
      title={t("couldNotLoadFrameworkRequirements")} onRetry={() => void read.refetch()} /></RecordText>;
    if (!read.data) return <RecordText label={t("frameworkRequirements")}>
      <RegionSkeleton label={t("loadingFrameworkRequirements")} rows={1} /></RecordText>;
    for (const item of read.data) {
      if (!item.packActive || item.superseded) continue;
      const family = item.origin === "shipped" ? frameworkGroup(item.framework, item.packName)
        : { key: item.framework, name: item.packName };
      const key = item.origin + "/" + family.key;
      const group = groups.get(key) ?? { name: family.name, items: new Map<string, ControlRequirement>() };
      group.items.set(requirementKey(item), item);
      groups.set(key, group);
    }
  }
  return <RecordText label={t("frameworkRequirements")}>
    {groups.size === 0 && <Text color="secondary">{t("noRequirementsMapped")}</Text>}
    {[...groups].map(([key, group]) => <InlineFacts key={key} tone="body" items={[
      group.name,
      <CommaList key="codes">{[...group.items]
        .sort(([, a], [, b]) => a.requirementIdentifier.localeCompare(b.requirementIdentifier, undefined, { numeric: true }))
        .map(([id, item]) => (
          <TextLink key={id} href={packHref(item, item.requirementIdentifier)}>
            <RequirementCode>{item.requirementIdentifier}</RequirementCode>
          </TextLink>
        ))}</CommaList>,
    ]} />)}
  </RecordText>;
}
