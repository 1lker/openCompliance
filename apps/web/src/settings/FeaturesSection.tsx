import { Text } from "@astryxdesign/core/Text";
import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../api";
import { SettingsGroup } from "../ui/layout";
import { ToggleRow, ToggleRows } from "../ui/layout/SettingRow";
import { ConfirmDialog } from "../ui/overlay/Dialogs";
import { RegionSkeleton } from "../ui/states/PageSkeleton";
import { areaLabel, HIDEABLE_AREAS, resolveWorkflowNavGroups, workflowNavGroups, type HideableArea } from "../workspace-nav";
import { areaUseQuery, type AreaUse } from "./areaUse";
import { useAreaSwitch } from "./useAreaSwitch";
import { workspaceBrandQuery } from "./workspaceBrand";
import { useWorkspaceRead } from "./workspaceReads";

const isHideable = (key: string): key is HideableArea => HIDEABLE_AREAS.some((area) => area === key);

const AUDIT_TABS = ["soc2-documents", "questionnaires", "findings"] as const;

/** The features by the menu section they stand in, so a reader finds each where the menu has it: a tab under its page. */
const GROUPS = workflowNavGroups
  .map((group) => ({
    group,
    areas: group.items.flatMap((key) => (key === "audits" ? [...AUDIT_TABS] : [key])).filter(isHideable),
  }))
  .filter(({ areas }) => areas.length > 0);

/**
 * The parts of the app a workspace may do without, one switch each, all on until an administrator turns one off. A
 * feature that is off leaves every member's menu; its pages and records stay, and turning it on brings it back. One
 * that an active framework uses or that has open work asks first and says what it holds.
 */
export function FeaturesSection({ access }: { access: WorkspaceAccess }) {
  const { t, i18n } = useTranslation("workspace-admin");
  const brandQuery = useQuery(workspaceBrandQuery(access));
  const usage = useQuery(areaUseQuery(access));
  const reads = [brandQuery, usage];
  useWorkspaceRead("features", {
    failed: reads.some(({ isError }) => isError),
    hasResult: reads.every(({ data }) => data !== undefined),
    isRetrying: reads.some(({ isError, isFetching }) => isError && isFetching),
    retry: () => { for (const read of reads) if (read.isError) void read.refetch(); },
  });
  const [asked, setAsked] = useState<{ area: HideableArea; use: AreaUse } | null>(null);
  const hidden = brandQuery.data?.hiddenAreas;
  const save = useAreaSwitch(access, hidden ?? []);

  const listed = (names: readonly string[]) => new Intl.ListFormat(i18n.language, { type: "conjunction" }).format(names);
  const work = ({ open, overdue }: AreaUse) => [
    open > 0 && t("areas.open", { count: open }),
    overdue > 0 && t("areas.overdue", { count: overdue }),
  ].filter(Boolean).join(", ");
  const note = (use: AreaUse) => [
    use.frameworks.length > 0 && t("areas.usedBy", { frameworks: listed(use.frameworks) }),
    work(use),
    // Only a feature that is off its menu gets here with a reason: the work came after it was taken off.
    use.blocked && t(`areas.waiting.${use.blocked}`),
  ].filter(Boolean).join(" · ") || undefined;

  function change(area: HideableArea, shown: boolean) {
    // One write at a time: each sends the whole list, so a second change waits for the first to answer.
    if (save.isPending) return;
    const use = usage.data?.[area];
    if (!shown && use && (use.frameworks.length > 0 || use.open > 0)) setAsked({ area, use });
    else save.mutate({ areas: [area], shown });
  }

  // A switch drawn before the saved choice is read would say that every feature is in the menu.
  if (!hidden) {
    return brandQuery.isPending ? <RegionSkeleton label={t("areas.loading")} rows={HIDEABLE_AREAS.length} /> : null;
  }

  return (
    <>
      {GROUPS.map(({ group, areas }, index) => (
        // What taking a feature off does is said once, behind the first heading.
        <SettingsGroup key={group.id} title={group.title} description={index === 0 ? t("areas.hint") : undefined}>
          <ToggleRows aria-label={group.title}>
            {areas.map((area) => {
              const use = usage.data?.[area];
              const isOn = save.isPending && save.variables.areas.includes(area)
                ? save.variables.shown
                : !hidden.includes(area);
              const isHeld = isOn && Boolean(use?.blocked);
              return (
                <ToggleRow
                  key={area}
                  title={areaLabel(area)}
                  description={t(`areas.about.${area}`)}
                  note={isHeld && use?.blocked ? t(`areas.blocked.${use.blocked}`) : use && note(use)}
                  checked={isOn}
                  // What a feature holds is known before it can be turned off; turning one on never waits for it.
                  disabled={isHeld || (isOn && !use)}
                  onChange={(shown) => change(area, shown)}
                />
              );
            })}
          </ToggleRows>
        </SettingsGroup>
      ))}
      <SettingsGroup title={t("areas.always")}>
        <Text color="secondary">
          {listed(resolveWorkflowNavGroups(access, undefined, { hiddenAreas: HIDEABLE_AREAS })
            .flatMap(({ items }) => items.map(({ label }) => label)))}
        </Text>
      </SettingsGroup>
      <ConfirmDialog
        isOpen={asked !== null}
        onClose={() => setAsked(null)}
        title={asked ? t("areas.ask", { area: areaLabel(asked.area) }) : ""}
        description={t("areas.askBody")}
        facts={asked ? [
          ...asked.use.frameworks.length > 0 ? [{ label: t("areas.usedFor"), value: listed(asked.use.frameworks) }] : [],
          ...asked.use.open > 0 ? [{ label: t("areas.work"), value: work(asked.use) }] : [],
          { label: t("areas.kept"), value: t("areas.keptValue") },
        ] : undefined}
        actionLabel={t("areas.turnOff")}
        actionVariant="primary"
        cancelLabel={t("areas.keepOn")}
        onConfirm={() => {
          if (asked) save.mutate({ areas: [asked.area], shown: false });
          setAsked(null);
        }}
      />
    </>
  );
}
