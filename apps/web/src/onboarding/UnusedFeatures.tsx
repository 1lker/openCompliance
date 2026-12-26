import { Button } from "@astryxdesign/core/Button";
import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../api";
import { suggestedFrameworks } from "../program-profile/options";
import type { ProgramAnswers } from "../program-profile/transport";
import { areaUseQuery } from "../settings/areaUse";
import { useAreaSwitch } from "../settings/useAreaSwitch";
import { workspaceBrandQuery } from "../settings/workspaceBrand";
import { Notice } from "../ui/states";
import { areaLabel, type HideableArea } from "../workspace-nav";

/** The features only some frameworks ask for. The others help any company, so they are never suggested. */
const FRAMEWORK_FEATURES: readonly HideableArea[] = ["governance", "internal-audits", "privacy", "soc2-documents", "findings"];
const PRIVACY_LAWS: readonly string[] = ["eu-gdpr", "uk-gdpr", "tr-kvkk"];

/**
 * One line on the setup's last page: the features none of the chosen frameworks uses and that hold nothing yet, with
 * a button that turns them off together. Everything stays on until it is pressed, and pressing again brings them back.
 */
export function UnusedFeatures({ access, answers }: { access: WorkspaceAccess; answers: ProgramAnswers }) {
  const { t, i18n } = useTranslation("onboarding");
  // Not required for the setup: when either read fails the line stays away, and Settings still has the switches.
  const hidden = useQuery(workspaceBrandQuery(access)).data?.hiddenAreas;
  const usage = useQuery(areaUseQuery(access)).data;
  const save = useAreaSwitch(access, hidden ?? [], { isSaidOnScreen: true });
  const [turnedOff, setTurnedOff] = useState<readonly HideableArea[]>();
  if (!hidden || !usage) return null;

  // A company under a privacy law needs its registers, also when it did not pick the law as a framework.
  const needsPrivacy = suggestedFrameworks(answers).some(({ framework }) => PRIVACY_LAWS.includes(framework));
  const unused = FRAMEWORK_FEATURES.filter((area) => {
    const use = usage[area];
    return use && !use.frameworks.length && !use.hasRecords && !use.open && !use.blocked
      && !hidden.includes(area) && !(area === "privacy" && needsPrivacy);
  });
  const areas = turnedOff ?? unused;
  if (!areas.length) return null;
  const names = new Intl.ListFormat(i18n.language, { type: "conjunction" }).format(areas.map(areaLabel));
  return (
    <Notice
      status="info"
      title={t(turnedOff ? "done.featuresOff" : "done.featuresUnused", { features: names })}
      description={t("done.featuresDetail")}
      action={(
        <Button
          label={t(turnedOff ? "done.featuresTurnOn" : "done.featuresTurnOff")}
          variant="secondary"
          isLoading={save.isPending}
          onClick={() => save.mutate({ areas, shown: Boolean(turnedOff) }, { onSuccess: () => setTurnedOff(turnedOff ? undefined : areas) })}
        />
      )}
    />
  );
}
