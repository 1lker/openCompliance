import { HStack } from "@astryxdesign/core/HStack";
import { Icon } from "@astryxdesign/core/Icon";
import { Text } from "@astryxdesign/core/Text";
import type { ReactNode } from "react";
import type { OcIconName } from "../icons";

/** Whether evidence covers one period of a control's evidence schedule; the server judges it. */
export type PeriodCoverage = "covered" | "gap" | "open" | "not_required";

/** Only a period that ended with no evidence asks someone to act. */
export const PERIOD_COVERAGE_FORMS: Record<PeriodCoverage, { label: string; icon: OcIconName; tone: "secondary" | "warning" }> = {
  covered: { label: "Covered", icon: "oc:periodCovered", tone: "secondary" },
  gap: { label: "Not covered", icon: "oc:periodNotCovered", tone: "warning" },
  open: { label: "Not covered yet", icon: "oc:periodOpen", tone: "secondary" },
  not_required: { label: "Not required", icon: "oc:notApplicable", tone: "secondary" },
};

/**
 * A schedule period's coverage as its mark and word, as a control's evidence periods and a framework's readiness over
 * an audit period both show it. `children` follow the word on its line (`Covered · 2 records`).
 */
export function PeriodCoverageText({ state, children }: { state: PeriodCoverage; children?: ReactNode }) {
  const form = PERIOD_COVERAGE_FORMS[state];
  return (
    <HStack gap={1.5} vAlign="center" className="oc-status-text">
      <Icon icon={form.icon} size="sm" color={form.tone} />
      <Text type="body">
        {form.label}
        {children}
      </Text>
    </HStack>
  );
}
