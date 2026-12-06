import type { ReactNode } from "react";
import { formOf, StatusMark } from "./StatusMark";

/** Where a framework requirement stands under the readiness rule; the server judges it. */
export type RequirementReadiness = "met" | "needs_attention" | "not_met" | "not_applicable";

type ReadinessForm = { label: string; form: "done" | "attention" | "plain" };

/** Met asks nothing; needs attention and not met ask someone to act; not applicable is a plain word. */
export const READINESS_FORMS: Record<RequirementReadiness, ReadinessForm> = {
  met: { label: "Met", form: "done" },
  needs_attention: { label: "Needs attention", form: "attention" },
  not_met: { label: "Not met", form: "attention" },
  not_applicable: { label: "Not applicable", form: "plain" },
};

export function ReadinessText({ state, detail }: { state: RequirementReadiness; detail?: ReactNode }) {
  const { label, form }: ReadinessForm = formOf(READINESS_FORMS, state);
  return <StatusMark form={form} label={label} detail={detail} />;
}
