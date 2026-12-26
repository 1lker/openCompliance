import { translate } from "../../i18n/controlsFrameworks";
import type { ReactNode } from "react";
import { formOf, StatusMark, type StatusTextSize } from "./StatusMark";

/** Where a framework requirement stands under the readiness rule; the server judges it. */
export type RequirementReadiness = "met" | "due_soon" | "not_met" | "not_applicable" | "outside_level";

type ReadinessForm = { label: string; form: "done" | "attention" | "plain" };

/**
 * Met asks nothing; due soon is met and asks for evidence before its date; not met asks someone to act; not
 * applicable and outside the level are plain words.
 */
export const READINESS_FORMS: Record<RequirementReadiness, ReadinessForm> = {
  met: { get label() { return translate("met"); }, form: "done" },
  due_soon: { get label() { return translate("metDueSoon"); }, form: "attention" },
  not_met: { get label() { return translate("notMet"); }, form: "attention" },
  not_applicable: { get label() { return translate("notApplicableText"); }, form: "plain" },
  outside_level: { get label() { return translate("frameworkLevel.outside"); }, form: "plain" },
};

export function ReadinessText({ state, detail, size }: { state: RequirementReadiness; detail?: ReactNode; size?: StatusTextSize }) {
  const { label, form }: ReadinessForm = formOf(READINESS_FORMS, state);
  return state === "not_applicable" || state === "outside_level"
    ? <StatusMark form="plain" icon="oc:notApplicable" label={label} detail={detail} size={size} />
    : <StatusMark form={form} label={label} detail={detail} size={size} />;
}
