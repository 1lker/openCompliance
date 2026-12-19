import { i18n } from "../../i18n";
import { formOf, StatusMark } from "./StatusMark";

/** What an organisation states about a framework on its Trust Center. */
export type TrustFrameworkStatus = "in_progress" | "compliant";

type TrustFrameworkForm = { label: string; form: "progress" | "plain" };

/**
 * Compliant is the organisation's own statement, not a result any check derives, so it stays a quiet chip with a check
 * (`plain` with the check icon) and never takes the green fill of a passed check (DESIGN.md 2.1, "Three weights"): a
 * green seal on the public page would read as a verdict. In progress is under way.
 */
export const TRUST_FRAMEWORK_FORMS: Record<TrustFrameworkStatus, TrustFrameworkForm> = {
  compliant: { get label() { return i18n.t("framework.compliant", { ns: "trust-center" }); }, form: "plain" },
  in_progress: { get label() { return i18n.t("framework.in_progress", { ns: "trust-center" }); }, form: "progress" },
};

/** The chip for a stated framework status, with the label in the caller's language. */
export function TrustFrameworkMark({ state, label }: { state: TrustFrameworkStatus; label: string }) {
  if (state === "compliant") return <StatusMark form="plain" icon="check" label={label} />;
  const { form }: TrustFrameworkForm = formOf(TRUST_FRAMEWORK_FORMS, state);
  return form === "plain" ? <StatusMark form="plain" label={label} /> : <StatusMark form={form} label={label} />;
}

export function TrustFrameworkStatusText({ state }: { state: TrustFrameworkStatus }) {
  return <TrustFrameworkMark state={state} label={formOf(TRUST_FRAMEWORK_FORMS, state).label} />;
}
