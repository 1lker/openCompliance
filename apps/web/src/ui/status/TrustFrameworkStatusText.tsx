import { formOf, StatusMark } from "./StatusMark";

/** What an organisation states about a framework on its Trust Center. */
export type TrustFrameworkStatus = "in_progress" | "compliant";

type TrustFrameworkForm = { label: string; form: "done" | "progress" | "plain" };

/** Compliant is done; in progress is under way. The organisation states it; no check derives it. */
export const TRUST_FRAMEWORK_FORMS: Record<TrustFrameworkStatus, TrustFrameworkForm> = {
  compliant: { label: "Compliant", form: "done" },
  in_progress: { label: "In progress", form: "progress" },
};

export function TrustFrameworkStatusText({ state }: { state: TrustFrameworkStatus }) {
  const { label, form }: TrustFrameworkForm = formOf(TRUST_FRAMEWORK_FORMS, state);
  return <StatusMark form={form} label={label} />;
}
