import type { ReactNode } from "react";
import { useTranslation } from "react-i18next";
import { lifecycleEntry, type LifecycleState } from "../ui/status/LifecycleText";
import { StatusMark } from "../ui/status/StatusMark";
import { TrustFrameworkMark, type TrustFrameworkStatus } from "../ui/status/TrustFrameworkStatusText";

type TrustKind = "trust_center_document" | "trust_center_policy" | "trust_center_domain" | "trust_center_access" | "vendor";

export function TrustStatus<K extends TrustKind>({ kind, state, detail }: {
  kind: K;
  state: LifecycleState<K>;
  detail?: ReactNode;
}) {
  const { t } = useTranslation("trust-center");
  const entry = lifecycleEntry(kind, state);
  const key: string = `status.${kind}.${state}`;
  const label = t(key);
  return entry.form === "plain"
    ? <StatusMark form="plain" label={label} icon={entry.icon} detail={detail} />
    : <StatusMark form={entry.form} label={label} detail={detail} />;
}

export function FrameworkStatusText({ state }: { state: TrustFrameworkStatus }) {
  const { t } = useTranslation("trust-center");
  return <TrustFrameworkMark state={state} label={t(`framework.${state}`)} />;
}
