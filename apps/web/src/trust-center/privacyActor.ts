import { i18n } from "../i18n";

/** Public requests are recorded by the Trust Center, independently of their assigned owner. */
export const TRUST_CENTER_ACTOR = "system:trust-center";

export function trustCenterActor() {
  return { id: TRUST_CENTER_ACTOR, displayName: i18n.t("trust-visitor:trustCenter") };
}
