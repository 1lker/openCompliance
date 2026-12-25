import { useTranslation } from "react-i18next";
import { inlineCount } from "../i18n/people";
import { StatusMark } from "../ui/status/StatusMark";
import type { PostureDevice } from "./devicesTransport";

/** The mark of a device with a reported setting that is not met: the setting, or how many when there are several. */
export function UnmetSettingsMark({ device }: { device: PostureDevice }) {
  const { t } = useTranslation("people");
  const unmet = [
    device.diskEncrypted === false && t("deviceList.notEncrypted"),
    device.screenLock === false && t("deviceList.screenLockOff"),
    device.firewall === false && t("deviceList.firewallOff"),
    device.antivirus === false && t("deviceList.antivirusMissing"),
  ].filter((label) => label !== false);
  if (unmet.length === 0) return null;
  return (
    <StatusMark form="attention"
      label={unmet.length === 1 ? unmet[0]! : t("deviceList.settingsNotMet", { count: unmet.length, value: inlineCount(unmet.length) })} />
  );
}
