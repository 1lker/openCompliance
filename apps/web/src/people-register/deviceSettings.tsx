import { useTranslation } from "react-i18next";
import { inlineCount, translate } from "../i18n/people";
import { StatusMark } from "../ui/status/StatusMark";
import type { PostureDevice } from "./devicesTransport";

/** Platforms with neither a firewall nor an antivirus of their own to turn on. */
const NO_FIREWALL_OR_ANTIVIRUS: readonly PostureDevice["platform"][] = ["ios", "ipados", "android", "chromeos"];

export function hasFirewallAndAntivirus(device: PostureDevice): boolean {
  return !NO_FIREWALL_OR_ANTIVIRUS.includes(device.platform);
}

const present = (labels: (string | false)[]) => labels.filter((label) => label !== false);

/** The settings a device manager reports as not met, each named with what is wrong. */
export function unmetSettings(device: PostureDevice): string[] {
  return present([
    device.diskEncrypted === false && translate("deviceList.notEncrypted"),
    device.screenLock === false && translate("deviceList.screenLockUnmet"),
    device.firewall === false && translate("deviceList.firewallOff"),
    device.antivirus === false && translate("deviceList.antivirusUnmet"),
  ]);
}

/** The settings of a device that its device manager does not report. */
function unreportedSettings(device: PostureDevice): string[] {
  const computer = hasFirewallAndAntivirus(device);
  return present([
    device.diskEncrypted === null && translate("deviceList.diskEncryption"),
    device.screenLock === null && translate("deviceList.screenLock"),
    computer && device.firewall === null && translate("deviceList.firewall"),
    computer && device.antivirus === null && translate("deviceList.antivirus"),
  ]);
}

/** The mark of a device with a setting that is not met: the setting, or how many when there are several. */
export function UnmetSettingsMark({ device }: { device: PostureDevice }) {
  const { t } = useTranslation("people");
  const unmet = unmetSettings(device);
  if (unmet.length === 0) return null;
  return (
    <StatusMark form="attention"
      label={unmet.length === 1 ? unmet[0]! : t("deviceList.settingsNotMet", { count: unmet.length, value: inlineCount(unmet.length) })} />
  );
}

/** What a device's row says about its settings: what is not met, else what is not reported, so no row reads as fully checked when it is not. */
export function DeviceSettingsMark({ device }: { device: PostureDevice }) {
  const { t } = useTranslation("people");
  if (unmetSettings(device).length > 0) return <UnmetSettingsMark device={device} />;
  const unreported = unreportedSettings(device);
  if (unreported.length === 0) return null;
  const count = unreported.length;
  return (
    <StatusMark form="plain"
      label={count === 1 ? t("deviceList.settingNotReported", { setting: unreported[0] }) : t("deviceList.settingsNotReported", { count, value: inlineCount(count) })} />
  );
}
