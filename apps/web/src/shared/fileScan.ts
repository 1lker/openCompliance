import { translate } from "../i18n/common";
import { apiErrorCode } from "./apiError";

/** Why the server's malware scan kept an uploaded file out, by its reason code. None of these files was stored. */
export const fileScanRefusals: Record<string, string> = {
  get file_malware_found() { return translate("fileScan.found"); },
  get file_not_scannable() { return translate("fileScan.notScannable"); },
  get malware_scanner_unavailable() { return translate("fileScan.unavailable"); },
};

/** What to say when the malware scan refused the file, or undefined when something else failed. */
export function fileScanRefusal(failure: unknown): string | undefined {
  const code = apiErrorCode(failure);
  return code && Object.hasOwn(fileScanRefusals, code) ? fileScanRefusals[code] : undefined;
}
