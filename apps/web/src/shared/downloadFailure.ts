import { translate as commonText } from "../i18n/common";
import { apiErrorCode, isServerBusyError } from "./apiError";

/** What a failed download says: that the server makes another file first, or else `text`. */
export function downloadFailureText(failure: unknown, text: string): string {
  if (apiErrorCode(failure) === "download_in_progress") return commonText("download.inProgress");
  return isServerBusyError(failure) ? commonText("download.serverBusy") : text;
}
