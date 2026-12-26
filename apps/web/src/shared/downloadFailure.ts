import { translate as commonText } from "../i18n/common";
import { isServerBusyError } from "./apiError";

/** What a failed download says: that the server is busy with other files, or else `text`. */
export function downloadFailureText(failure: unknown, text: string): string {
  return isServerBusyError(failure) ? commonText("download.serverBusy") : text;
}
