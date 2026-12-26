import { useState } from "react";
import { useTranslation } from "react-i18next";
import { translate as commonText } from "../i18n/common";
import { isAuthError, isServerBusyError, readApiError, ApiError } from "../shared/apiError";
import { csvSeparator, parseFilename, saveBlob } from "../shared/download";
import { LARGE_DOWNLOAD_TIMEOUT_MS, withRequestTimeout } from "../shared/timeouts";
import { useActionToast } from "../ui/feedback";
import { formatCount } from "../ui/format";

/** The registers the server writes as a CSV file, each at its list's address with `/export` after it. */
const EXPORT_PATHS = {
  assets: "/api/assets/export",
  controls: "/api/controls/export",
  incidents: "/api/incidents/export",
  risks: "/api/program/risks/export",
  vendors: "/api/vendors/export",
  vulnerabilities: "/api/vulnerabilities/export",
} as const;

/** What names a page of a list. The file holds every page, so the server refuses them. */
const PAGING = ["before", "offset", "page", "pageSize"] as const;

async function fetchRegisterCsv(register: keyof typeof EXPORT_PATHS, listParams: URLSearchParams) {
  const params = new URLSearchParams(listParams);
  for (const name of PAGING) params.delete(name);
  params.set("separator", csvSeparator());
  const response = await fetch(`${EXPORT_PATHS[register]}?${params}`, {
    cache: "no-store", signal: withRequestTimeout(undefined, LARGE_DOWNLOAD_TIMEOUT_MS),
  });
  if (!response.ok) throw await readApiError(response);
  return {
    blob: await response.blob(),
    filename: parseFilename(response.headers.get("Content-Disposition"), `${register}.csv`),
  };
}

/**
 * The "Download CSV" item of a register's menu: every page of the list as it is filtered and ordered now, written by
 * the server. No item while `listParams` is null: the list is not read yet or holds nothing. `count` is how many
 * records the list holds under its filters, left out while the screen has not read it, and `counted` what they are.
 */
export function useRegisterCsv(
  register: keyof typeof EXPORT_PATHS,
  listParams: URLSearchParams | null,
  onAccessChange: (error?: ApiError) => void,
  count?: number,
  counted: keyof typeof EXPORT_PATHS | "exercises" = register,
) {
  const { t } = useTranslation("register-import");
  const toast = useActionToast();
  const [downloading, setDownloading] = useState(false);
  if (!listParams) return [];

  const download = () => {
    if (downloading) return;
    setDownloading(true);
    void fetchRegisterCsv(register, listParams).then(
      ({ blob, filename }) => {
        saveBlob(blob, filename);
        toast.done(count === undefined
          ? t("export.done")
          : t(`export.counted.${counted}`, { count, number: formatCount(count) }));
      },
      (failure: unknown) => {
        if (isAuthError(failure)) onAccessChange(failure);
        else if (failure instanceof ApiError && failure.code === "export_too_large") toast.failed(t("export.tooLarge"));
        else toast.failed(isServerBusyError(failure) ? commonText("download.serverBusy") : t("export.failed"), { retry: download });
      },
    ).finally(() => setDownloading(false));
  };
  return [{ label: t("export.download"), isDisabled: downloading, onClick: download }];
}
