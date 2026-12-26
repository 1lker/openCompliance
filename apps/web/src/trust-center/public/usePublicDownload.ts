import { useTranslation } from "react-i18next";
import { ApiError } from "../../shared/apiError";
import { saveBlob } from "../../shared/download";
import { useActionToast } from "../../ui/feedback";
import { fetchPublicFile } from "./transport";

/** Saves a published file, or says why it did not arrive, which a plain link can't. */
export function usePublicDownload(): (path: string, title: string) => Promise<void> {
  const { t } = useTranslation("trust-visitor");
  const toast = useActionToast();
  return async (path, title) => {
    toast.clearFailures();
    try {
      const { blob, fileName } = await fetchPublicFile(path, title);
      saveBlob(blob, fileName);
    } catch (failure) {
      const isRefused = failure instanceof ApiError && failure.status === 429;
      toast.failed(t(isRefused ? "download.wait" : "download.failure", { title }));
    }
  };
}
