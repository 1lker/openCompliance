import { Button } from "@astryxdesign/core/Button";
import { Icon } from "@astryxdesign/core/Icon";
import { useEffect, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../api";
import { requestControlPayload } from "../controls/transport";
import type { components } from "../generated/schema";
import { isScopeFailure } from "../program-scope/useScopeRecords";
import { isNotFoundError } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";
import { useActionToast } from "../ui/feedback";

type CopyOptions = {
  access: WorkspaceAccess;
  onScopeError: (error: unknown) => void;
  onRefresh: () => void;
};

/** Safari requires the clipboard write itself in the click, before the POST resolves. */
export function useCopyAcknowledgementLink({ access, onScopeError, onRefresh }: CopyOptions) {
  const { t } = useTranslation("policies-risks-checks");
  const toast = useActionToast();
  const active = useRef<AbortController | null>(null);
  const [copying, setCopying] = useState<string>();
  useEffect(() => () => active.current?.abort(), [access.workspaceId, access.memberId]);

  async function copy(id: string) {
    if (active.current) return;
    const controller = new AbortController();
    active.current = controller;
    setCopying(id);
    try {
      const clipboard = navigator.clipboard;
      if (!clipboard) throw new Error();
      const issue = async () => {
        const response = await requestControlPayload(`/api/policy-acknowledgements/recipients/${id}/link`, access, {
          method: "POST", headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ workspaceId: access.workspaceId, memberId: access.memberId }),
          signal: withRequestTimeout(controller.signal),
        }) as components["schemas"]["IssuedLink"];
        controller.signal.throwIfAborted();
        return response;
      };
      const issued = issue();
      const write = typeof ClipboardItem !== "undefined" && clipboard.write
        ? clipboard.write([new ClipboardItem({
            "text/plain": issued.then(({ acknowledgementLink }) => new Blob([acknowledgementLink], { type: "text/plain" })),
          })])
        : issued.then(({ acknowledgementLink }) => clipboard.writeText(acknowledgementLink));
      const [response] = await Promise.all([issued, write]);
      if (!controller.signal.aborted) toast.done(t("ack.copiedLink", { days: response.expiresInDays }));
    } catch (error) {
      if (controller.signal.aborted) return;
      controller.abort();
      if (isNotFoundError(error)) onRefresh();
      else if (isScopeFailure(error)) return onScopeError(error);
      toast.failed(t("ack.copyFailed"));
    } finally {
      active.current = null;
      setCopying(undefined);
    }
  }
  return { copy, copying };
}

export function CopyAcknowledgementLink({ id, ...options }: CopyOptions & { id: string }) {
  const { t } = useTranslation("policies-risks-checks");
  const { copy, copying } = useCopyAcknowledgementLink(options);
  const label = t("ack.copyLink");
  return (
    <Button variant="ghost" icon={<Icon icon="oc:personalLink" />} label={label} isIconOnly
      tooltip={label} isLoading={!!copying} isDisabled={!!copying} onClick={() => void copy(id)} />
  );
}
