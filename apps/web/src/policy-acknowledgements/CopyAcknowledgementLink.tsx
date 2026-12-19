import { Button } from "@astryxdesign/core/Button";
import { Icon } from "@astryxdesign/core/Icon";
import { useMutation } from "@tanstack/react-query";
import { useEffect, useRef } from "react";
import { useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../api";
import { requestControlPayload } from "../controls/transport";
import type { components } from "../generated/schema";
import { isScopeFailure } from "../program-scope/useScopeRecords";
import { isNotFoundError } from "../shared/apiError";
import { withRequestTimeout } from "../shared/timeouts";
import { useActionToast } from "../ui/feedback";

export function CopyAcknowledgementLink({ access, id, iconOnly = false, onScopeError, onRefresh }: {
  access: WorkspaceAccess;
  id: string;
  iconOnly?: boolean;
  onScopeError: (error: unknown) => void;
  onRefresh: () => void;
}) {
  const { t } = useTranslation("policies-risks-checks");
  const toast = useActionToast();
  const active = useRef<AbortController | null>(null);
  useEffect(() => () => active.current?.abort(), [access.workspaceId, access.memberId, id]);
  const copy = useMutation({
    mutationFn: async () => {
      const controller = new AbortController();
      active.current = controller;
      const path = `/api/policy-acknowledgements/recipients/${id}/link`;
      const response = await requestControlPayload(path, access, {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ workspaceId: access.workspaceId, memberId: access.memberId }),
        signal: withRequestTimeout(controller.signal),
      }) as components["schemas"]["IssuedLink"];
      controller.signal.throwIfAborted();
      await navigator.clipboard.writeText(response.acknowledgementLink);
      return response.expiresInDays;
    },
    onSuccess: (days) => toast.done(t("ack.copiedLink", { days })),
    onError: (error) => {
      if (active.current?.signal.aborted) return;
      if (isNotFoundError(error)) onRefresh();
      else if (isScopeFailure(error)) return onScopeError(error);
      toast.failed(t("ack.copyFailed"));
    },
  });
  const label = t("ack.copyLink");
  return (
    <Button variant="ghost" icon={<Icon icon="copy" />} label={label} isIconOnly={iconOnly}
      tooltip={iconOnly ? label : undefined} isLoading={copy.isPending} isDisabled={copy.isPending}
      onClick={() => copy.mutate()} />
  );
}
