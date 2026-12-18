import { useTranslation } from "react-i18next";
import { Selector } from "@astryxdesign/core/Selector";
import { useQuery } from "@tanstack/react-query";
import { useWorkspaceRoute } from "../routes/workspaceRouteContext";
import { PageFailure } from "../ui/layout";
import { listTemplates, standardTemplates, templateKey } from "./templateTransport";

export function MessagePicker({ value, onChange, busy, limit }: {
  value: string;
  onChange: (draft: string) => void;
  busy: boolean;
  limit: number;
}) {
  const { t } = useTranslation("audit-review");
  const { access } = useWorkspaceRoute();
  const custom = useQuery({
    queryKey: access ? templateKey(access) : ["finding-message-templates", "signed-out"],
    queryFn: ({ signal }) => listTemplates(signal),
    enabled: Boolean(access && access.workspaceId !== "demo"),
  });
  const choices = [...standardTemplates, ...(custom.data ?? [])];
  const prefix = value ? value + "\n\n" : "";
  return (
    <>
      <Selector
        label={t("messageTemplate")}
        isOptional
        labelTooltip={custom.isLoading ? t("loadingWorkspaceTemplates") : undefined}
        value=""
        options={choices.map(({ title, message }, index) => ({
          value: String(index),
          label: index < standardTemplates.length ? title : t("workspaceTemplate", { title }),
          disabled: (prefix + message).length > limit,
        }))}
        onChange={(key) => {
          const choice = choices[Number(key)];
          if (key && choice && (prefix + choice.message).length <= limit) onChange(prefix + choice.message);
        }}
        isDisabled={busy}
      />
      {custom.isError && (
        <PageFailure
          kind={custom.data ? "refresh" : "load"}
          loadedAt={custom.data ? new Date(custom.dataUpdatedAt).toISOString() : undefined}
          title={t("couldNotLoadWorkspaceTemplates")}
          isRetrying={custom.isFetching}
          onRetry={() => void custom.refetch()}
        />
      )}
    </>
  );
}
