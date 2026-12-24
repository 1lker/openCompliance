import { Selector } from "@astryxdesign/core/Selector";
import { Text } from "@astryxdesign/core/Text";
import { useIsFetching, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useRouterState } from "@tanstack/react-router";
import { useEffect, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../api";
import type { ConnectorProvider } from "../connectors/transport";
import { providerDisplay } from "../connectors/providerDisplay";
import { myWorkKeys } from "../my-work/queries";
import { isExampleReadOnlyError } from "../shared/apiError";
import { useActionToast } from "../ui/feedback";
import { SettingFold, SettingRow, SettingRows, SettingsGroup } from "../ui/layout";
import { Mark } from "../ui/marks/Mark";
import { InlineTextSkeleton } from "../ui/states/PageSkeleton";
import { testSelectionHeadingId } from "./links";
import {
  saveConnectorTestSelection,
  saveTestSelection,
  testSelectionKeys,
  testSelectionQuery,
  type TestSelection,
  type TestSelectionMode,
} from "./testSelection";
import { useWorkspaceRead } from "./workspaceReads";

const WORKSPACE = "workspace";

/**
 * Which tests count: only those the workspace's active frameworks need, or every test, and each connector's own
 * choice. The connectors that follow the workspace fold behind one row; one that differs is always in view. A choice
 * saves as it changes.
 */
export function TestSelectionSettings({ access }: { access: WorkspaceAccess }) {
  const { t } = useTranslation("workspace-admin");
  const client = useQueryClient();
  const toast = useActionToast();
  const query = useQuery(testSelectionQuery(access));
  // A connector's menu links here. The groups above grow while they load, so the heading is brought up again after them.
  const isLinked = useRouterState({ select: (state) => state.location.hash === testSelectionHeadingId });
  const isLoading = useIsFetching({ predicate: ({ state }) => state.status === "pending" }) > 0;
  const isShown = useRef(false);
  useEffect(() => {
    if (!isLinked || isLoading || isShown.current) return;
    isShown.current = true;
    document.getElementById(testSelectionHeadingId)?.scrollIntoView();
  }, [isLinked, isLoading]);
  useWorkspaceRead("testSelection", {
    failed: query.isError,
    hasResult: !!query.data,
    isRetrying: query.isFetching,
    retry: () => void query.refetch(),
  });
  // The connector whose menu links here most likely follows the workspace, so its row must be in view.
  const [isFoldOpen, setIsFoldOpen] = useState(isLinked);
  // A saved choice moves its connector into or out of the fold; its menu keeps the focus there, unless the reader has moved on.
  const movedProvider = useRef<ConnectorProvider | null>(null);
  const save = useMutation({
    mutationFn: (change: { provider?: ConnectorProvider; mode: TestSelectionMode | null }) => change.provider
      ? saveConnectorTestSelection(change.provider, change.mode)
      : saveTestSelection(change.mode ?? "needed"),
    onSuccess: (next: TestSelection, { provider, mode }) => {
      const before = query.data?.connectors.find((connector) => connector.provider === provider);
      if (provider && !before?.mode !== !mode) {
        movedProvider.current = provider;
        if (!mode) setIsFoldOpen(true);
      }
      client.setQueryData(testSelectionKeys.read(access), next);
      void client.invalidateQueries({ queryKey: myWorkKeys.all(access) });
      toast.done(t("testSelection.saved"));
    },
    onError: (error) => {
      if (!isExampleReadOnlyError(error)) toast.failed(t("testSelection.failed"));
    },
  });
  const modeLabel = (mode: TestSelectionMode) => t(mode === "needed" ? "testSelection.needed" : "testSelection.every");
  const options = [
    { value: "needed", label: modeLabel("needed") },
    { value: "every", label: modeLabel("every") },
  ];
  const selection = query.data;
  const pending = save.isPending ? save.variables : undefined;
  const followers = selection?.connectors.filter(({ mode }) => !mode) ?? [];

  function connectorRow({ provider, mode }: TestSelection["connectors"][number]) {
    return (
      <SettingRow
        key={provider}
        keepValueWhole
        label={<Mark kind="connector" id={provider}>{providerDisplay[provider].label}</Mark>}
        value={(
          <Selector
            ref={(control) => {
              if (!control || movedProvider.current !== provider) return;
              movedProvider.current = null;
              if (!document.activeElement || document.activeElement === document.body) control.focus();
            }}
            label={providerDisplay[provider].label}
            isLabelHidden
            presentation="adaptive"
            value={pending?.provider === provider ? pending.mode ?? WORKSPACE : mode ?? WORKSPACE}
            options={[
              { value: WORKSPACE, label: t("testSelection.followWorkspace") },
              ...options,
            ]}
            isLoading={save.isPending && pending?.provider === provider}
            isReadOnly={save.isPending}
            onChange={(value) => {
              const next = value === "needed" || value === "every" ? value : null;
              if (save.isPending || next === (mode ?? null)) return;
              save.mutate({ provider, mode: next });
            }}
          />
        )}
      />
    );
  }

  return (
    <SettingsGroup title={t("testSelection.title")} headingId={testSelectionHeadingId}>
      <SettingRows aria-label={t("testSelection.title")}>
        <SettingRow
          keepValueWhole
          label={t("testSelection.workspace")}
          value={selection ? (
            <Selector
              label={t("testSelection.workspace")}
              isLabelHidden
              presentation="adaptive"
              value={pending && !pending.provider ? pending.mode ?? "needed" : selection.mode}
              options={options}
              isLoading={save.isPending && !pending?.provider}
              isReadOnly={save.isPending}
              onChange={(mode) => {
                if (save.isPending || mode === selection.mode || (mode !== "needed" && mode !== "every")) return;
                save.mutate({ mode });
              }}
            />
          ) : query.isPending ? <InlineTextSkeleton label={t("testSelection.loading")} /> : <Text color="secondary">{t("testSelection.unavailable")}</Text>}
        />
        {selection?.connectors.filter(({ mode }) => mode).map(connectorRow)}
        {followers.length > 0 && (
          <SettingFold label={t("testSelection.followWorkspace")} count={followers.length} isOpen={isFoldOpen} onOpenChange={setIsFoldOpen}>
            {followers.map(connectorRow)}
          </SettingFold>
        )}
      </SettingRows>
    </SettingsGroup>
  );
}
