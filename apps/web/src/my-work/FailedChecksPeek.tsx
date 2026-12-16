import { Trans, useTranslation } from "react-i18next";
import { formatInlineCount } from "../i18n/workspaceAdmin";
import { Button } from "@astryxdesign/core/Button";
import { CheckboxInput } from "@astryxdesign/core/CheckboxInput";
import { MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { useState } from "react";
import type { WorkspaceAccess } from "../api";
import { providerDisplay } from "../connectors/providerDisplay";
import { DateText } from "../ui/DateText";
import { useActionToast } from "../ui/feedback";
import { Identifier } from "../ui/Identifier";
import { Facts, ListRow, Rows } from "../ui/layout";
import { PeekBlock } from "../ui/overlay/PeekBlock";
import { PeekPanel } from "../ui/overlay/PeekPanel";
import { workRowHref } from "./transport";
import type { OpenItem, QueueRow } from "./WorkTable";

export type FailedGroup = NonNullable<QueueRow["checkAccount"]> & {
  checks: QueueRow[];
};

export function FailedChecksPeek({ group, access, onOpen, onClose }: {
  group: FailedGroup;
  access: WorkspaceAccess;
  onOpen: OpenItem;
  onClose: () => void;
}) {
  const { t } = useTranslation("workspace-admin");
  const { provider, targetId, checks } = group;
  const [selected, setSelected] = useState(() => new Set<string>());
  const toast = useActionToast();
  const chosen = checks.filter((check) => selected.has(check.rowKey));
  const links = chosen.map((check) => new URL(workRowHref(check, check.group, access), window.location.origin).href);

  async function copyLinks() {
    try {
      await navigator.clipboard.writeText(links.join("\n"));
      toast.done(t("myWork.checks.copied"));
    } catch {
      toast.failed(t("myWork.checks.copyFailed"));
    }
  }

  function download() {
    const records = chosen.map(({ title, waitingSince }, index) => ({
      connector: providerDisplay[provider].label, account: targetId, title, checked: waitingSince, link: links[index],
    }));
    const link = document.createElement("a");
    link.href = URL.createObjectURL(new Blob([JSON.stringify(records, null, 2)], { type: "application/json" }));
    link.download = "failed-checks.json";
    link.click();
    setTimeout(() => URL.revokeObjectURL(link.href), 1000);
  }

  return (
    <PeekPanel
      title={t("myWork.checks.count", { count: checks.length, value: formatInlineCount(checks.length) })}
      mark={{ kind: "connector", id: provider }}
      subtitle={providerDisplay[provider].label}
      size="default"
      isOpen
      onClose={onClose}
      footer={(
        <>
          <Button label={t("myWork.checks.copy")} variant="secondary" isDisabled={!chosen.length} onClick={() => void copyLinks()} />
          <Button label={t("myWork.checks.download")} variant="primary" isDisabled={!chosen.length} onClick={download} />
        </>
      )}
    >
      <Facts placement="peek">
        <MetadataListItem label={t("myWork.checks.targetId")}><Identifier value={targetId} label={t("myWork.checks.accountId")} isWhole /></MetadataListItem>
        {group.targetName !== targetId && (
          <MetadataListItem label={t("myWork.checks.account")}>{group.targetName}</MetadataListItem>
        )}
      </Facts>
      <PeekBlock title={t("panelSections.checks")}>
      <CheckboxInput
        label={t("myWork.checks.selectAll", { value: formatInlineCount(chosen.length) })}
        value={chosen.length === checks.length || (chosen.length > 0 && "indeterminate")}
        onChange={(checked) => setSelected(new Set(checked ? checks.map((check) => check.rowKey) : []))}
      />
      <Rows aria-label={t("myWork.checks.failed")}>
        {checks.map((check) => (
          <ListRow
            key={check.rowKey}
            title={check.title}
            meta={check.waitingSince ? (
              <Text type="supporting" color="secondary">
                <Trans ns="workspace-admin" i18nKey="myWork.date.checkedOn"
                  components={{ date: <DateText value={check.waitingSince} /> }}
                />
              </Text>
            ) : undefined}
            href={workRowHref(check, check.group, access)}
            onActivate={() => {
              onClose();
              onOpen(check);
            }}
            selection={(
              <CheckboxInput
                label={t("myWork.row.select", { title: check.title })}
                isLabelHidden
                value={selected.has(check.rowKey)}
                onChange={(checked) => setSelected((previous) => {
                  const next = new Set(previous);
                  if (checked) next.add(check.rowKey);
                  else next.delete(check.rowKey);
                  return next;
                })}
              />
            )}
          />
        ))}
      </Rows>
      </PeekBlock>
    </PeekPanel>
  );
}
