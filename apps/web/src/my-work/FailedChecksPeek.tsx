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
  const { provider, targetId, checks } = group;
  const [selected, setSelected] = useState(() => new Set<string>());
  const toast = useActionToast();
  const chosen = checks.filter((check) => selected.has(check.rowKey));
  const links = chosen.map((check) => new URL(workRowHref(check, check.group, access), window.location.origin).href);

  async function copyLinks() {
    try {
      await navigator.clipboard.writeText(links.join("\n"));
      toast.done("Check links copied.");
    } catch {
      toast.failed("Could not copy links. Download the selected checks instead.");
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
      title={`${checks.length} failed checks`}
      mark={{ kind: "connector", id: provider }}
      subtitle={providerDisplay[provider].label}
      size="default"
      isOpen
      onClose={onClose}
      footer={(
        <>
          <Button label="Copy links" variant="secondary" isDisabled={!chosen.length} onClick={() => void copyLinks()} />
          <Button label="Download JSON" variant="primary" isDisabled={!chosen.length} onClick={download} />
        </>
      )}
    >
      <Facts placement="peek">
        <MetadataListItem label="Target ID"><Identifier value={targetId} label="account ID" isWhole /></MetadataListItem>
        {group.targetName !== targetId && (
          <MetadataListItem label="Account">{group.targetName}</MetadataListItem>
        )}
      </Facts>
      <PeekBlock title="Checks">
      <CheckboxInput
        label={`Select all (${chosen.length} selected)`}
        value={chosen.length === checks.length || (chosen.length > 0 && "indeterminate")}
        onChange={(checked) => setSelected(new Set(checked ? checks.map((check) => check.rowKey) : []))}
      />
      <Rows aria-label="Failed checks">
        {checks.map((check) => (
          <ListRow
            key={check.rowKey}
            title={check.title}
            meta={check.waitingSince ? (
              <Text type="supporting" color="secondary">Checked <DateText value={check.waitingSince} /></Text>
            ) : undefined}
            href={workRowHref(check, check.group, access)}
            onActivate={() => {
              onClose();
              onOpen(check);
            }}
            selection={(
              <CheckboxInput
                label={`Select ${check.title}`}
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
