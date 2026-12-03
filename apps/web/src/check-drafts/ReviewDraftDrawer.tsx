import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Drawer, DrawerHeader } from "@astryxdesign/core/Drawer";
import { FormLayout } from "@astryxdesign/core/FormLayout";
import { HStack } from "@astryxdesign/core/HStack";
import { Layout, LayoutContent, LayoutFooter } from "@astryxdesign/core/Layout";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { useEffect, useState } from "react";
import { CitationWarning, DraftSources } from "./DraftSources";
import type { CheckDraft, DraftDecision } from "./transport";
import type { DraftFailure } from "./useCheckDraft";

const FAILURE_TEXT: Record<DraftFailure, string> = {
  unavailable: "The decision could not be saved. Try again.",
  timed_out: "The decision could not be saved. Try again.",
  changed: "The draft or the check changed since you opened it. Close the drawer to see the current draft.",
  unverified: "Approval needs every citation to match a source of this check.",
  failed: "The decision could not be saved. Try again.",
};

export function ReviewDraftDrawer({
  draft,
  isOpen,
  busy,
  failure,
  onDecide,
  onClose,
}: {
  draft: CheckDraft;
  isOpen: boolean;
  busy: DraftDecision | "generate" | null;
  failure: DraftFailure | null;
  onDecide: (decision: DraftDecision, text?: string) => void;
  onClose: () => void;
}) {
  const [text, setText] = useState(draft.text);
  useEffect(() => {
    if (isOpen) setText(draft.text);
  }, [isOpen, draft.text]);

  const trimmed = text.trim();
  const changed = trimmed !== draft.text;
  const cited = draft.citationState === "cited";
  const working = busy !== null;
  const missing = !trimmed ? "Enter the request text." : !cited ? "Approval needs every citation to match a source." : "";
  const close = () => {
    if (!working) onClose();
  };

  return (
    <Drawer isOpen={isOpen} onOpenChange={(open) => { if (!open) close(); }} label="Review follow-up request" purpose="form"
      experimental={{ isFullWidthOnMobile: true }}>
      <Layout
        header={(
          <DrawerHeader title="Review follow-up request"
            subtitle="Edit the request, then approve or dismiss it. The check result and the auditor's review do not change."
            onOpenChange={(open) => { if (!open) close(); }} />
        )}
        content={(
          <LayoutContent>
            <FormLayout defaultOptionality="required">
              {failure && <Banner status="error" role="alert" title={FAILURE_TEXT[failure]} />}
              <TextArea label="Request" value={text} onChange={setText} rows={6} isDisabled={working}
                description="The text the evidence owner receives. Saving keeps every earlier version." />
              <CitationWarning draft={draft} />
              <DraftSources draft={draft} />
            </FormLayout>
          </LayoutContent>
        )}
        footer={(
          <LayoutFooter hasDivider>
            <HStack gap={2} wrap="wrap" vAlign="center">
              <Button label="Approve" variant="primary" isDisabled={missing !== "" || working} isLoading={busy === "approve"}
                onClick={() => onDecide("approve", changed ? trimmed : undefined)} />
              <Button label="Save changes" variant="secondary" isDisabled={!changed || !trimmed || working} isLoading={busy === "edit"}
                onClick={() => onDecide("edit", trimmed)} />
              <Button label="Dismiss" variant="secondary" isDisabled={working} isLoading={busy === "dismiss"}
                onClick={() => onDecide("dismiss")} />
              <Button label="Cancel" variant="ghost" isDisabled={working} onClick={close} />
              {missing && <Text type="supporting">{missing}</Text>}
            </HStack>
          </LayoutFooter>
        )}
      />
    </Drawer>
  );
}
