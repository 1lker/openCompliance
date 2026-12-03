import { Banner } from "@astryxdesign/core/Banner";
import { Button } from "@astryxdesign/core/Button";
import { Drawer, DrawerHeader } from "@astryxdesign/core/Drawer";
import { FormLayout } from "@astryxdesign/core/FormLayout";
import { HStack } from "@astryxdesign/core/HStack";
import { Layout, LayoutContent, LayoutFooter } from "@astryxdesign/core/Layout";
import { Text } from "@astryxdesign/core/Text";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { VStack } from "@astryxdesign/core/VStack";
import { useEffect, useState, type SyntheticEvent } from "react";
import { parseRepositories, providerLabels, type Connector } from "./transport";

export type DrawerTask = "scope" | "rotate";

const SCOPE_RULE = "Enter each repository as owner/name, one per line.";
const REFERENCE_RULE = "Enter a file name or path inside the connector secret directory.";

/** Change scope and rotate secret, each a form in a Drawer opened from the connector's menu. */
export default function ConnectorDrawer({ task, connector, busy, error, onScope, onRotate, onClose }: {
  task: DrawerTask;
  connector: Connector;
  busy: boolean;
  error: string;
  onScope: (resources: string[]) => void;
  onRotate: (reference: string) => void;
  onClose: () => void;
}) {
  const [text, setText] = useState("");
  const provider = providerLabels[connector.provider];
  const isScope = task === "scope";
  const resources = isScope ? parseRepositories(text) : null;
  const reference = text.trim();
  const valid = isScope ? resources !== null : reference.length > 0 && reference === text;

  useEffect(() => {
    setText(isScope ? connector.resources.join("\n") : "");
  }, [task, connector.provider]); // eslint-disable-line react-hooks/exhaustive-deps

  function submit(event: SyntheticEvent) {
    event.preventDefault();
    if (!valid || busy) return;
    if (isScope && resources) onScope(resources);
    else onRotate(reference);
  }

  const close = (open: boolean) => {
    if (!open && !busy) onClose();
  };
  const title = isScope ? "Change scope" : "Rotate secret";

  return (
    <Drawer isOpen onOpenChange={close} label={title} purpose="form" experimental={{ isFullWidthOnMobile: true }}>
      <VStack as="form" height="100%" onSubmit={submit}>
        <Layout
          header={
            <DrawerHeader
              title={title}
              subtitle={isScope
                ? `${provider} reads only the repositories selected here. Earlier runs keep the scope they ran with.`
                : `${provider} checks the new credential with a dry read first. The next run uses it, and the current reference is kept until that run completes.`}
              onOpenChange={close}
            />
          }
          content={
            <LayoutContent>
              <FormLayout defaultOptionality="required">
                {error && <Banner status="error" role="alert" title={error} />}
                {isScope ? (
                  <TextArea label="Repositories" description={SCOPE_RULE} value={text} onChange={setText}
                    isDisabled={busy} width="100%" />
                ) : (
                  <TextInput label="Secret reference" description={REFERENCE_RULE} value={text} onChange={setText}
                    isDisabled={busy} width="100%" autoComplete="off" hasSpellCheck={false} />
                )}
              </FormLayout>
            </LayoutContent>
          }
          footer={
            <LayoutFooter hasDivider>
              <HStack gap={2} wrap="wrap" vAlign="center">
                <Button type="submit" label={isScope ? "Save scope" : "Rotate secret"} variant="primary"
                  isLoading={busy} isDisabled={!valid || busy} />
                <Button label="Cancel" variant="ghost" isDisabled={busy} onClick={onClose} />
                {!valid && <Text type="supporting">{isScope ? SCOPE_RULE : REFERENCE_RULE}</Text>}
              </HStack>
            </LayoutFooter>
          }
        />
      </VStack>
    </Drawer>
  );
}
