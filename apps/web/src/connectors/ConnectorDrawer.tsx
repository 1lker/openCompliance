import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useEffect, useState } from "react";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { providerDisplay } from "./providerDisplay";
import { parseRepositories, type Connector } from "./transport";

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
  const provider = providerDisplay[connector.provider].label;
  const isScope = task === "scope";
  const resources = isScope ? parseRepositories(text) : null;
  const reference = text.trim();
  const valid = isScope ? resources !== null : reference.length > 0 && reference === text;

  const opened = isScope ? connector.resources.join("\n") : "";
  useEffect(() => {
    setText(opened);
  }, [task, connector.provider]); // eslint-disable-line react-hooks/exhaustive-deps

  function submit() {
    if (!valid || busy) return;
    if (isScope && resources) onScope(resources);
    else onRotate(reference);
  }

  const title = isScope ? "Change scope" : "Rotate secret";

  return (
    <FormDrawer title={title} size={isScope ? "wide" : "default"}
      subtitle={isScope
        ? `${provider} reads only the repositories selected here. Earlier runs keep the scope they ran with.`
        : `${provider} checks the new credential with a dry read first. The next run uses it, and the current reference is kept until that run completes.`}
      onClose={onClose} onSubmit={submit} submitLabel={isScope ? "Save scope" : "Rotate secret"} isSubmitting={busy}
      isDirty={text !== opened}
      disabledReason={valid ? undefined : isScope ? SCOPE_RULE : REFERENCE_RULE} error={error || undefined}>
      {isScope ? (
        <TextArea label="Repositories" description={SCOPE_RULE} value={text} onChange={setText}
          isDisabled={busy} />
      ) : (
        <TextInput label="Secret reference" description={REFERENCE_RULE} value={text} onChange={setText}
          isDisabled={busy} autoComplete="off" hasSpellCheck={false} />
      )}
    </FormDrawer>
  );
}
