import { useTranslation } from "react-i18next";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useEffect, useState } from "react";
import { FormSection } from "../ui/forms/FormSection";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { providerDisplay } from "./providerDisplay";
import { parseRepositories, type Connector } from "./transport";
import { useMissingInput } from "../ui/forms/useMissingInput";

export type DrawerTask = "scope" | "rotate";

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
  const { t } = useTranslation("evidence-connectors");
  const [text, setText] = useState("");
  const provider = providerDisplay[connector.provider].label;
  const isScope = task === "scope";
  const resources = isScope ? parseRepositories(text) : null;
  const reference = text.trim();
  const valid = isScope ? resources !== null : reference.length > 0 && reference === text;

  const opened = isScope ? connector.resources.join("\n") : "";
  useEffect(() => {
    setText(opened);
  }, [task, connector.provider]);

  function submit() {
    if (!valid || busy) return;
    if (isScope && resources) onScope(resources);
    else onRotate(reference);
  }

  const title = isScope ? t("connectors.changeScope") : t("connectors.rotateSecret");

  const { showMissing, missingStatus } = useMissingInput(valid ? null
    : ["value", isScope ? t("connectors.enterEachRepositoryAsOwnerNameOne") : t("connectors.enterAFileNameOrPathInside")]);
  return (
    <FormDrawer title={title}
      onClose={onClose} onSubmit={submit} submitLabel={isScope ? t("connectors.saveScope") : t("connectors.rotateSecret")} isSubmitting={busy}
      isDirty={text !== opened}
      onMissing={showMissing} error={error || undefined}>
      <FormSection title={isScope ? t("providers.common.scope") : t("providers.common.credentials")}
        description={isScope
          ? t("connectors.readsOnlyTheRepositoriesSelectedHereEarlier", { name: provider })
          : t("connectors.checksTheNewCredentialWithADry", { name: provider })}>
      {isScope ? (
        <TextArea label={t("connectors.repositories")} status={missingStatus("value")} labelTooltip={t("connectors.enterEachRepositoryAsOwnerNameOne")} value={text} onChange={setText}
          isDisabled={busy} />
      ) : (
        <TextInput label={t("connectors.secretReference")} status={missingStatus("value")} labelTooltip={t("connectors.enterAFileNameOrPathInside")} value={text} onChange={setText}
          isDisabled={busy} autoComplete="off" hasSpellCheck={false} />
      )}
      </FormSection>
    </FormDrawer>
  );
}
