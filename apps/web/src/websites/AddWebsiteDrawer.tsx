import { Text } from "@astryxdesign/core/Text";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useEffect, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { fieldStatus, useServerError, type FieldProblem } from "../ui/feedback";
import { FormDrawer } from "../ui/overlay/FormDrawer";

/** The form that lists a website: its address, of which the server keeps the host name. */
export default function AddWebsiteDrawer({ isOpen, busy, error, onSave, onClose }: {
  isOpen: boolean;
  busy: boolean;
  error: string;
  onSave: (name: string) => void;
  onClose: () => void;
}) {
  const { t } = useTranslation("evidence-connectors");
  const [name, setName] = useState("");
  const [problem, setProblem] = useState<FieldProblem<"website"> | null>(null);
  const [focusInvalid, setFocusInvalid] = useState(0);
  const form = useRef<HTMLFormElement>(null);
  const serverError = useServerError(error, problem);
  const serverErrorRef = useRef(serverError);
  serverErrorRef.current = serverError;

  useEffect(() => {
    if (!isOpen) return;
    setName("");
    setProblem(null);
    setFocusInvalid(0);
    serverErrorRef.current.submitted();
  }, [isOpen]);

  useEffect(() => {
    if (focusInvalid) form.current?.querySelector<HTMLElement>('[aria-invalid="true"]')?.focus();
  }, [focusInvalid]);

  function submit() {
    if (busy) return;
    const typed = name.trim();
    if (typed === "") {
      setProblem({ field: "website", message: t("providers.websites.enterAWebsite") });
      setFocusInvalid((count) => count + 1);
      return;
    }
    serverError.submitted();
    onSave(typed);
  }

  return (
    <FormDrawer
      isOpen={isOpen}
      title={t("providers.websites.addWebsite")}
      onClose={onClose}
      onSubmit={submit}
      submitLabel={t("providers.websites.addWebsite")}
      isSubmitting={busy}
      isDirty={name !== ""}
      error={serverError.shown || undefined}
      onFormChange={serverError.edited}
      formRef={form}
    >
      <Text type="supporting" color="secondary">{t("providers.websites.whatIsRead")}</Text>
      <TextInput
        label={t("providers.websites.website")}
        labelTooltip={t("providers.websites.hostNameHint")}
        value={name}
        onChange={(value) => { setName(value); setProblem(null); }}
        isDisabled={busy}
        autoComplete="off"
        hasSpellCheck={false}
        status={fieldStatus(problem, "website")}
      />
    </FormDrawer>
  );
}
