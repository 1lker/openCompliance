import { FileInput } from "@astryxdesign/core/FileInput";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useMutation } from "@tanstack/react-query";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import { useStableRequestId } from "../../audit-engagements/useStableRequestId";
import { base64Of } from "../../shared/base64";
import { ApiError } from "../../shared/apiError";
import { codePointLength } from "../../shared/decoders";
import { EMAIL_MAX, TITLE_MAX } from "../../shared/limits";
import { fieldStatus, hasFieldProblems, useActionToast, type FieldProblems } from "../../ui/feedback";
import { FormSection } from "../../ui/forms/FormSection";
import { FormDrawer } from "../../ui/overlay/FormDrawer";
import { postVisitorRequest } from "./transport";
import { fileScanRefusal } from "../../shared/fileScan";

const MAX_MB = 1;
const MAX_QUESTIONS = 500;

function validMailbox(address: string) {
  const [local, domain, extra] = address.split("@");
  return Boolean(local && domain && extra === undefined && address.length <= EMAIL_MAX
    && /^[a-z0-9._+-]+$/i.test(local) && !local.startsWith(".") && !local.endsWith(".") && !local.includes("..")
    && domain.includes(".") && domain.split(".").every((label) =>
      /^[a-z0-9-]+$/i.test(label) && !label.startsWith("-") && !label.endsWith("-")));
}

type Field = "name" | "email" | "file";

export function QuestionnaireForm({ slug, onClose }: { slug: string; onClose: () => void }) {
  const { t } = useTranslation("trust-visitor");
  const toast = useActionToast();
  const [name, setName] = useState("");
  const [email, setEmail] = useState("");
  const [file, setFile] = useState<File | null>(null);
  const [submitted, setSubmitted] = useState(false);
  const { getRequestId, rotateRequestId } = useStableRequestId(JSON.stringify([slug, name.trim(), email.trim()]));
  const send = useMutation({
    gcTime: 0,
    networkMode: "always",
    mutationFn: async (selected: File) => postVisitorRequest(slug, "questionnaires", {
      requestId: getRequestId("questionnaire"),
      name: name.trim(),
      email: email.trim(),
      fileName: selected.name,
      file: await base64Of(selected),
    }),
    onSuccess: () => {
      onClose();
      toast.done(t("upload.sent"));
    },
  });

  const problems: FieldProblems<Field> = {};
  if (!name.trim() || codePointLength(name.trim()) > TITLE_MAX) problems.name = t("upload.invalidName");
  if (!validMailbox(email.trim())) {
    problems.email = t("invalidEmail");
  }
  if (!file || !/\.(csv|xlsx|docx|pdf)$/i.test(file.name) || !file.size || codePointLength(file.name) > TITLE_MAX) {
    problems.file = t("upload.invalidFile");
  } else if (file.size > MAX_MB * 1024 * 1024) problems.file = t("upload.large", { size: MAX_MB });

  function submit() {
    if (send.isPending) return;
    setSubmitted(true);
    if (!file || hasFieldProblems(problems)) return;
    send.mutate(file);
  }

  function failure() {
    if (!send.error) return undefined;
    const refused = fileScanRefusal(send.error);
    if (refused) return refused;
    if (send.error instanceof ApiError) {
      if (send.error.status === 429) return t("rateLimited");
      if (send.error.status === 413) return t("upload.large", { size: MAX_MB });
      if (send.error.status === 404) return t("upload.unavailable");
      if (send.error.status === 400) return t("upload.invalid");
    }
    return t("upload.failure");
  }

  return (
    <FormDrawer
      title={t("upload.title")}
      submitLabel={t("upload.submit")}
      cancelLabel={t("cancel")}
      isSubmitting={send.isPending}
      isDirty={Boolean(name || email || file)}
      onClose={onClose}
      onSubmit={submit}
      error={failure()}
    >
      <FormSection title={t("upload.contact")}>
        <TextInput
          label={t("upload.name")}
          autoComplete="name"
          hasAutoFocus
          value={name}
          onChange={(value) => { setName(value); send.reset(); }}
          isDisabled={send.isPending}
          status={submitted ? fieldStatus(problems, "name") : undefined}
        />
        <TextInput
          label={t("email")}
          description={t("upload.emailHint")}
          type="email"
          autoComplete="email"
          value={email}
          onChange={(value) => { setEmail(value); send.reset(); }}
          isDisabled={send.isPending}
          status={submitted ? fieldStatus(problems, "email") : undefined}
        />
      </FormSection>
      <FormSection title={t("upload.file")}>
        <FileInput
          label={t("upload.format", { size: MAX_MB })}
          description={t("upload.hint", { limit: MAX_QUESTIONS })}
          accept=".csv,.xlsx,.docx,.pdf"
          value={file}
          onChange={(value) => {
            setFile(Array.isArray(value) ? value[0] ?? null : value);
            rotateRequestId();
            send.reset();
          }}
          isDisabled={send.isPending}
          status={submitted || file ? fieldStatus(problems, "file") : undefined}
        />
      </FormSection>
    </FormDrawer>
  );
}
