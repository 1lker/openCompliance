import { Selector } from "@astryxdesign/core/Selector";
import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useMutation } from "@tanstack/react-query";
import { useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { useStableRequestId } from "../../audit-engagements/useStableRequestId";
import { DSR_RIGHT_TYPES } from "../../data-subject-requests/format";
import type { DsrRightType } from "../../data-subject-requests/types";
import { fallbackLanguage, isLanguage } from "../../i18n";
import { ApiError, isServerBusyError } from "../../shared/apiError";
import { codePointLength } from "../../shared/decoders";
import { EMAIL_MAX, TEXT_MAX } from "../../shared/limits";
import { fieldStatus, hasFieldProblems, useActionToast, useLeftFields, type FieldProblems } from "../../ui/feedback";
import { FormDialog } from "../../ui/overlay/Dialogs";
import { FormDrawer } from "../../ui/overlay/FormDrawer";
import { postVisitorRequest } from "./transport";

export type VisitorRequest = "subscribe" | "privacy";
type Field = "email" | "requestType" | "details";

export function VisitorRequestForm({
  kind,
  slug,
  onClose,
}: {
  kind: VisitorRequest;
  slug: string;
  onClose: () => void;
}) {
  const { t, i18n } = useTranslation("trust-visitor");
  const toast = useActionToast();
  const form = useRef<HTMLFormElement>(null);
  const [email, setEmail] = useState("");
  const [requestType, setRequestType] = useState<DsrRightType>();
  const [details, setDetails] = useState("");
  const { left, leave } = useLeftFields<Field>();
  const [submitted, setSubmitted] = useState(false);
  const privacy = kind === "privacy";
  const address = email.trim();
  const note = details.trim();
  const { getRequestId } = useStableRequestId(JSON.stringify([slug, address, requestType, note]));

  const send = useMutation({
    gcTime: 0,
    networkMode: "always",
    mutationFn: () => {
      if (!privacy) {
        return postVisitorRequest(slug, "subscriptions", {
          email: address,
          // The emails are not written in the visitor-only languages.
          language: isLanguage(i18n.language) ? i18n.language : fallbackLanguage,
        });
      }
      if (!requestType) throw new Error("Missing request type");
      return postVisitorRequest(slug, "privacy-requests", {
        email: address,
        requestType,
        details: note,
        requestId: getRequestId("privacy"),
      });
    },
    onSuccess: () => {
      onClose();
      toast.done(t(`${kind}.sent`));
    },
  });

  const problems: FieldProblems<Field> = {};
  if (!/^[^\s@<>,;]+@[^\s@<>,;]+$/u.test(address) || codePointLength(address) > EMAIL_MAX) {
    problems.email = t("invalidEmail");
  }
  if (privacy && !requestType) problems.requestType = t("privacy.chooseType");
  if (privacy && !note) problems.details = t("privacy.missingDetails");

  function status(field: Field) {
    return submitted || left.has(field) ? fieldStatus(problems, field) : undefined;
  }

  function submit() {
    if (send.isPending) return;
    setSubmitted(true);
    if (hasFieldProblems(problems)) {
      requestAnimationFrame(() => form.current?.querySelector<HTMLElement>('[aria-invalid="true"]')?.focus());
      return;
    }
    send.mutate();
  }

  function failure() {
    if (!send.error) return undefined;
    if (send.error instanceof ApiError) {
      if (send.error.status === 429) return t("rateLimited");
      if (send.error.status === 400) return t("invalidInput");
      if (send.error.status === 404 || (send.error.status === 503 && !isServerBusyError(send.error))) return t(`${kind}.unavailable`);
    }
    return t(`${kind}.failure`);
  }

  const props = {
    title: t(`${kind}.title`),
    submitLabel: t(`${kind}.submit`),
    cancelLabel: t("cancel"),
    formRef: form,
    isDirty: Boolean(email || details || requestType),
    isSubmitting: send.isPending,
    error: failure(),
    onClose,
    onSubmit: submit,
  };

  const emailField = (
    <TextInput
      label={t("email")}
      description={t(`${kind}.emailHint`)}
      type="email"
      autoComplete="email"
      hasAutoFocus
      value={email}
      isDisabled={send.isPending}
      onChange={(value) => { setEmail(value); send.reset(); }}
      onBlur={() => { if (email) leave("email"); }}
      status={status("email")}
    />
  );

  if (!privacy) return <FormDialog {...props}>{emailField}</FormDialog>;

  return (
    <FormDrawer {...props} size="wide">
      {emailField}
      <Selector
        label={t("privacy.type")}
        placeholder={t("privacy.chooseType")}
        options={DSR_RIGHT_TYPES.map((value) => ({ value, label: t(`rights.${value}`) }))}
        value={requestType}
        isDisabled={send.isPending}
        onChange={(value) => {
          setRequestType(DSR_RIGHT_TYPES.find((right) => right === value));
          send.reset();
        }}
        onBlur={() => leave("requestType")}
        status={status("requestType")}
      />
      <TextArea
        label={t("privacy.details")}
        description={t("privacy.detailsHint")}
        rows={5}
        maxLength={TEXT_MAX}
        value={details}
        isDisabled={send.isPending}
        onChange={(value) => { setDetails(value); send.reset(); }}
        onBlur={() => leave("details")}
        status={status("details")}
      />
    </FormDrawer>
  );
}
