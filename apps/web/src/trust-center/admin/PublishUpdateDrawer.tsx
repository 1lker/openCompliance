import { TextArea } from "@astryxdesign/core/TextArea";
import { TextInput } from "@astryxdesign/core/TextInput";
import { useEffect, useState } from "react";
import { useTranslation } from "react-i18next";
import { ApiError, isExampleReadOnlyError } from "../../shared/apiError";
import { codePointLength, trimProgramText } from "../../shared/decoders";
import { createRequestId } from "../../shared/requestId";
import { fieldStatus, hasFieldProblems, useLeftFields, useServerError } from "../../ui/feedback";
import { formatCount } from "../../ui/format";
import { ConfirmDialog } from "../../ui/overlay/Dialogs";
import { FormDrawer } from "../../ui/overlay/FormDrawer";
import { OverlayPresence } from "../../ui/overlay/OverlayPresence";
import { UPDATE_BODY_MAX, UPDATE_TITLE_MAX, type PublishUpdateInput, type TrustCenterSettings } from "../types";

export default function PublishUpdateDrawer({ settings, emailEnabled, busy, error, onSubmit, onClose }: {
  settings: TrustCenterSettings;
  emailEnabled: boolean;
  busy: boolean;
  error: unknown;
  onSubmit: (input: PublishUpdateInput) => void;
  onClose: () => void;
}) {
  const { t } = useTranslation("trust-updates");
  // A retry after a lost response must never publish or notify subscribers twice.
  const [requestId] = useState(() => createRequestId());
  const [title, setTitle] = useState("");
  const [body, setBody] = useState("");
  const [confirming, setConfirming] = useState(false);
  const { left, leave } = useLeftFields<"title" | "body">();
  const subject = trimProgramText(title);
  const message = trimProgramText(body);
  const problems = {
    title: !subject ? t("missingTitle")
      : /\p{Cc}/u.test(subject) ? t("invalidText")
        : codePointLength(subject) > UPDATE_TITLE_MAX ? t("tooLong", { limit: formatCount(UPDATE_TITLE_MAX) }) : undefined,
    body: !message ? t("missingBody")
      : /\p{Cc}/u.test(message.replace(/[\r\n\t]/g, "")) ? t("invalidText")
        : codePointLength(message) > UPDATE_BODY_MAX ? t("tooLong", { limit: formatCount(UPDATE_BODY_MAX) }) : undefined,
  };
  function failure() {
    if (!error) return "";
    if (isExampleReadOnlyError(error)) return t("readOnly");
    if (error instanceof ApiError) {
      if (error.code === "request_id_reused") return t("duplicate");
      if (error.status === 409) return t("makeVisible");
      if (error.status === 400) return t("invalid");
    }
    return t("publishFailed");
  }
  const serverError = useServerError(failure(), problems);
  useEffect(() => {
    if (!busy) setConfirming(false);
  }, [busy, error]);

  function review() {
    leave("title");
    leave("body");
    if (!hasFieldProblems(problems)) setConfirming(true);
  }

  return (
    <>
      <FormDrawer
        size="wide"
        title={t("create")}
        submitLabel={t("review")}
        cancelLabel={t("cancel")}
        isDirty={title !== "" || body !== ""}
        isSubmitting={busy}
        disabledReason={settings.publicVisible ? undefined : t("makeVisible")}
        error={serverError.shown}
        onFormChange={serverError.edited}
        onClose={onClose}
        onSubmit={review}
      >
        <TextInput
          label={t("title")}
          hasAutoFocus
          value={title}
          isDisabled={busy}
          onChange={setTitle}
          onBlur={() => { if (title) leave("title"); }}
          status={left.has("title") ? fieldStatus(problems, "title") : undefined}
        />
        <TextArea
          label={t("body")}
          labelTooltip={emailEnabled ? t("audience") : t("publicOnly")}
          rows={8}
          value={body}
          isDisabled={busy}
          onChange={setBody}
          onBlur={() => leave("body")}
          status={left.has("body") ? fieldStatus(problems, "body") : undefined}
        />
      </FormDrawer>
      <OverlayPresence value={confirming && settings.publicVisible}>
        <ConfirmDialog
          title={t("confirm", { title: subject })}
          description={t(emailEnabled ? "confirmEmail" : "confirmPublic", { site: settings.title })}
          actionLabel={t("publish")}
          actionVariant="primary"
          cancelLabel={t("keepEditing")}
          isBusy={busy}
          onClose={() => setConfirming(false)}
          onConfirm={() => {
            serverError.submitted();
            onSubmit({ title: subject, body: message, requestId });
          }}
        />
      </OverlayPresence>
    </>
  );
}
