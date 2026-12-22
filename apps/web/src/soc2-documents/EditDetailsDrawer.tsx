import { TextInput } from "@astryxdesign/core/TextInput";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../api";
import { codePointLength } from "../shared/decoders";
import { TITLE_MAX } from "../shared/limits";
import type { ApiError } from "../shared/apiError";
import { useServerError } from "../ui/feedback";
import { formatCount } from "../ui/format";
import { FormSection } from "../ui/forms/FormSection";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import DetailsFields, { detailProblems, detailsFor, type DetailProblems } from "./DetailsFields";
import NewDraftNotice from "./NewDraftNotice";
import { reviseSoc2Document, type Soc2Document } from "./transport";
import { useDocumentWrite } from "./useDocumentWrite";

/** DESIGN.md pattern 2 (edit form): the title and the report's facts. Sections nobody edited are written again from them. */
export default function EditDetailsDrawer({ access, document: liveDocument, onClose, onSaved, onAccessChange }: {
  access: WorkspaceAccess;
  document: Soc2Document;
  onClose: () => void;
  onSaved: (document: Soc2Document) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { t } = useTranslation("soc2-documents");
  // Held as opened: a read again in the background must not move the form on to a revision the writer has not seen.
  const [document] = useState(liveDocument);
  const [title, setTitle] = useState(document.title);
  const [details, setDetails] = useState(document.details);
  const [titleProblem, setTitleProblem] = useState("");
  const [problems, setProblems] = useState<DetailProblems>({});
  const write = useDocumentWrite({ onSaved, onAccessChange });
  const serverError = useServerError(write.error, { ...problems, title: titleProblem || undefined });
  const sent = detailsFor(document.kind, document.reportType, details);

  function submit() {
    const found = detailProblems(sent, new Date().toISOString().slice(0, 10));
    const name = title.trim();
    const nameProblem = !name ? "problem.title" : codePointLength(name) > TITLE_MAX ? "problem.tooLong" : "";
    setProblems(found);
    setTitleProblem(nameProblem);
    if (nameProblem || Object.keys(found).length > 0) return;
    serverError.submitted();
    const input = { expectedRevision: document.currentRevision, title: name, details: sent, sections: [] };
    write.run(input, (requestId, signal) => reviseSoc2Document(access, document.id, input, requestId, signal));
  }

  return (
    <FormDrawer
      title={t("details.edit")}
      size="wide"
      onClose={() => { if (!write.busy) onClose(); }}
      onSubmit={submit}
      cancelLabel={t("actions.cancel")}
      submitLabel={t("actions.save")}
      isSubmitting={write.busy}
      isDirty={title !== document.title
        || JSON.stringify(sent) !== JSON.stringify(detailsFor(document.kind, document.reportType, document.details))}
      error={serverError.shown}
      onFormChange={serverError.edited}
    >
      <NewDraftNotice document={document} />
      <FormSection title={t("create.document")}>
        <TextInput label={t("details.title")} value={title} isDisabled={write.busy}
          status={titleProblem ? { type: "error", message: t(titleProblem, { limit: formatCount(TITLE_MAX) }) } : undefined}
          onChange={(value) => { setTitle(value); setTitleProblem(""); }} />
      </FormSection>
      <DetailsFields kind={document.kind} reportType={document.reportType} details={details} problems={problems}
        isDisabled={write.busy}
        onChange={(next) => { setDetails((current) => ({ ...current, ...next })); setProblems({}); }} />
    </FormDrawer>
  );
}
