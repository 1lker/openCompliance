import { Button } from "@astryxdesign/core/Button";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../api";
import type { ApiError } from "../shared/apiError";
import { codePointLength } from "../shared/decoders";
import { SECTION_MAX } from "./constants";
import { useServerError } from "../ui/feedback";
import { formatCount } from "../ui/format";
import { FormSection } from "../ui/forms/FormSection";
import { MarkdownEditor } from "../ui/forms/MarkdownEditor";
import { MarkdownText } from "../ui/forms/MarkdownEditorPreview";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { gapMarks } from "./gaps";
import NewDraftNotice from "./NewDraftNotice";
import { reviseSoc2Document, type Soc2Document, type Soc2Section } from "./transport";
import { useDocumentWrite } from "./useDocumentWrite";

/**
 * DESIGN.md pattern 2 (edit form): the text of one section, with a step to its next gap. When the records now give
 * other text than the section was last compared with, that text shows under the field and can replace it; saving
 * settles the difference shown, not one recorded in the meantime.
 */
export default function EditSectionDrawer({ access, document: liveDocument, section: liveSection, hasNext, onClose, onSaved, onAccessChange }: {
  access: WorkspaceAccess;
  document: Soc2Document;
  section: Soc2Section;
  /** Saving goes on to another section with a gap. */
  hasNext: boolean;
  onClose: () => void;
  onSaved: (document: Soc2Document) => void;
  onAccessChange: (error?: ApiError) => void;
}) {
  const { t } = useTranslation("soc2-documents");
  // Held as opened: a read again in the background must not move the form on to a revision or records the writer has not seen.
  const [document] = useState(liveDocument);
  const [section] = useState(liveSection);
  const [body, setBody] = useState(section.body);
  const [problem, setProblem] = useState("");
  const write = useDocumentWrite({ onSaved, onAccessChange });
  const serverError = useServerError(write.error, { body: problem || undefined });
  const { recorded } = section;

  function submit() {
    const text = body.trim();
    const found = !text ? "problem.section" : codePointLength(text) > SECTION_MAX ? "problem.sectionTooLong" : "";
    setProblem(found);
    if (found) return;
    serverError.submitted();
    const input = {
      expectedRevision: document.currentRevision, title: document.title, details: document.details,
      sections: [{ key: section.key, body: text, ...(recorded !== null && { compared: recorded }) }],
    };
    write.run(input, (requestId, signal) => reviseSoc2Document(access, document.id, input, requestId, signal));
  }

  return (
    <FormDrawer
      title={section.heading}
      subtitle={document.title}
      size="wide"
      onClose={() => { if (!write.busy) onClose(); }}
      onSubmit={submit}
      cancelLabel={t("actions.cancel")}
      submitLabel={hasNext ? t("section.saveNext") : t("actions.save")}
      isSubmitting={write.busy}
      isDirty={body !== section.body}
      error={serverError.shown}
      onFormChange={serverError.edited}
    >
      <NewDraftNotice document={document} />
      <FormSection>
        <MarkdownEditor label={t("section.text")} value={body} rows={16} isDisabled={write.busy} placeholders={gapMarks(body)}
          status={problem ? { type: "error", message: t(problem, { limit: formatCount(SECTION_MAX) }) } : undefined}
          onChange={(value) => { setBody(value); setProblem(""); }} />
      </FormSection>
      {recorded !== null && (
        <FormSection title={t("section.recorded")} description={t("section.recordedHint")} isDescriptionShown
          actions={(
            <Button label={t("section.useRecorded")} variant="secondary" isDisabled={write.busy || body === recorded}
              onClick={() => { setBody(recorded); setProblem(""); }} />
          )}>
          <MarkdownText text={recorded} placeholders={gapMarks(recorded)} />
        </FormSection>
      )}
    </FormDrawer>
  );
}
