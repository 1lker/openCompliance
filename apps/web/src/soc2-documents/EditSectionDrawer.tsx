import { Button } from "@astryxdesign/core/Button";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../api";
import { SavedTextChanges } from "../policies/SavedTextChanges";
import type { ApiError } from "../shared/apiError";
import { codePointLength } from "../shared/decoders";
import { mergeSavedChanges, RecordChangedError } from "../shared/savedChanges";
import { SECTION_MAX } from "./constants";
import { useServerError } from "../ui/feedback";
import { formatCount } from "../ui/format";
import { FormSection } from "../ui/forms/FormSection";
import { MarkdownEditor } from "../ui/forms/MarkdownEditor";
import { MarkdownText } from "../ui/forms/MarkdownEditorPreview";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import { gapMarks } from "./gaps";
import NewDraftNotice from "./NewDraftNotice";
import { isOnlyApproved, NewerRevisionNotice, type NewerRevision } from "./NewerRevisionNotice";
import type { Soc2Document, Soc2Revision, Soc2Section } from "./transport";
import { reviseOver, useDocumentWrite } from "./useDocumentWrite";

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
  const [document, setDocument] = useState(liveDocument);
  const [section, setSection] = useState(liveSection);
  const [newer, setNewer] = useState<NewerRevision | null>(null);
  const [body, setBody] = useState(section.body);
  const [problem, setProblem] = useState("");
  const write = useDocumentWrite({
    onSaved,
    onAccessChange,
    onRefused: (failure) => {
      if (!(failure instanceof RecordChangedError)) return false;
      showNewer(failure.saved as Soc2Document);
      return true;
    },
  });
  const serverError = useServerError(write.error, { body: problem || undefined });
  const { recorded } = section;

  const sectionOf = (saved: Soc2Document) => saved.sections.find(({ key }) => key === section.key) ?? section;

  /** Brings the form up to date after a refused save: what the writer typed stays, and the change is shown. */
  function showNewer(saved: Soc2Document) {
    const savedSection = sectionOf(saved);
    const merged = mergeSavedChanges({ body: section.body }, { body: savedSection.body }, { body }, [{
      key: "body",
      label: t("section.text"),
      isWhole: true,
      // The writer's own text is in the field below; only what someone else wrote is shown here.
      show: (values) => values.body === savedSection.body
        ? <SavedTextChanges label={t("section.text")} opened={section.body} saved={savedSection.body} /> : null,
    }]);
    setNewer({ opened: document, saved, changes: merged.changes });
    setDocument(saved);
    setSection(savedSection);
    setBody(merged.draft.body);
  }

  function submit() {
    setNewer(null);
    const text = body.trim();
    const found = !text ? "problem.section" : codePointLength(text) > SECTION_MAX ? "problem.sectionTooLong" : "";
    setProblem(found);
    if (found) return;
    serverError.submitted();
    const inputOver = (read: Soc2Document): Soc2Revision => ({
      expectedRevision: read.currentRevision, title: read.title, details: read.details,
      sections: [{ key: section.key, body: text, ...(recorded !== null && { compared: recorded }) }],
    });
    write.run(inputOver(document), (requestId, signal) => reviseOver({
      access, opened: document, inputOver, changesPart: (saved) => sectionOf(saved).body !== section.body, requestId, signal,
    }));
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
      error={serverError.shown || (isOnlyApproved(newer) ? t("revision.approvedMeanwhile") : undefined)}
      onFormChange={serverError.edited}
    >
      <NewerRevisionNotice newer={newer} />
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
