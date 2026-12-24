import { TextInput } from "@astryxdesign/core/TextInput";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../api";
import { codePointLength } from "../shared/decoders";
import { TITLE_MAX } from "../shared/limits";
import type { ApiError } from "../shared/apiError";
import { hasSavedChanges, mergeSavedChanges, RecordChangedError, type SavedField } from "../shared/savedChanges";
import { DateText } from "../ui/DateText";
import { useServerError } from "../ui/feedback";
import { formatCount } from "../ui/format";
import { FormSection } from "../ui/forms/FormSection";
import { FormDrawer } from "../ui/overlay/FormDrawer";
import DetailsFields, { detailProblems, detailsFor, type DetailProblems } from "./DetailsFields";
import NewDraftNotice from "./NewDraftNotice";
import { isOnlyApproved, NewerRevisionNotice, type NewerRevision } from "./NewerRevisionNotice";
import { DATE_DETAILS, TEXT_DETAILS, type Soc2Details, type Soc2Document, type Soc2Revision } from "./transport";
import { reviseOver, useDocumentWrite } from "./useDocumentWrite";

type Fields = Soc2Details & { title: string };

const FIELDS: readonly (keyof Fields)[] = ["title", ...TEXT_DETAILS, ...DATE_DETAILS];

function fieldsOf({ title, kind, reportType, details }: Soc2Document): Fields {
  return { title, ...detailsFor(kind, reportType, details) };
}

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
  const [document, setDocument] = useState(liveDocument);
  const [newer, setNewer] = useState<NewerRevision | null>(null);
  const [title, setTitle] = useState(document.title);
  const [details, setDetails] = useState(document.details);
  const [titleProblem, setTitleProblem] = useState("");
  const [problems, setProblems] = useState<DetailProblems>({});
  const write = useDocumentWrite({
    onSaved,
    onAccessChange,
    onRefused: (failure) => {
      if (!(failure instanceof RecordChangedError)) return false;
      showNewer(failure.saved as Soc2Document);
      return true;
    },
  });
  const serverError = useServerError(write.error, { ...problems, title: titleProblem || undefined });
  const sent = detailsFor(document.kind, document.reportType, details);

  /** Brings the form up to date after a refused save: what the writer entered stays, and the changes are named. */
  function showNewer(saved: Soc2Document) {
    const merged = mergeSavedChanges(fieldsOf(document), fieldsOf(saved), { title, ...sent }, FIELDS.map((key): SavedField<Fields> => ({
      key,
      label: t(`details.${key}`),
      show: (values) => !values[key] ? "—"
        : (DATE_DETAILS as readonly string[]).includes(key) ? <DateText value={values[key]} /> : <bdi>{values[key]}</bdi>,
    })));
    const { title: mergedTitle, ...mergedDetails } = merged.draft;
    setNewer({ opened: document, saved, changes: merged.changes });
    setDocument(saved);
    setTitle(mergedTitle);
    setDetails(mergedDetails);
  }

  function submit() {
    setNewer(null);
    const found = detailProblems(sent, new Date().toISOString().slice(0, 10));
    const name = title.trim();
    const nameProblem = !name ? "problem.title" : codePointLength(name) > TITLE_MAX ? "problem.tooLong" : "";
    setProblems(found);
    setTitleProblem(nameProblem);
    if (nameProblem || Object.keys(found).length > 0) return;
    serverError.submitted();
    const inputOver = (read: Soc2Document): Soc2Revision => (
      { expectedRevision: read.currentRevision, title: name, details: sent, sections: [] }
    );
    write.run(inputOver(document), (requestId, signal) => reviseOver({
      access, opened: document, inputOver, requestId, signal,
      changesPart: (saved) => hasSavedChanges(fieldsOf(document), fieldsOf(saved), FIELDS),
    }));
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
      error={serverError.shown || (isOnlyApproved(newer) ? t("revision.approvedMeanwhile") : undefined)}
      onFormChange={serverError.edited}
    >
      <NewerRevisionNotice newer={newer} />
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
