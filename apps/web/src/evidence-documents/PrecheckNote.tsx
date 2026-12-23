import { Text } from "@astryxdesign/core/Text";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Trans, useTranslation } from "react-i18next";
import type { WorkspaceAccess } from "../api";
import type { EvidenceRequest } from "../controls/evidenceRequestTransport";
import { controlHref } from "../controls/links";
import { ControlScopeError } from "../controls/transport";
import { isAuthError } from "../shared/apiError";
import { REVALIDATE_INTERVAL_MS } from "../shared/queryTiming";
import { DateText } from "../ui/DateText";
import { formatCount, formatDate } from "../ui/format";
import { ContentStack, PageFailure, TextLink, TightStack } from "../ui/layout";
import type { GroupTone } from "../ui/layout/GroupMark";
import { ProofList, ProofRow } from "../ui/layout/ProofRows";
import { FoldedRows } from "../ui/layout/Rows";
import { reachesSection } from "../workspace-session/capabilities";
import {
  precheckAvailabilityKey, precheckKey, readPrecheckAvailability, readPrechecks, type EvidencePrecheck, type PrecheckFinding,
} from "./prechecks";

/** No tone is green: a note never says that evidence is good, only where a reviewer should look. Each sentence says the rest. */
const TONES: Record<PrecheckFinding["outcome"], GroupTone> = {
  look_closer: "attention",
  cannot_tell: "gap",
  seems_to_fit: "neutral",
};
const ORDER: PrecheckFinding["outcome"][] = ["look_closer", "cannot_tell", "seems_to_fit"];

/** Whether the session ended, or the member may not ask, so that asking again gets the same answer. */
const isRefused = (error: unknown) => isAuthError(error) || error instanceof ControlScopeError;

/**
 * What the AI model noted about a document; empty while it is read, where the pre-check is off, and for who may not open
 * documents. A failure counts only where the pre-check is known to be on: elsewhere there is no note to miss.
 */
export function usePrechecks(access: WorkspaceAccess | undefined, documentId: string | undefined) {
  const enabled = access !== undefined && access.workspaceId !== "demo" && access.role === "operator"
    && reachesSection(access, "evidenceDocuments") && documentId !== undefined;
  const cache = useQueryClient();
  const notes = useQuery({
    queryKey: enabled ? precheckKey(access, documentId) : ["evidence-prechecks", "idle"],
    enabled,
    queryFn: ({ signal }) => {
      if (!enabled) throw new Error("No document to read notes for");
      return readPrechecks(access, documentId, signal);
    },
    refetchInterval: ({ state }) => state.data?.some((note) => note.state === "waiting") ? REVALIDATE_INTERVAL_MS : false,
  });
  // A retry of a read that never succeeded counts as failed until it ends, so the failure and its Retry keep their place.
  const isAsking = enabled && (notes.isError || (notes.data === undefined && notes.errorUpdateCount > 0));
  const availability = useQuery({
    queryKey: isAsking ? precheckAvailabilityKey(access) : ["evidence-precheck-availability", "idle"],
    enabled: isAsking,
    queryFn: async ({ signal }) => {
      if (!isAsking) throw new Error("No failure to explain");
      const isOn = await readPrecheckAvailability(access, signal);
      // The server answers again, so the notes may load too: they are read once more before their failure is shown.
      if (isOn) await cache.refetchQueries({ queryKey: precheckKey(access, documentId), exact: true });
      return isOn;
    },
    // Until it is known, nothing is shown, so nobody could retry it. A refused session is not asked again.
    refetchInterval: ({ state }) => state.data === undefined && !isRefused(state.error) ? REVALIDATE_INTERVAL_MS : false,
  });
  return {
    notes: notes.data ?? [],
    isFailed: isAsking && availability.data === true,
    isRetrying: notes.isFetching,
    onRetry: () => void notes.refetch(),
  };
}

/** The note on one submission of an evidence request, as the notes to show; empty where there is none. */
export function useSubmissionPrecheck(access: WorkspaceAccess, request: EvidenceRequest | undefined) {
  const submission = request?.submission;
  const precheck = usePrechecks(access, submission?.document?.documentId);
  return {
    ...precheck,
    notes: precheck.notes.filter((note) => note.controlId === request?.controlId && note.evidenceRequestId === request.id
      && note.attempt === submission?.attempt),
  };
}

type Place = NonNullable<PrecheckFinding["source"]>["place"];

function usePlace() {
  const { t } = useTranslation("evidence-connectors");
  return (place: Place) => {
    switch (place.kind) {
      case "page": return t("evidence.precheck.place.page", { number: place.number });
      case "slide": return t("evidence.precheck.place.slide", { number: place.number });
      case "row": return t("evidence.precheck.place.row", { number: place.number, sheet: place.sheet });
      case "paragraph": return t("evidence.precheck.place.paragraph", { number: place.number });
      case "line": return t("evidence.precheck.place.line", { number: place.number });
      case "margin": return t("evidence.precheck.place.margin");
    }
  };
}

/** That all text could be read says nothing a reviewer can use, so that line is left out. */
type ShownFinding = PrecheckFinding & { reason: Exclude<PrecheckFinding["reason"], "text_read"> };
const isShown = (finding: PrecheckFinding): finding is ShownFinding => finding.reason !== "text_read";

function FindingRow({ finding }: { finding: ShownFinding }) {
  const { t } = useTranslation("evidence-connectors");
  const placeName = usePlace();
  const { source } = finding;
  return (
    <ProofRow
      tone={TONES[finding.outcome]}
      title={t(`evidence.precheck.aspect.${finding.aspect}`)}
      isFile={finding.outcome === "seems_to_fit"}
      state={finding.outcome === "look_closer" ? t("evidence.precheck.needsALook") : undefined}
      detail={t(`evidence.precheck.reason.${finding.reason}`, {
        date: finding.from ? formatDate(finding.from) : "",
        from: finding.from ? formatDate(finding.from) : "",
        to: finding.to ? formatDate(finding.to) : "",
        asked: finding.asked ?? "",
      })}
      body={source && (
        <Text type="supporting" color="secondary">
          {t("evidence.precheck.source", { place: placeName(source.place), quote: source.quote })}
        </Text>
      )}
    />
  );
}

/**
 * One AI note: that a model wrote it, what it points to with the place in the file, and never a verdict. The model's
 * words are not shown: every sentence is ours, and every quotation was found again in the file by the server.
 */
function PrecheckNote({ note, currentVersion, isBrief }: { note: EvidencePrecheck; currentVersion?: number; isBrief: boolean }) {
  const { t } = useTranslation("evidence-connectors");
  const findings = note.findings.filter(isShown).sort((left, right) => ORDER.indexOf(left.outcome) - ORDER.indexOf(right.outcome));
  const folded = isBrief ? findings.filter((finding) => finding.outcome === "seems_to_fit") : [];
  const open = findings.filter((finding) => !folded.includes(finding));
  const list = (shown: ShownFinding[]) => (
    <ProofList label={t("evidence.precheck.title")}>
      {shown.map((finding, index) => <FindingRow key={`${finding.reason}:${index}`} finding={finding} />)}
    </ProofList>
  );
  const readBy = note.model && note.checkedAt && (
    <Text type="supporting" color="secondary">
      <Trans t={t} i18nKey="evidence.precheck.readBy" values={{ model: note.model }}
        components={{ date: <DateText value={note.checkedAt} withTime /> }} />
    </Text>
  );
  return (
    <TightStack>
      {currentVersion !== undefined && (
        <Text>
          <Trans t={t} i18nKey={note.itemName ? "evidence.precheck.forItem" : "evidence.precheck.forControl"}
            values={{ control: note.controlTitle, item: note.itemName ?? "" }}
            components={{ control: <TextLink href={controlHref(note.controlId)}>{note.controlTitle}</TextLink> }} />
        </Text>
      )}
      {currentVersion !== undefined && note.version !== currentVersion && (
        <Text type="supporting" color="secondary">{t("evidence.version", { version: note.version })}</Text>
      )}
      <Text color="secondary">{note.state !== "done" ? t(`evidence.precheck.state.${note.state}`)
        : note.model ? t("evidence.precheck.canBeWrong") : t("evidence.precheck.notAsked")}</Text>
      {open.length > 0 && list(open)}
      {folded.length > 0 && open.length === 0 && <Text>{t("evidence.precheck.nothingToLookAt")}</Text>}
      {folded.length > 0 ? (
        <FoldedRows label={t("evidence.precheck.moreLines", { count: folded.length, length: formatCount(folded.length) })}>
          <TightStack>{list(folded)}{readBy}</TightStack>
        </FoldedRows>
      ) : readBy}
    </TightStack>
  );
}

/**
 * The notes on a document, or why they could not be read. With `currentVersion` each names the control it is for, and
 * its version when a newer one was uploaded since. `isBrief` folds the lines that need no look, for a form whose
 * decision has to stay in view.
 */
export function PrecheckNotes({ notes, currentVersion, isBrief = false, isFailed, isRetrying, onRetry }: {
  notes: EvidencePrecheck[];
  currentVersion?: number;
  isBrief?: boolean;
  isFailed: boolean;
  isRetrying: boolean;
  onRetry: () => void;
}) {
  const { t } = useTranslation("evidence-connectors");
  if (isFailed && notes.length === 0) {
    return <PageFailure kind="load" headingLevel={3} title={t("evidence.precheck.couldNotLoad")} isRetrying={isRetrying} onRetry={onRetry} />;
  }
  return (
    <ContentStack>
      {notes.map((note, index) => <PrecheckNote key={`${note.version}:${note.controlId}:${note.evidenceRequestId}:${note.attempt}:${index}`} note={note} currentVersion={currentVersion} isBrief={isBrief} />)}
    </ContentStack>
  );
}
