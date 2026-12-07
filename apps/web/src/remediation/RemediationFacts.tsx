import { Link } from "@astryxdesign/core/Link";
import { Text } from "@astryxdesign/core/Text";
import type { WorkspaceAccess } from "../api";
import { documentSearch } from "../evidence-documents/route";
import { ThroughApiToken } from "../evidence-documents/ThroughApiToken";
import { hrefForViewSearch } from "../routes/paths";
import { DateText } from "../ui/DateText";
import { TightStack } from "../ui/layout";
import { Person, type PersonRecord } from "../ui/Person";
import { reachesSection } from "../workspace-session/capabilities";

/**
 * Who did a step of a remediation task, with when they did it beneath. A fix verified by the member who recorded it, which
 * only a workspace with no other member in program management allows, says so on the same line.
 */
export function TaskActor({ person, at, selfVerified = false }: {
  person: PersonRecord | null;
  at: string | null;
  selfVerified?: boolean;
}) {
  return (
    <TightStack>
      <Person person={person} emptyLabel="Former member" />
      {(at || selfVerified) && (
        <Text type="supporting" color="secondary">
          {at && <DateText value={at} withTime />}
          {at && selfVerified && " · "}
          {selfVerified && "Self-verified"}
        </Text>
      )}
    </TightStack>
  );
}

export type FixDocument = { id: string; version: number; title: string; uploadedThrough?: string };

/** The document a fix was recorded with, at its version: a link to it for a member who opens evidence documents. */
export function FixDocumentFact({ document, access }: { document: FixDocument; access: WorkspaceAccess }) {
  const opens = access.role === "operator" && access.workspaceId !== "demo" && reachesSection(access, "evidenceDocuments");
  return (
    <TightStack>
      {opens ? (
        <Link href={hrefForViewSearch(documentSearch(document.id))} hasUnderline>{document.title}</Link>
      ) : (
        <Text>{document.title}</Text>
      )}
      <Text type="supporting" color="secondary" dir="auto">
        Version {document.version}
        {document.uploadedThrough && <> · Uploaded<ThroughApiToken name={document.uploadedThrough} /></>}
      </Text>
    </TightStack>
  );
}
