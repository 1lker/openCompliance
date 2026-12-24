import { formatInlineCount } from "../i18n/securityOperations";
import { useTranslation } from "react-i18next";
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
import { documentName } from "../shared/documentName";

/**
 * Who did a step of a remediation task, with when they did it beneath. A fix verified by the member who recorded it, which
 * only a workspace with no other member in program management allows, says so on the same line.
 */
export function TaskActor({ person, at, selfVerified = false }: {
  person: PersonRecord | null;
  at: string | null;
  selfVerified?: boolean;
}) {
  const { t } = useTranslation("security-operations");
  return (
    <TightStack>
      <Person person={person} emptyLabel={t("remediation.formerMember")} />
      {at && (
        <Text type="supporting" color="secondary" hasTabularNumbers>
          <DateText value={at} withTime />
        </Text>
      )}
      {selfVerified && (
        <Text type="supporting" color="secondary">{t("remediation.selfVerified")}</Text>
      )}
    </TightStack>
  );
}

export type FixDocument = { id: string; version: number; title?: string; uploadedThrough?: string };

/** The document a fix was recorded with, at its version: a link to it for a member who opens evidence documents. */
export function FixDocumentFact({ document, access }: { document: FixDocument; access: WorkspaceAccess }) {
  const { t } = useTranslation("security-operations");
  const opens = access.role === "operator" && access.workspaceId !== "demo" && reachesSection(access, "evidenceDocuments");
  return (
    <TightStack>
      {opens ? (
        <Link href={hrefForViewSearch(documentSearch(document.id))} color="inherit">{documentName(document.title)}</Link>
      ) : (
        <Text>{documentName(document.title)}</Text>
      )}
      <Text type="supporting" color="secondary">{t("remediation.version", { version: formatInlineCount(document.version) })}</Text>
      {document.uploadedThrough && (
        <Text type="supporting" color="secondary" dir="auto">
          {t("remediation.uploaded")}<ThroughApiToken name={document.uploadedThrough} />
        </Text>
      )}
    </TightStack>
  );
}
