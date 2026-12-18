import { useTranslation } from "react-i18next";
import { formatInlineCount, translate } from "../i18n/controlsFrameworks";
import { Button } from "@astryxdesign/core/Button";
import { Collapsible } from "@astryxdesign/core/Collapsible";
import { Text } from "@astryxdesign/core/Text";
import type { ReactNode } from "react";
import { CatalogueCard, ContentStack, EmptyState, Region, TileGrid } from "../ui/layout";
import { Mark } from "../ui/marks/Mark";
import { entryPack, entryRequirementCount, type FrameworkEntry } from "./frameworkFamilies";
import { formatPackEdition } from "./pack-display";
import type { PackSummary } from "./transport";

const categories = ["Security", "Privacy", "AI", "Sector", "Regional"] as const;
type Category = typeof categories[number];
/** The last section: the frameworks no category lists, such as a workspace's own. */
const OTHER = "Other";

type Listing = { description: string; categories: Category[] };

const listings = new Map<string, Listing>([
  ["aicpa-soc2-security", { get description() { return translate("systemAccessAndSafeguards"); }, categories: ["Security"] }],
  ["21-cfr-part-11", { get description() { return translate("fdaElectronicRecordsAndSignatures"); }, categories: ["Sector", "Regional"] }],
  ["aicpa-soc2-availability", { get description() { return translate("serviceUptimeAndRecovery"); }, categories: ["Security"] }],
  ["aicpa-soc2-confidentiality", { get description() { return translate("protectingConfidentialData"); }, categories: ["Security", "Privacy"] }],
  ["aicpa-soc2-privacy", { get description() { return translate("handlingPersonalInformation"); }, categories: ["Privacy"] }],
  ["aicpa-soc2-processing-integrity", { get description() { return translate("accurateCompleteProcessing"); }, categories: ["Security"] }],
  ["au-essential-eight", { get description() { return translate("australianCyberSafeguards"); }, categories: ["Security", "Regional"] }],
  ["ca-pipeda", { get description() { return translate("canadianPersonalDataProtection"); }, categories: ["Privacy", "Regional"] }],
  ["ccpa-cpra", { get description() { return translate("californiaConsumerPrivacy"); }, categories: ["Privacy", "Regional"] }],
  ["cmmc", { get description() { return translate("usDefenseSupplierSecurity"); }, categories: ["Security", "Sector", "Regional"] }],
  ["eu-ai-act", { get description() { return translate("euRulesForAISystems"); }, categories: ["AI", "Regional"] }],
  ["eu-cra", { get description() { return translate("euDigitalProductSecurity"); }, categories: ["Security", "Regional"] }],
  ["eu-dora", { get description() { return translate("euFinancialSectorResilience"); }, categories: ["Sector", "Regional"] }],
  ["eu-gdpr", { get description() { return translate("euPersonalDataProtection"); }, categories: ["Privacy", "Regional"] }],
  ["eu-nis2", { get description() { return translate("euCriticalSectorSecurity"); }, categories: ["Security", "Sector", "Regional"] }],
  ["fedramp", { get description() { return translate("usFederalCloudSecurity"); }, categories: ["Security", "Sector", "Regional"] }],
  ["ferpa", { get description() { return translate("usStudentRecordPrivacy"); }, categories: ["Privacy", "Sector", "Regional"] }],
  ["fr-hds", { get description() { return translate("frenchHealthDataHosting"); }, categories: ["Security", "Sector", "Regional"] }],
  ["ftc-safeguards", { get description() { return translate("financialCustomerDataSecurity"); }, categories: ["Privacy", "Sector", "Regional"] }],
  ["hipaa-security-rule", { get description() { return translate("electronicHealthDataSecurity"); }, categories: ["Security", "Privacy", "Sector", "Regional"] }],
  ["iso-22301", { get description() { return translate("businessContinuityManagement"); }, categories: ["Security"] }],
  ["iso-iec-27001", { get description() { return translate("informationSecurityManagement"); }, categories: ["Security"] }],
  ["iso-iec-27701", { get description() { return translate("privacyInformationManagement"); }, categories: ["Privacy", "Security"] }],
  ["iso-iec-42001", { get description() { return translate("aiManagementSystem"); }, categories: ["AI"] }],
  ["nist-ai-rmf", { get description() { return translate("managingAIRisks"); }, categories: ["AI"] }],
  ["nist-csf", { get description() { return translate("cybersecurityRiskManagement"); }, categories: ["Security"] }],
  ["nist-sp-800-171", { get description() { return translate("controlledUnclassifiedData"); }, categories: ["Security", "Sector"] }],
  ["nist-sp-800-53", { get description() { return translate("securityAndPrivacyControls"); }, categories: ["Security", "Privacy"] }],
  ["nydfs-500", { get description() { return translate("newYorkFinancialCybersecurity"); }, categories: ["Security", "Sector", "Regional"] }],
  ["pci-dss", { get description() { return translate("paymentCardDataSecurity"); }, categories: ["Security", "Sector"] }],
  ["tr-big-rehberi", { get description() { return translate("tRkiyeSPublicSectorSecurity"); }, categories: ["Security", "Regional", "Sector"] }],
  ["tr-kvkk", { get description() { return translate("personalDataProtectionInTRkiye"); }, categories: ["Privacy", "Regional"] }],
  ["uk-cyber-essentials", { get description() { return translate("ukBaselineCyberSafeguards"); }, categories: ["Security", "Regional"] }],
  ["uk-gdpr", { get description() { return translate("ukPersonalDataProtection"); }, categories: ["Privacy", "Regional"] }],
]);

function listing(pack: PackSummary) {
  return pack.origin === "shipped" ? listings.get(pack.framework) : undefined;
}

function entryListing(entry: FrameworkEntry): Listing | undefined {
  if (entry.kind === "family") return { description: entry.family.description, categories: ["Security"] };
  return listing(entry.pack);
}

function entryText(entry: FrameworkEntry) {
  if (entry.kind === "family") {
    return [
      entry.family.name, entry.family.description, entry.family.partsLabel,
      ...entry.members.flatMap((member) => [member.label, member.description, member.pack?.name, member.pack?.edition]),
    ];
  }
  const { pack } = entry;
  return [pack.name, pack.edition, formatPackEdition(pack), listing(pack)?.description];
}

export function matchesCatalogue(entry: FrameworkEntry, needle: string) {
  return !needle || entryText(entry).some((value) => value?.toLowerCase().includes(needle));
}

/** The category a framework is listed under: the first its listing names, or Other. */
function primaryCategory(entry: FrameworkEntry): Category | typeof OTHER {
  return entryListing(entry)?.categories[0] ?? OTHER;
}

function description(entry: FrameworkEntry) {
  return entryListing(entry)?.description
    ?? (entry.kind === "pack" && entry.pack.origin === "custom" ? translate("workspaceDefinedRequirements") : translate("frameworkRequirements"));
}

function meta(entry: FrameworkEntry) {
  const count = entryRequirementCount(entry);
  const mapped = entry.kind === "pack" ? entry.pack.mappedRequirementCount : 0;
  const requirements = mapped > 0 ? translate("requirementsWithControls", { value: formatInlineCount(mapped), second: formatInlineCount(count) }) : translate("requirementCount", { count, value: formatInlineCount(count) });
  if (entry.kind === "family") return translate("categoriesAndRequirements", { value: entry.members.length, second: requirements });
  const origin = entry.pack.origin === "custom" ? translate("customPack") : entry.pack.assignedIdentifiers ? translate("openComplianceIdentifiers") : undefined;
  return [formatPackEdition(entry.pack), requirements, origin].filter(Boolean).join(" · ");
}

type Props = {
  entries: FrameworkEntry[];
  search: ReactNode;
  onClear: () => void;
  /** A search term is set. */
  isSearching: boolean;
  /** Frameworks are already active: the categories start folded to their names and counts. */
  foldCategories?: boolean;
  onPreview: (pack: PackSummary) => void;
  onAdd: (entry: FrameworkEntry) => void;
};

function EntryCard({ entry, onPreview, onAdd }: { entry: FrameworkEntry; onPreview: Props["onPreview"]; onAdd: Props["onAdd"] }) {
  const { t } = useTranslation("controls-frameworks");
  const pack = entryPack(entry);
  const name = entry.kind === "family" ? entry.family.name : entry.pack.name;
  return (
    <CatalogueCard
      mark={pack ? <Mark kind="framework" id={pack.framework} size="lg">{null}</Mark> : null}
      name={name}
      onOpen={pack ? () => onPreview(pack) : undefined}
      meta={meta(entry)}
      description={description(entry)}
      action={<Button variant="secondary" label={t("add")} aria-label={t("add1", { value: name })} onClick={() => onAdd(entry)} />}
    />
  );
}

/** The frameworks to add: a grid of cards under each category, each framework once, under its first category. */
export function FrameworkCatalogue({ entries, search, onClear, isSearching, foldCategories = false, onPreview, onAdd }: Props) {
  const { t } = useTranslation("controls-frameworks");
  const labels = { Security: "categorySecurity", Privacy: "categoryPrivacy", AI: "categoryAI", Sector: "categorySector", Regional: "categoryRegional", Other: "categoryOther" } as const;
  const present = ([...categories, OTHER] as (Category | typeof OTHER)[])
    .filter((name) => entries.some((entry) => primaryCategory(entry) === name));
  return (
    <Region title={t("available")} actions={search}>
      {entries.length ? (
        <ContentStack role="group" aria-label={t("availableFrameworks")}>
          {present.map((name) => {
            const label = t(labels[name]);
            const list = entries.filter((entry) => primaryCategory(entry) === name);
            const title = t("categoryCount", { category: label, total: formatInlineCount(list.length) });
            const grid = (
              <TileGrid maxColumns={2} aria-label={t("frameworksInCategory", { value: label })}>
                {list.map((entry) => <EntryCard key={entry.key} entry={entry} onPreview={onPreview} onAdd={onAdd} />)}
              </TileGrid>
            );
            // With frameworks already active, the catalogue is a place to come back to: names and counts until one is opened.
            return foldCategories && !isSearching ? (
              <Collapsible key={name} defaultIsOpen={false}
                trigger={<Text as="span" type="label" weight="semibold">{title}</Text>}>
                {grid}
              </Collapsible>
            ) : (
              <Region key={name} level={3} title={title}>{grid}</Region>
            );
          })}
        </ContentStack>
      ) : isSearching ? (
        <EmptyState variant="no-results" placement="region"
          action={<Button label={t("clearFilters")} variant="secondary" onClick={onClear} />}>
          {t("noFrameworksMatch")}
        </EmptyState>
      ) : (
        <EmptyState variant="first-use" placement="region">{t("noAvailableFrameworks")}</EmptyState>
      )}
    </Region>
  );
}
