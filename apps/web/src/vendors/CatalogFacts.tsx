import { Heading } from "@astryxdesign/core/Heading";
import { Link } from "@astryxdesign/core/Link";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useQuery } from "@tanstack/react-query";
import type { ReactNode } from "react";
import type { WorkspaceAccess } from "../api";
import { DateText } from "../ui/DateText";
import { Mark } from "../ui/marks/Mark";
import {
  categoryLabels,
  catalogMark,
  certificationAccessLabels,
  countryName,
  sentenceFromToken,
} from "./catalog";
import { catalogQuery } from "./queries";
import type { CatalogCertification, CatalogLegalEntity, CatalogVendor } from "./transport";

/** A link to the vendor's own page, opened in a new tab. */
function SourceLink({ href, label }: { href: string; label: string }) {
  return <Link href={href} isExternalLink hasUnderline>{label}</Link>;
}

/** The site a link leads to, which is what the operator checks before following it. */
function siteOf(href: string): string {
  try {
    return new URL(href).hostname.replace(/^www\./, "");
  } catch {
    return href;
  }
}

function LegalEntity({ entity }: { entity: CatalogLegalEntity }) {
  const where = entity.country ? countryName(entity.country) : "Country not stated";
  return (
    <VStack gap={1} as="li">
      <Text>{entity.name}</Text>
      <Text type="supporting" color="secondary">
        {[where, entity.role].filter(Boolean).join(" · ")}
        {entity.dateRead && <> · Read on <DateText value={entity.dateRead} /></>}
        {entity.sourceUrl && <> · <SourceLink href={entity.sourceUrl} label="Source" /></>}
      </Text>
    </VStack>
  );
}

/** One certification as the vendor states it: when it was read, from which page, and never as a verified fact. */
function Certification({ certification }: { certification: CatalogCertification }) {
  const details = [certification.scope, certification.periodOrExpiry].filter(Boolean).join(" · ");
  return (
    <VStack gap={1} as="li">
      <Text>{certification.type.charAt(0).toUpperCase() + certification.type.slice(1)}</Text>
      {details && <Text type="supporting" color="secondary">{details}</Text>}
      <Text type="supporting" color="secondary">
        Stated by the vendor on <DateText value={certification.dateRead} />
        {certification.access && <> · {certificationAccessLabels[certification.access]}</>}
        {" · "}
        <Link href={certification.sourceUrl} isExternalLink hasUnderline aria-label={`Source of ${certification.type}`}>Source</Link>
      </Text>
    </VStack>
  );
}

function linkRow(label: string, href: string | null): ReactNode {
  return (
    <MetadataListItem label={label}>
      {href
        ? <Link href={href} isExternalLink hasUnderline aria-label={`${label}: ${siteOf(href)}`}>{siteOf(href)}</Link>
        : <Text color="secondary">Not listed</Text>}
    </MetadataListItem>
  );
}

/**
 * What the starter catalog holds on the vendor that the register does not: its legal entities, its links and what
 * it states about its certifications. It is for reference beside the form and is not saved with the vendor.
 */
export function CatalogFacts({ access, vendor }: { access: WorkspaceAccess; vendor: CatalogVendor }) {
  const catalog = useQuery(catalogQuery(access));
  const parent = vendor.parent ? catalog.data?.vendors.find((entry) => entry.id === vendor.parent) : undefined;
  const mark = catalogMark(vendor);
  const heading = <Heading level={3} accessibilityLevel={2}>{vendor.name}</Heading>;
  return (
    <VStack gap={4} as="section" aria-label={`${vendor.name} in the starter catalog`}>
      <VStack gap={1}>
        {mark ? <Mark kind={mark.kind} id={mark.id} size="lg">{heading}</Mark> : heading}
        <Text as="p" type="supporting" color="secondary">
          From the starter catalog, checked on <DateText value={vendor.lastChecked} />. Shown for reference; it is not
          saved with the vendor.
        </Text>
      </VStack>
      <MetadataList label={{ position: "top" }}>
        <MetadataListItem label="Category">{categoryLabels[vendor.category]}</MetadataListItem>
        {parent && <MetadataListItem label="Part of">{parent.name}</MetadataListItem>}
        <MetadataListItem label="Legal entities">
          {vendor.legalEntities.length > 0
            ? <VStack gap={3} as="ul">{vendor.legalEntities.map((entity, index) => <LegalEntity key={index} entity={entity} />)}</VStack>
            : <Text color="secondary">None listed</Text>}
        </MetadataListItem>
        {linkRow("Website", vendor.website)}
        {linkRow("Trust page", vendor.trustPageUrl)}
        {linkRow("Security page", vendor.securityPageUrl)}
        {linkRow("Data processing agreement", vendor.dpaUrl)}
        {linkRow("Subprocessor list", vendor.subprocessorsUrl)}
        {vendor.typicalDataAccess.length > 0 && (
          <MetadataListItem label="Usually handles">
            <VStack gap={1}>
              <Text>{vendor.typicalDataAccess.map(sentenceFromToken).join(", ")}</Text>
              <Text type="supporting" color="secondary">A hint from the catalog. It does not answer Data shared.</Text>
            </VStack>
          </MetadataListItem>
        )}
        <MetadataListItem label="Certifications">
          {vendor.certifications.length > 0
            ? <VStack gap={3} as="ul">{vendor.certifications.map((certification, index) => <Certification key={index} certification={certification} />)}</VStack>
            : <Text color="secondary">None listed</Text>}
        </MetadataListItem>
      </MetadataList>
    </VStack>
  );
}
