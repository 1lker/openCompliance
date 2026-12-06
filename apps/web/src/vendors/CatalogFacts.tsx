import { Divider } from "@astryxdesign/core/Divider";
import { Heading } from "@astryxdesign/core/Heading";
import { Link } from "@astryxdesign/core/Link";
import { MetadataList, MetadataListItem } from "@astryxdesign/core/MetadataList";
import { Text } from "@astryxdesign/core/Text";
import { VisuallyHidden } from "@astryxdesign/core/VisuallyHidden";
import { VStack } from "@astryxdesign/core/VStack";
import { useQuery } from "@tanstack/react-query";
import { useId, type ReactNode } from "react";
import type { WorkspaceAccess } from "../api";
import { DateText } from "../ui/DateText";
import { Mark } from "../ui/marks/Mark";
import {
  catalogMark,
  certificationAccessLabels,
  countryName,
  isHttpsLink,
  parentName,
  sentenceFromToken,
} from "./catalog";
import { catalogQuery } from "./queries";
import type { CatalogCertification, CatalogLegalEntity, CatalogVendor } from "./transport";

/** The site a link leads to, which is what the operator checks before following it. */
function siteOf(href: string): string {
  return new URL(href).hostname.replace(/^www\./, "");
}

/** One fact of a supporting line. Facts that share a line are joined by "·"; the mark never begins or ends a line. */
function Fact({ children }: { children: ReactNode }) {
  return (
    <span className="oc-fact">
      <span className="oc-fact-mark" aria-hidden="true">·</span>
      {children}
    </span>
  );
}

/** The page a fact was read from, at the supporting line's own size, named for what it is the source of. */
function Source({ href, of }: { href: string; of: string }) {
  return <Link href={href} type="inherit" isExternalLink hasUnderline>Source<VisuallyHidden> of {of}</VisuallyHidden></Link>;
}

function Section({ title, children }: { title: string; children: ReactNode }) {
  const id = useId();
  return (
    <VStack as="section" gap={2} aria-labelledby={id}>
      <Heading level={4} accessibilityLevel={3} id={id}>{title}</Heading>
      {children}
    </VStack>
  );
}

function LegalEntity({ entity }: { entity: CatalogLegalEntity }) {
  return (
    <VStack gap={1} as="li">
      <Text>{entity.name}</Text>
      <Text type="supporting" color="secondary" className="oc-facts-line">
        <Fact>{entity.country ? countryName(entity.country.trim().toUpperCase()) : "Country not stated"}</Fact>
        {entity.role && <Fact>{entity.role}</Fact>}
        {entity.sourceUrl && isHttpsLink(entity.sourceUrl) && <Fact><Source href={entity.sourceUrl} of={entity.name} /></Fact>}
      </Text>
    </VStack>
  );
}

/** One certification as the vendor states it: when it was read, from which page, and never as a verified fact. */
function Certification({ certification }: { certification: CatalogCertification }) {
  const name = certification.type.charAt(0).toUpperCase() + certification.type.slice(1);
  const details = [certification.scope, certification.periodOrExpiry].filter(Boolean).join(", ");
  const access = certification.access ? certificationAccessLabels[certification.access] : undefined;
  return (
    <VStack gap={1} as="li">
      <Text>{name}</Text>
      <Text type="supporting" color="secondary" className="oc-facts-line">
        <Fact>Stated by the vendor on <DateText value={certification.dateRead} /></Fact>
        {access && <Fact>{access}</Fact>}
        {isHttpsLink(certification.sourceUrl) && (
          <Fact><Source href={certification.sourceUrl} of={details ? `${name}, ${details}` : name} /></Fact>
        )}
      </Text>
      {details && <Text color="secondary">{details}</Text>}
    </VStack>
  );
}

/**
 * What the starter catalog holds on the vendor that the register does not keep: the company it belongs to, its
 * security page, the data it usually handles, every legal entity when it lists more than one, and what it states
 * about its certifications. It sits under the form, apart from it, and is not saved with the vendor.
 */
export function CatalogFacts({ access, vendor }: { access: WorkspaceAccess; vendor: CatalogVendor }) {
  const catalog = useQuery({ ...catalogQuery(access), enabled: vendor.parent !== null });
  const parent = parentName(vendor.parent, catalog.data?.vendors ?? []);
  const security = vendor.securityPageUrl && isHttpsLink(vendor.securityPageUrl) ? vendor.securityPageUrl : null;
  const mark = catalogMark(vendor);
  const headingId = useId();
  const heading = <Heading level={3} accessibilityLevel={2} id={headingId}>{vendor.name}</Heading>;
  const hasFacts = Boolean(parent || security || vendor.typicalDataAccess.length > 0);
  return (
    <>
      <Divider />
      <VStack gap={5} as="section" aria-labelledby={headingId}>
        <VStack gap={1}>
          {mark ? <Mark kind={mark.kind} id={mark.id} size="lg">{heading}</Mark> : heading}
          <Text as="p" type="supporting" color="secondary">
            From the starter catalog, checked on <DateText value={vendor.lastChecked} />. For reference; it is not saved
            with the vendor.
          </Text>
        </VStack>
        {hasFacts && (
          <MetadataList label={{ position: "top" }}>
            {parent && <MetadataListItem label="Part of">{parent}</MetadataListItem>}
            {security && (
              <MetadataListItem label="Security page">
                <Link href={security} isExternalLink hasUnderline>{siteOf(security)}</Link>
              </MetadataListItem>
            )}
            {vendor.typicalDataAccess.length > 0 && (
              <MetadataListItem label="Usually handles">
                {vendor.typicalDataAccess.map(sentenceFromToken).join(", ")}. A hint; it does not answer Data shared.
              </MetadataListItem>
            )}
          </MetadataList>
        )}
        {vendor.legalEntities.length > 1 && (
          <Section title="Legal entities">
            <Text type="supporting" color="secondary">The form takes the first; change it to the one you contract with.</Text>
            <VStack gap={4} as="ul">
              {vendor.legalEntities.map((entity, index) => <LegalEntity key={index} entity={entity} />)}
            </VStack>
          </Section>
        )}
        <Section title="Certifications">
          {vendor.certifications.length > 0
            ? (
              <VStack gap={4} as="ul">
                {vendor.certifications.map((certification, index) => <Certification key={index} certification={certification} />)}
              </VStack>
            )
            : <Text color="secondary">None listed</Text>}
        </Section>
      </VStack>
    </>
  );
}
