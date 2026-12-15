import { Link } from "@astryxdesign/core/Link";
import { Text } from "@astryxdesign/core/Text";
import { DividerRows, InlineFact, InlineFacts, ItemLines } from "../../ui/layout";
import { Region } from "../../ui/Region";
import { TrustFrameworkStatusText } from "../../ui/status/TrustFrameworkStatusText";
import type { PublicFramework } from "./types";

/**
 * Public list of the frameworks this organization runs its compliance program against, each with
 * the status it states and the published document that proves it.
 */
export function PublicFrameworksSection({ frameworks }: { frameworks: readonly PublicFramework[] }) {
  return (
    <Region
      title="Frameworks"
      level={2}
      description="The standards this organization tracks its controls against."
    >
      <DividerRows as="ul" aria-label="Frameworks">
        {frameworks.map((framework, index) => (
          <ItemLines
            key={`${index}:${framework.name}`}
            lead={<Text><bdi>{framework.name}</bdi></Text>}
            supporting={framework.status || framework.certificate ? (
              <InlineFacts>
                {framework.status && <InlineFact><TrustFrameworkStatusText state={framework.status} /></InlineFact>}
                {framework.certificate && (
                  <InlineFact>
                    {framework.certificate.downloadPath ? (
                      <Link href={framework.certificate.downloadPath} aria-label={`Download ${framework.certificate.title}`}>
                        <bdi>{framework.certificate.title}</bdi>
                      </Link>
                    ) : (
                      <><bdi>{framework.certificate.title}</bdi>, shared on request</>
                    )}
                  </InlineFact>
                )}
              </InlineFacts>
            ) : undefined}
          />
        ))}
      </DividerRows>
    </Region>
  );
}
