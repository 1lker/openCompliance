import { Icon } from "@astryxdesign/core/Icon";
import { IconButton } from "@astryxdesign/core/IconButton";
import { Link } from "@astryxdesign/core/Link";
import { Text } from "@astryxdesign/core/Text";
import { VStack } from "@astryxdesign/core/VStack";
import { useState } from "react";
import { InfoDrawer } from "../overlay/InfoDrawer";
import { PeekBlock } from "../overlay/PeekBlock";

/**
 * What a page's (i) panel explains (preview): the sentence that used to sit under the title, a few short "how to"
 * sections, and links to the guide. The page itself then shows only its title.
 */
export type PageHelp = {
  /** One or two sentences on what the page holds. The first is the page description it replaces. */
  overview: string;
  /** Short task sections, each a title and one or two sentences. */
  howTo?: readonly { title: string; body: string }[];
  /** Guide pages for more, opened in a new tab. */
  docs?: readonly { label: string; href: string }[];
};

/**
 * The (i) beside a page title and the side panel it opens: an `InfoDrawer` (non-modal, the page stays usable) with the
 * overview, the "how to" sections as `PeekBlock`s and the guide links. The page header draws it when the view has help.
 */
export function PageHelpButton({ title, help }: { title: string; help: PageHelp }) {
  const [isOpen, setOpen] = useState(false);
  return (
    <>
      <IconButton
        label={`About ${title}`}
        tooltip="About this page"
        icon={<Icon icon="info" size="sm" />}
        variant="ghost"
        size="sm"
        aria-expanded={isOpen}
        className="oc-page-help-trigger"
        onClick={() => setOpen((open) => !open)}
      />
      <InfoDrawer title={`About ${title}`} size="default" isOpen={isOpen} onClose={() => setOpen(false)}>
        <PeekBlock>
          <Text>{help.overview}</Text>
        </PeekBlock>
        {help.howTo?.map((section) => (
          <PeekBlock key={section.title} title={section.title}>
            <Text color="secondary">{section.body}</Text>
          </PeekBlock>
        ))}
        {help.docs && help.docs.length > 0 && (
          <PeekBlock title="Learn more">
            <VStack gap={2}>
              {help.docs.map((doc) => (
                <Link key={doc.href} href={doc.href} isExternalLink hasUnderline>{doc.label}</Link>
              ))}
            </VStack>
          </PeekBlock>
        )}
      </InfoDrawer>
    </>
  );
}
