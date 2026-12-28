import { Markdown, type MarkdownInlinePlugin } from "@astryxdesign/core/Markdown";
import { markdownSourceLinesPlugin } from "@astryxdesign/core/Markdown/plugins";
import { useMemo, type Ref } from "react";
import type { components as schema } from "../../generated/schema";
import { renderableMarkdown, tokenPattern } from "./markdownSource";
import { TextImage, TextPictures } from "./textPictures";
import "./markdown.css";

const plugins = [markdownSourceLinesPlugin] as const;

const components = { image: TextImage };

/**
 * Long written text, such as a policy body, shown as Markdown: headings, lists, emphasis, links and tables. A numbered
 * section title on its own line reads as a heading and a single line break stays a line break (`markdownSource.ts`), so
 * text written as plain text reads as it did. A picture kept with the policy is shown; any
 * other is shown as its description, never loaded. Template placeholders still in the text are marked so they are seen.
 * Every rendered block carries its source line (`data-source-line`), which the editor uses to jump to a section.
 */
export function MarkdownText({ text, placeholders = [], pictures, language, ref }: {
  text: string;
  /** The pictures the server sent with the text. Left out where the reader may read the policy library. */
  pictures?: schema["schemas"]["PolicyPicture"][];
  /** Exact placeholder strings to mark wherever they still appear. */
  placeholders?: readonly string[];
  /** The text's language, where it is not the one the app is read in. */
  language?: string;
  ref?: Ref<HTMLDivElement>;
}) {
  const source = useMemo(() => renderableMarkdown(text), [text]);
  const inlinePlugins = useMemo<MarkdownInlinePlugin[] | undefined>(() => {
    const pattern = tokenPattern(placeholders);
    return pattern
      ? [{ pattern, render: (match, key) => <mark key={key} className="oc-placeholder-mark">{match[0]}</mark> }]
      : undefined;
  }, [placeholders]);
  const shown = (
    <Markdown ref={ref} className="oc-markdown-text" headingLevelStart={3} contentWidth="100%"
      plugins={plugins} inlinePlugins={inlinePlugins} components={components}>
      {source}
    </Markdown>
  );
  const inLanguage = language ? <div lang={language}>{shown}</div> : shown;
  return pictures ? <TextPictures pictures={pictures}>{inLanguage}</TextPictures> : inLanguage;
}
