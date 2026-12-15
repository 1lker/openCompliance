import { Markdown, type MarkdownInlinePlugin } from "@astryxdesign/core/Markdown";
import { markdownSourceLinesPlugin } from "@astryxdesign/core/Markdown/plugins";
import { useMemo, type Ref } from "react";
import { renderableMarkdown, tokenPattern } from "./markdownSource";
import "./markdown.css";

const plugins = [markdownSourceLinesPlugin] as const;

/** An image in the text shows as its description in brackets: policy text never loads a picture from anywhere. */
function ImageAsText({ alt }: { alt: string }) {
  return <span>[{alt}]</span>;
}
const components = { image: ImageAsText };

/**
 * Long written text, such as a policy body, shown as Markdown: headings, lists, emphasis, links and tables. A numbered
 * section title on its own line reads as a heading and a single line break stays a line break (`markdownSource.ts`), so
 * text written as plain text reads as it did. A picture is shown as its description, never loaded. Template placeholders still in the text are marked so they are seen.
 * Every rendered block carries its source line (`data-source-line`), which the editor uses to jump to a section.
 */
export function MarkdownText({ text, placeholders = [], ref }: {
  text: string;
  /** Exact placeholder strings to mark wherever they still appear. */
  placeholders?: readonly string[];
  ref?: Ref<HTMLDivElement>;
}) {
  const source = useMemo(() => renderableMarkdown(text), [text]);
  const inlinePlugins = useMemo<MarkdownInlinePlugin[] | undefined>(() => {
    const pattern = tokenPattern(placeholders);
    return pattern
      ? [{ pattern, render: (match, key) => <mark key={key} className="oc-placeholder-mark">{match[0]}</mark> }]
      : undefined;
  }, [placeholders]);
  return (
    <Markdown ref={ref} className="oc-markdown-text" headingLevelStart={3} contentWidth="100%"
      plugins={plugins} inlinePlugins={inlinePlugins} components={components}>
      {source}
    </Markdown>
  );
}
