// Scoped to the editor and its floating selection controls.
export function PolicyEditorStyles() {
  return <style>{`
.pe-field { min-width: 0; color: var(--color-text-primary); }
.pe-label, .pe-tools { display: flex; align-items: center; flex-wrap: wrap; }
.pe-label { gap: var(--spacing-2); margin-bottom: var(--oc-field-label-gap); }
.pe-label > :first-child { margin-right: auto; }
.pe-paper {
  position: relative;
  background: var(--color-background-surface);
  border: 1px solid var(--color-border);
  border-radius: var(--oc-textarea-radius);
}
.pe-paper:focus-within { border-color: var(--color-text-secondary); }
.pe-tools {
  padding: var(--spacing-1-5);
  gap: var(--spacing-0-5);
  background: var(--color-background-muted);
  border-radius: var(--oc-textarea-radius) var(--oc-textarea-radius) 0 0;
  border-bottom: 1px solid var(--color-border);
}
.pe-tools > button[title], .pe-members button {
  display: inline-flex; justify-content: center; align-items: center;
  background: transparent; color: inherit; border: 0; cursor: pointer;
  border-radius: var(--radius-inner); padding: var(--spacing-2);
}
.pe-tools > button[title]:hover, .pe-members button:hover { background: var(--color-overlay-hover); }
.pe-tools > button[aria-pressed=true], .pe-members button[aria-selected=true] { background: var(--oc-field-fill); }
.pe-tools > button:disabled { opacity: .4; cursor: default; }
.pe-tools > span:empty { height: var(--spacing-4); border-left: 1px solid var(--color-border); margin-inline: var(--spacing-1); }
.pe-tools > .pe-spacer:empty { flex: 1; border: none; }
.pe-context { border-radius: 0; }
.pe-body { overflow: auto; max-height: 48dvh; border-radius: inherit; }
.pe-body .tiptap {
  padding: var(--spacing-5); min-height: min(34dvh, 22rem); outline: none;
  line-height: 1.65; overflow-wrap: anywhere; white-space: pre-wrap;
}
.pe-body .tiptap > * { margin: 0; }
.pe-body .tiptap > * + * { margin-top: var(--spacing-3); }
.pe-body :is(h1,h2,h3,h4,h5,h6) { font-size: var(--font-size-lg); font-weight: var(--font-weight-semibold); line-height: 1.35; }
.pe-body h1 { font-size: var(--font-size-2xl); }
.pe-body h2 { font-size: var(--font-size-xl); }
.pe-body :is(ul,ol) { padding-left: var(--spacing-6); }
.pe-body ul { list-style: disc; }
.pe-body ol { list-style: decimal; }
.pe-body :is(li,td,th) p { margin: 0; }
.pe-body .oc-text-picture { margin-block: 0; }
.pe-body .tiptap > .oc-text-picture + *, .pe-body .tiptap > * + .oc-text-picture { margin-top: var(--spacing-3); }
.pe-body .oc-text-picture.ProseMirror-selectednode { outline: 2px solid var(--color-accent); outline-offset: 2px; }
.pe-body code { background: var(--oc-field-fill); padding-inline: var(--spacing-1); border-radius: var(--radius-inner); }
.pe-body a { color: inherit; font-weight: var(--font-weight-semibold); text-decoration: none; }
.pe-body a:hover { background-color: var(--color-overlay-hover); box-shadow: 0 0 0 2px var(--color-overlay-hover); border-radius: var(--radius-inner); }
.pe-body table { border-collapse: collapse; table-layout: fixed; width: 100%; }
.pe-body :is(td,th) { border: 1px solid var(--color-border); padding: var(--spacing-2); text-align: start; vertical-align: top; }
.pe-body th, .pe-body .selectedCell { background: var(--oc-field-fill); }
.pe-body :is(th,td):focus-within { outline: 1px solid var(--color-text-secondary); }
.pe-tools.pe-bubble, .pe-members {
  border-radius: var(--oc-field-radius);
  box-shadow: var(--shadow-high);
  border: 1px solid var(--color-border);
  background: var(--color-background-surface);
  padding: var(--spacing-1);
  z-index: 2;
}
.pe-members { position: absolute; bottom: var(--spacing-2); left: var(--spacing-2); max-width: 94%; max-height: 21dvh; overflow: auto; }
.pe-members button { display: flex; width: 100%; justify-content: start; text-align: start; }
.pe-members > span { display: block; padding: var(--spacing-2); color: var(--color-text-secondary); }
.pe-error { color: var(--color-text-error); margin-top: var(--spacing-2); }
/* A held edge is measured from the scrolling page's content box, so each takes back that side's padding. */
/* In a page drawer the document is as long as its text: the page scrolls, and the tools stay under the header bar. */
.oc-panel-page .pe-body { max-height: none; overflow: visible; }
.oc-panel-page .pe-body .tiptap { min-height: 60dvh; }
.oc-panel-page .pe-members {
  position: sticky; left: auto; bottom: calc(var(--spacing-2) - var(--oc-panel-page-pad-end));
  width: fit-content; margin: 0 var(--spacing-2) var(--spacing-2);
}
@media (min-width: 40rem) {
  .oc-panel-page .pe-bar { position: sticky; top: calc(var(--oc-panel-page-pad) * -1); z-index: 1; }
  .oc-panel-page .pe-body .tiptap { padding: var(--spacing-8); }
}
/*
 * Where an A4 sheet fits beside the page's padding, the document is that sheet: 210 mm wide, at least 297 mm tall,
 * with the 20 mm margins of the PDF the policy downloads as. The page drawer sets the column to the sheet's width and
 * the muted page behind it (panel.css), in the Markdown source mode too, so switching modes moves nothing.
 */
@media (min-width: 56rem) {
  .oc-panel-page .pe-paper { box-shadow: var(--shadow-low); }
  .oc-panel-page .pe-body .tiptap { padding: 20mm; min-height: 297mm; }
}
@media (max-width: 40rem) {
  .pe-body .tiptap { padding: var(--spacing-3); }
  .pe-tools { gap: 0; }
  .pe-tools > span:empty { margin-inline: var(--spacing-0-5); }
}
`}</style>;
}
