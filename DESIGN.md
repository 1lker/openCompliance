# Design language

Portable Compliance uses [Astryx](https://astryx.atmeta.com/) with the Neutral theme. The default is Light and Monochrome. Appearance offers Light, Dark and System modes with Monochrome, Blue and Violet accents. Preferences stay on the current device. The optional accents extend Neutral's accent tokens with colors from its own palette. Figtree and the Neutral icon set ship with the app.

## Evidence workspace

- Use the Astryx app shell, headings and stacks for page structure. Use theme spacing tokens for responsive gutters and keep local CSS to layout and wrapping.
- Open a check with a button in the primary cell of the checks table. Mark the current check with `aria-current`. Show outcomes with monochrome badges, icons and text. On mobile, selecting a check moves focus to its detail heading. Back to checks restores focus to the active row.
- Put the repository and checked time in the metadata list, followed by the check rule and ordered observations. Every observation identifies its source and recorded time. Show UTC timestamps to the precision recorded. Let long evidence text wrap and preserve its line breaks.
- Use Astryx spinner, banner and empty state for request feedback. Keep interface copy free of emoji and preserve imported evidence.
- Review at 360, 768 and 1440 CSS px in Chromium and WebKit. Check keyboard navigation, focus, long evidence strings and WCAG 2.2 AA contrast.
