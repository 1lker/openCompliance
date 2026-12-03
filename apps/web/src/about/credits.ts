/**
 * The design system Open Compliance is built on. The license and the link are the ones the packages
 * declare in their own package.json (`license`, `homepage`, without its `#readme` anchor);
 * tests/about.spec.ts compares them, so a package upgrade that changes either one fails the test
 * instead of leaving the credit stale.
 */
export const ASTRYX_CREDIT = {
  name: "Astryx",
  author: "Meta Open Source",
  packages: ["@astryxdesign/core", "@astryxdesign/theme-neutral"],
  license: "MIT",
  homepage: "https://github.com/meta/astryx",
  licenseText: "/licenses/astryx.txt",
} as const;
