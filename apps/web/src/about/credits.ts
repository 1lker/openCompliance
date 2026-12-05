/**
 * Open Compliance's own license. `license` is the SPDX identifier in apps/web/package.json and in the
 * Cargo workspace, where the root Cargo.toml declares it once and every crate inherits it; the text
 * the app serves is a copy of the repository's LICENSE file, and tests/design-language.spec.ts checks
 * the web package and every workspace crate.
 */
export const OPEN_COMPLIANCE_LICENSE = {
  license: "Apache-2.0",
  licenseText: "/licenses/open-compliance.txt",
} as const;

/**
 * The design system Open Compliance is built on. The license and the link are the ones the packages
 * declare in their own package.json (`license`, `homepage`, without its `#readme` anchor);
 * tests/design-language.spec.ts compares them, so a package upgrade that changes either one fails the test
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
