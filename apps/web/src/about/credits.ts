/**
 * Open Compliance's own license. `license` is the SPDX identifier in apps/web/package.json and in the
 * Cargo workspace, where the root Cargo.toml declares it once and every crate inherits it; the text
 * the app serves is a copy of the repository's LICENSE file.
 */
export const OPEN_COMPLIANCE_LICENSE = {
  license: "Apache-2.0",
  licenseText: "/licenses/open-compliance.txt",
} as const;

/**
 * The design system Open Compliance is built on. The license and the link are the ones the packages
 * declare in their own package.json (`license`, `homepage`, without its `#readme` anchor); a package
 * upgrade that changes either one updates them here.
 */
export const ASTRYX_CREDIT = {
  name: "Astryx",
  author: "Meta Open Source",
  packages: ["@astryxdesign/core", "@astryxdesign/theme-neutral"],
  license: "MIT",
  homepage: "https://github.com/meta/astryx",
  licenseText: "/licenses/astryx.txt",
} as const;
