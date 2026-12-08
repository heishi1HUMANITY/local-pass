import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";

import {
  checkAndroidLicenseReport,
  checkNpmLockfile,
  isLicenseAllowed,
} from "./check-licenses.mjs";

test("isLicenseAllowed handles compound SPDX expressions with parentheses and precedence", () => {
  assert.equal(isLicenseAllowed("(MIT OR Apache-2.0) AND ISC"), true);
  assert.equal(isLicenseAllowed("MIT OR (GPL-3.0-only AND Apache-2.0)"), true);
  assert.equal(isLicenseAllowed("MIT OR GPL-3.0-only AND Apache-2.0"), true);
  assert.equal(isLicenseAllowed("(MIT OR GPL-3.0-only) AND Apache-2.0"), true);
  assert.equal(isLicenseAllowed("(MIT OR GPL-3.0-only) AND GPL-3.0-only"), false);
  assert.equal(isLicenseAllowed("MIT AND GPL-3.0-only"), false);
  assert.equal(isLicenseAllowed("Apache-2.0 WITH LLVM-exception"), true);
  assert.equal(isLicenseAllowed("Apache-2.0 WITH Unlisted-exception"), false);
  assert.equal(isLicenseAllowed("MIT WITH Unlisted-exception"), false);
  assert.equal(isLicenseAllowed("GPL-3.0-only WITH Classpath-exception-2.0"), false);
  assert.equal(isLicenseAllowed("The Apache Software License, Version 2.0"), true);
});

test("isLicenseAllowed rejects empty or malformed SPDX expressions", () => {
  assert.equal(isLicenseAllowed(""), false);
  assert.equal(isLicenseAllowed("()"), false);
  assert.equal(isLicenseAllowed("(MIT"), false);
  assert.equal(isLicenseAllowed("MIT)"), false);
  assert.equal(isLicenseAllowed("MIT AND"), false);
  assert.equal(isLicenseAllowed("OR MIT"), false);
  assert.equal(isLicenseAllowed("MIT Apache-2.0"), false);
});

test("checkAndroidLicenseReport parses Cash App Licensee 1.14.0 JSON format and mirrors Gradle allowlists", () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "localpass-licensee-"));
  try {
    const reportPath = path.join(tmpDir, "artifacts.json");
    const sample = [
      {
        groupId: "com.example",
        artifactId: "example-lib",
        version: "1.0.0",
        spdxLicenses: [
          {
            identifier: "Apache-2.0",
            name: "Apache License 2.0",
            url: "https://www.apache.org/licenses/LICENSE-2.0",
          },
        ],
      },
      {
        groupId: "net.java.dev.jna",
        artifactId: "jna",
        version: "5.17.0",
        spdxLicenses: [
          {
            identifier: "Apache-2.0",
            name: "Apache License 2.0",
            url: "https://www.apache.org/licenses/LICENSE-2.0",
          },
          {
            identifier: "LGPL-2.1-or-later",
            name: "GNU Lesser General Public License v2.1 or later",
            url: "https://www.gnu.org/licenses/old-licenses/lgpl-2.1-standalone.html",
          },
        ],
      },
      {
        groupId: "org.bouncycastle",
        artifactId: "bcprov-jdk18on",
        version: "1.78.1",
        unknownLicenses: [
          {
            name: "Bouncy Castle Licence",
            url: "https://www.bouncycastle.org/licence.html",
          },
        ],
      },
      {
        groupId: "com.ibm.icu",
        artifactId: "icu4j",
        version: "76.1",
        unknownLicenses: [
          {
            name: "Unicode-3.0",
            url: "https://raw.githubusercontent.com/unicode-org/icu/maint/maint-76/LICENSE",
          },
        ],
      },
      {
        groupId: "com.example",
        artifactId: "copyleft-lib",
        version: "2.3.4",
        spdxLicenses: [
          {
            identifier: "GPL-3.0-only",
            name: "GNU General Public License v3.0 only",
            url: "https://www.gnu.org/licenses/gpl-3.0-standalone.html",
          },
        ],
      },
      {
        groupId: "com.example",
        artifactId: "unknown-lib",
        version: "0.1.0",
        unknownLicenses: [
          {
            name: "Proprietary",
            url: "https://example.com/license",
          },
        ],
      },
      {
        groupId: "com.example",
        artifactId: "spoofed-mit-unknown",
        version: "1.0.0",
        unknownLicenses: [
          {
            name: "MIT",
            url: "https://example.com/unverified-mit",
          },
        ],
      },
      {
        groupId: "com.ibm.icu",
        artifactId: "icu4j",
        version: "77.0",
        unknownLicenses: [
          {
            name: "Unicode-3.0",
            url: "https://raw.githubusercontent.com/unicode-org/icu/maint/maint-77/LICENSE",
          },
        ],
      },
    ];
    fs.writeFileSync(reportPath, JSON.stringify(sample, null, 2), "utf8");

    const res = checkAndroidLicenseReport(reportPath);
    assert.equal(res.checked, 8);
    assert.equal(res.violations.length, 5);
    assert.equal(res.violations[0].package, "org.bouncycastle:bcprov-jdk18on");
    assert.equal(res.violations[1].package, "com.example:copyleft-lib");
    assert.equal(res.violations[1].version, "2.3.4");
    assert.equal(res.violations[1].license, "GPL-3.0-only");
    assert.equal(res.violations[2].package, "com.example:unknown-lib");
    assert.equal(res.violations[2].license, "Proprietary");
    assert.equal(res.violations[3].package, "com.example:spoofed-mit-unknown");
    assert.equal(res.violations[3].license, "MIT");
    assert.equal(res.violations[4].package, "com.ibm.icu:icu4j");
    assert.equal(res.violations[4].version, "77.0");
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("checkAndroidLicenseReport rejects unrecognized or empty JSON formats", () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "localpass-licensee-bad-"));
  try {
    const gradleModulePath = path.join(tmpDir, "module.json");
    fs.writeFileSync(
      gradleModulePath,
      JSON.stringify({ formatVersion: "1.1", component: { group: "com.example" }, variants: [] }),
      "utf8"
    );
    assert.throws(
      () => checkAndroidLicenseReport(gradleModulePath),
      /Unsupported Android license report format/
    );

    const emptyPath = path.join(tmpDir, "empty.json");
    fs.writeFileSync(emptyPath, "[]", "utf8");
    assert.throws(
      () => checkAndroidLicenseReport(emptyPath),
      /contains 0 dependencies/
    );
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("checkNpmLockfile passes on extension/package-lock.json", () => {
  const lockPath = path.resolve(process.cwd(), "extension/package-lock.json");
  const res = checkNpmLockfile(lockPath);
  assert.ok(res.checked > 0);
  assert.deepEqual(res.violations, []);
});
