#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { checkTrace, formatTraceReport } from "../../trace-checker.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "../../../..");
const DEFAULT_TRACE_DIR = path.join(ROOT, "android", "app", "build", "conformance-traces");

const traceDir = process.argv[2] ? path.resolve(process.argv[2]) : DEFAULT_TRACE_DIR;
if (!fs.existsSync(traceDir)) {
  console.error(`Android trace directory not found: ${traceDir}`);
  process.exit(2);
}

const files = fs.readdirSync(traceDir).filter((f) => f.endsWith(".json")).sort();
if (files.length === 0) {
  console.error(`No JSON traces found in: ${traceDir}`);
  process.exit(2);
}

let passed = 0;
let failed = 0;
for (const file of files) {
  const fullPath = path.join(traceDir, file);
  const trace = JSON.parse(fs.readFileSync(fullPath, "utf8"));
  const report = checkTrace(trace);
  console.log(formatTraceReport(report));
  if (report.ok) {
    passed++;
  } else {
    failed++;
  }
}

console.log(`Android conformance traces checked: ${files.length} total, ${passed} passed, ${failed} failed.`);
process.exit(failed === 0 ? 0 : 1);
