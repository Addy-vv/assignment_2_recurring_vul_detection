// recheck_triage.mjs
// Runs the recheck ReDoS checker on every regex in triage_full.csv

//   recheck_status  -> safe | vulnerable | unknown | error
//   complexity      -> safe | polynomial (degree N) | exponential
//   attack          -> example attack string recipe (when vulnerable)

//   npm init -y && npm install recheck
//   node recheck_triage.mjs triage_full.csv triage_recheck.csv

import { readFileSync, writeFileSync } from "node:fs";
import { check } from "recheck";

const [, , inFile = "triage_full.csv", outFile = "triage_recheck.csv"] = process.argv;

// --- minimal CSV parser
function parseCSV(text) {
  const rows = [];
  let row = [], field = "", inQuotes = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (inQuotes) {
      if (c === '"') {
        if (text[i + 1] === '"') { field += '"'; i++; }
        else inQuotes = false;
      } else field += c;
    } else if (c === '"') inQuotes = true;
    else if (c === ",") { row.push(field); field = ""; }
    else if (c === "\n" || c === "\r") {
      if (c === "\r" && text[i + 1] === "\n") i++;
      row.push(field); field = "";
      if (row.length > 1 || row[0] !== "") rows.push(row);
      row = [];
    } else field += c;
  }
  if (field !== "" || row.length) { row.push(field); rows.push(row); }
  return rows;
}

const toCSVField = (v) => {
  const s = String(v ?? "");
  return /[",\n\r]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
};

const rows = parseCSV(readFileSync(inFile, "utf8"));
const header = rows[0];
const regexCol = header.indexOf("regex");
if (regexCol === -1) throw new Error(`No "regex" column in ${inFile}`);

const out = [[...header, "recheck_status", "complexity", "attack"]];
const counts = {};

for (let i = 1; i < rows.length; i++) {
  const row = rows[i];
  const source = row[regexCol];
  let status = "error", complexity = "", attack = "";
  try {
    new RegExp(source); // make sure JS can parse it at all
    const r = await check(source, "", { timeout: 10000 });
    status = r.status;
    if (r.complexity) {
      complexity = r.complexity.type === "polynomial"
        ? `polynomial (degree ${r.complexity.degree})`
        : r.complexity.type;
    }
    if (r.attack) attack = r.attack.pattern;
    if (r.status === "unknown" && r.error) complexity = r.error.kind;
  } catch (e) {
    complexity = `invalid regex: ${e.message.slice(0, 80)}`;
  }
  counts[status] = (counts[status] || 0) + 1;
  console.log(`[${i}/${rows.length - 1}] ${status.padEnd(10)} ${complexity.padEnd(22)} ${source.slice(0, 60)}`);
  out.push([...row, status, complexity, attack]);
}

writeFileSync(outFile, out.map((r) => r.map(toCSVField).join(",")).join("\n") + "\n");
console.log("\nSummary:", counts);
console.log(`Wrote ${outFile}`);