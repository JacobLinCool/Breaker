import { mkdir, readFile, writeFile } from "node:fs/promises";

const placeholder = "00000000-0000-0000-0000-000000000000";
const databaseId = process.env.CLOUDFLARE_D1_DATABASE_ID;
if (!databaseId || !/^[a-f0-9]{8}-[a-f0-9]{4}-[1-5][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/i.test(databaseId)) {
  throw new Error("CLOUDFLARE_D1_DATABASE_ID must be a D1 database UUID");
}

const source = new URL("../wrangler.jsonc", import.meta.url);
const content = await readFile(source, "utf8");
const occurrences = content.split(placeholder).length - 1;
if (occurrences !== 2) throw new Error(`expected two D1 placeholders, found ${occurrences}`);

const pathReplacements = new Map([
  ['"main": "src/index.ts"', '"main": "../src/index.ts"'],
  ['"directory": "./dist"', '"directory": "../dist"'],
  ['"migrations_dir": "migrations"', '"migrations_dir": "../migrations"'],
]);
let deployContent = content.replaceAll(placeholder, databaseId);
for (const [from, to] of pathReplacements) {
  const pathOccurrences = deployContent.split(from).length - 1;
  if (pathOccurrences !== 1) throw new Error(`expected one deployment path ${from}, found ${pathOccurrences}`);
  deployContent = deployContent.replace(from, to);
}

const outputDirectory = new URL("../.wrangler/", import.meta.url);
await mkdir(outputDirectory, { recursive: true });
await writeFile(new URL("deploy.jsonc", outputDirectory), deployContent, { mode: 0o600 });
