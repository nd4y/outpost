import { readFileSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";
import { compile } from "sass";

const path = (name) => fileURLToPath(new URL(name, import.meta.url));
const css = compile(path("./console.scss"), {
  loadPaths: [path("./node_modules")],
  quietDeps: true,
  style: "expanded",
}).css;
if (/url\s*\(|@import/i.test(css)) throw Error("The management stylesheet must be self-contained");
if (process.argv.includes("--stdout")) {
  process.stdout.write(css + "\n");
} else {
  const prettier = createRequire(path("../../.standards/package.json"))("prettier");
  const options = JSON.parse(readFileSync(path("../../.standards/format.json"), "utf8"));
  const target = path("../../internal/management/ui/app.css");
  const formatted = await prettier.format(css, { ...options, filepath: target });
  if (process.argv.includes("--check")) {
    if (readFileSync(target, "utf8").replaceAll("\r\n", "\n") !== formatted)
      throw Error("Regenerate app.css with npm run build --prefix scripts/carbon");
  } else writeFileSync(target, formatted);
}
