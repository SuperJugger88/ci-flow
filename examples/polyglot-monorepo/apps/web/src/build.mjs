import { mkdirSync, writeFileSync } from "node:fs";
import { renderBanner } from "./index.mjs";

mkdirSync("dist", { recursive: true });
writeFileSync(
  "dist/index.html",
  `<!doctype html><html><body>${renderBanner()}</body></html>\n`,
);
