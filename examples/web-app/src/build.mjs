import { mkdirSync, writeFileSync } from "node:fs";
import { renderStatusPage } from "./index.mjs";

mkdirSync("dist", { recursive: true });
writeFileSync("dist/index.html", `${renderStatusPage("web-app")}\n`);
