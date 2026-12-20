import { createServer } from "node:http";
import { renderBanner } from "./index.mjs";

const html = `<!doctype html><html><body>${renderBanner(process.env.SERVICE_NAME ?? "platform-web")}</body></html>`;
createServer((_req, res) => {
  res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
  res.end(html);
}).listen(3000);
