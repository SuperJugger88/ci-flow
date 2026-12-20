import { createServer } from "node:http";
import { renderStatusPage } from "./index.mjs";

const html = renderStatusPage(process.env.SERVICE_NAME ?? "web-app");
createServer((_req, res) => {
  res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
  res.end(html);
}).listen(3000);
