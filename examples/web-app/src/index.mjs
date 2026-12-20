export function renderStatusPage(service = "web-app") {
  const safe = String(service).replaceAll(/[<>&"']/g, "");
  return `<!doctype html><html lang="en"><body><h1>${safe}</h1></body></html>`;
}
