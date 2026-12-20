import { expect, test } from "vitest";
import { renderStatusPage } from "../src/index.mjs";

test("renders sanitized HTML status page", () => {
  expect(renderStatusPage("portal")).toContain("<h1>portal</h1>");
  expect(renderStatusPage("a<b>c")).toContain("<h1>abc</h1>");
});
