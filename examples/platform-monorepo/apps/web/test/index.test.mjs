import { expect, test } from "vitest";
import { renderBanner } from "../src/index.mjs";

test("renderBanner wraps service title", () => {
  expect(renderBanner("portal")).toBe("<h1>portal</h1>");
});
