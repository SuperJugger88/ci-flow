import assert from "node:assert/strict";
import test from "node:test";
import { renderBanner } from "../src/index.mjs";

test("renderBanner wraps service title", () => {
  assert.equal(renderBanner("portal"), "<h1>portal</h1>");
});
