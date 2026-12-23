// From the repository root: npx tsx --test connectors/tests/google_docs.test.mjs
import assert from "node:assert/strict";
import test from "node:test";
import { bullets, get_text } from "../google_docs/index.ts";

function paragraph(startIndex, parts, bulleted = false) {
  return {
    startIndex,
    endIndex: startIndex + parts.join("").length,
    paragraph: {
      elements: parts.map((content) => ({ textRun: { content } })),
      ...(bulleted ? { bullet: {} } : {}),
    },
  };
}

function tab(tabId, content, childTabs = []) {
  return { tabProperties: { tabId }, documentTab: { body: { content } }, childTabs };
}

function table(...cells) {
  return { table: { tableRows: [{ tableCells: cells.map((content) => ({ content })) }] } };
}

function fixture(...responses) {
  const calls = [];
  return {
    calls,
    env: {},
    async fetch(url, options) {
      assert.ok(responses.length, "unexpected request");
      calls.push({ url, method: options.method, body: options.body && JSON.parse(options.body) });
      const payload = responses.shift();
      return { ok: true, text: async () => JSON.stringify(payload) };
    },
  };
}

const args = { document_id: "doc" };
const heading = paragraph(1, ["Title\n"]);
const item = paragraph(7, ["- ", "item\n"]);
const updated = paragraph(7, ["it", "em\n"], true);

test("plain text and previews traverse cells, contents and child tabs in document order", async () => {
  const nested = { tableOfContents: { content: [item] } };
  const doc = {
    tabs: [
      tab("parent", [table([heading], [nested])], [tab("child", [item])]),
      tab("last", [heading]),
    ],
  };
  const ctx = fixture(doc, doc);
  assert.deepEqual(await get_text(args, ctx), { text: "Title\n- item\n\n- item\n\nTitle\n" });
  const preview = await bullets({ ...args, dry_run: true }, ctx);
  assert.deepEqual(preview.paragraphs, [
    { tab_id: "parent", paragraph_index: 1, before: "- item", after: "item", nesting_level: 0 },
    { tab_id: "child", paragraph_index: 0, before: "- item", after: "item", nesting_level: 0 },
  ]);
  assert.equal(preview.updated_paragraphs, 0);
  assert.equal(ctx.calls.length, 2);
});

test("a selected child tab uses UTF-16 ranges and literal prefixes across runs", async () => {
  const source = paragraph(10, ["\t  🌱", ". ", "a\n"]);
  const doc = {
    revisionId: "original",
    tabs: [tab("root", [source], [tab("child", [source])])],
  };
  const verified = { tabs: [tab("child", [paragraph(10, ["a\n"], true)])] };
  const ctx = fixture(doc, {}, verified);
  const result = await bullets({ ...args, tab_id: "child", match_prefix: "🌱. " }, ctx);
  assert.equal(result.matched_paragraphs, 1);
  assert.equal(result.paragraphs[0].nesting_level, 1);
  assert.equal(result.verified_paragraphs, 1);
  assert.equal(ctx.calls[1].method, "POST");
  assert.match(ctx.calls[1].url, /documents\/doc:batchUpdate$/);
  assert.deepEqual(ctx.calls[1].body, {
    writeControl: { requiredRevisionId: "original" },
    requests: [
      { deleteContentRange: { range: { startIndex: 11, endIndex: 17, tabId: "child" } } },
      {
        createParagraphBullets: {
          range: { startIndex: 10, endIndex: 13, tabId: "child" },
          bulletPreset: "BULLET_DISC_CIRCLE_SQUARE",
        },
      },
    ],
  });
});

test("untabbed edits run backwards while verification follows original indices", async () => {
  const last = paragraph(30, ["- last\n"]);
  const doc = { revisionId: "rev", body: { content: [heading, item, heading, last] } };
  const verified = {
    body: { content: [heading, updated, heading, paragraph(28, ["changed\n"], true)] },
  };
  const ctx = fixture(doc, {}, verified);
  const result = await bullets(args, ctx);
  assert.deepEqual(result.paragraphs.map((p) => p.paragraph_index), [1, 3]);
  assert.deepEqual(ctx.calls[1].body.requests.filter((r) => r.deleteContentRange), [
    { deleteContentRange: { range: { startIndex: 30, endIndex: 32 } } },
    { deleteContentRange: { range: { startIndex: 7, endIndex: 9 } } },
  ]);
  assert.equal(result.updated_paragraphs, 2);
  assert.equal(result.verified_paragraphs, 1);
});

test("missing tabs and unbulleted text do not count, even when tabs move", async () => {
  const doc = { revisionId: "rev", tabs: ["a", "b", "c"].map((id) => tab(id, [item])) };
  const verified = { tabs: [tab("c", [updated]), tab("b", [paragraph(7, ["item\n"])])] };
  const result = await bullets(args, fixture(doc, {}, verified));
  assert.equal(result.updated_paragraphs, 3);
  assert.equal(result.verified_paragraphs, 1);
});

test("skip empty and already bulleted paragraphs without a write", async () => {
  const content = [paragraph(1, ["- x\n"], true), paragraph(5, ["-  \n"]), heading];
  const ctx = fixture({ body: { content } });
  const result = await bullets(args, ctx);
  assert.equal(result.already_bulleted_paragraphs, 1);
  assert.equal(result.matched_paragraphs, 0);
  assert.equal(ctx.calls.length, 1);
});

test("missing revision blocks a guarded write", async () => {
  const ctx = fixture({ body: { content: [item] } });
  await assert.rejects(bullets(args, ctx), /revisionId/);
  assert.equal(ctx.calls.length, 1);
});

test("sparse table matches keep their indices across many unrelated cells", async () => {
  const cells = Array.from({ length: 2000 }, () => [heading]);
  const before = table([item], ...cells, [item]);
  const after = table([updated], ...cells, [updated]);
  const result = await bullets(args, fixture(
    { revisionId: "rev", body: { content: [before] } },
    {},
    { body: { content: [after] } },
  ));
  assert.deepEqual(result.paragraphs.map((p) => p.paragraph_index), [0, 2001]);
  assert.equal(result.verified_paragraphs, 2);
});
