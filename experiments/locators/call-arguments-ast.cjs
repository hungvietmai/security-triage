// The argument slots of call texts, read by the pinned @babel/parser. Parses the texts as data:
// nothing is loaded or executed.
//
// stdin:  {"texts": ["cp.exec(a, b)", ...]}
// stdout: {"parser": "<version>", "results": [{"<config>": <reading>, ...}, ...]}, one entry per
//         text, keyed by configuration (`script`/`module` x no plugin, jsx, typescript,
//         typescript+jsx). A reading is {"error": "..."} when that configuration does not parse
//         the text, {"call": false, "type": "..."} when the whole text is not one call
//         expression, else {"call": true, "callee": ..., "slots": [...], "comments": [...]}:
//         `slots` are the texts between the argument list's `(`, its separating commas and its
//         `)`, one per argument (a trailing comma's empty or comment-only slot is not one), so a
//         slot keeps the comments and spaces around its argument, as a reader's argument range
//         does. `callee` is the text before the `(` with comments left out; `comments` are the
//         comments inside the callee.
"use strict";
const fs = require("node:fs");
const parser = require("@babel/parser");

const PLUGINS = {
  plain: [],
  jsx: ["jsx"],
  ts: ["typescript"],
  tsx: ["typescript", "jsx"],
};
const CALLS = new Set(["CallExpression", "OptionalCallExpression"]);

function trivia(text, comments, from, to) {
  // Offsets in [from, to) that are not inside a comment and not whitespace.
  const kept = [];
  let index = from;
  while (index < to) {
    const comment = comments.find((c) => c.start <= index && index < c.end);
    if (comment) {
      index = comment.end;
      continue;
    }
    if (!/\s|﻿/.test(text[index])) kept.push(index);
    index += 1;
  }
  return kept;
}

function reading(text, sourceType, plugins) {
  let node;
  try {
    node = parser.parseExpression(text, {
      sourceType,
      plugins,
      errorRecovery: false,
      createParenthesizedExpressions: true,
      allowAwaitOutsideFunction: true,
      allowYieldOutsideFunction: true,
      allowReturnOutsideFunction: true,
      allowSuperOutsideMethod: true,
      allowNewTargetOutsideFunction: true,
    });
  } catch (error) {
    return { error: String(error.message).slice(0, 160) };
  }
  const comments = (node.comments || []).map((c) => ({ start: c.start, end: c.end }));
  const outside = trivia(text, comments, 0, text.length);
  const whole =
    outside.length > 0 &&
    node.start === outside[0] &&
    node.end === outside[outside.length - 1] + 1;
  if (!CALLS.has(node.type) || !whole) return { call: false, type: node.type, whole };
  const args = node.arguments;
  const close = node.end - 1;
  if (text[close] !== ")") return { call: false, type: node.type, whole };
  const head = node.typeArguments || node.typeParameters || node.callee;
  const before = trivia(text, comments, head.end, args.length ? args[0].start : close);
  // `?.` of an optional call, then the argument list's `(`.
  const open = before.find((index) => text[index] === "(");
  if (open === undefined) return { error: "no opening parenthesis found" };
  const cuts = [];
  for (let i = 0; i + 1 < args.length; i += 1) {
    const between = trivia(text, comments, args[i].end, args[i + 1].start);
    if (between.length !== 1 || text[between[0]] !== ",")
      return { error: "argument separator not found" };
    cuts.push(between[0]);
  }
  const slots = [];
  const bounds = [open, ...cuts];
  const ends = [...cuts];
  if (args.length) {
    const after = trivia(text, comments, args[args.length - 1].end, close);
    if (after.length > 1 || (after.length === 1 && text[after[0]] !== ","))
      return { error: "unexpected text after the last argument" };
    ends.push(after.length ? after[0] : close);
  }
  for (let i = 0; i < args.length; i += 1) slots.push(text.slice(bounds[i] + 1, ends[i]));
  const inCallee = comments.filter((c) => c.start >= node.start && c.end <= open);
  let callee = "";
  let index = node.start;
  for (const c of inCallee) {
    callee += text.slice(index, c.start) + " ";
    index = c.end;
  }
  callee += text.slice(index, open);
  return {
    call: true,
    type: node.type,
    callee,
    slots,
    comments: inCallee.map((c) => text.slice(c.start, c.end)),
  };
}

const input = JSON.parse(fs.readFileSync(0, "utf8"));
const results = input.texts.map((text) => {
  const configs = {};
  for (const sourceType of ["script", "module"])
    for (const [name, plugins] of Object.entries(PLUGINS))
      configs[`${sourceType}-${name}`] = reading(text, sourceType, plugins);
  return configs;
});
const version = require("@babel/parser/package.json").version;
process.stdout.write(JSON.stringify({ parser: version, results }));
