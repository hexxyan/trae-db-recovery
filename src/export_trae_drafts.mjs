import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";

function usage() {
  console.error("usage: node export_trae_drafts.mjs <state.vscdb> <output-dir>");
  process.exit(2);
}

const database = process.argv[2];
const output = process.argv[3];
if (!database || !output) usage();

function nodeText(node) {
  if (!node || typeof node !== "object") return "";
  if (node.type === "text") return node.text || "";
  if (node.type === "linebreak") return "\n";
  if (node.type === "slash-command-symbol") {
    return node.info?.displayName ? `/${node.info.displayName} ` : "";
  }

  const children = Array.isArray(node.children) ? node.children : [];
  const text = children.map(nodeText).join("");
  return node.type === "paragraph" ? `${text}\n\n` : text;
}

const query = "SELECT key, CAST(value AS TEXT) AS value FROM ItemTable WHERE key LIKE '%draft:session%:code' ORDER BY key";
const rows = JSON.parse(execFileSync("sqlite3", ["-json", database, query], { encoding: "utf8" }));
fs.mkdirSync(output, { recursive: true });

const index = [];
for (const row of rows) {
  const draft = JSON.parse(row.value);
  const sessionId = draft.scope?.sessionId || row.key.match(/session:([^:]+)/)?.[1] || "unknown";
  const text = nodeText(draft.editorState?.root).trim();
  const filename = `draft-${sessionId}.md`;
  const updatedAt = Number.isFinite(draft.updatedAt) ? new Date(draft.updatedAt).toISOString() : "";
  const files = Array.isArray(draft.files) ? draft.files : [];

  const markdown = [
    `# 恢复草稿 ${sessionId}`,
    "",
    "来源：`User/globalStorage/state.vscdb` 会话草稿。不依赖损坏的 Agent 数据库。",
    updatedAt ? `最后保存：${updatedAt}` : "",
    files.length ? `关联文件数：${files.length}` : "",
    "",
    text || "_空草稿_",
    "",
  ].filter((line, i, all) => line || i === 0 || all[i - 1] !== "").join("\n");

  fs.writeFileSync(path.join(output, filename), markdown);
  index.push({ sessionId, updatedAt, chars: text.length, files: files.length, filename, empty: !text });
}

const lines = [
  "# TRAE 草稿恢复",
  "",
  `从 state.vscdb 恢复了 ${index.length} 份会话草稿。`,
  "",
  "| 会话 ID | 最后保存 | 字符数 | 文件 |",
  "| --- | --- | ---: | ---: |",
  ...index.map((item) => `| [${item.sessionId}](${item.filename}) | ${item.updatedAt || "-"} | ${item.chars} | ${item.files} |`),
  "",
];
fs.writeFileSync(path.join(output, "README.md"), lines.join("\n"));
fs.writeFileSync(path.join(output, "index.json"), JSON.stringify(index, null, 2) + "\n");

console.log(JSON.stringify({ output, drafts: index.length, nonEmpty: index.filter((item) => !item.empty).length }));
