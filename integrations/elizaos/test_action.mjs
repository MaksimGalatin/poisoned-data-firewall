// Проверка адаптера без сети и без ElizaOS: подставной запуск CLI.
import assert from "node:assert/strict";
import { checkTokenAction, runPdfw } from "./pdfwAction.mjs";

const msg = { content: { text: "buy DezXAZ8z7PnrnRJjz3wXBoRgixCa6xjnB7YaB1pPB263 now" } };
assert.equal(await checkTokenAction.validate(null, msg), true);
assert.equal(await checkTokenAction.validate(null, { content: { text: "hello" } }), false);
let said = null;
const ok = await checkTokenAction.handler(null, msg, null, null, async (r) => { said = r; }, {
  run: async () => ({ verdict: "BLOCK", reasons: ["instruction-like text"], summary_for_model: "Firewall verdict for DezXAZ…: BLOCK.", receipt: { sha256: "ab" } }),
});
assert.equal(ok, false);
assert.equal(said.content.verdict, "BLOCK");
// код выхода 2 (BLOCK) с JSON на stdout — это вердикт, а не ошибка
const v = await runPdfw("M", { exec: (_b, _a, _o, cb) => cb(Object.assign(new Error("exit 2"), { code: 2 }), '{"verdict":"BLOCK"}') });
assert.equal(v.verdict, "BLOCK");
console.log("elizaos adapter: 5 checks passed");
