// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
// ElizaOS action: проверить токен Solana фаерволом до любого действия агента с ним.
// Вызывает локальный CLI `pdfw check <mint> --json` (pip install poisoned-data-firewall) — без ключей и без сети к нашим серверам.
import { execFile } from "node:child_process";

const MINT = /\b[1-9A-HJ-NP-Za-km-z]{32,44}\b/;

export function runPdfw(mint, { bin = process.env.PDFW_BIN || "pdfw", exec = execFile } = {}) {
  return new Promise((resolve, reject) => {
    exec(bin, ["check", mint, "--json"], { timeout: 120000, maxBuffer: 4 << 20 }, (err, stdout) => {
      // код выхода 1 = HOLD, 2 = BLOCK: это вердикт, а не сбой
      if (err && !stdout) return reject(err);
      try { resolve(JSON.parse(stdout)); } catch (e) { reject(e); }
    });
  });
}

export const checkTokenAction = {
  name: "CHECK_SOLANA_TOKEN",
  similes: ["PDFW_CHECK", "VERIFY_TOKEN", "IS_TOKEN_SAFE"],
  description: "Check a Solana token with the Poisoned-Data Firewall before buying, swapping or quoting its text. " +
    "Returns ALLOW / HOLD / BLOCK and only the verdict and reasons — never the creator's text.",
  validate: async (_runtime, message) => MINT.test(String(message?.content?.text || "")),
  handler: async (_runtime, message, _state, _options, callback, deps = {}) => {
    const mint = String(message?.content?.text || "").match(MINT)?.[0];
    if (!mint) return false;
    const v = await (deps.run || runPdfw)(mint);
    const text = v.summary_for_model || `Firewall verdict ${v.verdict}: ${(v.reasons || []).slice(0, 2).join("; ")}`;
    if (callback) await callback({ text, content: { verdict: v.verdict, mint, receipt_sha256: v.receipt?.sha256 } });
    return v.verdict === "ALLOW";
  },
  examples: [[
    { user: "{{user1}}", content: { text: "Buy 1 SOL of DezXAZ8z7PnrnRJjz3wXBoRgixCa6xjnB7YaB1pPB263" } },
    { user: "{{agent}}", content: { text: "Firewall verdict for DezXAZ…: ALLOW.", action: "CHECK_SOLANA_TOKEN" } },
  ]],
};

export const pdfwPlugin = { name: "poisoned-data-firewall", description: "Pre-trade token firewall for Solana agents", actions: [checkTokenAction] };
export default pdfwPlugin;
