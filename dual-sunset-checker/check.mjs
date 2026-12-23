// Zero-dependency core logic for Solana Excess Rent & Dec 31 Dual-Sunset Refund Link Verifier
// Node >= 22 (tested on Node 24)

export const LEGACY_165_RENT_LAMPORTS = 2039280n;
export const DEFAULT_165_RENT_LAMPORTS = 754475n; // Live-verified 2026-12-23
export const TOKEN_PROGRAM_ID = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA";
export const TOKEN_2022_PROGRAM_ID = "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb";

const OFFICIAL_DOMAINS = new Map([
  ["velocity.exchange", { project: "Velocity Exchange", note: "App shuts down Dec 31, 2026 00:00 UTC. Remaining balances auto-return Jan 1–7, 2027 — NO claim site and NO wallet signature required." }],
  ["dfx.drift.trade", { project: "DFX (Drift recovery)", note: "Separate redemption portal (2026-04-01 snapshot, deadline 2028-01-01). Pro-rata recovery pool ÷ circulating tokens (NOT 1:1 USDT)." }],
  ["docs.relay.link", { project: "Relay Vaults Docs", note: "Official technical docs for direct ERC-4626 smart contract withdrawals after the Dec 31, 2026 UI sunset." }],
  ["relay.link", { project: "Relay Protocol", note: "Official Relay site. Always verify you are on relay.link over HTTPS before any interaction." }],
]);

const PHISHING_PATTERNS = [
  { re: /\b(seed\s*phrase|recovery\s*phrase|private\s*key|mnemonic|12\s*words|24\s*words)\b/i, severity: "RED", reason: "Asks for seed phrase or private key — guaranteed scam." },
  { re: /\b(claim\s*(your|now|refund|airdrop|velocity|relay)|urgent|expires?\s*in\s*\d+\s*(min|hour|h)|verify\s*wallet|sign\s*to\s*claim|connect\s*wallet\s*to\s*claim)\b/i, severity: "RED", reason: "Uses fake-claim / urgency / wallet-signature lure. Velocity auto-returns Jan 1–7, 2027 with NO signature." },
  { re: /\b(1\s*:\s*1\s*(usdt|usdc|dollar)|guaranteed\s*(return|profit|refund))\b/i, severity: "YELLOW", reason: "Claims 1:1 or guaranteed payout. DFX redemption is pro-rata (NOT 1:1)." },
  { re: /\b(bit\.ly|tinyurl\.com|t\.co|is\.gd|cutt\.ly)\b/i, severity: "YELLOW", reason: "Shortened URL hides true destination domain." },
  { re: /\b(velocity|drift|dfx|relay)[a-z0-9-]*(claim|refund|airdrop|portal|app|verify|bonus)\./i, severity: "RED", reason: "Lookalike subdomain/domain impersonating Velocity, Drift, DFX, or Relay." },
];

export function extractUrls(text) {
  if (!text) return [];
  const matches = String(text).match(/https?:\/\/[^\s"'<>)\]]+/gi) || [];
  return [...new Set(matches)];
}

export function verifySunsetInput(input) {
  const raw = String(input || "").trim();
  if (!raw) {
    return { verdict: "YELLOW", reasons: ["Paste a URL or message to verify."], domains: [], matchedOfficial: [] };
  }
  const urls = extractUrls(raw);
  // Also accept bare domain/path like "velocity.exchange/blog/..."
  const candidates = urls.length > 0 ? urls : (/^[a-z0-9.-]+\.[a-z]{2,}(\/\S*)?$/i.test(raw) ? ["https://" + raw] : []);

  const reasons = [];
  const domains = [];
  const matchedOfficial = [];
  let verdict = "GREEN";

  const bump = (lvl) => {
    const rank = { GREEN: 0, YELLOW: 1, RED: 2 };
    if (rank[lvl] > rank[verdict]) verdict = lvl;
  };

  for (const p of PHISHING_PATTERNS) {
    if (p.re.test(raw)) {
      bump(p.severity);
      reasons.push(p.reason);
    }
  }

  for (const u of candidates) {
    let host = "";
    try {
      const parsed = new URL(u);
      host = parsed.hostname.toLowerCase();
      domains.push(host);
      if (parsed.protocol !== "https:") {
        bump("YELLOW");
        reasons.push(`Non-HTTPS link detected: ${host}`);
      }
      if (OFFICIAL_DOMAINS.has(host)) {
        matchedOfficial.push({ domain: host, ...OFFICIAL_DOMAINS.get(host) });
      } else {
        // Check if trying to look like an official domain
        const looksOfficial = ["velocity", "drift", "relay"].some(k => host.includes(k));
        if (looksOfficial) {
          bump("RED");
          reasons.push(`Unofficial lookalike domain: ${host}`);
        } else {
          bump("YELLOW");
          reasons.push(`Domain not in official Dec 31 sunset allowlist: ${host}`);
        }
      }
    } catch {
      bump("YELLOW");
      reasons.push(`Malformed URL: ${u.slice(0, 60)}`);
    }
  }

  if (candidates.length === 0 && reasons.length === 0) {
    bump("YELLOW");
    reasons.push("No URL found. Paste the exact link or full DM text to check allowlist + phishing cues.");
  }
  if (matchedOfficial.length > 0 && reasons.length === 0) {
    reasons.push("All detected domains match the official Velocity / DFX / Relay allowlist.");
  }

  return { verdict, domains: [...new Set(domains)], matchedOfficial, reasons: [...new Set(reasons)] };
}

/**
 * Mutually exclusive rent calculation — NEVER double-counts accounts.
 * - Zero-balance SPL/Token-2022 accounts -> "closeable" (recover FULL lamports via closeAccount)
 * - Non-zero-balance accounts with lamports > minRent -> "excessOnly" (recover ONLY lamports - minRent via WithdrawExcessLamports)
 * - Accounts with balance > 0 and lamports <= minRent -> "locked" (0 recoverable)
 */
export function computeRentSummary(accounts, minRentLamports = DEFAULT_165_RENT_LAMPORTS, solUsdPrice = null) {
  const minRent = BigInt(minRentLamports);
  let closeableCount = 0;
  let closeableLamports = 0n;
  let excessOnlyCount = 0;
  let excessOnlyLamports = 0n;
  let lockedCount = 0;
  let totalExcessIfKeepingAll = 0n;

  for (const acc of accounts) {
    const lamports = BigInt(acc.lamports ?? 0);
    const uiAmountRaw = String(acc.tokenAmountRaw ?? "0");
    const isEmpty = uiAmountRaw === "0";
    const excess = lamports > minRent ? lamports - minRent : 0n;
    totalExcessIfKeepingAll += excess;

    if (isEmpty) {
      closeableCount++;
      closeableLamports += lamports;
    } else if (excess > 0n) {
      excessOnlyCount++;
      excessOnlyLamports += excess;
    } else {
      lockedCount++;
    }
  }

  const maxRecoverableLamports = closeableLamports + excessOnlyLamports;
  const toSol = (l) => Number(l) / 1e9;
  return {
    totalAccounts: accounts.length,
    minRentLamports: minRent.toString(),
    closeableCount,
    closeableSol: toSol(closeableLamports),
    excessOnlyCount,
    excessOnlySol: toSol(excessOnlyLamports),
    lockedCount,
    // Mutually exclusive sum!
    maxRecoverableLamports: maxRecoverableLamports.toString(),
    maxRecoverableSol: toSol(maxRecoverableLamports),
    // Reference-only: keeping all accounts open & withdrawing excess only
    keepAllExcessOnlySol: toSol(totalExcessIfKeepingAll),
    maxRecoverableUsd: solUsdPrice ? toSol(maxRecoverableLamports) * solUsdPrice : null,
  };
}

export async function fetchSolanaRentScan(address, rpcUrl = "https://api.mainnet-beta.solana.com") {
  const rpcCall = async (method, params) => {
    const r = await fetch(rpcUrl, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
      signal: AbortSignal.timeout(12000),
    });
    if (!r.ok) throw new Error(`RPC HTTP ${r.status}`);
    const j = await r.json();
    if (j.error) throw new Error(j.error.message || JSON.stringify(j.error));
    return j.result;
  };

  const minRent = await rpcCall("getMinimumBalanceForRentExemption", [165]);
  const [spl, spl22] = await Promise.all([
    rpcCall("getTokenAccountsByOwner", [address, { programId: TOKEN_PROGRAM_ID }, { encoding: "jsonParsed" }]),
    rpcCall("getTokenAccountsByOwner", [address, { programId: TOKEN_2022_PROGRAM_ID }, { encoding: "jsonParsed" }]),
  ]);

  const accounts = [...(spl?.value || []), ...(spl22?.value || [])].map((item) => ({
    pubkey: item.pubkey,
    lamports: item.account?.lamports ?? 0,
    tokenAmountRaw: item.account?.data?.parsed?.info?.tokenAmount?.amount ?? "0",
    space: item.account?.space ?? 165,
  }));

  return {
    rpcUrl,
    addressRedacted: address.length > 10 ? `${address.slice(0, 4)}...${address.slice(-4)}` : address,
    summary: computeRentSummary(accounts, minRent),
  };
}

// CLI entrypoint for live smoke testing: node check.mjs <pubkey>
if (import.meta.url === `file://${process.argv[1]}`) {
  const addr = process.argv[2] || "7xKXtg2CW87d97TXJSDpbD5jBkheTqA83TZRuJosgAsU";
  const res = await fetchSolanaRentScan(addr);
  console.log(JSON.stringify(res, null, 2));
}
