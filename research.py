"""One-off research job: who bought the Solana tokens that went 10x, in their first minutes?

Reads alerts.csv, picks winners (10x+ peak), mid (2x to 10x) and control (<1.5x) Solana tokens, then uses the free
Helius RPC to list each token's earliest transactions and the wallets that bought in them.
Writes research/tokens.csv and research/early_buyers.csv. Safe to re-run: finished tokens are skipped.
"""
import csv, os, random, sys, time
import requests

API_KEY = os.environ.get("HELIUS_API_KEY", "")
RPC_URL = f"https://mainnet.helius-rpc.com/?api-key={API_KEY}"
OUT_DIR = "research"
TOKENS_FILE = f"{OUT_DIR}/tokens.csv"
BUYERS_FILE = f"{OUT_DIR}/early_buyers.csv"
MAX_TOKENS = int(os.environ.get("MAX_TOKENS", "400"))
EARLY_TX = 150            # earliest transactions examined per token
MAX_PAGES = 300           # signature pages (1,000 each) before a token is called "too_active"
CREDIT_BUDGET = 400_000   # stop well inside the free 1M credits a month
MAX_MINUTES = int(os.environ.get("MAX_MINUTES", "300"))   # stop cleanly before GitHub's 6-hour job limit
MIN_INTERVAL = 0.125      # about 8 requests a second, under the free limit of 10
TOKEN_FIELDS = ["token", "group", "peak", "status", "n_signatures", "first_block_time", "credits"]
BUYER_FIELDS = ["token", "group", "rank", "secs_after_first", "wallet", "delta", "signature"]

_last = [0.0]
credits_used = [0]

def rpc(method, params, cost=1):
    for attempt in range(6):
        wait = MIN_INTERVAL - (time.time() - _last[0])
        if wait > 0:
            time.sleep(wait)
        _last[0] = time.time()
        try:
            r = requests.post(RPC_URL, json={"jsonrpc": "2.0", "id": 1, "method": method, "params": params}, timeout=30)
            if r.status_code == 429:
                time.sleep(2 * (attempt + 1)); continue
            r.raise_for_status()
            credits_used[0] += cost
            data = r.json()
            if "error" in data:
                raise RuntimeError(str(data["error"])[:200])
            return data.get("result")
        except (requests.RequestException, ValueError) as e:
            if attempt == 5:
                raise
            time.sleep(1 + attempt)
    raise RuntimeError("rpc retries exhausted")

def pick_tokens(max_tokens, seed=7):
    rows, seen = [], set()
    with open("alerts.csv", newline="", encoding="utf-8") as f:
        for r in csv.DictReader(f):
            if r.get("chain") != "solana" or r["address"] in seen:
                continue
            try:
                peak = float(r["max_price"]) / float(r["price_usd"])
            except (ValueError, ZeroDivisionError, KeyError):
                continue
            if peak > 1000:
                continue
            seen.add(r["address"]); rows.append((r["address"], peak))
    rnd = random.Random(seed)
    win = [(a, p) for a, p in rows if p >= 10]
    mid = [(a, p) for a, p in rows if 2 <= p < 10]; rnd.shuffle(mid)
    ctl = [(a, p) for a, p in rows if p < 1.5]; rnd.shuffle(ctl)
    n_ctl = max(150, 4 * len(win))
    picked = [(a, p, "winner") for a, p in win] + [(a, p, "mid") for a, p in mid[:100]] + [(a, p, "control") for a, p in ctl[:n_ctl]]
    return picked[:max_tokens]

def all_signatures(mint):
    """Every signature that touches the mint, oldest first. None if the history is too long."""
    sigs, before = [], None
    for _ in range(MAX_PAGES):
        opts = {"limit": 1000}
        if before:
            opts["before"] = before
        page = rpc("getSignaturesForAddress", [mint, opts]) or []
        sigs.extend(page)
        if len(page) < 1000:
            return list(reversed(sigs))
        before = page[-1]["signature"]
    return None

def extract_buy(tx, mint):
    """(wallet, delta) if the transaction's signer ended up with more of the token, else None."""
    if not tx or (tx.get("meta") or {}).get("err") is not None:
        return None
    keys = ((tx.get("transaction") or {}).get("message") or {}).get("accountKeys") or []
    if not keys:
        return None
    first = keys[0]; signer = first.get("pubkey") if isinstance(first, dict) else first
    def total(side):
        t = 0.0
        for b in (tx["meta"].get(side) or []):
            if b.get("mint") == mint and b.get("owner") == signer:
                t += float((b.get("uiTokenAmount") or {}).get("uiAmount") or 0)
        return t
    delta = total("postTokenBalances") - total("preTokenBalances")
    return (signer, delta) if delta > 0 else None

def process(mint, group, peak, buyers_w):
    c0 = credits_used[0]
    sigs = all_signatures(mint)
    if sigs is None:
        return {"token": mint, "group": group, "peak": round(peak, 2), "status": "too_active", "n_signatures": "", "first_block_time": "", "credits": credits_used[0] - c0}
    ok = [s for s in sigs if s.get("err") is None and s.get("blockTime")]
    if not ok:
        return {"token": mint, "group": group, "peak": round(peak, 2), "status": "no_history", "n_signatures": len(sigs), "first_block_time": "", "credits": credits_used[0] - c0}
    t0, rank = ok[0]["blockTime"], 0
    for s in ok[:EARLY_TX]:
        tx = rpc("getTransaction", [s["signature"], {"encoding": "jsonParsed", "maxSupportedTransactionVersion": 0}])
        buy = extract_buy(tx, mint)
        if buy:
            rank += 1
            buyers_w.writerow({"token": mint, "group": group, "rank": rank, "secs_after_first": s["blockTime"] - t0,
                               "wallet": buy[0], "delta": round(buy[1], 4), "signature": s["signature"]})
    return {"token": mint, "group": group, "peak": round(peak, 2), "status": "ok", "n_signatures": len(sigs), "first_block_time": t0, "credits": credits_used[0] - c0}

def main():
    if not API_KEY:
        sys.exit("HELIUS_API_KEY is missing")
    os.makedirs(OUT_DIR, exist_ok=True)
    done = set()
    if os.path.exists(TOKENS_FILE):
        with open(TOKENS_FILE, newline="", encoding="utf-8") as f:
            done = {r["token"] for r in csv.DictReader(f)}
    picked = [p for p in pick_tokens(MAX_TOKENS) if p[0] not in done]
    print(f"{len(picked)} tokens to do ({len(done)} already done)", flush=True)
    new_t, new_b = not os.path.exists(TOKENS_FILE), not os.path.exists(BUYERS_FILE)
    started = time.time()
    with open(TOKENS_FILE, "a", newline="", encoding="utf-8") as tf, open(BUYERS_FILE, "a", newline="", encoding="utf-8") as bf:
        tw, bw = csv.DictWriter(tf, TOKEN_FIELDS), csv.DictWriter(bf, BUYER_FIELDS)
        if new_t: tw.writeheader()
        if new_b: bw.writeheader()
        for i, (mint, peak, group) in enumerate(picked, 1):
            if credits_used[0] >= CREDIT_BUDGET:
                print("credit budget reached, stopping", flush=True); break
            if time.time() - started > MAX_MINUTES * 60:
                print("time limit reached, stopping (re-run to continue)", flush=True); break
            try:
                row = process(mint, group, peak, bw)
            except Exception as e:
                row = {"token": mint, "group": group, "peak": round(peak, 2), "status": "error: " + str(e)[:80], "n_signatures": "", "first_block_time": "", "credits": ""}
            tw.writerow(row); tf.flush(); bf.flush()
            print(f"[{i}/{len(picked)}] {group:<8} {mint[:10]}.. {row['status']} credits={row['credits']} total={credits_used[0]}", flush=True)

if __name__ == "__main__":
    main()
