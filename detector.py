"""Объяснимые антифрод-правила. Только стандартная библиотека."""
import csv, io
from bisect import bisect_left, bisect_right
from collections import defaultdict
from datetime import datetime, timedelta
from statistics import median

COLS = "transaction_id,timestamp,sender_account,receiver_account,amount,channel,city,sender_account_age_days".split(",")
H = timedelta(hours=1)

# код: (название, вес)
RULES = {
    "BURST":     ("Серия переводов разным получателям за час", 60),
    "SPLIT":     ("Дробление крупной суммы на похожие части", 65),
    "CHAIN":     ("Транзит: деньги сразу уходят дальше", 70),
    "COLLECTOR": ("Счёт-сборщик: много входящих, затем крупный вывод", 70),
    "ANOMALY":   ("Сумма намного выше обычной для клиента", 55),
    "NIGHT":     ("Ночная операция", 20),
    "NEW":       ("Новый счёт (моложе 30 дней)", 15),
}

def parse(text):
    reader = csv.DictReader(io.StringIO(text.lstrip("\ufeff")))
    missing = set(COLS) - set(reader.fieldnames or [])
    if missing:
        raise ValueError("В CSV нет колонок: " + ", ".join(sorted(missing)))
    rows = []
    for r in reader:
        rows.append(dict(id=r["transaction_id"], time=datetime.fromisoformat(r["timestamp"]),
            src=r["sender_account"], dst=r["receiver_account"], amount=float(r["amount"]),
            channel=r["channel"], city=r["city"], age=int(r["sender_account_age_days"])))
    if not rows:
        raise ValueError("CSV пустой")
    return sorted(rows, key=lambda t: t["time"])

def window(lst, times, a, b):
    return lst[bisect_left(times, a):bisect_right(times, b)]

def analyze(rows):
    out, inc = defaultdict(list), defaultdict(list)
    for t in rows:
        out[t["src"]].append(t)
        inc[t["dst"]].append(t)
    ot = {k: [t["time"] for t in v] for k, v in out.items()}
    it = {k: [t["time"] for t in v] for k, v in inc.items()}
    flags = defaultdict(set)
    mark = lambda txs, code: [flags[t["id"]].add(code) for t in txs]
    everyone = median(t["amount"] for t in rows)

    for acc, txs in out.items():
        for t in txs:
            w = window(txs, ot[acc], t["time"], t["time"] + H)
            if len(w) >= 4 and len({x["dst"] for x in w}) >= 4 and sum(x["amount"] for x in w) >= 80000:
                mark(w, "BURST")
            same = [x for x in window(txs, ot[acc], t["time"], t["time"] + 6 * H)
                    if x["dst"] == t["dst"] and abs(x["amount"] - t["amount"]) <= 0.03 * t["amount"]]
            if len(same) >= 3 and t["amount"] >= 30000:
                mark(same, "SPLIT")
            usual = [x["amount"] for x in txs if abs(x["time"] - t["time"]) > H]
            base = median(usual) if len(usual) >= 3 else everyone
            if t["amount"] >= 100000 and t["amount"] >= 10 * base:
                mark([t], "ANOMALY")

    # транзит: крупный вход -> в течение 4 часов уходит 85-105% одной или несколькими операциями
    for t in rows:
        if t["amount"] < 100000 or t["dst"] not in out:
            continue
        nxt = window(out[t["dst"]], ot[t["dst"]], t["time"], t["time"] + 4 * H)
        if not nxt:
            continue
        one = [x for x in nxt if 0.85 <= x["amount"] / t["amount"] <= 1.05]
        if one:
            mark([t, one[0]], "CHAIN")
        elif 0.85 <= sum(x["amount"] for x in nxt) / t["amount"] <= 1.05:
            mark([t] + nxt, "CHAIN")

    # сборщик: >=6 отправителей за 72ч и вывод >=70% собранного одной операцией
    for acc, txs in out.items():
        for t in txs:
            if t["amount"] < 100000 or acc not in inc:
                continue
            got = window(inc[acc], it[acc], t["time"] - 72 * H, t["time"])
            total = sum(x["amount"] for x in got)
            if len({x["src"] for x in got}) >= 6 and 0.7 * total <= t["amount"] <= 1.2 * total:
                mark(got + [t], "COLLECTOR")

    for t in rows:
        f = flags.get(t["id"])
        if f:
            if t["time"].hour < 6: f.add("NIGHT")
            if t["age"] < 30: f.add("NEW")

    scored = []
    for t in rows:
        f = sorted(flags.get(t["id"], ()), key=lambda c: -RULES[c][1])
        score = min(100, RULES[f[0]][1] + sum(min(RULES[c][1], 15) for c in f[1:])) if f else 0
        scored.append({**t, "time": t["time"].strftime("%Y-%m-%d %H:%M:%S"), "rules": f, "score": score})
    return scored

FAMILY = ("COLLECTOR", "CHAIN", "SPLIT", "BURST", "ANOMALY")

def cases(scored):
    """Склеивает подозрительные операции с общими счетами (разрыв не более 24ч) в кейсы."""
    bad = [t for t in scored if t["score"]]
    parent = list(range(len(bad)))
    def find(i):
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i
    last = {}
    for i, t in enumerate(bad):
        now = datetime.fromisoformat(t["time"])
        fam = next(c for c in FAMILY if c in t["rules"])
        for acc in ((fam, t["src"]), (fam, t["dst"])):
            if acc in last and now - last[acc][1] <= 24 * H:
                parent[find(i)] = find(last[acc][0])
            last[acc] = (i, now)
    groups = defaultdict(list)
    for i, t in enumerate(bad):
        groups[find(i)].append(t)
    res = []
    for g in groups.values():
        codes = sorted({c for t in g for c in t["rules"]}, key=lambda c: -RULES[c][1])
        inside = {t["src"] for t in g} & {t["dst"] for t in g}
        # деньги, вышедшие от первичных отправителей (без повторного счёта по цепочке)
        amount = sum(t["amount"] for t in g if t["src"] not in inside)
        collect = [t["amount"] for t in g if "COLLECTOR" in t["rules"]]
        if collect: amount = max(collect)
        amount = amount or max(t["amount"] for t in g)
        main = next(c for c in FAMILY if c in codes)
        src = (max(g, key=lambda t: t["amount"])["src"] if main == "COLLECTOR" else g[0]["src"])
        title = RULES[main][0]
        if main == "CHAIN" and g[0]["src"] == g[-1]["dst"]:
            title = "Кольцо: деньги вернулись отправителю"
        res.append(dict(type=main, title=title, account=src, rules=codes, amount=amount,
            score=max(t["score"] for t in g), count=len(g), start=g[0]["time"], end=g[-1]["time"], txs=g,
            accounts=sorted({a for t in g for a in (t["src"], t["dst"])})))
    res.sort(key=lambda c: (-c["score"], -c["amount"]))
    for i, c in enumerate(res, 1):
        c["id"] = i
    return res
