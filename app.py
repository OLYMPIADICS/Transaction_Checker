"""Сайт + API + Telegram webhook + Gemini. Запуск: python app.py (без pip install)."""
import hashlib, hmac, html, json, os, threading, time, urllib.request, urllib.error
from datetime import datetime
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from pathlib import Path
import detector

ROOT = Path(__file__).parent
if (ROOT / ".env").exists():
    for line in (ROOT / ".env").read_text(encoding="utf-8").splitlines():
        if "=" in line and not line.startswith("#"):
            k, v = line.split("=", 1)
            os.environ.setdefault(k.strip(), v.strip())

GEMINI_KEY = os.getenv("GEMINI_API_KEY", "")
GEMINI_MODEL = os.getenv("GEMINI_MODEL") or "gemini-flash-latest"
TG_TOKEN = os.getenv("TELEGRAM_BOT_TOKEN", "")
PUBLIC_URL = (os.getenv("PUBLIC_URL") or os.getenv("RENDER_EXTERNAL_URL") or "").rstrip("/")
SECRET = hashlib.sha256(("hook" + TG_TOKEN).encode()).hexdigest()[:40]
chats = {c for c in os.getenv("ALERT_CHAT_ID", "").split(",") if c}

def load(rows):
    scored = detector.analyze(rows)
    return dict(rows=rows, tx=scored, cases=detector.cases(scored))

DATA = load(detector.parse((ROOT / "transactions.csv").read_text(encoding="utf-8")))

def money(x):
    return f"{x:,.0f}".replace(",", " ") + " ₸"

def summary(d):
    bad = [t for t in d["tx"] if t["score"]]
    days = {}
    for t in d["tx"]:
        day = days.setdefault(t["time"][:10], [0, 0])
        day[0] += 1
        day[1] += bool(t["score"])
    return dict(total=len(d["tx"]), suspicious=len(bad), cases=len(d["cases"]),
                at_risk=sum(c["amount"] for c in d["cases"]), days=days,
                rules={k: v[0] for k, v in detector.RULES.items()})

def account(d, acc):
    tx = [t for t in d["tx"] if acc in (t["src"], t["dst"])]
    return dict(account=acc, txs=tx, risk=max((t["score"] for t in tx), default=0),
                sent=sum(t["amount"] for t in tx if t["src"] == acc),
                received=sum(t["amount"] for t in tx if t["dst"] == acc))

# ---------- Gemini (кэш и лимит, чтобы не сжигать квоту) ----------
cache, calls, lock = {}, [], threading.Lock()

def gemini(prompt):
    """Возвращает (текст, ошибка)."""
    if not GEMINI_KEY:
        return None, "Ключ GEMINI_API_KEY не задан."
    key = hashlib.sha256(prompt.encode()).hexdigest()
    with lock:
        if key in cache:
            return cache[key], None
        calls[:] = [c for c in calls if time.time() - c < 60]
        if len(calls) >= 8:
            return None, "Лимит 8 запросов в минуту, подождите."
        calls.append(time.time())
    body = json.dumps({"contents": [{"parts": [{"text": prompt}]}]}).encode()
    error = "Gemini сейчас недоступен."
    for model in dict.fromkeys([GEMINI_MODEL, "gemini-flash-latest", "gemini-3.5-flash", "gemini-3.1-flash-lite"]):
        req = urllib.request.Request(
            f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent",
            body, {"Content-Type": "application/json", "x-goog-api-key": GEMINI_KEY.strip().strip('"`')})
        try:
            with urllib.request.urlopen(req, timeout=40) as r:
                res = json.load(r)
            text = "".join(p.get("text", "") for p in res["candidates"][0]["content"]["parts"])
            text = text.replace("**", "").strip()
            if text:
                cache[key] = text
                return text, None
            error = f"{model}: пустой ответ."
        except urllib.error.HTTPError as e:
            try:
                detail = json.load(e)["error"]["message"][:200]
            except Exception:
                detail = ""
            error = f"Gemini ({model}) ошибка {e.code}: {detail}"
            print(error)
            if e.code in (400, 401, 403):  # проблема с ключом: другая модель не поможет
                break
        except Exception as e:
            error = f"Gemini недоступен: {type(e).__name__}"
            print(error)
    return None, error

def template(c):
    return (f"{c['title']}. Счёт {c['account']}, операций: {c['count']}, сумма {money(c['amount'])}, риск {c['score']}/100.\n"
            f"Признаки: {', '.join(detector.RULES[r][0].lower() for r in c['rules'])}.\n"
            "Рекомендация: приостановить исходящие операции и проверить клиента.")

def explain(c):
    lines = "\n".join(f"{t['time']} {t['src']}->{t['dst']} {t['amount']:.0f} {t['channel']} {t['city']} возраст_счёта={t['age']}д" for t in c["txs"][:30])
    text, err = gemini(
        "Ты антифрод-аналитик банка. Объясни кейс по-русски простым текстом без markdown, до 120 слов: "
        "что происходит, почему подозрительно, какая невинная причина возможна, что сделать. "
        "Не утверждай, что мошенничество доказано. Используй только эти данные.\n"
        f"Тип: {c['title']}. Сумма {money(c['amount'])}.\n{lines}")
    return dict(text=text or template(c), source="gemini" if text else "правила", note=err)

def ask(question, history=()):
    facts = "\n".join(f"#{c['id']} {c['title']}; счёт {c['account']}; {c['amount']:.0f} тг; риск {c['score']}; "
                      f"{c['start']}; участники {' '.join(c['accounts'][:12])}" for c in DATA["cases"])
    s = summary(DATA)
    text, err = gemini("Ты помощник антифрод-системы. Отвечай по-русски кратко, без markdown, только по этим данным. "
                       f"Всего операций {s['total']}, подозрительных {s['suspicious']}.\nКейсы:\n{facts}\nПредыдущий диалог:\n" + "\n".join(str(h)[:600] for h in list(history)[-6:]) + f"\nВопрос: {question[:500]}")
    return text or err

# ---------- Проверка новой операции ----------
def check(p):
    src, dst, amount = str(p["src"]).strip().upper(), str(p["dst"]).strip().upper(), float(p["amount"])
    if not (src and dst) or not 0 < amount < 1e12 or len(src) > 20 or len(dst) > 20:
        raise ValueError("Неверные поля")
    history = DATA["rows"]
    last = history[-1]["time"]
    when = datetime.fromisoformat(p["time"]).replace(tzinfo=None) if p.get("time") else last
    age = int(p["age"]) if p.get("age") not in (None, "") else next((t["age"] for t in reversed(history) if t["src"] == src), 0)
    new = dict(id="NEW", time=when, src=src, dst=dst, amount=amount, channel="web", city="-", age=age)
    res = next(t for t in detector.analyze(sorted(history + [new], key=lambda t: t["time"])) if t["id"] == "NEW")
    res["decision"] = "заблокировать" if res["score"] >= 70 else "проверить" if res["score"] >= 40 else "пропустить"
    res["reasons"] = [detector.RULES[r][0] for r in res["rules"]]
    if res["score"] >= 40:
        msg = (f"🚨 <b>Подозрительный перевод</b>\n{html.escape(src)} → {html.escape(dst)}: {money(amount)}\n"
               f"Риск {res['score']}/100, решение: {res['decision']}\n" + "\n".join("• " + r for r in res["reasons"]))
        for chat in list(chats):
            send(chat, msg)
    return res

# ---------- Telegram ----------
def tg(method, **data):
    if not TG_TOKEN:
        return None
    req = urllib.request.Request(f"https://api.telegram.org/bot{TG_TOKEN}/{method}",
                                 json.dumps(data).encode(), {"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            return json.load(r)
    except Exception as e:  # токен в лог не пишем
        print("Telegram", method, "ошибка:", getattr(e, "code", type(e).__name__))

def send(chat, text, buttons=None):
    extra = {"reply_markup": {"inline_keyboard": buttons}} if buttons else {}
    tg("sendMessage", chat_id=chat, text=text[:4000], parse_mode="HTML", **extra)

HELP = ("🛡 <b>FraudGuard</b> — антифрод-помощник\n\n"
        "📊 /stats — сводка\n🔥 /top — опасные кейсы\n🔍 /case 1 — разбор кейса\n"
        "👤 /account ACC0094 — проверить счёт\n🤖 /gemini — проверить связь с Gemini\n\n"
        "💬 Или просто задайте вопрос.\n🔔 Тревоги включены, /stop — отключить.")
MENU = {"keyboard": [["📊 Сводка", "🔥 Топ кейсов"], ["🤖 Проверить Gemini", "❓ Помощь"]], "resize_keyboard": True}
ALIASES = {"📊 Сводка": "/stats", "🔥 Топ кейсов": "/top", "🤖 Проверить Gemini": "/gemini", "❓ Помощь": "/help"}
ABOUT = ("🛡 FraudGuard — антифрод-помощник.\n\nНахожу подозрительные переводы: транзитные цепочки, "
         "счета-сборщики, дробление сумм, серии и аномалии. Объясняю кейсы с помощью Gemini и присылаю тревоги.\n\n"
         "Нажмите «Старт».")
COMMANDS = [("start", "Запустить и включить тревоги"), ("stats", "Сводка"), ("top", "Опасные кейсы"),
            ("case", "Разбор кейса: /case 1"), ("account", "Проверить счёт: /account ACC0094"),
            ("gemini", "Проверить Gemini"), ("stop", "Отключить тревоги")]

def dot(score):
    return "🔴" if score >= 70 else "🟠" if score >= 40 else "🟢"

def card(c):
    e = explain(c)
    signs = "\n".join("▫️ " + detector.RULES[r][0] for r in c["rules"])
    foot = "🤖 <i>Объяснил Gemini</i>" if e["source"] == "gemini" else "⚙️ <i>Ответ по правилам, Gemini не ответил (/gemini)</i>"
    return (f"{dot(c['score'])} <b>Кейс #{c['id']} · риск {c['score']}/100</b>\n\n"
            f"👤 <code>{html.escape(c['account'])}</code>\n💰 <b>{money(c['amount'])}</b> · операций: {c['count']}\n\n"
            f"<b>Признаки</b>\n{signs}\n\n{html.escape(e['text'][:2500])}\n\n{foot}")

def reply(chat, text):
    text = ALIASES.get(text.strip(), text.strip())
    cmd, _, arg = text.partition(" ")
    cmd, arg = cmd.split("@")[0].lower(), arg.strip()
    if cmd in ("/start", "/help"):
        chats.add(chat)
        tg("sendMessage", chat_id=chat, text=HELP, parse_mode="HTML", reply_markup=MENU)
    elif cmd == "/stop":
        chats.discard(chat)
        send(chat, "🔕 Тревоги отключены. /start — включить снова.")
    elif cmd == "/stats":
        s = summary(DATA)
        send(chat, f"📊 <b>Сводка</b>\n\n💳 Операций: <b>{s['total']}</b>\n⚠️ Подозрительных: <b>{s['suspicious']}</b>\n"
                   f"🗂 Кейсов: <b>{s['cases']}</b>\n💰 Под риском: <b>{money(s['at_risk'])}</b>")
    elif cmd == "/top":
        top = DATA["cases"][:7]
        lines = "\n\n".join(f"{dot(c['score'])} <b>#{c['id']}</b> <code>{html.escape(c['account'])}</code> — <b>{money(c['amount'])}</b>\n{c['title']}" for c in top)
        buttons = [{"text": f"🔍 #{c['id']}", "callback_data": f"/case {c['id']}"} for c in top]
        send(chat, "🔥 <b>Самые опасные кейсы</b>\n\n" + lines, [buttons[i:i + 4] for i in range(0, len(buttons), 4)])
    elif cmd == "/case":
        c = next((c for c in DATA["cases"] if str(c["id"]) == arg.lstrip("#")), None)
        if c:
            tg("sendChatAction", chat_id=chat, action="typing")
            send(chat, card(c))
        else:
            send(chat, "Нет такого кейса. Пример: /case 1")
    elif cmd == "/account":
        a = account(DATA, arg.upper())
        send(chat, f"{dot(a['risk'])} <b>Счёт <code>{html.escape(a['account'])}</code></b>\n\nРиск: <b>{a['risk']}/100</b>\n"
                   f"Операций: {len(a['txs'])}\n📤 Отправил: <b>{money(a['sent'])}</b>\n📥 Получил: <b>{money(a['received'])}</b>"
                   if a["txs"] else "Счёт не найден. Пример: /account ACC0094")
    elif cmd == "/gemini":
        answer, err = gemini(f"Ответь одним словом: работаю. ({time.time()})")
        send(chat, "✅ Gemini работает." if answer else "❌ " + html.escape(err))
    elif text.startswith("/"):
        send(chat, HELP)
    else:
        tg("sendChatAction", chat_id=chat, action="typing")
        send(chat, "🤖 " + html.escape(ask(text)))

def handle_update(u):
    q = u.get("callback_query")
    if q:
        tg("answerCallbackQuery", callback_query_id=q["id"])
        reply(str(q["message"]["chat"]["id"]), q["data"])
    elif u.get("message", {}).get("text"):
        reply(str(u["message"]["chat"]["id"]), u["message"]["text"])

# ---------- HTTP ----------
class Handler(BaseHTTPRequestHandler):
    def out(self, obj, code=200, ctype="application/json"):
        body = obj if isinstance(obj, bytes) else json.dumps(obj, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype + "; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_HEAD(self):
        self.send_response(200)
        self.end_headers()

    def do_GET(self):
        path = self.path.split("?")[0]
        if path == "/":
            self.out((ROOT / "static/index.html").read_bytes(), ctype="text/html")
        elif path == "/api/data":
            self.out(dict(summary=summary(DATA), cases=DATA["cases"]))
        elif path.startswith("/api/account/"):
            self.out(account(DATA, path.rsplit("/", 1)[1].upper()))
        else:
            self.out({"error": "not found"}, 404)

    def do_POST(self):
        global DATA
        try:
            size = int(self.headers.get("Content-Length", 0))
            if not 0 <= size <= 2_000_000:
                return self.out({"error": "Файл больше 2 МБ"}, 413)
            raw = self.rfile.read(size).decode("utf-8")
            if self.path == "/telegram/webhook":
                got = self.headers.get("X-Telegram-Bot-Api-Secret-Token", "")
                if not TG_TOKEN or not hmac.compare_digest(got.encode(), SECRET.encode()):
                    return self.out({"error": "forbidden"}, 403)
                threading.Thread(target=handle_update, args=(json.loads(raw),), daemon=True).start()
                return self.out({"ok": True})
            if self.path == "/api/upload":
                rows = detector.parse(raw)
                if len(rows) > 5000:
                    raise ValueError("Не больше 5000 строк")
                DATA = load(rows)
                return self.out({"ok": True})
            p = json.loads(raw)
            if self.path == "/api/check":
                return self.out(check(p))
            if self.path == "/api/explain":
                c = next(c for c in DATA["cases"] if c["id"] == p["id"])
                return self.out(explain(c))
            if self.path == "/api/ask":
                return self.out({"text": ask(str(p["question"]), p.get("history") or [])})
            self.out({"error": "not found"}, 404)
        except (ValueError, KeyError, TypeError, StopIteration) as e:
            self.out({"error": str(e) or "Неверный запрос"}, 400)

def main():
    if TG_TOKEN and PUBLIC_URL.startswith("https://"):
        r = tg("setWebhook", url=PUBLIC_URL + "/telegram/webhook", secret_token=SECRET,
               allowed_updates=["message", "callback_query"])
        print("Webhook установлен" if r and r.get("ok") else "Webhook НЕ установлен, проверьте токен")
    if TG_TOKEN:
        tg("setMyDescription", description=ABOUT)
        tg("setMyShortDescription", short_description="🛡 Антифрод-помощник: подозрительные переводы, разбор кейсов и тревоги.")
        tg("setMyCommands", commands=[{"command": c, "description": d} for c, d in COMMANDS])
    port = int(os.getenv("PORT", 8000))
    print(f"http://localhost:{port}")
    ThreadingHTTPServer(("0.0.0.0", port), Handler).serve_forever()

if __name__ == "__main__":
    main()
