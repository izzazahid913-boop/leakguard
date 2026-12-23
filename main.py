import re, sqlite3, socket, ipaddress
from datetime import datetime
from urllib.parse import urljoin, urlparse
import requests
from bs4 import BeautifulSoup
from fastapi import FastAPI
from fastapi.responses import HTMLResponse
from pydantic import BaseModel

app = FastAPI(title="LeakGuard")
HEADERS = {"User-Agent": "Mozilla/5.0"}
DB = "leakguard.db"

RULES = {
    "third_party_sharing": ["third part", "share your", "sell your", "affiliates", "partners", "disclose"],
    "data_retention": ["retain", "retention", "store your", "keep your", "as long as"],
    "user_rights": ["delete", "erasure", "right to", "opt out", "opt-out", "access your", "withdraw"],
    "security_measures": ["encrypt", "ssl", "secure", "safeguard", "protect your"],
    "data_collected": ["we collect", "information we collect", "personal information", "personal data"],
    "tracking_marketing": ["cookie", "advertis", "marketing", "track", "analytics", "profiling"],
    "breach_notification": ["breach", "unauthorized access", "notify you"],
    "cross_border": ["transfer", "outside", "international", "other countries"],
}
HIGH_RISK = ["sell your", "third part", "without your consent", "indefinitely", "outside"]

NAMES = {
    "third_party_sharing": "Third-party sharing",
    "data_retention": "Data retention",
    "user_rights": "User rights",
    "security_measures": "Security measures",
    "data_collected": "Data collected",
    "tracking_marketing": "Tracking & marketing",
    "breach_notification": "Breach notification",
    "cross_border": "Cross-border transfer",
}
WARN_TEXT = {
    "third_party_sharing": "Your data may be shared with or disclosed to third parties and partners.",
    "data_retention": "The policy describes data retention. Check how long your data is kept.",
    "tracking_marketing": "Cookies, tracking or marketing profiling are used.",
    "cross_border": "Your data may be transferred outside your country.",
    "data_collected": "The site collects personal information from users.",
}
MISSING_TEXT = {
    "user_rights": "No clear right to delete, access or opt out of your data was found.",
    "breach_notification": "No commitment to notify users after a data breach was found.",
    "security_measures": "No clear description of security safeguards was found.",
}

PATHS = {
    "privacy": ["/privacy-policy", "/privacy", "/pages/privacy-policy",
                "/policies/privacy-policy", "/privacy-policy/"],
    "terms": ["/terms-and-conditions", "/terms", "/terms-of-service",
              "/pages/terms-and-conditions", "/policies/terms-of-service",
              "/terms-conditions"],
}

def init_db():
    db = sqlite3.connect(DB)
    db.execute("""CREATE TABLE IF NOT EXISTS policies (
        url TEXT PRIMARY KEY, site TEXT, doc_type TEXT,
        text TEXT, fetched_at TEXT)""")
    db.commit(); db.close()
init_db()

def is_safe(url):
    try:
        host = urlparse(url).hostname
        if not host or urlparse(url).scheme not in ("http", "https"):
            return False
        ip = ipaddress.ip_address(socket.gethostbyname(host))
        return not (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved)
    except Exception:
        return False

def get_text(url):
    if not is_safe(url):
        return None
    r = requests.get(url, headers=HEADERS, timeout=15)
    if r.status_code != 200:
        return None
    text = BeautifulSoup(r.text, "html.parser").get_text(" ", strip=True)
    return text if len(text) > 1500 else None

def fetch_site(site):
    site = site.rstrip("/")
    out = []
    for doc_type, paths in PATHS.items():
        got = False
        for p in paths:
            try:
                t = get_text(site + p)
                if t:
                    out.append((site + p, doc_type, t)); got = True; break
            except Exception:
                pass
        if not got:
            try:
                soup = BeautifulSoup(requests.get(site, headers=HEADERS, timeout=15).text, "html.parser")
                for a in soup.find_all("a", href=True):
                    if doc_type in (a.get_text(" ") + a["href"]).lower():
                        link = urljoin(site + "/", a["href"])
                        t = get_text(link)
                        if t:
                            out.append((link, doc_type, t)); break
            except Exception:
                pass
    return out

def candidates(q):
    q = q.strip().lower().replace(" ", "")
    if q.startswith("http"):
        return [q.rstrip("/")]
    if "." in q:
        return ["https://" + q.rstrip("/"), "https://www." + q.rstrip("/")]
    return [f"https://www.{q}.com", f"https://{q}.com", f"https://www.{q}.com.pk",
            f"https://{q}.com.pk", f"https://www.{q}.pk", f"https://{q}.pk", f"https://pk.{q}.com"]

def from_db(q):
    key = re.sub(r"https?://|www\.", "", q.strip().lower()).split("/")[0]
    key = key.replace(" ", "")
    db = sqlite3.connect(DB)
    rows = db.execute("SELECT url, site, doc_type, text FROM policies WHERE lower(site) LIKE ?",
                      ("%" + key + "%",)).fetchall()
    db.close()
    if not rows:
        return None, []
    return rows[0][1], [(u, d, t) for u, s, d, t in rows]

def live_lookup(q):
    for cand in candidates(q):
        try:
            if not is_safe(cand):
                continue
            requests.get(cand, headers=HEADERS, timeout=8)
        except Exception:
            continue
        docs = fetch_site(cand)
        if docs:
            try:
                db = sqlite3.connect(DB)
                for u, d, t in docs:
                    db.execute("INSERT OR REPLACE INTO policies VALUES (?,?,?,?,?)",
                               (u, cand, d, t[:50000], datetime.now().isoformat()))
                db.commit(); db.close()
            except Exception:
                pass
            return cand, docs
    return None, []

NEG = ["do not", "does not", "don't", "never", "neither", "will not", "won't", "not sell", "not share"]
SAFE_CATS = ["third_party_sharing", "tracking_marketing", "cross_border", "data_retention"]
HIGH_WORDS = ["share your", "sell your", "sold", "disclose your", "without your consent",
              "without notice", "indefinitely", "transferred to", "outside"]

def label(clause):
    c = clause.lower()
    for cat, words in RULES.items():
        if any(w in c for w in words):
            if cat in SAFE_CATS and any(n in c for n in NEG):
                return cat, 0   # protective statement, risk nahi
            return cat, (2 if any(w in c for w in HIGH_WORDS) else 1)
    return "other", 0

def analyze_docs(docs):
    res = []
    for url, doc_type, text in docs:
        for s in re.split(r"(?<=[.!?])\s+", text):
            s = s.strip()
            if 40 <= len(s) <= 600:
                cat, risk = label(s)
                res.append({"clause": s, "label": cat, "risk": risk, "doc": doc_type})
    rel = [r for r in res if r["label"] != "other"]
    cats = {}
    for r in rel:
        c = cats.setdefault(r["label"], {"name": NAMES[r["label"]], "count": 0, "high": 0})
        c["count"] += 1
        c["high"] += 1 if r["risk"] == 2 else 0
    risky = [r for r in rel if r["risk"] > 0]
    risky_cats = {r["label"] for r in risky}
    high = sum(r["risk"] == 2 for r in risky)
    medium = sum(r["risk"] == 1 for r in risky)
    missing = [k for k in MISSING_TEXT if k not in cats]
    score = min(100, min(50, high * 10) + 15 * len(missing)
                + (10 if "tracking_marketing" in risky_cats else 0))
    level = "High" if score >= 60 else "Medium" if score >= 30 else "Low"
    findings = []
    for k in WARN_TEXT:
        if k in risky_cats:
            findings.append({"type": "warn" if cats[k]["high"] else "info", "text": WARN_TEXT[k]})
    for k in missing:
        findings.append({"type": "missing", "text": MISSING_TEXT[k]})
    risky.sort(key=lambda r: -r["risk"])
    return {"score": score, "level": level, "total": len(res),
            "high": high, "medium": medium,
            "categories": list(cats.values()), "findings": findings,
            "clauses": risky[:25]}

class Req(BaseModel):
    query: str = ""
    text: str = ""

@app.get("/health")
def health():
    db = sqlite3.connect(DB)
    n = db.execute("SELECT COUNT(*) FROM policies").fetchone()[0]
    db.close()
    return {"status": "ok", "policies_in_db": n}

@app.post("/analyze")
def analyze(req: Req):
    if req.text.strip():
        out = analyze_docs([("pasted", "pasted text", req.text)])
        out.update({"site": "Pasted text", "source": "pasted", "docs": []})
        return out
    q = req.query.strip()
    if not q:
        return {"error": "Please enter a website name, e.g. sapphire or daraz.pk"}
    site, docs = from_db(q)
    source = "database"
    if not docs:
        site, docs = live_lookup(q)
        source = "live"
    if not docs:
        return {"error": "Could not find a Terms or Privacy Policy for '" + q +
                "'. Try the full domain (e.g. example.com) or paste the policy text below."}
    out = analyze_docs(docs)
    out.update({"site": site, "source": source,
                "docs": [{"type": d, "url": u, "chars": len(t)} for u, d, t in docs]})
    return out

PAGE = r"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>LeakGuard - Policy Risk Analyzer</title>
<style>
*{box-sizing:border-box}body{margin:0;font-family:Segoe UI,Arial,sans-serif;background:#f3f4f8;color:#1f2430}
.hero{background:linear-gradient(135deg,#4a0f1a,#7B1E2B 55%,#b23a48);color:#fff;padding:48px 20px 70px;text-align:center}
.hero h1{margin:0 0 8px;font-size:38px;letter-spacing:.5px}.hero p{margin:0;opacity:.9}
.search{max-width:680px;margin:-32px auto 0;padding:0 16px}
.box{background:#fff;border-radius:14px;box-shadow:0 8px 28px rgba(0,0,0,.15);padding:14px;display:flex;gap:10px}
.box input{flex:1;border:0;font-size:17px;padding:12px;outline:none}
.box button{background:#7B1E2B;color:#fff;border:0;border-radius:10px;padding:0 26px;font-size:16px;cursor:pointer}
.box button:hover{background:#5d1620}
.chips{margin-top:12px;text-align:center}.chips span{display:inline-block;background:#fff;border-radius:20px;padding:6px 14px;margin:3px;font-size:13px;cursor:pointer;box-shadow:0 1px 4px rgba(0,0,0,.1)}
details{max-width:680px;margin:14px auto 0;padding:0 16px;font-size:14px}textarea{width:100%;height:110px;margin-top:8px;border-radius:10px;border:1px solid #ccc;padding:10px}
.wrap{max-width:980px;margin:26px auto;padding:0 16px}
.card{background:#fff;border-radius:14px;padding:20px;margin-bottom:18px;box-shadow:0 2px 10px rgba(0,0,0,.07)}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:14px}
.stat{background:#f8f8fb;border-radius:12px;padding:14px;text-align:center}.stat b{display:block;font-size:26px}
.badge{display:inline-block;padding:6px 16px;border-radius:20px;color:#fff;font-weight:700}
.High{background:#c62828}.Medium{background:#ef6c00}.Low{background:#2e7d32}
.gauge{height:16px;background:#e6e6ee;border-radius:10px;overflow:hidden;margin-top:10px}.gauge div{height:100%}
.bar{display:flex;align-items:center;margin:8px 0;font-size:14px}.bar .n{width:190px}.bar .t{flex:1;background:#eceef4;border-radius:8px;height:14px}
.bar .t div{height:100%;border-radius:8px;background:#7B1E2B}.bar .c{width:70px;text-align:right}
.f{padding:10px 14px;border-radius:10px;margin:8px 0;font-size:14px}
.f.warn{background:#ffebee;border-left:5px solid #c62828}.f.info{background:#fff8e1;border-left:5px solid #ef9a00}.f.missing{background:#e8eaf6;border-left:5px solid #3949ab}
table{width:100%;border-collapse:collapse;font-size:14px}th{background:#7B1E2B;color:#fff;text-align:left;padding:8px}
td{padding:8px;border-bottom:1px solid #eee;vertical-align:top}tr.r2 td:nth-child(2){color:#c62828;font-weight:700}
h2{margin:0 0 12px;font-size:18px;color:#7B1E2B}.muted{color:#777;font-size:13px}
.err{background:#ffebee;color:#b71c1c;padding:14px;border-radius:10px}
.foot{text-align:center;color:#888;font-size:12px;margin:30px 0}
</style></head><body>
<div class="hero"><h1>LeakGuard</h1><p>Understand what an online store's Terms &amp; Privacy Policy really say about your data</p></div>
<div class="search">
 <div class="box"><input id="q" placeholder="Enter a website, e.g. sapphire, daraz.pk, khaadi" onkeydown="if(event.key==='Enter')run()">
 <button onclick="run()">Analyze</button></div>
 <div class="chips"><span onclick="ex('sapphire')">sapphire</span><span onclick="ex('daraz.pk')">daraz.pk</span>
 <span onclick="ex('khaadi')">khaadi</span><span onclick="ex('telemart.pk')">telemart.pk</span><span onclick="ex('nishatlinen.com')">nishatlinen.com</span></div>
</div>
<details><summary>Or paste policy text manually</summary><textarea id="txt" placeholder="Paste Terms / Privacy Policy text here..."></textarea></details>
<div class="wrap" id="out"></div>
<div class="foot">LeakGuard - FYP prototype (rule-based baseline). Cloud-deployed FastAPI service.</div>
<script>
function el(t,c,x){const e=document.createElement(t);if(c)e.className=c;if(x!==undefined)e.textContent=x;return e}
function ex(v){document.getElementById("q").value=v;run()}
async function run(){
  const out=document.getElementById("out");out.innerHTML="";
  const q=document.getElementById("q").value,txt=document.getElementById("txt").value;
  const l=el("div","card","Fetching and analyzing policies... this can take up to 30 seconds for a new site.");out.appendChild(l);
  let d;
  try{const r=await fetch("/analyze",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({query:q,text:txt})});d=await r.json();}
  catch(e){out.innerHTML="";out.appendChild(el("div","err","Server error. Please try again."));return}
  out.innerHTML="";
  if(d.error){out.appendChild(el("div","err",d.error));return}
  const top=el("div","card");
  const h=el("h2","","Analysis for "+d.site);top.appendChild(h);
  const g=el("div","grid");
  const s1=el("div","stat");s1.appendChild(el("span","badge "+d.level,d.level+" risk"));s1.appendChild(el("div","muted","Overall level"));
  const s2=el("div","stat");s2.appendChild(el("b","",d.score+"/100"));s2.appendChild(el("span","muted","Risk score"));
  const s3=el("div","stat");s3.appendChild(el("b","",d.high));s3.appendChild(el("span","muted","High-risk clauses"));
  const s4=el("div","stat");s4.appendChild(el("b","",d.total));s4.appendChild(el("span","muted","Clauses analyzed"));
  [s1,s2,s3,s4].forEach(x=>g.appendChild(x));top.appendChild(g);
  const gg=el("div","gauge");const gi=el("div");gi.style.width=d.score+"%";gi.style.background=d.level==="High"?"#c62828":d.level==="Medium"?"#ef6c00":"#2e7d32";gg.appendChild(gi);top.appendChild(gg);
  if(d.docs&&d.docs.length){const p=el("p","muted","Source: "+(d.source==="database"?"stored dataset":"fetched live")+" | Documents: "+d.docs.map(x=>x.type).join(", "));top.appendChild(p)}
  out.appendChild(top);
  const fc=el("div","card");fc.appendChild(el("h2","","Key findings"));
  if(!d.findings.length)fc.appendChild(el("div","muted","No notable findings."));
  d.findings.forEach(f=>fc.appendChild(el("div","f "+f.type,f.text)));out.appendChild(fc);
  const cc=el("div","card");cc.appendChild(el("h2","","Category breakdown"));
  const mx=Math.max(1,...d.categories.map(c=>c.count));
  d.categories.forEach(c=>{const b=el("div","bar");b.appendChild(el("div","n",c.name));
    const t=el("div","t");const i=el("div");i.style.width=(100*c.count/mx)+"%";t.appendChild(i);b.appendChild(t);
    b.appendChild(el("div","c",c.count+" ("+c.high+" high)"));cc.appendChild(b)});out.appendChild(cc);
  const tc=el("div","card");tc.appendChild(el("h2","","Most risky clauses"));
  const t=el("table");const hr=el("tr");["Category","Risk","Clause"].forEach(x=>hr.appendChild(el("th","",x)));t.appendChild(hr);
  d.clauses.forEach(c=>{const tr=el("tr","r"+c.risk);tr.appendChild(el("td","",c.label.replace(/_/g," ")));
    tr.appendChild(el("td","",c.risk===2?"High":"Medium"));tr.appendChild(el("td","",c.clause));t.appendChild(tr)});
  tc.appendChild(t);out.appendChild(tc);
}
</script></body></html>"""

@app.get("/", response_class=HTMLResponse)
def home():
    return PAGE
if __name__ == "__main__":
    import os, threading, webbrowser, uvicorn
    port = int(os.environ.get("PORT", 8000))
    local = "PORT" not in os.environ
    if local:
        threading.Timer(1.5, lambda: webbrowser.open(f"http://127.0.0.1:{port}")).start()
    uvicorn.run(app, host="127.0.0.1" if local else "0.0.0.0", port=port)