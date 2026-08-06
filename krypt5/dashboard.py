"""SOC dashboard (Part 10 + 11) — a FastAPI app over the planner.

A dark red/black operations console: challenge selector, live investigation timeline
(the planner's own events), agent + MCP health, token/cost, memory stats, eval
results and verified-solution reports. Launch with `krypt dashboard` → open
http://127.0.0.1:7979.

Kept to one file. The server lazily builds the Router + MCP hub, runs a solve in a
background thread, and streams the planner's events into a ring buffer the page polls.
"""
from __future__ import annotations

import json
import os
import threading
import time
from collections import deque

try:
    from fastapi import FastAPI
    from fastapi.responses import HTMLResponse, JSONResponse
    _HAVE_FASTAPI = True
except Exception:
    _HAVE_FASTAPI = False

_STATE = {
    "router": None, "hub": None, "mem": None,
    "events": deque(maxlen=400), "running": False,
    "current": None, "result": None,
}
_LOCK = threading.Lock()


def _router():
    if _STATE["router"] is None:
        from .router import Router
        _STATE["router"] = Router()
    return _STATE["router"]


def _mem():
    if _STATE["mem"] is None:
        from .memory import Memory
        _STATE["mem"] = Memory()
    return _STATE["mem"]


def _push(kind, detail=""):
    _STATE["events"].append({"t": time.time(), "kind": kind, "detail": str(detail)})


def _run_solve(path: str, prefix: str, use_mcp: bool):
    from . import planner
    from .budget import Budget
    _STATE["events"].clear()
    _STATE["running"] = True
    _STATE["current"] = path
    _STATE["result"] = None
    hub = None
    try:
        if use_mcp:
            if _STATE["hub"] is None:
                from .mcp_hub import MCPHub
                _push("mcp", "connecting hub …")
                _STATE["hub"] = MCPHub()
            hub = _STATE["hub"]
        res = planner.run("Recover the flag from these files.", path, _router(),
                          expect_prefix=prefix, hub=hub, memory=_mem(),
                          budget=Budget(max_attempts=6, max_seconds=300),
                          on_event=_push)
        _STATE["result"] = {"flag": res.flag, "verified": res.verified,
                            "method": res.method, "attempts": res.attempts,
                            "brains": res.brains_used}
        _push("done", res.flag or "no verified flag")
    except Exception as e:
        _push("error", str(e))
        _STATE["result"] = {"flag": None, "error": str(e)}
    finally:
        _STATE["running"] = False


def _state_snapshot() -> dict:
    r = _router()
    roster = [{"name": p.name, "status": st, "model": p.model}
              for p, st in r.roster()]
    mcp = {}
    if _STATE["hub"] is not None and _STATE["hub"].active:
        mcp = {s: len(t) for s, t in _STATE["hub"].tool_index().items()}
    try:
        mstats = _mem().stats()
    except Exception:
        mstats = {}
    ev = None
    try:
        p = os.path.expanduser("~/.config/krypt/eval/latest.json")
        if os.path.exists(p):
            ev = json.load(open(p))
    except Exception:
        ev = None
    solves = []
    try:
        for ln in open(os.path.expanduser("~/.config/krypt/solves.log")).read().splitlines()[-12:]:
            solves.append(ln)
    except Exception:
        pass
    return {"roster": roster, "mcp": mcp, "memory": mstats, "eval": ev,
            "solves": solves, "running": _STATE["running"],
            "current": _STATE["current"], "result": _STATE["result"]}


def build_app():
    if not _HAVE_FASTAPI:
        raise RuntimeError("fastapi/uvicorn not installed")
    app = FastAPI(title="KRYPT SOC")

    @app.get("/", response_class=HTMLResponse)
    def index():
        return _PAGE

    @app.get("/api/state")
    def state():
        return JSONResponse(_state_snapshot())

    @app.get("/api/events")
    def events():
        return JSONResponse({"events": list(_STATE["events"]),
                             "running": _STATE["running"],
                             "result": _STATE["result"]})

    @app.post("/api/solve")
    def solve(body: dict):
        path = os.path.expanduser((body or {}).get("path", "").strip())
        if not path or not os.path.exists(path):
            return JSONResponse({"error": f"no such path: {path}"}, status_code=400)
        if _STATE["running"]:
            return JSONResponse({"error": "a run is already in progress"}, status_code=409)
        prefix = (body or {}).get("prefix", "")
        use_mcp = bool((body or {}).get("mcp", True))
        threading.Thread(target=_run_solve, args=(path, prefix, use_mcp), daemon=True).start()
        return {"started": True, "path": path}

    return app


def run(host="127.0.0.1", port=7979):
    import uvicorn
    print(f"[krypt] SOC dashboard → http://{host}:{port}")
    uvicorn.run(build_app(), host=host, port=port, log_level="warning")


_PAGE = r"""<!doctype html><html lang=en><head><meta charset=utf-8>
<meta name=viewport content="width=device-width,initial-scale=1">
<title>KRYPT · SOC</title>
<style>
:root{--bg:#0a0b0e;--panel:#13151b;--line:#242834;--fg:#e7ebf2;--muted:#8a93a6;
--faint:#5b6475;--red:#ff4d4d;--red2:#b5232e;--green:#36d399;--amber:#ffb23e;--cyan:#4cc9f0;
--mono:'JetBrains Mono',ui-monospace,Menlo,monospace}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--fg);font:14px/1.5 ui-sans-serif,system-ui,sans-serif}
header{display:flex;align-items:center;gap:.7rem;padding:.9rem 1.2rem;border-bottom:1px solid var(--line);
background:radial-gradient(80% 160% at 100% 0,rgba(181,35,46,.25),transparent 60%),var(--bg)}
.dot{width:8px;height:8px;border-radius:50%;background:var(--red);box-shadow:0 0 10px var(--red);animation:p 2s infinite}
@keyframes p{50%{opacity:.4}}
header h1{font-size:1rem;letter-spacing:.22em;text-transform:uppercase;margin:0;font-family:var(--mono)}
header .tag{font-family:var(--mono);font-size:.7rem;color:var(--faint);margin-left:auto}
.grid{display:grid;grid-template-columns:1.3fr 1fr;gap:1rem;padding:1rem 1.2rem;max-width:1200px;margin:0 auto}
@media(max-width:820px){.grid{grid-template-columns:1fr}}
.card{border:1px solid var(--line);background:var(--panel);border-radius:12px;padding:1rem}
.card h2{font-size:.72rem;letter-spacing:.18em;text-transform:uppercase;color:var(--faint);
margin:0 0 .7rem;font-family:var(--mono)}
.row{display:flex;gap:.5rem;align-items:center;margin:.3rem 0;font-family:var(--mono);font-size:.82rem}
.pill{font-family:var(--mono);font-size:.66rem;padding:.15rem .5rem;border-radius:5px;border:1px solid var(--line);color:var(--muted)}
.pill.ready{color:#06140e;background:var(--green)} .pill.off{color:var(--faint)}
.pill.cool{color:var(--amber);border-color:rgba(255,178,62,.4)}
input,button{font:inherit;border-radius:8px;border:1px solid var(--line);background:#0e1015;color:var(--fg);padding:.5rem .7rem}
button{background:var(--red2);border-color:var(--red);color:#fff;cursor:pointer;font-weight:600}
button:hover{filter:brightness(1.15)} button:disabled{opacity:.5;cursor:default}
.ctl{display:flex;gap:.5rem;flex-wrap:wrap}.ctl input{flex:1;min-width:140px;font-family:var(--mono)}
#timeline{font-family:var(--mono);font-size:.78rem;max-height:340px;overflow:auto;display:flex;flex-direction:column;gap:.15rem}
#timeline .ev{display:flex;gap:.6rem}
#timeline .k{color:var(--cyan);min-width:120px}
#timeline .k.verified,#timeline .k.done,#timeline .k.plan-verified{color:var(--green)}
#timeline .k.error,#timeline .k.plan-reject,#timeline .k.filtered{color:var(--red)}
#timeline .k.plan-escalate,#timeline .k.plan-budget,#timeline .k.plan-pivot{color:var(--amber)}
#timeline .d{color:var(--muted);word-break:break-word}
.flag{font-family:var(--mono);background:#0e1015;border:1px solid var(--green);border-radius:8px;
padding:.6rem .8rem;color:var(--green);margin-top:.6rem;display:none}
.kv{display:flex;justify-content:space-between;font-family:var(--mono);font-size:.82rem;color:var(--muted);padding:.2rem 0}
.kv b{color:var(--fg)}
table{width:100%;border-collapse:collapse;font-family:var(--mono);font-size:.76rem}
td,th{text-align:left;padding:.35rem .4rem;border-bottom:1px solid var(--line)}
th{color:var(--faint);font-weight:400}
.muted{color:var(--faint);font-size:.76rem;font-family:var(--mono)}
</style></head><body>
<header><span class=dot></span><h1>KRYPT · SOC</h1><span class=tag id=clock></span></header>
<div class=grid>
  <div style="display:flex;flex-direction:column;gap:1rem">
    <div class=card>
      <h2>Active investigation</h2>
      <div class=ctl>
        <input id=path placeholder="/path/to/challenge_dir">
        <input id=prefix placeholder="flag" style="max-width:90px;flex:0 0 90px">
        <button id=go onclick=solve()>Solve</button>
      </div>
      <div class=flag id=flag></div>
      <div id=timeline style="margin-top:.7rem"><span class=muted>idle — enter a challenge directory and hit Solve</span></div>
    </div>
    <div class=card>
      <h2>Evaluation (A–E)</h2>
      <div id=evalbox><span class=muted>run <code>krypt eval</code> to populate</span></div>
    </div>
  </div>
  <div style="display:flex;flex-direction:column;gap:1rem">
    <div class=card><h2>Brains</h2><div id=roster></div></div>
    <div class=card><h2>MCP servers</h2><div id=mcp></div></div>
    <div class=card><h2>Memory</h2><div id=mem></div></div>
    <div class=card><h2>Recent solves</h2><div id=solves class=muted></div></div>
  </div>
</div>
<script>
const $=s=>document.querySelector(s);
setInterval(()=>$('#clock').textContent=new Date().toLocaleTimeString(),1000);
async function solve(){
  const path=$('#path').value.trim(); if(!path)return;
  $('#go').disabled=true; $('#flag').style.display='none';
  const r=await fetch('/api/solve',{method:'POST',headers:{'content-type':'application/json'},
    body:JSON.stringify({path,prefix:$('#prefix').value.trim(),mcp:true})});
  const j=await r.json(); if(j.error){alert(j.error);$('#go').disabled=false;}
}
async function poll(){
  try{
    const ev=await (await fetch('/api/events')).json();
    const tl=$('#timeline');
    if(ev.events.length){tl.innerHTML=ev.events.map(e=>
      `<div class=ev><span class="k ${e.kind}">${e.kind}</span><span class=d>${esc(e.detail)}</span></div>`).join('');
      tl.scrollTop=tl.scrollHeight;}
    $('#go').disabled=ev.running;
    if(ev.result&&ev.result.flag){const f=$('#flag');f.style.display='block';
      f.textContent='✓ '+ev.result.flag+'  ['+(ev.result.method||'')+' · verified='+ev.result.verified+']';}
  }catch(e){}
  try{
    const s=await (await fetch('/api/state')).json();
    $('#roster').innerHTML=s.roster.slice(0,14).map(p=>{
      const cls=p.status==='ready'?'ready':(p.status.startsWith('cooldown')?'cool':'off');
      return `<div class=row><span class="pill ${cls}">${p.status}</span><span>${p.name}</span></div>`}).join('');
    $('#mcp').innerHTML=Object.keys(s.mcp).length?Object.entries(s.mcp).map(([k,v])=>
      `<div class=row><span class="pill ready">${v} tools</span><span>${k}</span></div>`).join('')
      :'<span class=muted>hub not connected (connects on first solve)</span>';
    const m=s.memory||{};
    $('#mem').innerHTML=`<div class=kv><span>episodic</span><b>${m.episodic||0}</b></div>
      <div class=kv><span>solved</span><b>${m.solved||0}</b></div>
      <div class=kv><span>procedural</span><b>${m.procedural||0}</b></div>
      <div class=kv><span>semantic</span><b>${m.semantic||0}</b></div>`
      +((m.top||[]).map(t=>`<div class=kv><span>${t.category}·${t.technique}</span><b>×${t.wins}</b></div>`).join(''));
    $('#solves').innerHTML=s.solves.length?s.solves.map(esc).join('<br>'):'none yet';
    if(s.eval){const e=s.eval;
      $('#evalbox').innerHTML=`<div class=muted>seed ${e.seed} · ${e.brain}</div>
      <table><tr><th>cfg</th><th>architecture</th><th>solved</th><th>flags</th><th>time</th></tr>`+
      e.configs.map(c=>`<tr><td>${c.name}</td><td>${c.label}</td><td>${c.solved}/${c.total}</td>
      <td>${c.flags}</td><td>${c.seconds}s</td></tr>`).join('')+`</table>
      <div class=muted style=margin-top:.4rem>memory resume: ${e.memory_warm.resumed} instant
      (cold ${e.memory_warm.cold_s.toFixed(1)}s → warm ${e.memory_warm.warm_s.toFixed(2)}s)</div>`;}
  }catch(e){}
}
function esc(s){return (s+'').replace(/[&<>]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;'}[c]));}
poll(); setInterval(poll,1500);
</script></body></html>"""
