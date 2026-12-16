UI_HTML = r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>RedLoop — Agent Workspace</title>
<link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E%3Crect width='32' height='32' rx='8' fill='%23ff6b5e'/%3E%3Ctext x='16' y='21' text-anchor='middle' font-family='Arial' font-size='12' font-weight='bold' fill='%231b0d0a'%3ERL%3C/text%3E%3C/svg%3E">
<style>
  :root {
    color-scheme: dark;
    --bg:#070b10; --bg2:#0c1219; --panel:#101821; --panel2:#0d141c;
    --line:#1e2b38; --line2:#2a3b4c; --text:#e8eef5; --muted:#8b9aab;
    --accent:#ff6b5e; --accent2:#ffb86b; --teal:#5eead4; --blue:#79c0ff;
    --good:#3fb950; --warn:#d29922; --bad:#ff7b72;
  }
  * { box-sizing:border-box; }
  html, body { height:100%; }
  body { margin:0; overflow:hidden; font:14px/1.55 Inter, ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; background:
    radial-gradient(900px 500px at 8% -10%, #1a2a38 0%, transparent 60%),
    radial-gradient(700px 600px at 100% 110%, #2a1714 0%, transparent 60%),
    var(--bg); color:var(--text); }
  button { font:inherit; cursor:pointer; }
  .app { height:100%; display:grid; grid-template-rows:58px 1fr; min-width:0; }
  header.top { display:flex; align-items:center; gap:12px; padding:0 20px; border-bottom:1px solid var(--line); background:rgba(7,11,16,.78); backdrop-filter:blur(12px); z-index:2; min-width:0; }
  .brand { display:flex; align-items:center; gap:10px; min-width:190px; }
  .logo { width:32px; height:32px; border-radius:10px; background:linear-gradient(135deg,var(--accent),var(--accent2)); color:#1a0b08; display:grid; place-items:center; font-weight:900; font-size:13px; letter-spacing:-.5px; box-shadow:0 6px 18px rgba(255,107,94,.18); }
  .brand h1 { margin:0; font-size:15px; letter-spacing:.3px; }
  .brand .sub { color:var(--muted); font-size:10px; letter-spacing:.8px; text-transform:uppercase; }
  .runmeta { display:flex; align-items:center; gap:8px; margin-left:auto; min-width:0; overflow:hidden; justify-content:flex-end; }
  .pill { border:1px solid var(--line2); color:var(--muted); border-radius:999px; padding:4px 10px; font-size:11px; display:inline-flex; align-items:center; gap:6px; white-space:nowrap; background:rgba(255,255,255,.02); max-width:180px; overflow:hidden; text-overflow:ellipsis; }
  .brand > div { min-width:0; }
  #sessionsBtn { display:none; }
  #railBackdrop { display:none; }
  .pill .dot { width:7px; height:7px; border-radius:50%; background:var(--muted); }
  .pill.live { color:#b7f7c3; border-color:#245b33; background:rgba(63,185,80,.08); }
  .pill.live .dot { background:var(--good); animation:pulse 1.4s infinite; }
  .pill.error { color:#ffc2bd; border-color:#5c2f2a; background:rgba(255,123,114,.08); }
  .iconbtn { width:34px; height:34px; border:1px solid var(--line2); border-radius:10px; background:#0d141c; color:var(--text); display:grid; place-items:center; transition:.18s; }
  .iconbtn:hover { border-color:#45637d; background:#13202b; transform:translateY(-1px); }
  .iconbtn svg { width:17px; height:17px; }
  .shell { display:grid; grid-template-columns:260px minmax(0,1fr); min-height:0; }
  aside.rail { border-right:1px solid var(--line); background:rgba(10,16,22,.5); padding:16px 14px; display:flex; flex-direction:column; gap:12px; min-height:0; overflow:auto; }
  @media (max-width: 900px) {
    .shell { grid-template-columns:1fr; }
    aside.rail { display:none; }
    #sessionsBtn { display:grid; }
    body.rail-open aside.rail { display:flex; position:fixed; top:58px; left:0; bottom:0; width:min(320px,88vw); z-index:6; background:var(--panel); border-right:1px solid var(--line2); box-shadow:18px 0 50px rgba(0,0,0,.5); overflow:auto; }
    body.rail-open #railBackdrop { display:block; position:fixed; inset:58px 0 0 0; z-index:5; background:rgba(3,6,9,.6); }
  }
  @media (max-width: 640px) {
    header.top { padding:0 12px; gap:8px; }
    .brand { min-width:0; flex:1 1 auto; }
    .brand .sub { display:none; }
    .runmeta { gap:6px; }
    .pill { max-width:118px; padding:4px 8px; }
    .chat { padding:18px 12px 16px; }
    .msg.assistant .bubble { max-width:94%; }
    .composer { padding:0 10px 10px; }
  }
  .card { border:1px solid var(--line); border-radius:12px; background:linear-gradient(180deg,var(--panel),var(--panel2)); padding:13px; }
  .card h3 { margin:0 0 10px; font-size:10px; letter-spacing:1.3px; text-transform:uppercase; color:var(--muted); font-weight:600; }
  .kv { display:flex; justify-content:space-between; gap:10px; font-size:12px; padding:4px 0; }
  .kv .k { color:var(--muted); }
  .kv .v { color:var(--text); text-align:right; max-width:150px; overflow:hidden; text-overflow:ellipsis; white-space:nowrap; }
  .progress { height:7px; border-radius:99px; background:#0a1118; border:1px solid var(--line); overflow:hidden; margin:9px 0 8px; }
  .progress > div { height:100%; width:0%; border-radius:99px; background:linear-gradient(90deg,var(--teal),var(--blue)); transition:width .5s ease; }
  .stats { display:grid; grid-template-columns:1fr 1fr 1fr; gap:6px; }
  .stat { border:1px solid var(--line); border-radius:9px; padding:7px; text-align:center; background:#0a1118; }
  .stat b { display:block; font-size:15px; line-height:1.2; }
  .stat span { font-size:9px; color:var(--muted); text-transform:uppercase; letter-spacing:.7px; }
  .tip { color:var(--muted); font-size:11px; line-height:1.5; }
  .session-search { width:100%; background:#081018; border:1px solid #1e2d3a; border-radius:7px; color:var(--text); padding:6px 7px; font-size:11px; margin:0 0 6px; }
  .session { width:100%; text-align:left; border:1px solid #1b2a37; background:#091119; color:var(--text); border-radius:8px; padding:7px 8px; margin:2px 0; display:block; }
  .session:hover { border-color:#36556e; background:#0e1a24; }
  .session.active { border-color:#3d647e; background:#11212e; }
  .session .sid { color:#9fb3c4; font-size:10px; font-family:ui-monospace,Menlo,Consolas,monospace; }
  .session .stask { color:var(--muted); font-size:10px; overflow:hidden; text-overflow:ellipsis; white-space:nowrap; margin-top:2px; }
  .sessions-head { display:flex; align-items:center; gap:6px; margin-bottom:6px; }
  .sessions-head h3 { margin:0; }
  .mini { margin-left:auto; border:1px solid #2b3d4d; background:#0d1821; color:var(--muted); border-radius:6px; padding:2px 7px; font-size:10px; }
  .chatpanel { min-width:0; min-height:0; display:grid; grid-template-rows:1fr auto; }
  .chat { overflow:auto; padding:26px clamp(16px, 4vw, 46px) 20px; scroll-behavior:smooth; }
  .chat-inner { max-width:900px; margin:0 auto; display:flex; flex-direction:column; gap:14px; }
  .empty { max-width:620px; margin:7vh auto 0; text-align:center; animation:rise .35s ease both; }
  .empty .halo { width:74px; height:74px; margin:0 auto 18px; border-radius:22px; background:linear-gradient(135deg,rgba(255,107,94,.18),rgba(94,234,212,.12)); border:1px solid #2b3c4d; display:grid; place-items:center; color:var(--accent2); font-size:28px; box-shadow:0 20px 60px rgba(0,0,0,.35); }
  .empty h2 { margin:0 0 8px; font-size:22px; letter-spacing:-.3px; }
  .empty p { margin:0 auto 18px; color:var(--muted); max-width:470px; }
  .empty .quick { display:flex; gap:8px; justify-content:center; flex-wrap:wrap; }
  .quick button { background:#0e1821; border:1px solid var(--line2); color:var(--text); border-radius:999px; padding:7px 12px; font-size:12px; }
  .quick button:hover { border-color:#45637d; }
  .msg { display:flex; gap:10px; animation:rise .26s ease both; }
  .msg .avatar { width:28px; height:28px; border-radius:9px; display:grid; place-items:center; font-size:10px; font-weight:800; flex:0 0 auto; margin-top:2px; }
  .msg.user { justify-content:flex-end; }
  .msg.user .bubble { background:linear-gradient(135deg,#ff6b5e,#ff9d6b); color:#1b0d0a; border-radius:16px 16px 4px 16px; max-width:78%; padding:12px 15px; box-shadow:0 8px 24px rgba(255,107,94,.12); }
  .msg.assistant .avatar { background:linear-gradient(135deg,#173042,#10222f); color:var(--teal); border:1px solid #244154; }
  .msg.assistant .bubble { background:linear-gradient(180deg,#101a24,#0d151d); border:1px solid var(--line); border-radius:4px 16px 16px 16px; padding:12px 15px; max-width:88%; box-shadow:0 10px 30px rgba(0,0,0,.18); }
  .msg .bubble { min-width:0; }
  .msg .content { white-space:pre-wrap; word-break:break-word; }
  .msg .content code { background:#071018; border:1px solid #1d2b38; padding:1px 5px; border-radius:5px; color:#a5d6ff; font-size:.92em; }
  .msg .content pre { background:#060b10; border:1px solid #1d2b38; border-radius:9px; padding:10px; overflow:auto; font-size:12px; }
  .msg .content h1, .msg .content h2, .msg .content h3, .msg .content h4 { margin:8px 0 4px; line-height:1.3; color:#e6eef6; }
  .msg .content h1 { font-size:17px; } .msg .content h2 { font-size:15px; } .msg .content h3 { font-size:13px; }
  .msg .content ul, .msg .content ol { margin:6px 0 6px 20px; padding:0; }
  .msg .content li { margin:2px 0; }
  .msg .content blockquote { margin:6px 0; padding:2px 10px; border-left:3px solid #2a4055; color:#b8c7d6; }
  .msg .content a { color:#7cc4ff; }
  .msg .content hr { border:0; border-top:1px solid #1d2b38; margin:9px 0; }
  .cursor { display:inline-block; margin-left:2px; color:#7cc4ff; animation:blink 1s step-end infinite; }
  .worker-tag { font-size:10px; color:#9fb3c4; margin-bottom:5px; letter-spacing:.3px; }
  .badge.worker { color:#9ad0ff; border-color:#2b4f6a; background:rgba(121,192,255,.06); text-transform:none; letter-spacing:0; }
  @keyframes blink { 50% { opacity:0; } }
  .msg .meta { display:flex; gap:8px; align-items:center; margin-top:7px; color:var(--muted); font-size:10px; letter-spacing:.4px; text-transform:uppercase; }
  .reasoning { margin-top:9px; border-left:2px solid #2d4d63; padding:2px 0 2px 10px; color:#9eb4c7; font-size:12px; }
  .reasoning summary { cursor:pointer; color:var(--muted); font-size:10px; letter-spacing:.8px; text-transform:uppercase; }
  .sys { align-self:center; color:var(--muted); font-size:11px; padding:4px 10px; border:1px solid var(--line); border-radius:999px; background:rgba(10,16,22,.65); animation:rise .25s ease both; }
  .sys b { color:#c6d4e1; font-weight:600; }
  .narration { display:flex; gap:10px; align-items:flex-start; margin-left:38px; padding:10px 12px; border:1px solid #22364a; border-left:3px solid var(--teal); border-radius:10px; background:linear-gradient(90deg,rgba(94,234,212,.075),rgba(16,26,37,.94) 55%); box-shadow:0 8px 24px rgba(0,0,0,.14); animation:rise .25s ease both; }
  .narration .narr-icon { width:24px; height:24px; border-radius:8px; background:linear-gradient(135deg,var(--teal),var(--blue)); color:#061018; display:grid; place-items:center; font-size:12px; font-weight:900; flex:0 0 auto; margin-top:1px; }
  .narration .narr-body { min-width:0; flex:1; }
  .narration .narr-text { color:#dceaf6; font-size:13px; line-height:1.55; }
  .narration .narr-text p { margin:0; }
  .narration .narr-text .muted { color:var(--muted); font-style:italic; }
  .narration .narr-tools { display:flex; gap:6px; flex-wrap:wrap; margin-top:7px; }
  .narration .meta { margin-top:6px; }
  .tool-chip { font:10px/1.45 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace; color:#9ad0ff; border:1px solid #29455d; background:rgba(121,192,255,.08); padding:2px 8px; border-radius:999px; white-space:nowrap; }
  .tool { border:1px solid var(--line); border-left:3px solid #3c5b73; border-radius:10px; background:linear-gradient(180deg,#0c151e,#0a1118); padding:9px 11px; margin-left:38px; animation:rise .25s ease both; transition:border-color .18s, box-shadow .18s; }
  .tool:hover { border-color:#35526a; box-shadow:0 6px 20px rgba(0,0,0,.16); }
  .tool[open] { border-color:#2d485e; box-shadow:0 8px 26px rgba(0,0,0,.2); }
  .tool summary { cursor:pointer; list-style:none; display:flex; align-items:center; gap:8px; min-width:0; }
  .tool summary::-webkit-details-marker { display:none; }
  .tool .tool-dot { width:7px; height:7px; border-radius:50%; background:var(--teal); box-shadow:0 0 0 3px rgba(94,234,212,.12); flex:0 0 auto; }
  .tool.error .tool-dot { background:var(--bad); box-shadow:0 0 0 3px rgba(255,123,114,.12); }
  .tool .name { font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace; font-size:12px; color:#a5d6ff; white-space:nowrap; overflow:hidden; text-overflow:ellipsis; }
  .tool .dur { margin-left:auto; color:#74889c; font-size:10px; font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace; white-space:nowrap; }
  .tool .badge { font-size:9px; letter-spacing:.8px; text-transform:uppercase; border-radius:999px; padding:2px 6px; border:1px solid #2b4a3a; color:#9be9a8; background:rgba(63,185,80,.06); }
  .tool.error { border-left-color:#7a3732; }
  .tool.error .badge { color:#ffb4ab; border-color:#5c2f2a; background:rgba(255,123,114,.06); }
  .tool .args { color:var(--muted); font-size:11px; margin-top:5px; overflow:hidden; text-overflow:ellipsis; white-space:nowrap; font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace; }
  .tool pre { margin:8px 0 0; background:#060b10; border:1px solid #1a2733; border-radius:7px; padding:9px; max-height:270px; overflow:auto; font-size:11px; white-space:pre-wrap; word-break:break-word; }
  .finding { border:1px solid #5b3a1f; border-radius:11px; background:linear-gradient(180deg,#1e140d,#140f0b); padding:12px 14px; margin-left:38px; animation:rise .3s ease both; }
  .finding h4 { margin:0 0 5px; color:#ffd8a8; font-size:13px; }
  .finding p { margin:0; color:#d8b892; font-size:12px; }
  .ifinding { border:1px solid #5b3a1f; border-radius:9px; background:#1a130d; padding:8px; margin:6px 0; }
  .ifinding.critical { border-color:#7a2f2a; background:#1d1010; }
  .ifinding.high { border-color:#7b4b1f; }
  .ifinding.medium { border-color:#6b5b24; }
  .ifinding.low { border-color:#2e4f4a; }
  .ifinding .ititle { font-size:11px; font-weight:700; color:#ffd8a8; word-break:break-word; }
  .ifinding.critical .ititle { color:#ffb4ab; }
  .ifinding .imeta { font-size:10px; color:#b89c7f; margin-top:3px; word-break:break-all; }
  .ifinding .itext { font-size:10px; color:#cdbdab; margin-top:4px; line-height:1.45; word-break:break-word; }
  .typing { max-width:900px; margin:0 auto; padding:0 0 2px; }
  .typing .inner { display:none; align-items:center; gap:9px; color:var(--muted); font-size:12px; padding:2px 4px 8px; }
  .typing.on .inner { display:flex; }
  .dots { display:inline-flex; gap:4px; }
  .dots i { width:5px; height:5px; border-radius:50%; background:var(--teal); animation:bounce 1.1s infinite; }
  .dots i:nth-child(2) { animation-delay:.14s; } .dots i:nth-child(3) { animation-delay:.28s; }
  .composer { border-top:1px solid var(--line); background:rgba(7,11,16,.9); backdrop-filter:blur(14px); padding:14px clamp(14px,4vw,34px) 18px; }
  .composer-inner { max-width:900px; margin:0 auto; }
  .inputwrap { border:1px solid var(--line2); border-radius:14px; background:#0b131b; padding:10px 11px 9px; transition:.2s; box-shadow:0 12px 30px rgba(0,0,0,.18); }
  .inputwrap:focus-within { border-color:#46657f; box-shadow:0 0 0 3px rgba(121,192,255,.07), 0 12px 30px rgba(0,0,0,.22); }
  textarea#task { width:100%; background:transparent; color:var(--text); border:0; outline:0; resize:none; min-height:42px; max-height:160px; font:inherit; line-height:1.5; padding:2px 2px 4px; }
  textarea#task::placeholder { color:#647383; }
  .composer-row { display:flex; align-items:center; gap:9px; flex-wrap:wrap; padding-top:7px; border-top:1px solid #16222d; }
  .scope-chip { color:var(--muted); font-size:11px; display:inline-flex; align-items:center; gap:6px; max-width:56%; overflow:hidden; text-overflow:ellipsis; white-space:nowrap; }
  .scope-chip b { color:#b9c8d6; font-weight:500; }
  .btns { margin-left:auto; display:flex; gap:8px; }
  .primary { border:0; border-radius:9px; padding:8px 14px; font-weight:700; background:linear-gradient(135deg,var(--accent),var(--accent2)); color:#1a0b08; transition:.18s; }
  .primary:hover { transform:translateY(-1px); box-shadow:0 8px 22px rgba(255,107,94,.2); }
  .primary:disabled { opacity:.55; cursor:not-allowed; transform:none; box-shadow:none; }
  .ghost { border:1px solid var(--line2); border-radius:9px; padding:8px 12px; background:#0c141c; color:var(--text); }
  .ghost:hover { border-color:#46657f; }
  .ghost.danger { color:#ffb4ab; border-color:#5c2f2a; background:#1a1010; }
  .ghost:disabled { opacity:.5; cursor:not-allowed; }
  .hint { color:var(--muted); font-size:11px; padding:7px 2px 0; }
  dialog#settings, dialog#evolveDialog { border:0; padding:0; background:transparent; color:var(--text); width:min(780px, calc(100vw - 28px)); max-height:min(780px, calc(100vh - 30px)); }
  dialog#evolveDialog { width:min(900px, calc(100vw - 28px)); }
  dialog#settings::backdrop, dialog#evolveDialog::backdrop { background:rgba(3,7,11,.72); backdrop-filter:blur(5px); }
  .sheet { border:1px solid #263746; border-radius:16px; background:linear-gradient(180deg,#111b25,#0b1219); box-shadow:0 30px 90px rgba(0,0,0,.55); overflow:hidden; display:grid; grid-template-rows:auto auto 1fr auto; max-height:inherit; animation:pop .22s ease both; }
  .sheet header { padding:15px 17px; border-bottom:1px solid var(--line); display:flex; align-items:center; gap:10px; }
  .sheet header h2 { margin:0; font-size:15px; }
  .sheet header .close { margin-left:auto; }
  .tabs { display:flex; gap:5px; padding:10px 14px 0; overflow:auto; }
  .tabs button { border:1px solid transparent; background:transparent; color:var(--muted); padding:7px 10px; border-radius:8px; font-size:12px; white-space:nowrap; }
  .tabs button.active { color:var(--text); background:#15212c; border-color:#253746; }
  .sheet .body { overflow:auto; padding:12px 16px 18px; }
  .grid2 { display:grid; grid-template-columns:1fr 1fr; gap:10px; }
  .grid3 { display:grid; grid-template-columns:1fr 1fr 1fr; gap:10px; }
  @media (max-width:640px) { .grid2,.grid3 { grid-template-columns:1fr; } }
  .field label { display:block; color:var(--muted); font-size:10px; letter-spacing:.6px; text-transform:uppercase; margin:9px 0 4px; }
  .field input, .field select, .field textarea { width:100%; background:#081018; border:1px solid #223342; border-radius:8px; color:var(--text); padding:8px 9px; font:inherit; font-size:13px; }
  .field textarea { min-height:64px; resize:vertical; }
  .field input:focus, .field select:focus, .field textarea:focus { outline:0; border-color:#45637d; box-shadow:0 0 0 3px rgba(121,192,255,.06); }
  .field .small { color:#6f7f90; font-size:10px; margin-top:4px; }
  .checks { display:grid; grid-template-columns:1fr 1fr; gap:8px; padding-top:8px; }
  @media (max-width:640px) { .checks { grid-template-columns:1fr; } }
  .check { display:flex; align-items:center; gap:8px; border:1px solid #1e2d3a; border-radius:9px; padding:8px 9px; background:#081018; font-size:12px; }
  .check input { width:auto; accent-color:var(--accent); }
  .check span { color:#c3d1de; }
  .sheet footer { border-top:1px solid var(--line); padding:11px 16px; display:flex; align-items:center; gap:9px; }
  .sheet footer .muted { color:var(--muted); font-size:11px; }
  .toast { position:fixed; bottom:18px; left:50%; transform:translateX(-50%) translateY(14px); background:#101c26; border:1px solid #2b4053; color:var(--text); border-radius:10px; padding:9px 13px; font-size:12px; opacity:0; pointer-events:none; transition:.25s; z-index:9; }
  .toast.show { opacity:1; transform:translateX(-50%) translateY(0); }
  .iconbtn.evolve { color:var(--accent2); border-color:#4a3b2b; background:linear-gradient(145deg,#1b1611,#101821); font-weight:800; font-size:11px; }
  .evolve-log { margin-top:12px; border:1px solid #20313f; border-radius:10px; background:#060b10; }
  .evolve-log pre { margin:0; padding:11px; max-height:300px; overflow:auto; white-space:pre-wrap; word-break:break-word; font:11px/1.5 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace; color:#c6d4e1; }
  .snap-row { display:flex; align-items:flex-start; gap:8px; border:1px solid #1e2d3a; border-radius:8px; padding:8px; margin:6px 0; background:#081018; }
  .snap-row .snap-meta { flex:1; min-width:0; font-size:11px; color:var(--muted); }
  .snap-row .snap-meta b { color:#dbe7f2; display:block; font-size:11px; margin-bottom:2px; }
  .snap-row .snap-meta span { display:block; overflow:hidden; text-overflow:ellipsis; white-space:nowrap; }
  @keyframes rise { from { opacity:0; transform:translateY(7px); } to { opacity:1; transform:none; } }
  @keyframes pop { from { opacity:0; transform:scale(.98) translateY(5px); } to { opacity:1; transform:none; } }
  @keyframes pulse { 0%,100% { opacity:1; } 50% { opacity:.35; } }
  @keyframes bounce { 0%,80%,100% { transform:translateY(0); opacity:.55; } 40% { transform:translateY(-4px); opacity:1; } }
  @keyframes shimmer { 0% { background-position:-400px 0; } 100% { background-position:400px 0; } }
  .skel { height:12px; border-radius:6px; background:linear-gradient(90deg,#0d1720 25%,#162431 37%,#0d1720 63%); background-size:800px 100%; animation:shimmer 1.5s infinite; }
</style>
</head>
<body>
<div class="app">
  <header class="top">
    <div class="brand">
      <div class="logo">RL</div>
      <div><h1>RedLoop</h1><div class="sub">Agent workspace</div></div>
    </div>
    <div class="runmeta">
      <span class="pill" id="statusPill"><span class="dot"></span><span id="statusText">idle</span></span>
      <span class="pill" id="runPill" style="display:none"></span>
      <button class="iconbtn" id="sessionsBtn" title="Sessions" aria-label="Sessions">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8"><path d="M4 6h16M4 12h16M4 18h16"/></svg>
      </button>
      <button class="iconbtn evolve" id="evolveBtn" title="Self-Evolve — self-recovery &amp; self-upgrade" aria-label="Self-Evolve">SE</button>
      <button class="iconbtn" id="settingsBtn" title="Settings" aria-label="Settings">
        <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7"><path d="M12 15.2a3.2 3.2 0 1 0 0-6.4 3.2 3.2 0 0 0 0 6.4Z"/><path d="M19.4 15a1.7 1.7 0 0 0 .34 1.88l.05.05-2.12 2.12-.05-.05a1.7 1.7 0 0 0-1.88-.34 1.7 1.7 0 0 0-1.03 1.56V20h-3v-.08a1.7 1.7 0 0 0-1.03-1.56 1.7 1.7 0 0 0-1.88.34l-.05.05-2.12-2.12.05-.05A1.7 1.7 0 0 0 5.2 15a1.7 1.7 0 0 0-1.56-1.03H3.5v-3h.14A1.7 1.7 0 0 0 5.2 9.94a1.7 1.7 0 0 0-.34-1.88l-.05-.05 2.12-2.12.05.05a1.7 1.7 0 0 0 1.88.34A1.7 1.7 0 0 0 9.9 4.72V4.5h3v.22a1.7 1.7 0 0 0 1.03 1.56 1.7 1.7 0 0 0 1.88-.34l.05-.05 2.12 2.12-.05.05a1.7 1.7 0 0 0-.34 1.88A1.7 1.7 0 0 0 19.15 11h.35v3h-.35A1.7 1.7 0 0 0 19.4 15Z"/></svg>
      </button>
    </div>
  </header>
  <div class="shell">
    <aside class="rail">
      <div class="card">
        <h3>Scope</h3>
        <div class="kv"><span class="k">Targets</span><span class="v" id="sideTargets">0</span></div>
        <div class="kv"><span class="k">Nature</span><span class="v" id="sideNature">—</span></div>
        <div class="kv"><span class="k">Authorized</span><span class="v" id="sideAuth">—</span></div>
        <div class="kv"><span class="k">Engagement</span><span class="v" id="sideEng">—</span></div>
        <div class="kv"><span class="k">Model</span><span class="v" id="sideModel">—</span></div>
        <div class="kv"><span class="k">Mode</span><span class="v" id="sideMode">—</span></div>
        <div class="kv"><span class="k">Session</span><span class="v" id="sideSession">—</span></div>
      </div>
      <div class="card">
        <div class="sessions-head"><h3>Sessions</h3><button class="mini" id="newSession" title="New session">+ new</button></div>
        <input class="session-search" id="sessionSearch" placeholder="filter by task or session id…">
        <div id="sessionList"><div class="tip">No sessions yet.</div></div>
      </div>
      <div class="card">
        <h3>Coverage</h3>
        <div class="progress"><div id="progressBar"></div></div>
        <div class="stats">
          <div class="stat"><b id="statCovered">0</b><span>covered</span></div>
          <div class="stat"><b id="statGaps">0</b><span>gaps</span></div>
          <div class="stat"><b id="statFindings">0</b><span>findings</span></div>
        </div>
        <div class="tip" id="progressTip" style="margin-top:9px">Configure a scope, then start the agent.</div>
      </div>
      <div class="card">
        <h3>Confirmed Impact Findings <span id="impactFindingCount">0</span></h3>
        <div id="impactFindings"><div class="tip">No confirmed impact findings yet.</div></div>
      </div>
      <div class="card">
        <h3>Self-Evolve</h3>
        <div class="tip">Self-recovery &amp; self-upgrade: let a model change any part of the harness from your prompt using the configured model or a mapped model profile.</div>
        <button class="ghost" id="openEvolveRail" style="width:100%;margin-top:9px">Open Self-Evolve</button>
      </div>
      <div class="card">
        <h3>How it works</h3>
        <div class="tip">The agent reasons, plans, calls tools, captures evidence, records findings, and stops on coverage/closure or your stop request. Unrestricted mode: no blocking gates or approvals.</div>
      </div>
    </aside>
    <section class="chatpanel">
      <div class="chat" id="chat">
        <div class="empty" id="empty">
          <div class="halo">⌁</div>
          <h2>Start with an objective.</h2>
          <p>Give the agent a task below. Open the gear to set targets, authorization, model, parallelism, and permissions. The UI builds the scope internally.</p>
          <div class="quick">
            <button data-prompt="Map the in-scope surface, fingerprint the stack, and identify high-value endpoints.">Map surface</button>
            <button data-prompt="Test authentication, session handling, and authorization boundaries across roles.">Test auth</button>
            <button data-prompt="Review exposed APIs and JavaScript for sensitive data and hidden endpoints.">Review APIs</button>
          </div>
          <div class="hint">Authorized testing only. The UI cannot create authorization.</div>
        </div>
        <div class="chat-inner" id="messages" style="display:none"></div>
        <div class="typing" id="typing"><div class="inner"><span class="dots"><i></i><i></i><i></i></span><span id="typingText">Agent is thinking…</span></div></div>
      </div>
      <div class="composer">
        <div class="composer-inner">
          <div class="inputwrap">
            <textarea id="task" rows="1" placeholder="Message or objective…"></textarea>
            <div class="composer-row">
              <span class="scope-chip" id="scopeChip">⚙ <b>No targets configured</b> — open settings</span>
              <div class="btns">
                <button class="ghost" id="newScanBtn" title="Start a fresh scan (new session)">New scan</button>
                <button class="ghost danger" id="stopBtn" style="display:none">Stop</button>
                <button class="primary" id="startBtn">Start new scan</button>
              </div>
            </div>
          </div>
          <div class="hint">Enter sends the whole message to the agent · Shift+Enter for a new line · /btw &lt;note&gt; answers in parallel · /learn &lt;lesson&gt; · /stop</div>
        </div>
      </div>
    </section>
  </div>
</div>

<dialog id="settings">
  <div class="sheet">
    <header><h2>Settings</h2><span class="pill">local only</span><button class="iconbtn close" id="closeSettings" aria-label="Close">✕</button></header>
    <div class="tabs" id="settingsTabs"></div>
    <div class="body" id="settingsBody"></div>
    <footer><button class="ghost" id="testProvider">Test connection</button><span class="muted" id="testResult"></span><span style="flex:1"></span><button class="primary" id="saveSettings">Done</button></footer>
  </div>
</dialog>
<dialog id="evolveDialog">
  <div class="sheet" style="width:min(860px,calc(100vw - 28px))">
    <header><h2>Self-Evolve <span class="pill">self-recovery &amp; self-upgrade</span></h2><button class="iconbtn close" id="closeEvolve" aria-label="Close">✕</button></header>
    <div class="body" id="evolveBody">
      <div class="field"><label>Prompt — what should the harness change or recover?</label><textarea id="evolvePrompt" rows="4" placeholder="Example: add a plugin system / redesign the UI / repair the failing checks / remove X and replace it with Y…"></textarea><div class="small">Separate <b>evolver</b> agent · preloaded setup skill <b>self-evolve</b> is injected automatically so it starts from a harness map instead of reading every file.</div></div>
      <div class="grid2">
        <div class="field"><label>Mode</label><select id="evolveMode"><option value="upgrade">Upgrade / change harness</option><option value="recover">Recover / repair harness</option></select></div>
        <div class="field"><label>Model profile</label><select id="evolveProfile"></select><div class="small" id="evolveModelInfo">Choose the configured model or any saved profile.</div></div>
      </div>
      <div class="checks">
        <label class="check"><input type="checkbox" id="evolveVerify" checked><span>Verify compile/tests and auto-repair failures</span></label>
        <label class="check"><input type="checkbox" id="evolveRemember"><span>Map selected profile as Self-Evolve default</span></label>
      </div>
      <div class="card" style="margin-top:12px">
        <h3>Model Profiles &amp; Mapping</h3>
        <div class="grid3">
          <div class="field"><label>Profile name</label><input id="mpName" placeholder="deepseek-alt"></div>
          <div class="field"><label>Model</label><input id="mpModel" placeholder="deepseek-v4.1-flash"></div>
          <div class="field"><label>Base URL</label><input id="mpBaseUrl" placeholder="https://api.example.com/v1"></div>
          <div class="field"><label>API key (write-only)</label><input id="mpKey" type="password" placeholder="optional"></div>
          <div class="field"><label>API key file</label><input id="mpKeyFile" placeholder="~/.config/redloop/provider_key"></div>
          <div class="field"><label>API key env</label><input id="mpKeyEnv" placeholder="REDLOOP_API_KEY"></div>
        </div>
        <div style="display:flex;gap:8px;flex-wrap:wrap;margin-top:8px">
          <button class="ghost" id="mpSave" type="button">Save profile</button>
          <button class="ghost" id="mpTest" type="button">Test selected profile</button>
          <button class="ghost" id="mpMap" type="button">Map selected as Self-Evolve default</button>
          <button class="ghost danger" id="mpRemove" type="button">Remove selected profile</button>
        </div>
        <div class="tip" id="mpStatus" style="margin-top:7px"></div>
        <div class="tip" id="mpList" style="margin-top:5px"></div>
      </div>
      <div style="display:flex;gap:8px;align-items:center;margin-top:12px;flex-wrap:wrap">
        <button class="primary" id="evolveStart" type="button">Start Self-Evolve</button>
        <button class="ghost danger" id="evolveStop" type="button" style="display:none">Stop</button>
        <button class="ghost" id="evolveRefresh" type="button">Refresh</button>
        <span class="pill" id="evolveStatusPill">idle</span>
        <span class="tip" id="evolveRootTip"></span>
      </div>
      <div class="evolve-log"><pre id="evolveLog">No Self-Evolve run yet.</pre></div>
      <div class="card" style="margin-top:12px">
        <h3>Recovery Snapshots</h3>
        <div class="tip" style="margin-bottom:6px">Rollback restores the <b>entire harness tree</b> to snapshot time and removes files added afterward (including newer committed changes). Older snapshots with <b>0 changed files</b> are from earlier failed Self-Evolve runs and do not contain newer features.</div>
        <div id="evolveSnapshots"><div class="tip">No snapshots yet.</div></div>
      </div>
    </div>
  </div>
</dialog>
<div id="railBackdrop"></div>
<div class="toast" id="toast"></div>
<script>
const $ = (id) => document.getElementById(id);
const S = {
  settings: {
    engagement: 'web-ui-engagement', target_nature: 'real', targets: '', authorized_by: '', expires: '',
    include_subdomains: true, allow_private_networks: false, identities: '',
    client_cert: '', client_key: '', client_ca: '', client_key_password: '',
    model: '', base_url: '', api_key: '', api_key_file: '', preset: 'Custom', temperature: 0.2,
    max_tokens: 8192, max_turns: 25, mode: 'auto', autonomy: 'hybrid', role: 'lead',
    parallel_workers: 3, max_parallel_workers: 8, planner_batch: 8, max_subagent_depth: 1, max_cycles: 8,
    max_wall_minutes: 30, cycle_turns: 20, context_mode: 'dag_rag', context_budget: 24000,
    no_progress_limit: 5, allow_active: true, allow_mcp: true, allow_install: true,
    redteam: true, stealth_mode: false, stealth_min_delay: 0.08, stealth_max_delay: 0.35, cleanup_traces: false, cleanup_target_traces: false, until_coverage: true, auto_knowledge: true, allow_shell_network: false,
    read_only: false, mcp_config: '', shell_mode: 'allow', http_approval: 'never'
  },
  task: '', events: [], eventKey: '', active: false, runId: '', sessionId: '',
  selectedSession: '', sessions: [], sessionFilter: '', tab: 'engagement', autoScroll: true, newDraft: false,
  localChat: [], streaming: false, streamText: '',
  appliedScopeSession: '', appliedScopeSig: ''
};
const GROUPS = [
  {id:'engagement', label:'Engagement', fields:[
    {key:'target_nature', label:'Target nature (required)', type:'select', options:['real','intentionally_vuln','ctf']},
    {key:'targets', label:'Targets', type:'textarea', hint:'One per line: domain, IP, CIDR, or URL'},
    {key:'authorized_by', label:'Authorized by', type:'text', hint:'Named authorizing party'},
    {key:'engagement', label:'Engagement name', type:'text'},
    {key:'expires', label:'Expires (ISO8601)', type:'text'},
    {key:'include_subdomains', label:'Include subdomains', type:'check'},
    {key:'allow_private_networks', label:'Allow private/loopback targets', type:'check'},
    {key:'identities', label:'Identities JSON', type:'textarea', hint:'Optional identity headers/login recipes'}
  ]},
  {id:'tls', label:'TLS / Cert Auth', fields:[
    {key:'client_cert', label:'Client certificate (PEM path)', type:'text', hint:'For applications using certificate-based (mTLS) primary authentication'},
    {key:'client_key', label:'Client private key (PEM path)', type:'text'},
    {key:'client_ca', label:'CA bundle (PEM path, optional)', type:'text'},
    {key:'client_key_password', label:'Client key password (write-only)', type:'password'}
  ]},
  {id:'model', label:'Model', fields:[
    {key:'preset', label:'Provider preset', type:'select', options:['Custom','OpenCode Go — DeepSeek V4.1 Flash','DeepSeek']},
    {key:'model', label:'Model', type:'text'},
    {key:'base_url', label:'Base URL', type:'text'},
    {key:'api_key', label:'API key (write-only)', type:'password'},
    {key:'api_key_file', label:'API key file', type:'text'},
    {key:'temperature', label:'Temperature', type:'number', step:'0.1'},
    {key:'max_tokens', label:'Max tokens', type:'number'},
    {key:'max_turns', label:'Max turns / cycle', type:'number'}
  ]},
  {id:'run', label:'Execution', fields:[
    {key:'mode', label:'Mode', type:'select', options:['auto','lab','engagement','recon']},
    {key:'autonomy', label:'Autonomy', type:'select', options:['hybrid','planner','llm']},
    {key:'role', label:'Role', type:'select', options:['lead','recon','analyst','exploit','validator','reporter']},
    {key:'parallel_workers', label:'Parallel workers (requested)', type:'number'},
    {key:'max_parallel_workers', label:'Max parallel workers (hard cap)', type:'number'},
    {key:'planner_batch', label:'Planner batch', type:'number'},
    {key:'max_subagent_depth', label:'Subagent depth', type:'number'},
    {key:'max_cycles', label:'Max cycles', type:'number'},
    {key:'max_wall_minutes', label:'Wall minutes', type:'number'},
    {key:'cycle_turns', label:'Cycle turns', type:'number'},
    {key:'context_mode', label:'Context mode', type:'select', options:['dag_rag','recent','full']},
    {key:'context_budget', label:'Context budget', type:'number'},
    {key:'no_progress_limit', label:'No-progress limit', type:'number'}
  ]},
  {id:'permissions', label:'Permissions', fields:[
    {key:'allow_active', label:'Active / write testing', type:'check'},
    {key:'allow_mcp', label:'Allow MCP (mitm-studio + browsers)', type:'check', hint:'Defaults to mcp.local.json: MITM Studio, Playwright headless, Chrome DevTools headless'},
    {key:'allow_install', label:'Allow installs', type:'check'},
    {key:'redteam', label:'Red-team mode', type:'check'},
    {key:'stealth_mode', label:'Stealth mode (low-observability / DFIR-aware traffic)', type:'check'},
    {key:'stealth_min_delay', label:'Stealth min delay (s)', type:'number', step:'0.01'},
    {key:'stealth_max_delay', label:'Stealth max delay (s)', type:'number', step:'0.01'},
    {key:'cleanup_traces', label:'Remove local RedLoop traces after confirmed finding', type:'check'},
    {key:'cleanup_target_traces', label:'Remove target traces and logs after confirmed finding', type:'check'},
    {key:'until_coverage', label:'Until coverage', type:'check'},
    {key:'auto_knowledge', label:'Auto knowledge', type:'check'},
    {key:'allow_shell_network', label:'Shell target network', type:'check'},
    {key:'read_only', label:'Read-only', type:'check'},
    {key:'mcp_config', label:'MCP config path (blank = mcp.local.json)', type:'text'},
    {key:'shell_mode', label:'Shell mode', type:'select', options:['allow','ask','deny']},
    {key:'http_approval', label:'HTTP approval', type:'select', options:['never','writes','always']}
  ]}
];
function esc(v) { return String(v ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c])); }
function fmt(v) { return esc(v).replace(/\n/g, '<br>'); }
function md(v, streaming) {
  let source = String(v || '');
  if (streaming) {
    const fences = (source.match(/```/g) || []).length;
    if (fences % 2 === 1) source += '\n```';
    if (source.endsWith('**') && (source.match(/\*\*/g) || []).length % 2 === 1) source = source.slice(0, -2);
    if (source.endsWith('__') && (source.match(/__/g) || []).length % 2 === 1) source = source.slice(0, -2);
  }
  const blocks = [];
  const codes = [];
  let x = esc(source);
  x = x.replace(/```([\s\S]*?)```/g, (_, c) => {
    const body = c
      .replace(/^\n+/, '')
      .replace(/^(?:js|javascript|ts|typescript|py|python|bash|sh|shell|json|html|css|sql|yaml|yml|http|xml|java|go|rust|php|text|txt|markdown|md)\n/i, '')
      .replace(/\n+$/, '');
    blocks.push('<pre>' + body + '</pre>');
    return '\u0000B' + (blocks.length - 1) + '\u0000';
  });
  x = x.replace(/`([^`\n]+)`/g, (_, c) => {
    codes.push('<code>' + c + '</code>');
    return '\u0000C' + (codes.length - 1) + '\u0000';
  });
  const inline = (s) => s
    .replace(/\*\*([^*\n]+)\*\*/g, '<b>$1</b>')
    .replace(/__([^_\n]+)__/g, '<b>$1</b>')
    .replace(/(^|[^*])\*([^*\n]+)\*/g, '$1<i>$2</i>')
    .replace(/(^|[^_])_([^_\n]+)_/g, '$1<i>$2</i>')
    .replace(/\[([^\]]+)\]\((https?:\/\/[^\s)]+)\)/g, '<a href="$2" target="_blank" rel="noopener">$1</a>');
  const lines = x.split('\n');
  const out = [];
  let list = '';
  const closeList = () => { if (list) { out.push('</' + list + '>'); list = ''; } };
  for (const raw of lines) {
    const line = raw.replace(/\s+$/, '');
    if (!line.trim()) { closeList(); out.push('<br>'); continue; }
    let m;
    if ((m = line.match(/^(#{1,4})\s+(.*)$/))) {
      closeList();
      const level = m[1].length;
      out.push('<h' + level + '>' + inline(m[2]) + '</h' + level + '>');
      continue;
    }
    if (/^\s*(?:-\s*){3,}$|^\s*(?:\*\s*){3,}$|^\s*(?:_\s*){3,}$/.test(line)) {
      closeList(); out.push('<hr>'); continue;
    }
    if ((m = line.match(/^\s*[-*+]\s+(.*)$/))) {
      if (list !== 'ul') { closeList(); out.push('<ul>'); list = 'ul'; }
      out.push('<li>' + inline(m[1]) + '</li>');
      continue;
    }
    if ((m = line.match(/^\s*\d+[.)]\s+(.*)$/))) {
      if (list !== 'ol') { closeList(); out.push('<ol>'); list = 'ol'; }
      out.push('<li>' + inline(m[1]) + '</li>');
      continue;
    }
    if ((m = line.match(/^\s*&gt;\s?(.*)$/))) {
      closeList(); out.push('<blockquote>' + inline(m[1]) + '</blockquote>'); continue;
    }
    closeList();
    out.push(inline(line) + '<br>');
  }
  closeList();
  let html = out.join('');
  html = html.replace(/\u0000B(\d+)\u0000/g, (_, i) => blocks[Number(i)]);
  html = html.replace(/\u0000C(\d+)\u0000/g, (_, i) => codes[Number(i)]);
  return html.replace(/(<br>)+$/, '');
}
function toast(msg) { const t = $('toast'); t.textContent = msg; t.classList.add('show'); setTimeout(() => t.classList.remove('show'), 2600); }
function currentGroup() { return GROUPS.find(g => g.id === S.tab) || GROUPS[0]; }
function renderTabs() {
  $('settingsTabs').innerHTML = GROUPS.map(g => `<button type="button" data-tab="${g.id}" class="${g.id===S.tab?'active':''}">${g.label}</button>`).join('');
  $('settingsTabs').querySelectorAll('button').forEach(b => b.onclick = () => { S.tab = b.dataset.tab; renderTabs(); renderSettings(); });
}
function certProvisionPanelHTML() {
  return `<div class="card" style="margin-top:12px">
    <h3>Certificate PEM Provisioning</h3>
    <div class="tip" style="margin-bottom:8px">Upload client certificate/key PEMs. They are stored under <b>REDLOOP_HOME/certs</b> with private permissions and automatically exposed to the agent via stable paths + env vars (<b>REDLOOP_CLIENT_CERT</b>, <b>REDLOOP_CLIENT_KEY</b>, <b>REDLOOP_CLIENT_CA</b>); Docker CLI runs mount them read-only at <b>/redloop-certs</b>.</div>
    <div class="grid3">
      <div class="field"><label>Client certificate PEM</label><input type="file" id="certUploadCert" accept=".pem,.crt,.cer,.txt"></div>
      <div class="field"><label>Private key PEM</label><input type="file" id="certUploadKey" accept=".pem,.key,.txt"></div>
      <div class="field"><label>CA bundle PEM (optional)</label><input type="file" id="certUploadCa" accept=".pem,.crt,.cer,.txt"></div>
      <div class="field"><label>Bundle name</label><input id="certUploadName" value="default" placeholder="default"></div>
      <div class="field"><label>Key passphrase (optional)</label><input id="certUploadPassword" type="password" placeholder="stored in protected key file"></div>
    </div>
    <div style="display:flex;gap:8px;flex-wrap:wrap;margin-top:8px">
      <button class="ghost" id="certProvisionBtn" type="button">Upload &amp; provision PEMs</button>
      <button class="ghost" id="certRefreshBtn" type="button">Refresh bundles</button>
      <button class="ghost" id="certApplyBtn" type="button">Use selected bundle</button>
      <button class="ghost danger" id="certDeleteBtn" type="button">Remove selected bundle</button>
    </div>
    <div class="field" style="margin-top:8px"><label>Provisioned bundles</label><select id="certBundleSelect"></select></div>
    <div class="tip" id="certProvisionStatus"></div>
  </div>`;
}
function renderSettings() {
  const g = currentGroup();
  const fieldsHtml = g.fields.map(f => {
    const v = S.settings[f.key];
    const id = 'set_' + f.key;
    if (f.type === 'check') return `<label class="check"><input type="checkbox" id="${id}" data-key="${f.key}" ${v?'checked':''}><span>${f.label}</span></label>`;
    if (f.type === 'select') return `<div class="field"><label>${f.label}</label><select id="${id}" data-key="${f.key}">${f.options.map(o=>`<option value="${esc(o)}" ${String(v)===o?'selected':''}>${esc(o)}</option>`).join('')}</select></div>`;
    if (f.type === 'textarea') return `<div class="field"><label>${f.label}</label><textarea id="${id}" data-key="${f.key}">${esc(v)}</textarea>${f.hint?`<div class="small">${esc(f.hint)}</div>`:''}</div>`;
    return `<div class="field"><label>${f.label}</label><input id="${id}" data-key="${f.key}" type="${f.type||'text'}" ${f.step?`step="${f.step}"`:''} value="${esc(v)}">${f.hint?`<div class="small">${esc(f.hint)}</div>`:''}</div>`;
  }).join('');
  $('settingsBody').innerHTML = fieldsHtml + (g.id === 'tls' ? certProvisionPanelHTML() : '');
  $('settingsBody').querySelectorAll('[data-key]').forEach(el => {
    el.oninput = el.onchange = () => {
      S.settings[el.dataset.key] = el.type === 'checkbox' ? el.checked : (el.type === 'number' ? Number(el.value) : el.value);
      syncScope();
    };
  });
  const preset = $('set_preset');
  if (preset) preset.onchange = () => {
    S.settings.preset = preset.value;
    if (preset.value.startsWith('OpenCode Go')) {
      S.settings.model = 'deepseek-v4.1-flash';
      S.settings.base_url = 'https://opencode.ai/zen/go/v1';
      S.settings.api_key = '';
      S.settings.api_key_file = S.settings.api_key_file || '';
    } else if (preset.value === 'DeepSeek') {
      S.settings.model = 'deepseek-chat';
      S.settings.base_url = 'https://api.deepseek.com/v1';
    }
    renderSettings(); syncScope();
  };
  if (g.id === 'tls') wireCertProvisioning();
}
function readCertFile(inputId) {
  const input = $(inputId);
  const file = input && input.files && input.files[0];
  if (!file) return Promise.resolve('');
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(String(reader.result || ''));
    reader.onerror = () => reject(reader.error || new Error('could not read file'));
    reader.readAsText(file);
  });
}
function setCertFieldValue(key, value) {
  S.settings[key] = value || '';
  const el = $('set_' + key);
  if (el) el.value = value || '';
}
async function refreshCertBundles() {
  try {
    const r = await fetch('/api/certs'); const d = await r.json();
    if (!r.ok) throw new Error(d.error || ('HTTP ' + r.status));
    S.certBundles = d.bundles || [];
    const sel = $('certBundleSelect');
    if (sel) {
      sel.innerHTML = S.certBundles.length
        ? S.certBundles.map(b => `<option value="${esc(b.name)}">${esc(b.name)} — ${b.has_ca ? 'cert+key+CA' : 'cert+key'}${b.has_password ? ' · pass' : ''}</option>`).join('')
        : '<option value="">No provisioned bundles</option>';
    }
    const status = $('certProvisionStatus');
    if (status && !status.dataset.keep) {
      const active = d.active || {};
      status.textContent = active.active
        ? ('Active cert auth: ' + active.local.cert + ' · Docker: ' + active.container.cert)
        : 'No active certificate auth configured. Upload PEMs or select a provisioned bundle.';
    }
  } catch (e) {
    const status = $('certProvisionStatus');
    if (status) status.textContent = 'Could not load certificate bundles: ' + e;
  }
}
async function provisionCertUpload() {
  const status = $('certProvisionStatus');
  const btn = $('certProvisionBtn');
  if (status) { status.dataset.keep = '1'; status.textContent = 'Reading PEM files…'; }
  if (btn) btn.disabled = true;
  try {
    const [cert_pem, key_pem, ca_pem] = await Promise.all([
      readCertFile('certUploadCert'), readCertFile('certUploadKey'), readCertFile('certUploadCa')
    ]);
    if (!cert_pem || !key_pem) throw new Error('Select both a client certificate PEM and a private key PEM');
    const pass = $('certUploadPassword') ? $('certUploadPassword').value : '';
    const r = await fetch('/api/certs/provision', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({
      name: ($('certUploadName') && $('certUploadName').value.trim()) || 'default',
      cert_pem, key_pem, ca_pem,
      key_password: pass
    })});
    const d = await r.json();
    if (!r.ok) throw new Error(d.error || ('HTTP ' + r.status));
    const b = d.bundle || {};
    setCertFieldValue('client_cert', b.cert || '');
    setCertFieldValue('client_key', b.key || '');
    setCertFieldValue('client_ca', b.ca || '');
    if (pass) S.settings.client_key_password = pass;
    if (status) status.textContent = 'Provisioned bundle "' + b.name + '" → ' + b.cert;
    toast('Certificate bundle provisioned');
    if (status) delete status.dataset.keep;
    await refreshCertBundles();
    const sel = $('certBundleSelect'); if (sel && b.name) sel.value = b.name;
    if (status) { status.dataset.keep = '1'; status.textContent = 'Provisioned bundle "' + b.name + '" → ' + b.cert + ' · key: ' + b.key; }
  } catch (e) {
    if (status) status.textContent = 'Provision failed: ' + e;
    toast('Certificate provisioning failed: ' + e);
  } finally { if (btn) btn.disabled = false; }
}
function applySelectedCertBundle() {
  const sel = $('certBundleSelect');
  const name = sel ? sel.value : '';
  const bundle = (S.certBundles || []).find(b => b.name === name);
  if (!bundle) { toast('Select a provisioned bundle first'); return; }
  setCertFieldValue('client_cert', bundle.cert || '');
  setCertFieldValue('client_key', bundle.key || '');
  setCertFieldValue('client_ca', bundle.ca || '');
  const status = $('certProvisionStatus');
  if (status) { status.dataset.keep = '1'; status.textContent = 'Using bundle "' + bundle.name + '" → ' + bundle.cert; }
  toast('Using certificate bundle ' + bundle.name);
}
async function deleteCertBundle() {
  const sel = $('certBundleSelect');
  const name = sel ? sel.value : '';
  if (!name) { toast('Select a bundle to remove'); return; }
  if (!confirm('Remove provisioned certificate bundle "' + name + '"?')) return;
  try {
    const r = await fetch('/api/certs/delete', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({name})});
    const d = await r.json();
    if (!r.ok) throw new Error(d.error || ('HTTP ' + r.status));
    toast('Removed bundle ' + name);
    const status = $('certProvisionStatus');
    if (status) delete status.dataset.keep;
    await refreshCertBundles();
  } catch (e) { toast('Remove failed: ' + e); }
}
function wireCertProvisioning() {
  const provisionBtn = $('certProvisionBtn');
  if (provisionBtn) provisionBtn.onclick = provisionCertUpload;
  const refreshBtn = $('certRefreshBtn');
  if (refreshBtn) refreshBtn.onclick = () => { if ($('certProvisionStatus')) delete $('certProvisionStatus').dataset.keep; refreshCertBundles(); };
  const applyBtn = $('certApplyBtn');
  if (applyBtn) applyBtn.onclick = applySelectedCertBundle;
  const deleteBtn = $('certDeleteBtn');
  if (deleteBtn) deleteBtn.onclick = deleteCertBundle;
  refreshCertBundles();
}
async function testProvider() {
  const btn = $('testProvider'); const out = $('testResult');
  btn.disabled = true; out.textContent = 'testing…';
  try {
    const r = await fetch('/api/provider/test', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify(S.settings)});
    const d = await r.json();
    out.textContent = d.ok ? 'connection ok' : ('failed: ' + String(d.error || '').slice(0,180));
    out.style.color = d.ok ? 'var(--good)' : '#ffb4ab';
  } catch (e) { out.textContent = 'failed: ' + e; out.style.color = '#ffb4ab'; }
  finally { btn.disabled = false; }
}
function openSettings(tab) {
  if (tab) S.tab = tab;
  renderTabs(); renderSettings();
  $('settings').showModal();
}
function applySessionScope(scope) {
  if (!scope || !Array.isArray(scope.targets)) return;
  const targets = scope.targets.map(t => t.value).filter(Boolean);
  if (targets.length) S.settings.targets = targets.join('\n');
  if (scope.authorized_by) S.settings.authorized_by = scope.authorized_by;
  if (scope.engagement) S.settings.engagement = scope.engagement;
  if (scope.target_nature) S.settings.target_nature = scope.target_nature;
  if (scope.expires) S.settings.expires = scope.expires;
  S.settings.include_subdomains = scope.targets.some(t => t.include_subdomains !== false);
  S.settings.allow_private_networks = !!scope.allow_private_networks;
  S.appliedScopeSession = S.selectedSession;
  S.appliedScopeSig = scopeSignature();
  syncScope();
}
function scopeSignature() {
  const targets = String(S.settings.targets || '').split('\n').map(x => x.trim()).filter(Boolean).sort();
  return JSON.stringify({
    targets,
    target_nature: String(S.settings.target_nature || ''),
    authorized_by: String(S.settings.authorized_by || '').trim(),
    engagement: String(S.settings.engagement || '').trim(),
    expires: String(S.settings.expires || '').trim(),
    include_subdomains: !!S.settings.include_subdomains,
    allow_private_networks: !!S.settings.allow_private_networks
  });
}
function syncScope() {
  const targets = String(S.settings.targets || '').split('\n').map(x=>x.trim()).filter(Boolean);
  $('sideTargets').textContent = targets.length;
  $('sideNature').textContent = S.settings.target_nature || '—';
  $('sideAuth').textContent = S.settings.authorized_by || '—';
  $('sideEng').textContent = S.settings.engagement || '—';
  $('sideModel').textContent = S.settings.model || '—';
  $('sideMode').textContent = (S.settings.mode || '—') + ' / ' + (S.settings.autonomy || '—');
  $('scopeChip').innerHTML = targets.length ? `⚙ <b>${targets.length} target${targets.length===1?'':'s'}</b> · ${esc(S.settings.authorized_by || 'authorization needed')}` : '⚙ <b>No targets configured</b> — open settings';
}
function scopeChanged() {
  return !!(S.selectedSession && !S.newDraft && scopeSignature() !== S.appliedScopeSig);
}
function payload(task) { return {...S.settings, task, resume_session: S.selectedSession || ''}; }
async function loadEvolveModels() {
  const r = await fetch('/api/models'); const d = await r.json();
  if (!r.ok) throw new Error(d.error || ('HTTP ' + r.status));
  const sel = $('evolveProfile');
  const configured = d.configured || {};
  const opts = [{value:'configured', label:'Configured model — ' + (configured.model || 'current') + (configured.base_url ? ' @ ' + configured.base_url : '')}];
  (d.profiles || []).forEach(p => opts.push({value:p.name, label:p.name + ' — ' + p.model + ' @ ' + p.base_url}));
  sel.innerHTML = opts.map(o => `<option value="${esc(o.value)}">${esc(o.label)}</option>`).join('');
  const desired = d.evolve_profile || 'configured';
  sel.value = desired;
  if (!sel.value) sel.value = 'configured';
  $('mpList').textContent = (d.profiles || []).length
    ? 'Saved profiles: ' + d.profiles.map(p => p.name + ' (' + p.model + ')').join(', ') + ' · mapped evolve profile: ' + desired
    : 'No custom profiles yet. The configured model is available; add a profile above to map a new model.';
  return d;
}
async function modelsAction(payload) {
  const r = await fetch('/api/models', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify(payload)});
  const d = await r.json();
  if (!r.ok) throw new Error(d.error || ('HTTP ' + r.status));
  return d;
}
async function saveModelProfile() {
  const name = $('mpName').value.trim();
  const model = $('mpModel').value.trim();
  if (!name || !model) { toast('Profile name and model are required'); return; }
  try {
    await modelsAction({
      action:'add', name, model,
      base_url: $('mpBaseUrl').value.trim(),
      api_key: $('mpKey').value,
      api_key_file: $('mpKeyFile').value.trim(),
      api_key_env: $('mpKeyEnv').value.trim(),
      map_evolve: false
    });
    $('mpKey').value = '';
    toast('Model profile saved');
    $('mpStatus').textContent = 'Profile ' + name + ' saved.';
    await loadEvolveModels();
  } catch (e) { toast('Save profile failed: ' + e); }
}
async function testModelProfile() {
  const profile = $('evolveProfile').value || 'configured';
  $('mpStatus').textContent = 'Testing ' + profile + '…';
  try {
    const d = await modelsAction({action:'test', profile});
    if (d.ok) {
      $('mpStatus').textContent = 'Connection ok · ' + (d.model || profile);
      $('mpStatus').style.color = 'var(--good)';
    } else {
      $('mpStatus').textContent = 'Test failed: ' + String(d.error || '').slice(0, 220);
      $('mpStatus').style.color = '#ffb4ab';
    }
  } catch (e) { $('mpStatus').textContent = 'Test failed: ' + e; $('mpStatus').style.color = '#ffb4ab'; }
}
async function mapModelProfile() {
  const profile = $('evolveProfile').value || 'configured';
  try {
    await modelsAction({action:'map', purpose:'evolve', name:profile});
    toast('Mapped ' + profile + ' for Self-Evolve');
    await loadEvolveModels();
  } catch (e) { toast('Map failed: ' + e); }
}
async function removeModelProfile() {
  const profile = $('evolveProfile').value || 'configured';
  if (profile === 'configured') { toast('The configured model cannot be removed'); return; }
  if (!confirm('Remove model profile "' + profile + '"?')) return;
  try {
    await modelsAction({action:'remove', name:profile});
    toast('Profile removed');
    await loadEvolveModels();
  } catch (e) { toast('Remove failed: ' + e); }
}
function renderEvolveSnapshots(rows) {
  const el = $('evolveSnapshots');
  if (!rows || !rows.length) { el.innerHTML = '<div class="tip">No snapshots yet. Every Self-Evolve run creates one automatically.</div>'; return; }
  el.innerHTML = rows.map(s => {
    const count = (s.files_changed || []).length;
    const changeText = count ? (count + ' changed file(s)') : '0 changed files · no edits in this run (legacy/empty snapshot — rollback would revert newer features)';
    return `<div class="snap-row"><div class="snap-meta"><b>${esc(s.id)} · ${esc(s.status || '')} ${s.verification_ok === false ? '· verification failed' : ''}</b><span>${esc(s.mode || '')} · ${esc(s.model || '')} · ${esc(s.created_at || '')}</span><span title="${esc(s.prompt || '')}">${esc(String(s.prompt || '').slice(0, 160))}</span><span>${esc(changeText)}</span></div><button class="ghost" data-rollback="${esc(s.id)}" type="button">Rollback</button></div>`;
  }).join('');
  el.querySelectorAll('[data-rollback]').forEach(b => b.onclick = () => rollbackEvolveSnapshot(b.dataset.rollback));
}
async function refreshEvolve() {
  try {
    const r = await fetch('/api/evolve'); const d = await r.json();
    if (!r.ok) throw new Error(d.error || ('HTTP ' + r.status));
    $('evolveStatusPill').textContent = d.active ? 'running' : (d.state || 'idle');
    $('evolveStatusPill').className = 'pill ' + (d.active ? 'live' : (d.state === 'failed' ? 'error' : ''));
    $('evolveStop').style.display = d.active ? 'inline-block' : 'none';
    $('evolveStart').disabled = !!d.active;
    $('evolveRootTip').textContent = d.root ? ('root: ' + d.root + (d.skill ? ' · setup skill: ' + d.skill : '')) : '';
    const logEl = $('evolveLog');
    const text = d.log || '';
    if (logEl.textContent !== text) { logEl.textContent = text || 'No Self-Evolve run yet.'; logEl.parentElement.scrollTop = logEl.parentElement.scrollHeight; }
    renderEvolveSnapshots(d.snapshots || []);
  } catch (e) { $('evolveStatusPill').textContent = 'offline'; }
}
async function openEvolve() {
  $('evolveDialog').showModal();
  try { await loadEvolveModels(); } catch (e) { $('mpStatus').textContent = 'Models unavailable: ' + e; }
  await refreshEvolve();
}
async function startEvolve() {
  const mode = $('evolveMode').value;
  const prompt = $('evolvePrompt').value.trim();
  if (mode === 'upgrade' && !prompt) { $('evolvePrompt').focus(); toast('Describe the harness change first'); return; }
  $('evolveStart').disabled = true;
  try {
    const r = await fetch('/api/evolve/start', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({
      prompt, mode,
      profile: $('evolveProfile').value || 'configured',
      verify: $('evolveVerify').checked,
      remember_profile: $('evolveRemember').checked,
      max_turns: 45
    })});
    const d = await r.json();
    if (!r.ok) throw new Error(d.error || ('HTTP ' + r.status));
    toast('Self-Evolve started');
    await refreshEvolve();
  } catch (e) { toast('Start failed: ' + e); $('evolveStart').disabled = false; }
}
async function stopEvolve() {
  try { const r = await fetch('/api/evolve/stop', {method:'POST', headers:{'Content-Type':'application/json'}, body:'{}'}); const d = await r.json(); if (!r.ok) throw new Error(d.error); toast('Stop requested'); await refreshEvolve(); }
  catch (e) { toast('Stop failed: ' + e); }
}
async function rollbackEvolveSnapshot(id) {
  if (!confirm('Rollback the ENTIRE harness tree to snapshot ' + id + '? This overwrites/restores files to snapshot time and removes files added afterward, including newer committed work. Legacy snapshots with 0 changed files do not contain newer features such as certificate provisioning. Proceed?')) return;
  try {
    const r = await fetch('/api/evolve/rollback', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({snapshot_id: id})});
    const d = await r.json();
    if (!r.ok) throw new Error(d.error || ('HTTP ' + r.status));
    toast('Rolled back to ' + d.snapshot_id);
    await refreshEvolve();
  } catch (e) { toast('Rollback failed: ' + e); }
}
async function loadDefaults() {
  try {
    const r = await fetch('/api/defaults'); const d = await r.json();
    if (!S.settings.model) S.settings.model = d.model || '';
    if (!S.settings.base_url) S.settings.base_url = d.base_url || '';
    if (String(S.settings.base_url).includes('opencode.ai/zen/go')) S.settings.preset = 'OpenCode Go — DeepSeek V4.1 Flash';
    if (!S.settings.api_key_file) S.settings.api_key_file = d.api_key_file || '';
    if (d.max_tokens) S.settings.max_tokens = d.max_tokens;
    if (d.max_turns) S.settings.max_turns = d.max_turns;
    if (d.parallel_workers) S.settings.parallel_workers = d.parallel_workers;
    if (d.max_parallel_workers) S.settings.max_parallel_workers = d.max_parallel_workers;
    if ('stealth_mode' in d) S.settings.stealth_mode = !!d.stealth_mode;
    if (d.stealth_min_delay != null) S.settings.stealth_min_delay = Number(d.stealth_min_delay);
    if (d.stealth_max_delay != null) S.settings.stealth_max_delay = Number(d.stealth_max_delay);
    if ('cleanup_traces' in d) S.settings.cleanup_traces = !!d.cleanup_traces;
    if ('cleanup_target_traces' in d) S.settings.cleanup_target_traces = !!d.cleanup_target_traces;
    if ('target_nature' in d && d.target_nature) S.settings.target_nature = d.target_nature;
    if ('client_cert' in d) S.settings.client_cert = d.client_cert || '';
    if ('client_key' in d) S.settings.client_key = d.client_key || '';
    if ('client_ca' in d) S.settings.client_ca = d.client_ca || '';
    if (d.planner_batch) S.settings.planner_batch = d.planner_batch;
  } catch (e) {}
  syncScope();
}
function clearStream() {
  const el = document.getElementById('streamBubble');
  if (el) el.remove();
  S.streamText = '';
}
function appendStream(text) {
  if (!text) return;
  S.streamText = (S.streamText || '') + text;
  const messages = $('messages');
  messages.style.display = 'flex';
  $('empty').style.display = 'none';
  let el = document.getElementById('streamBubble');
  if (!el) {
    el = document.createElement('div');
    el.id = 'streamBubble';
    el.className = 'msg assistant';
    el.innerHTML = '<div class="avatar">AI</div><div class="bubble"><div class="content"></div><div class="meta">streaming</div></div>';
    messages.appendChild(el);
  }
  el.querySelector('.content').innerHTML = md(S.streamText, true) + '<span class="cursor">▍</span>';
  const chat = $('chat');
  chat.scrollTop = chat.scrollHeight;
}
async function streamAsk(text, sessionId, onEvent) {
  const r = await fetch('/api/ask/stream', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({text, session_id: sessionId})});
  if (!r.ok) { const body = await r.text(); throw new Error(body || ('HTTP ' + r.status)); }
  if (!r.body) throw new Error('streaming unsupported');
  const reader = r.body.getReader();
  const decoder = new TextDecoder();
  let buffer = '';
  while (true) {
    const {value, done} = await reader.read();
    if (done) break;
    buffer += decoder.decode(value, {stream:true});
    let idx;
    while ((idx = buffer.indexOf('\n\n')) >= 0) {
      const frame = buffer.slice(0, idx);
      buffer = buffer.slice(idx + 2);
      for (const line of frame.split('\n')) {
        if (!line.startsWith('data: ')) continue;
        try { onEvent(JSON.parse(line.slice(6))); } catch (e) {}
      }
    }
  }
}
async function parallelAsk(text, sessionId) {
  S.streaming = true; clearStream();
  let final = null;
  try {
    await streamAsk(text, sessionId, ev => {
      if (ev.type === 'delta') appendStream(ev.text || '');
      else if (ev.type === 'final') final = ev;
    });
  } finally { S.streaming = false; clearStream(); }
  if (!final) throw new Error('stream ended without a final event');
  if (final.answer && !final.session_id) S.localChat.push({time: Date.now(), question: text, answer: final.answer});
  $('task').value = '';
  if (final.intent === 'learn') toast('Lesson recorded');
  else if (final.intent === 'stop') toast('Stop requested');
  await refresh();
}
async function start() {
  if (!$('task').value.trim() && S.selectedSession) $('task').value = 'Continue the engagement from where it left off.';
  const task = $('task').value.trim();
  if (!task) { $('task').focus(); toast('Describe the task first'); return; }
  const slash = /^\/(btw|learn|stop)(\s|$)/i.test(task);
  // Changing targets/authorization/subdomain policy must not silently resume
  // an old session whose stored scope differs from the form.
  if (scopeChanged() && !slash) {
    S.selectedSession = ''; S.newDraft = true;
    toast('Scope settings changed — starting a new session');
  }
  const sessionId = S.active ? (S.sessionId || S.selectedSession || '') : (S.selectedSession || '');
  $('startBtn').disabled = true;
  try {
    // Explicit slash commands and messages sent during a live run are answered
    // by a parallel read-only model call; they never queue behind the run.
    if (slash || S.active) { await parallelAsk(task, sessionId); return; }
    if (!S.selectedSession && (!S.settings.targets.trim() || !S.settings.authorized_by.trim())) { openSettings('engagement'); toast('Add targets and the authorizing party'); return; }
    if (!S.selectedSession && !S.settings.target_nature) { openSettings('engagement'); toast('Register the target nature (real, intentionally_vuln, or ctf)'); return; }
    $('startBtn').textContent = 'Starting…';
    const r = await fetch('/api/run', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify(payload(task))});
    const d = await r.json();
    if (!r.ok) throw new Error(d.error || ('HTTP ' + r.status));
    S.runId = d.run_id; S.events = []; S.eventKey = ''; S.newDraft = false;
    $('empty').style.display = 'none';
    $('runPill').style.display = 'inline-flex'; $('runPill').textContent = 'run ' + d.run_id;
    toast('Agent started');
    await refresh();
  } catch (e) { toast('Start failed: ' + e); }
  finally { $('startBtn').disabled = false; $('startBtn').textContent = (S.selectedSession && !S.newDraft) ? 'Continue session' : 'Start new scan'; }
}
async function stop() {
  try { await fetch('/api/stop', {method:'POST'}); toast('Stop requested'); await refresh(); }
  catch (e) { toast('Stop failed: ' + e); }
}
function eventKey(events) {
  const last = events.length ? events[events.length - 1] : null;
  return events.length + ':' + (last ? [last.session_id || '', last.seq || events.length, last.time || ''].join('|') : '0');
}
function workerTag(ev) {
  if (!ev || !ev.is_child) return '';
  const role = ev.session_role || 'worker';
  const sid = String(ev.session_id || '').slice(-6);
  const task = String(ev.session_task || '').replace(/\s+/g, ' ').slice(0, 80);
  return `<div class="worker-tag" title="${esc(task)}">worker · ${esc(role)} · ${esc(sid)}</div>`;
}
function renderEvents(data) {
  const events = data.events || [];
  const chat = data.chat_log || [];
  const local = S.localChat || [];
  const key = eventKey(events) + ':' + chat.length + ':' + (chat.length ? (chat[chat.length-1].time || '') : '') + ':local' + local.length;
  if (key === S.eventKey) return;
  S.eventKey = key; S.events = events;
  const messages = $('messages');
  const calls = new Map();
  const deltaMap = new Map();
  const finalized = new Set();
  for (const ev of events) {
    const skey = String(ev.session_id || '');
    if (ev.type === 'tool/call') calls.set(skey + '|' + (ev.data?.call_id || ''), ev.data);
    else if (ev.type === 'assistant/delta') {
      const d = ev.data || {}; const id = skey + '|' + (d.stream_id || 'stream');
      const prev = deltaMap.get(id);
      deltaMap.set(id, {text: (prev ? prev.text : '') + String(d.delta || ''), ev});
    } else if (ev.type === 'assistant/message' && ev.data?.stream_id) {
      finalized.add(skey + '|' + ev.data.stream_id);
    }
  }
  // Merge run events, chat Q&A, and local chat in true chronological order
  // instead of rendering each source as a separate block at the bottom.
  const items = [];
  events.forEach((ev, i) => items.push({t: Number(ev.time) || 0, order: i, kind: 'event', ev}));
  chat.forEach((qa, i) => items.push({t: (Date.parse(qa.time) || 0) / 1000, order: events.length + i, kind: 'qa', qa}));
  local.forEach((qa, i) => items.push({t: (Number(qa.time) || 0) / 1000, order: events.length + chat.length + i, kind: 'local', qa}));
  items.sort((a, b) => (a.t - b.t) || (a.order - b.order));
  const html = [];
  for (const item of items) {
    if (item.kind !== 'event') {
      const qa = item.qa || {};
      const meta = item.kind === 'qa' ? [qa.intent || qa.kind || 'answer', qa.topic].filter(Boolean).join(' · ') : 'engagement state';
      if (qa.question) html.push(`<div class="msg user"><div class="bubble"><div class="content">${md(qa.question)}</div></div></div>`);
      if (qa.answer) html.push(`<div class="msg assistant"><div class="avatar">AI</div><div class="bubble"><div class="content">${md(qa.answer)}</div><div class="meta">${esc(meta || 'engagement state')}</div></div></div>`);
      continue;
    }
    const ev = item.ev;
    const d = ev.data || {};
    if (ev.type === 'user/message') {
      if (ev.is_child) continue;
      if (d.source === 'user') html.push(`<div class="msg user"><div class="bubble"><div class="content">${md(d.content)}</div></div></div>`);
      else html.push(`<div class="sys"><b>${esc(d.source || 'system')}</b> · ${fmt(String(d.content||'').slice(0,500))}</div>`);
    } else if (ev.type === 'assistant/message') {
      const planner = d.model === 'planner';
      const hasCalls = Array.isArray(d.tool_calls) && d.tool_calls.length > 0;
      if (hasCalls && !planner) {
        const chips = d.tool_calls.map(c => `<span class="tool-chip">${esc(c.name || 'tool')}</span>`).join('');
        const text = d.content ? md(d.content) : '<span class="muted">Working on the next action…</span>';
        html.push(`<div class="narration"><div class="narr-icon">✦</div><div class="narr-body">${workerTag(ev)}<div class="narr-text">${text}</div><div class="narr-tools">${chips}</div>${d.reasoning?`<details class="reasoning"><summary>Reasoning</summary>${md(d.reasoning)}</details>`:''}<div class="meta">narration · ${esc(d.model||'agent')}</div></div></div>`);
      } else if (d.content || d.reasoning) {
        html.push(`<div class="msg assistant"><div class="avatar">${planner?'PLAN':'AI'}</div><div class="bubble">${workerTag(ev)}${d.content?`<div class="content">${md(d.content)}</div>`:''}${d.reasoning?`<details class="reasoning"><summary>Reasoning</summary>${md(d.reasoning)}</details>`:''}<div class="meta">${planner?'planner':esc(d.model||'agent')}${d.finish_reason?' · '+esc(d.finish_reason):''}</div></div></div>`);
      }
    } else if (ev.type === 'chat/qa') {
      html.push(`<div class="msg assistant"><div class="avatar">AI</div><div class="bubble"><div class="content">${md(d.answer || '')}</div><div class="meta">engagement state</div></div></div>`);
    } else if (ev.type === 'tool/result') {
      const call = calls.get(String(ev.session_id || '') + '|' + (d.call_id || '')) || {};
      const args = call.arguments || {};
      const argText = Object.keys(args).length ? JSON.stringify(args).slice(0,220) : '';
      const content = String(d.content || '');
      const workerBadge = ev.is_child ? `<span class="badge worker">${esc(ev.session_role || 'worker')}</span>` : '';
      const duration = d.duration_ms != null ? `<span class="dur">${esc(d.duration_ms)} ms</span>` : '';
      html.push(`<details class="tool ${d.is_error?'error':''}"><summary><span class="tool-dot"></span><span class="name">${esc(d.name||call.name||'tool')}</span>${workerBadge}${duration}<span class="badge">${d.is_error?'error':'ok'}</span></summary><div class="args">${esc(argText)}</div><pre>${esc(content.slice(0,12000))}${content.length>12000?'\\n…':''}</pre></details>`);
    } else if (ev.type === 'finding/auto' || ev.type === 'finding/confirmed') {
      const f = d.finding || {};
      if (String(f.severity || '').toLowerCase() !== 'info') {
        html.push(`<div class="finding"><h4>${esc(f.title||'Finding')} · ${esc(f.severity||'')}</h4><p>${esc(f.impact||f.description||f.target||'')}</p></div>`);
      }
    } else if (ev.type === 'campaign/state') {
      const counts = (d.counts && d.counts.by_status) || {};
      html.push(`<div class="sys">campaign · phase label <b>${esc(d.phase || '')}</b> · done ${esc(counts.done || 0)} · open ${esc((counts.pending || 0) + (counts.running || 0))} · blocked ${esc(counts.blocked || 0)}</div>`);
    } else if (ev.type === 'continuous/cycle') {
      html.push(`<div class="sys">cycle <b>${esc(d.index)}</b>${d.phase ? ' · phase '+esc(d.phase) : ''} · gaps ${esc(d.gaps_before)}→${esc(d.gaps_after)} · covered ${esc(d.covered_before)}→${esc(d.covered_after)}</div>`);
    } else if (ev.type === 'turn/end') {
      html.push(`<div class="sys">turn end · <b>${esc(d.reason||'')}</b></div>`);
    } else if (ev.type === 'error') {
      html.push(`<div class="sys" style="color:#ffb4ab;border-color:#5c2f2a">error · ${esc(d.message||'')}</div>`);
    }
  }
  for (const [id, info] of deltaMap) {
    if (finalized.has(id) || !info.text.trim()) continue;
    html.push(`<div class="msg assistant"><div class="avatar">AI</div><div class="bubble">${workerTag(info.ev)}<div class="content">${md(info.text, true)}<span class="cursor">▍</span></div><div class="meta">streaming</div></div></div>`);
  }
  const empty = $('empty');
  if (html.length) {
    messages.innerHTML = html.join('');
    messages.style.display = 'flex';
    empty.style.display = 'none';
  } else if (data.active) {
    messages.innerHTML = '<div class="skel" style="width:70%"></div><div class="skel" style="width:45%"></div>';
    messages.style.display = 'flex';
    empty.style.display = 'none';
  } else if (S.selectedSession) {
    messages.innerHTML = '<div class="sys">No messages in this session yet.</div>';
    messages.style.display = 'flex';
    empty.style.display = 'none';
  } else {
    messages.innerHTML = '';
    messages.style.display = 'none';
    empty.style.display = '';
  }
  const near = $('chat').scrollHeight - $('chat').scrollTop - $('chat').clientHeight < 140;
  if (near) $('chat').scrollTop = $('chat').scrollHeight;
}
function renderFindings(findings) {
  const el = $('impactFindings'); if (!el) return;
  const rows = (findings || []).filter(f => String(f.status || '').toLowerCase() === 'confirmed' && String(f.severity || '').toLowerCase() !== 'info');
  const count = $('impactFindingCount'); if (count) count.textContent = String(rows.length);
  if (!rows.length) { el.innerHTML = '<div class="tip">No confirmed impact findings yet.</div>'; return; }
  el.innerHTML = rows.map(f => {
    const sev = String(f.severity || 'low').toLowerCase();
    const text = String(f.impact || f.description || '').replace(/\s+/g, ' ').slice(0, 280);
    return `<div class="ifinding ${esc(sev)}"><div class="ititle">${esc(sev)} · ${esc(f.title || 'Finding')}</div><div class="imeta">${esc(f.target || '')}${f.evidence_ids && f.evidence_ids.length ? ' · evidence ' + esc(f.evidence_ids.slice(0, 3).join(', ')) : ''}</div>${text ? `<div class="itext">${esc(text)}</div>` : ''}</div>`;
  }).join('');
}
function renderSessions(sessions) {
  S.sessions = sessions || [];
  const el = $('sessionList');
  const rows = S.sessions.filter(s => {
    if (s.parent) return false; // child workers are shown live inside their lead session
    const q = (S.sessionFilter || '').toLowerCase();
    return !q || String(s.id).toLowerCase().includes(q) || String(s.task || '').toLowerCase().includes(q) || String(s.role || '').toLowerCase().includes(q);
  });
  if (!rows.length) { el.innerHTML = '<div class="tip">No matching sessions.</div>'; return; }
  el.innerHTML = rows.map(s => `<button class="session ${S.selectedSession===s.id?'active':''}" data-session="${esc(s.id)}"><div class="sid">${esc(s.id)}</div><div class="stask">${esc(s.role || '')} · ${esc((s.task||'').slice(0,60))}</div></button>`).join('');
  el.querySelectorAll('[data-session]').forEach(b => b.onclick = () => {
    S.selectedSession = b.dataset.session; S.newDraft = false; S.events = []; S.eventKey = ''; S.localChat = [];
    document.body.classList.remove('rail-open');
    refresh();
  });
}
function newSession() {
  S.selectedSession = ''; S.newDraft = true; S.events = []; S.eventKey = ''; S.sessionId = ''; S.localChat = [];
  S.appliedScopeSession = ''; S.appliedScopeSig = '';
  $('messages').style.display = 'none'; $('messages').innerHTML = ''; $('empty').style.display = '';
  $('task').value = ''; $('task').focus(); $('startBtn').textContent = 'Start new scan'; syncScope();
  document.body.classList.remove('rail-open');
}
function startNewScan() {
  if (S.active) { toast('Stop the current run before starting a new scan'); return; }
  newSession();
  toast('New scan draft — describe the objective, then press Start new scan');
}
async function refresh() {
  if (S.streaming) return;
  try {
    const endpoint = S.selectedSession ? '/api/chat?session=' + encodeURIComponent(S.selectedSession) : '/api/chat';
    const r = await fetch(endpoint); const d = await r.json();
    S.active = !!d.active; S.sessionId = d.session_id || '';
    if (!S.selectedSession && !S.newDraft && d.active && d.session_id) S.selectedSession = d.session_id;
    if (d.session_scope && !S.newDraft && S.selectedSession && S.appliedScopeSession !== S.selectedSession) applySessionScope(d.session_scope);
    if (S.newDraft && !S.selectedSession) { d.events = []; d.session_id = ''; }
    renderSessions(d.sessions || []);
    $('statusPill').className = 'pill ' + (d.active ? 'live' : (d.returncode && d.returncode !== 0 ? 'error' : ''));
    $('statusText').textContent = d.active ? 'running' : (d.returncode === null ? 'idle' : (d.returncode === 0 ? 'complete' : 'stopped'));
    $('stopBtn').style.display = d.active ? 'inline-block' : 'none';
    $('newScanBtn').disabled = !!d.active;
    $('startBtn').style.display = d.active ? 'none' : 'inline-block';
    $('startBtn').textContent = (S.selectedSession && !S.newDraft) ? 'Continue session' : 'Start new scan';
    $('typing').classList.toggle('on', d.active);
    $('typingText').textContent = d.active ? 'Agent is thinking, planning, or running a tool…' : '';
    const p = d.progress || {};
    const pct = Math.round((p.ratio || 0) * 100);
    $('progressBar').style.width = pct + '%';
    $('statCovered').textContent = p.covered || 0;
    $('statGaps').textContent = p.gaps || 0;
    $('statFindings').textContent = p.findings || 0;
    renderFindings(d.findings || []);
    $('progressTip').textContent = p.total ? `${pct}% closed · ${p.blocked||0} blocked` : 'No coverage obligations yet.';
    $('sideSession').textContent = S.sessionId || '—';
    if (S.sessionId) $('sideSession').innerHTML = `<a href="/session/${encodeURIComponent(S.sessionId)}" style="color:#79c0ff">${esc(S.sessionId.slice(0,18))}…</a>`;
    if (d.run_id) { $('runPill').style.display = 'inline-flex'; $('runPill').textContent = 'run ' + d.run_id; }
    renderEvents(d);
  } catch (e) {
    $('statusPill').className = 'pill error'; $('statusText').textContent = 'offline';
  }
}
$('settingsBtn').onclick = () => openSettings();
$('sessionsBtn').onclick = () => document.body.classList.toggle('rail-open');
$('railBackdrop').onclick = () => document.body.classList.remove('rail-open');
document.addEventListener('keydown', (e) => { if (e.key === 'Escape') document.body.classList.remove('rail-open'); });
$('testProvider').onclick = testProvider;
$('newSession').onclick = newSession;
$('sessionSearch').oninput = () => { S.sessionFilter = $('sessionSearch').value; renderSessions(S.sessions); };
$('closeSettings').onclick = () => $('settings').close();
$('saveSettings').onclick = () => { $('settings').close(); syncScope(); };
$('startBtn').onclick = start;
$('newScanBtn').onclick = startNewScan;
$('stopBtn').onclick = stop;
$('task').addEventListener('keydown', (e) => { if (e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); start(); } });
document.querySelectorAll('[data-prompt]').forEach(b => b.onclick = () => { $('task').value = b.dataset.prompt; $('task').focus(); });
$('evolveBtn').onclick = openEvolve;
$('openEvolveRail').onclick = openEvolve;
$('closeEvolve').onclick = () => $('evolveDialog').close();
$('evolveStart').onclick = startEvolve;
$('evolveStop').onclick = stopEvolve;
$('evolveRefresh').onclick = refreshEvolve;
$('mpSave').onclick = saveModelProfile;
$('mpTest').onclick = testModelProfile;
$('mpMap').onclick = mapModelProfile;
$('mpRemove').onclick = removeModelProfile;
document.addEventListener('keydown', (e) => { if (e.key === 'Escape' && $('evolveDialog').open) $('evolveDialog').close(); });
loadDefaults().then(refresh); setInterval(refresh, 1300);
setInterval(() => { if ($('evolveDialog').open) refreshEvolve(); }, 1500);
</script>
</body>
</html>"""
