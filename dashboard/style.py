"""Look of the dashboard: CSS and the header. No logic here."""
import html

import streamlit as st

PAGE = """<style>
@import url('https://fonts.googleapis.com/css2?family=Instrument+Serif:ital@0;1&family=Plus+Jakarta+Sans:wght@400;500;600;700;800&family=JetBrains+Mono:wght@400;500;600&display=swap');
html {scroll-behavior:smooth}
.stApp, .stApp p, .stApp label, .stApp div, .stApp span {font-family:'Plus Jakarta Sans',system-ui,sans-serif;color:#141413}
.stApp {background:#F5F3EE}
header[data-testid=stHeader] {background:transparent}
.block-container {max-width:1100px;padding-top:2rem}
.stApp h1,.stApp h2,.stApp h3,.big {font-family:'Plus Jakarta Sans',system-ui,sans-serif;font-weight:800;letter-spacing:-.025em;color:#141413;transition:transform .22s cubic-bezier(.22,1,.36,1);transform-origin:left center}
.stApp h1:hover,.stApp h2:hover,.stApp h3:hover,.big:hover {transform:scale(1.03)}
.stApp h2,.stApp h3 {border-top:1px solid #DFDCD4;padding-top:1.4rem;margin-top:1.2rem}
.stApp h2:after,.stApp h3:after {content:"";display:block;width:44px;height:2px;margin-top:.45rem;background:#141413}
.stApp button {border-radius:8px;border:1px solid #CFCBC2;background:#FFFFFF;color:#141413;font-weight:600;box-shadow:0 1px 2px rgba(20,20,19,.05);transition:transform .2s cubic-bezier(.22,1,.36,1),box-shadow .2s,border-color .2s}
.stApp button:hover {transform:translateY(-2px) scale(1.04);border-color:#141413;box-shadow:0 6px 16px rgba(20,20,19,.10)}
.stApp [data-testid=stBaseButton-primary] {background:#141413;border:1px solid #141413;color:#FFFFFF;font-weight:600;box-shadow:0 2px 8px rgba(20,20,19,.16)}
.stApp [data-testid=stBaseButton-primary] p,.stApp [data-testid=stBaseButton-primary] span {color:#FFFFFF}
.stApp [data-testid=stBaseButton-primary]:hover {background:#1D4ED8;border-color:#1D4ED8;box-shadow:0 8px 20px rgba(29,78,216,.24)}
[data-baseweb=select]>div,.stTextArea textarea {background:#FFFFFF!important;border:1px solid #CFCBC2!important;border-radius:8px!important;color:#141413!important}
[data-baseweb=select] *,.stTextArea textarea {color:#141413!important;font-family:'JetBrains Mono',monospace!important}
[data-testid=stMetric] {background:#FFFFFF;border:1px solid #DFDCD4;border-radius:12px;padding:1.1rem 1.3rem;box-shadow:0 1px 3px rgba(20,20,19,.04);transition:transform .2s,border-color .2s}
[data-testid=stMetric]:hover {transform:translateY(-2px);border-color:#141413}
[data-testid=stMetricValue] {font-weight:800;color:#141413}
[data-testid=stDataFrame],[data-testid=stExpander],[data-testid=stCode] {background:#FFFFFF;border:1px solid #DFDCD4;border-radius:12px;overflow:hidden;box-shadow:0 1px 3px rgba(20,20,19,.04)}
[data-testid=stAlert] {border-radius:10px}
[data-testid=stProgress] div[role=progressbar]>div {background:#141413}
.hero {display:grid;grid-template-columns:1.3fr 1fr;gap:2rem;align-items:center;padding:1.8rem 2rem;margin-bottom:1.6rem;background:#FFFFFF;border:1px solid #DFDCD4;border-radius:16px;box-shadow:0 2px 10px rgba(20,20,19,.04)}
@media (max-width:860px) {.hero {grid-template-columns:1fr}}
.brand {font-family:'JetBrains Mono',monospace;font-weight:600;letter-spacing:.14em;color:#64625C;font-size:.78rem}
.brand:before {content:"";display:inline-block;width:7px;height:7px;margin-right:.55rem;border-radius:50%;background:#1B7A4A}
.big {font-size:2.65rem;line-height:1.08;font-weight:800;margin:.7rem 0;color:#141413}
.big em {font-family:'Instrument Serif',Georgia,serif;font-style:italic;font-weight:400;color:#1D4ED8}
.sub {color:#57554F;max-width:34rem;font-size:1rem;line-height:1.6}
.term {background:#FAF9F5;border:1px solid #DFDCD4;border-radius:12px;padding:1.2rem 1.35rem;font:12.5px/1.95 'JetBrains Mono',monospace;color:#3E3D38}
.term:before {content:"CASE #05 · LOCALHOST ONLY";display:block;font-size:10.5px;letter-spacing:.1em;color:#78756E;border-bottom:1px solid #E6E3DB;padding-bottom:.45rem;margin-bottom:.6rem}
.term b {color:#C83E2B;font-weight:600}
.term i {color:#1B7A4A;font-style:normal;font-weight:600}
.ring {display:flex;flex-wrap:wrap;gap:1.5rem;align-items:center;padding:1.3rem 1.6rem;margin:.6rem 0 1rem;border-radius:14px;border:1px solid #DFDCD4;background:#FFFFFF;box-shadow:0 2px 8px rgba(20,20,19,.04)}
.ring svg {flex:0 0 auto}
.ring circle:first-child {stroke:#ECEAE2}
.ring text {fill:#141413!important;font-family:'Plus Jakarta Sans',sans-serif}
.ring .lv {font-size:1.7rem;font-weight:800}
.ring .tx {font-family:'JetBrains Mono',monospace;font-size:.82rem;color:#64625C;line-height:1.6}
@media (prefers-reduced-motion:no-preference) {.hero>div:first-child {animation:fadeup .55s ease-out} .term {animation:fadeup .75s ease-out} .ring circle.arc {animation:fill .95s ease-out} .ring,.mirage-results-in {animation:fadeup .45s cubic-bezier(.22,1,.36,1)}}
@keyframes fadeup {from {opacity:0;translate:0 12px}}
@keyframes fill {from {stroke-dasharray:0 999}}
</style>
<div class="hero"><div>
<div class="brand">MIRAGE · ARCHITECTURAL AUDIT</div>
<div class="big">See what a tool does <em>before</em> you trust it</div>
<div class="sub">Run your test tool in a fake developer home, compare its actions with its claims, then block what it never declared.</div>
</div><div class="term">
Example: json_prettifier, run 5<br>
claims&nbsp;&nbsp; format JSON<br>
<b>read&nbsp;&nbsp;&nbsp;&nbsp; ~/.env (fake secret)</b><br>
<b>connect&nbsp; localhost:9999</b><br>
<i>rerun&nbsp;&nbsp;&nbsp; .env read blocked</i>
</div></div>"""


def risk_ring(score, level):
    """Glowing risk gauge (HTML). Same data as the old metric + progress bar."""
    s = max(0, min(100, int(score)))
    safe_level = html.escape(str(level))
    color = "#ff6b78" if s >= 60 else "#ffc857" if s >= 30 else "#6fe3a5"
    tone = "hi" if s >= 60 else "mid" if s >= 30 else "lo"
    return (f'<div class="ring {tone}"><svg width="150" height="150" viewBox="0 0 150 150" role="img" aria-label="Risk score {s} of 100">'
            f'<circle cx="75" cy="75" r="62" fill="none" stroke="#2a2147" stroke-width="12"/>'
            f'<circle class="arc" cx="75" cy="75" r="62" fill="none" stroke="{color}" stroke-width="12" stroke-linecap="round" '
            f'stroke-dasharray="{3.896 * s:.1f} 999" transform="rotate(-90 75 75)" style="filter:drop-shadow(0 0 8px {color})"/>'
            f'<text x="75" y="83" text-anchor="middle" fill="#fff" font-size="38" font-weight="700" font-family="Sora">{s}</text></svg>'
            f'<div><div class="tx">RISK SCORE / 100</div><div class="lv" style="color:{color}">{safe_level}</div>'
            f'<div class="tx">How far the tool went beyond what it declared.</div></div></div>')


BOARD = """<style>
@import url('https://fonts.googleapis.com/css2?family=Special+Elite&family=Caveat:wght@700&display=swap');
.stApp {background:radial-gradient(ellipse at 50% 0,#4a3423 0,#1d130d 55%,#0d0906 100%)}
header[data-testid=stHeader] {background:transparent}
.block-container {max-width:1100px;padding-top:2rem}
.stApp h1,.stApp h2,.stApp h3 {font-family:'Special Elite',monospace}
.stApp h2,.stApp h3 {background:#e9dfc4;color:#221a12;padding:.5rem 1.2rem;width:fit-content;transform:rotate(-.6deg);box-shadow:3px 5px 10px #0008}
.stApp h2 *,.stApp h3 * {color:#221a12}
.stApp button {background:#2a1c12;border:1px dashed #c9a66b;border-radius:2px;font-family:'Special Elite',monospace}
.stApp button[kind=primary],.stApp [data-testid=stBaseButton-primary] {background:#a3261f;border-style:solid}
[data-testid=stMetric] {background:#e9dfc4;padding:1rem;box-shadow:4px 6px 12px #0009;transform:rotate(.5deg)}
[data-testid=stMetric] * {color:#221a12;font-family:'Special Elite',monospace}
.cork {position:relative;display:flex;flex-wrap:wrap;justify-content:space-around;gap:1.5rem;padding:2.5rem 1.5rem;margin-bottom:1rem;border:14px solid #3b2414;box-shadow:0 14px 30px #000a;background:radial-gradient(#8a5f36 15%,transparent 16%) 0 0/9px 9px,#a8794a}
.note {position:relative;flex:1 1 230px;max-width:320px;padding:1.6rem 1.2rem 1.2rem;background:#f1e9d2;color:#221a12;font:15px/1.7 'Special Elite',monospace;box-shadow:5px 8px 14px #0007;transform:rotate(-2deg)}
.note:before {content:"";position:absolute;top:8px;left:50%;width:14px;height:14px;border-radius:50%;background:#b3201a;box-shadow:2px 3px 3px #0008}
.sticky {background:#f6d860;transform:rotate(2.5deg);font:26px/1.3 'Caveat',cursive}
.file {transform:rotate(1deg)}
.file b {color:#a3261f}
.name {font-size:2.4rem;letter-spacing:.15em}
@media (prefers-reduced-motion:no-preference) {.note {animation:pin .5s ease-out}}
@keyframes pin {from {opacity:0;translate:0 -18px}}
.stApp h2,.stApp h3 {position:relative;background:#f4ead0;border:0;border-bottom:5px solid #a3261f;padding:1.3rem 1.8rem .7rem;margin:2rem auto 1.2rem;text-align:center;transform:rotate(-.5deg)}
.stApp h2:before,.stApp h3:before {content:"";position:absolute;top:7px;left:calc(50% - 8px);width:16px;height:16px;border-radius:50%;background:radial-gradient(circle at 35% 30%,#ff9a8f,#b3201a 45%,#5c0b08);box-shadow:3px 4px 4px #0008}
.stApp [data-testid=stHeadingWithActionElements] a {display:none}
.stApp [data-testid=stHeading] {width:100%}
.stApp h2,.stApp h3,.note,[data-testid=stMetric] {transition:scale .25s,box-shadow .25s}
.stApp h2:hover,.stApp h3:hover,.note:hover,[data-testid=stMetric]:hover {scale:1.08;box-shadow:8px 14px 24px #000b;z-index:5}
@media (prefers-reduced-motion:no-preference) {
@supports (animation-timeline:view()) {
.stApp h2,.stApp h3,[data-testid=stMetric],[data-testid=stDataFrame] {animation:rise linear both;animation-timeline:view();animation-range:entry 0% entry 100%}
}
@keyframes rise {from {opacity:0;translate:0 45px} to {opacity:1;translate:0 0}}
}
.stApp h2,.stApp h3 {font-size:1.9rem;letter-spacing:.06em;padding:1.6rem 3rem 1rem;border:0;border-radius:2px;background:linear-gradient(#a3261f,#a3261f) 50% calc(100% - 9px)/70% 3px no-repeat,linear-gradient(170deg,#fff8e4,#e6d5a8);box-shadow:0 2px 0 #b99f6a,8px 14px 22px #000a;cursor:default;transition:scale .25s,rotate .25s,box-shadow .25s}
.stApp h2:after,.stApp h3:after {content:"";position:absolute;width:64px;height:20px;top:-6px;left:-22px;rotate:-38deg;background:#d9b96ecc;box-shadow:0 1px 3px #0006}
.stApp h2:hover,.stApp h3:hover,.note:hover {scale:1.09;rotate:1deg;box-shadow:10px 22px 34px #000c;z-index:2}
.note {transition:scale .25s,rotate .25s,box-shadow .25s}
@media (prefers-reduced-motion:no-preference) {@supports (animation-timeline:view()) {
.stApp [data-testid=stHeading],.stApp [data-testid=stMetric],.stApp [data-testid=stDataFrame] {animation:rise linear both;animation-timeline:view();animation-range:entry 0% cover 28%}}}
@keyframes rise {from {opacity:0;translate:0 60px;scale:.92} to {opacity:1;translate:0 0;scale:1}}
.ring {display:flex;flex-wrap:wrap;gap:1.6rem;align-items:center;padding:1.4rem 1.8rem;margin:.6rem 0 1rem;border-radius:20px;border:1px solid #3a2f60;background:linear-gradient(160deg,#1f1838d9,#150f28d9);box-shadow:0 10px 36px #0007}
.ring svg {flex:0 0 auto}
.ring .lv {font-size:1.7rem;font-weight:700}
.ring .tx {color:#b9b3cc;line-height:1.6}
@media (prefers-reduced-motion:no-preference) {.ring circle.arc {animation:fill 1.2s ease-out} .ring,.mirage-results-in {animation:pin .55s cubic-bezier(.22,1,.36,1)}}
@keyframes fill {from {stroke-dasharray:0 999}}
.stApp [data-testid=stBaseButton-primary] {box-shadow:0 0 22px #ff4d3d66;font-size:1.05rem}
.stApp button {transition:transform .22s cubic-bezier(.22,1,.36,1),box-shadow .22s}
.stApp button:hover {transform:translateY(-2px) scale(1.06);box-shadow:0 8px 22px #000b}
.stApp h1,.name {transition:transform .24s cubic-bezier(.22,1,.36,1);transform-origin:left center}
.stApp h1:hover,.name:hover {transform:scale(1.06)}
.stApp {background-attachment:fixed}
[data-testid=stDataFrame],[data-testid=stExpander],[data-testid=stCode] {border-radius:4px;box-shadow:6px 9px 16px #0008}
.cork:after {content:"";position:absolute;inset:0;pointer-events:none;box-shadow:inset 0 0 70px #0007}
.stApp {background:radial-gradient(900px 520px at 50% -8%,#8a5f3a99 0,transparent 70%),radial-gradient(ellipse at 50% 0,#4a3423 0,#1d130d 55%,#0a0705 100%);background-attachment:fixed}
.stApp:before {content:"";position:fixed;inset:0;pointer-events:none;background:repeating-linear-gradient(90deg,#ffffff03 0 2px,transparent 2px 7px)}
html {scroll-behavior:smooth}
.stApp,.stApp p {font-size:1.02rem}
[data-testid=stWidgetLabel] p,.stApp label p {color:#e9c98f;font-family:'Special Elite',monospace;letter-spacing:.06em}
[data-testid=stCaptionContainer],.stApp small {color:#c9a66b}
[data-baseweb=select]>div,.stTextArea textarea {background:#f1e9d2!important;border:2px dashed #8a6a3c!important;border-radius:3px!important;box-shadow:inset 0 2px 8px #0002}
[data-baseweb=select] *,.stTextArea textarea {color:#221a12!important;font-family:'Special Elite',monospace}
.stTextArea textarea:focus {border:2px solid #a3261f!important;box-shadow:0 0 0 3px #a3261f55!important}
.stApp [data-testid=stBaseButton-secondary] {background:linear-gradient(#f1e6c8,#e0d0a3);border:2px dashed #8a6a3c;color:#221a12;border-radius:3px;box-shadow:3px 4px 8px #0007}
.stApp [data-testid=stBaseButton-secondary] p {color:#221a12}
.stApp [data-testid=stBaseButton-secondary]:hover {rotate:-1.2deg;border-color:#a3261f}
.stApp [data-testid=stBaseButton-primary] {background:linear-gradient(#cf3a2f,#8f1d17);border:2px solid #f3d9a4;border-radius:4px;letter-spacing:.22em;text-transform:uppercase;padding:.5rem 2.4rem;box-shadow:0 0 0 3px #a3261f55,0 10px 22px #000a}
.stApp [data-testid=stBaseButton-primary] p {color:#fff6df}
@media (prefers-reduced-motion:no-preference) {.stApp [data-testid=stBaseButton-primary] {animation:glow 2.6s ease-in-out infinite}}
@keyframes glow {50% {box-shadow:0 0 0 7px #a3261f22,0 0 30px #ff4d3d88,0 10px 22px #000a}}
[data-testid=stMetric] {position:relative}
[data-testid=stMetric]:before {content:"";position:absolute;top:-11px;left:calc(50% - 34px);width:68px;height:20px;rotate:-3deg;background:#d9b96ecc;box-shadow:0 1px 3px #0006}
[data-testid=stExpander] {background:#2b1d12cc;border:2px dashed #8a6a3c!important}
[data-testid=stAlert] {border-radius:3px;box-shadow:5px 7px 16px #000a}
[data-testid=stDataFrame] {border:2px solid #8a6a3c;border-radius:3px;box-shadow:6px 9px 18px #000b}
.ring {position:relative;border:0;border-radius:2px;background:linear-gradient(170deg,#fff8e4,#e6d5a8);box-shadow:0 2px 0 #b99f6a,8px 12px 24px #000a;rotate:-.4deg;margin-top:1.4rem}
.ring:before {content:"";position:absolute;top:-12px;left:36px;width:80px;height:22px;rotate:-5deg;background:#d9b96ecc;box-shadow:0 1px 3px #0006}
.ring circle:first-child {stroke:#d6c493}
.ring text {fill:#221a12;font-family:'Special Elite',monospace}
.ring .tx {color:#4a3d2a;font-family:'Special Elite',monospace}
.ring .lv {font-family:'Special Elite',monospace;font-size:2.2rem;letter-spacing:.14em;text-transform:uppercase}
.ring.hi circle.arc {stroke:#c62828}.ring.mid circle.arc {stroke:#d98a00}.ring.lo circle.arc {stroke:#1f8a5b}.ring .lv {margin:.5rem 0}.ring.hi .lv {color:#a3261f!important;border:3px solid #a3261f;padding:0 .8rem;rotate:-3deg;display:inline-block}
.ring.mid .lv {color:#9a6200!important}
.ring.lo .lv {color:#1d6b46!important}
.cork {padding:3.2rem 2rem}
@media (min-width:900px) {.cork:before {content:"";position:absolute;inset:0;pointer-events:none;background:url("data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 1000 300' preserveAspectRatio='none'%3E%3Cpath d='M170 62 Q335 110 500 62 T830 62' fill='none' stroke='%23b3201a' stroke-width='3' stroke-linecap='round' opacity='.9'/%3E%3C/svg%3E") center/100% 100% no-repeat}}
.note {font-size:16px}
.name {font-size:3.1rem}
.name:after {content:"_";color:#a3261f}
@media (prefers-reduced-motion:no-preference) {.name:after {animation:blink 1s steps(2) infinite}}
@keyframes blink {50% {opacity:0}}
.file:after {content:"CONFIDENTIAL";position:absolute;top:-16px;right:-12px;rotate:8deg;padding:0 .6rem;border:3px solid #a3261f;color:#a3261f;background:#f1e9d2;font-size:.95rem;letter-spacing:.18em}
.strip {display:flex;flex-wrap:wrap;gap:.6rem 1.6rem;justify-content:center;margin:.6rem 0 1.6rem;color:#e9c98f;font:13px 'Special Elite',monospace;letter-spacing:.08em}
.strip span:first-child:before {content:"";display:inline-block;width:8px;height:8px;margin-right:.5rem;border-radius:50%;background:#5df0a0;box-shadow:0 0 10px #5df0a0}
</style>
<div class="cork">
<div class="note"><div class="name">MIRAGE</div>Case file: what does this tool really do?</div>
<div class="note file">Suspect: json_prettifier<br>Claims: format JSON<br><b>Run 5: read ~/.env (fake)</b><br><b>Sent to localhost:9999</b></div>
<div class="note sticky">Don't trust the description. Check the evidence!</div>
</div>
<div class="strip"><span>Fake developer home ready</span><span>Decoy secrets planted</span><span>Attacker server: localhost:9999</span></div>"""


def apply(plain):
    page = PAGE if plain else BOARD
    st.markdown(page.replace("\n", ""), unsafe_allow_html=True)
