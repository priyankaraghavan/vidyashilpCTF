/* Vidyashilp CTF — shared logic (progress, flag checking, proof codes).
   Flags are stored only as SHA-256 hashes, so reading this file won't give them away. */

const CTF = {
  title: "Vidyashilp CTF", salt: "thursday-ctf-2026", storeKey: "cyber-ctf-progress-v1",
  // Fill these in to let students submit their proof code to a Google Form (see README "Collect results").
  // Leave form.url empty to hide the submit button.
  form: {
    url: "https://docs.google.com/forms/d/e/1FAIpQLSf1m4U-3Uv7gb_k-LiVQ0mmyZh2ppIDmVs3bgsI2cdfO_YHrQ/viewform",
    nameField: "entry.1209526896",
    codeField: "entry.1343443929"
  }
};

const LEVELS = [
  { id: 1, title: "Look Closer",        file: "level1.html", points: 50,  skill: "Page source",     hash: "84f06ef65d18f4be97bb1d58844154f96b6628cb48b6d986e0476aab37a072b1" },
  { id: 2, title: "Hidden in Plain Sight", file: "level2.html", points: 50,  skill: "Hidden text",  hash: "52761b8813f3faede4925c7054e3abc41730bc854fe54815858f807c964c61a6" },
  { id: 3, title: "Strange Letters",     file: "level3.html", points: 100, skill: "Base64",          hash: "885470aff19920c1471b2b332e579eb705bb7ea5efea6a869737ed5a46cd2171" },
  { id: 4, title: "Caesar's Secret",     file: "level4.html", points: 100, skill: "Ciphers",         hash: "f386e9838550c6f4e95920c771ce1f3a0fb9154158578dc898da119bf43c9618" },
  { id: 5, title: "Developer Whispers",  file: "level5.html", points: 150, skill: "Browser console", hash: "6519a39428318249bc97f22cb45894d1bc579c8b08f3ad03dd89deaeec653571" },
  { id: 6, title: "Cookie Jar",          file: "level6.html", points: 150, skill: "Cookies",         hash: "0baed501b5f8b144f9117f83dd255a4c5b2397ebbc7188dc2b8a12a6887b367d" },
  { id: 7, title: "No Robots Allowed",   file: "level7.html", points: 200, skill: "robots.txt",      hash: "298740ce5f1824505ed9912e011a336b9e19113df03e854dfa5740251e312cbb" },
  { id: 8, title: "Admin Login",         file: "level8.html", points: 250, skill: "Client-side trust", hash: "b501544d3d747574bdfbfc35021c20145b7c827dcaa8d27ff1e1b1941d979478" }
];

/* ---------- SHA-256 (pure JS, works everywhere incl. file://) ---------- */
function sha256(msg) {
  const rotr = (v, n) => (v >>> n) | (v << (32 - n));
  const H = [], K = [];
  const isPrime = x => { for (let i = 2; i * i <= x; i++) if (x % i === 0) return false; return true; };
  for (let n = 2, c = 0; c < 64; n++) {
    if (isPrime(n)) {
      if (c < 8) H[c] = (Math.pow(n, 1 / 2) * 4294967296) | 0;
      K[c] = (Math.pow(n, 1 / 3) * 4294967296) | 0;
      c++;
    }
  }
  const bytes = Array.from(new TextEncoder().encode(msg));
  const bitLen = bytes.length * 8;
  bytes.push(0x80);
  while (bytes.length % 64 !== 56) bytes.push(0);
  const hi = Math.floor(bitLen / 4294967296), lo = bitLen >>> 0;
  for (let i = 3; i >= 0; i--) bytes.push((hi >>> (i * 8)) & 255);
  for (let i = 3; i >= 0; i--) bytes.push((lo >>> (i * 8)) & 255);
  const W = new Array(64);
  for (let off = 0; off < bytes.length; off += 64) {
    for (let i = 0; i < 16; i++)
      W[i] = (bytes[off + 4 * i] << 24) | (bytes[off + 4 * i + 1] << 16) | (bytes[off + 4 * i + 2] << 8) | bytes[off + 4 * i + 3];
    for (let i = 16; i < 64; i++) {
      const s0 = rotr(W[i - 15], 7) ^ rotr(W[i - 15], 18) ^ (W[i - 15] >>> 3);
      const s1 = rotr(W[i - 2], 17) ^ rotr(W[i - 2], 19) ^ (W[i - 2] >>> 10);
      W[i] = (W[i - 16] + s0 + W[i - 7] + s1) | 0;
    }
    let [a, b, c, d, e, f, g, h] = H;
    for (let i = 0; i < 64; i++) {
      const S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
      const ch = (e & f) ^ (~e & g);
      const t1 = (h + S1 + ch + K[i] + W[i]) | 0;
      const S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const t2 = (S0 + maj) | 0;
      h = g; g = f; f = e; e = (d + t1) | 0; d = c; c = b; b = a; a = (t1 + t2) | 0;
    }
    H[0] = (H[0] + a) | 0; H[1] = (H[1] + b) | 0; H[2] = (H[2] + c) | 0; H[3] = (H[3] + d) | 0;
    H[4] = (H[4] + e) | 0; H[5] = (H[5] + f) | 0; H[6] = (H[6] + g) | 0; H[7] = (H[7] + h) | 0;
  }
  return H.map(x => (x >>> 0).toString(16).padStart(8, "0")).join("");
}

/* ---------- Progress (saved in this browser) ---------- */
let memoryStore = null;
function loadProgress() {
  try {
    const raw = localStorage.getItem(CTF.storeKey);
    if (raw) return JSON.parse(raw);
  } catch (e) { if (memoryStore) return memoryStore; }
  return memoryStore || { name: "", solved: {} };
}
function saveProgress(p) {
  memoryStore = p;
  try { localStorage.setItem(CTF.storeKey, JSON.stringify(p)); } catch (e) { /* private mode: keep in memory */ }
}
function totalScore(p) {
  return LEVELS.filter(l => p.solved[l.id]).reduce((s, l) => s + l.points, 0);
}
function maxScore() { return LEVELS.reduce((s, l) => s + l.points, 0); }

function proofCode(name, ids) {
  const clean = (name || "").trim().toLowerCase();
  const list = [...ids].map(Number).sort((a, b) => a - b).join(",");
  return sha256(clean + "|" + list + "|" + CTF.salt).slice(0, 8).toUpperCase();
}

/* ---------- Shared header ---------- */
function renderHeader() {
  const el = document.getElementById("site-header");
  if (!el) return;
  const p = loadProgress();
  const inSub = document.body.dataset.depth === "1";
  const home = inSub ? "../index.html" : "index.html";
  el.innerHTML = `
    <a class="brand" href="${home}"><span class="prompt">&gt;_</span> ${CTF.title}</a>
    <div class="score-pill" title="Your score">⚑ <strong id="score-now">${totalScore(p)}</strong> / ${maxScore()} pts</div>`;
}
function refreshScore() {
  const s = document.getElementById("score-now");
  if (s) s.textContent = totalScore(loadProgress());
}

/* ---------- Flag submission box on each level ---------- */
function renderFlagBox() {
  const box = document.getElementById("flag-box");
  if (!box) return;
  const id = Number(document.body.dataset.level);
  const level = LEVELS.find(l => l.id === id);
  const p = loadProgress();
  const next = LEVELS.find(l => l.id === id + 1);
  const nextLink = next ? `<a class="btn" href="${next.file}">Next level →</a>` : `<a class="btn" href="index.html">Back to all levels →</a>`;

  if (p.solved[id]) {
    box.innerHTML = `<div class="solved">✅ Solved! +${level.points} points. ${nextLink}</div>`;
    return;
  }
  box.innerHTML = `
    <form id="flag-form" autocomplete="off">
      <label for="flag-input">Found the flag? Paste it here:</label>
      <div class="row">
        <input id="flag-input" type="text" placeholder="FLAG{...}" spellcheck="false">
        <button type="submit">Submit</button>
      </div>
      <p id="flag-msg" class="msg" role="status"></p>
    </form>`;
  document.getElementById("flag-form").addEventListener("submit", ev => {
    ev.preventDefault();
    const guess = document.getElementById("flag-input").value.trim();
    const msg = document.getElementById("flag-msg");
    if (!guess) { msg.textContent = "Type a flag first."; msg.className = "msg warn"; return; }
    if (sha256(guess) === level.hash) {
      const prog = loadProgress();
      prog.solved[id] = Date.now();
      saveProgress(prog);
      refreshScore();
      box.innerHTML = `<div class="solved pop">🎉 Correct! +${level.points} points. ${nextLink}</div>`;
    } else {
      msg.textContent = guess.startsWith("FLAG{") ? "Not quite. Check for typos (flags are case-sensitive)." : "Flags look like FLAG{something}. Keep digging!";
      msg.className = "msg bad";
    }
  });
}

/* ---------- Home page: level grid + name + proof code ---------- */
function renderHome() {
  const grid = document.getElementById("levels");
  if (!grid) return;
  const p = loadProgress();

  grid.innerHTML = LEVELS.map(l => `
    <a class="card ${p.solved[l.id] ? "done" : ""}" href="${l.file}">
      <div class="card-top"><span class="lvl">Level ${l.id}</span><span class="pts">${l.points} pts</span></div>
      <h3>${l.title}</h3>
      <p class="skill">${l.skill}</p>
      <span class="status">${p.solved[l.id] ? "✅ Solved" : "Not solved yet"}</span>
    </a>`).join("");

  const nameInput = document.getElementById("player-name");
  nameInput.value = p.name || "";
  nameInput.addEventListener("input", () => {
    const prog = loadProgress();
    prog.name = nameInput.value;
    saveProgress(prog);
    renderProof();
  });
  renderProof();
}

function renderProof() {
  const out = document.getElementById("proof");
  if (!out) return;
  const p = loadProgress();
  const ids = Object.keys(p.solved);
  if (!ids.length) { out.innerHTML = `<p class="muted">Solve a level and your proof code will appear here.</p>`; return; }
  if (!p.name.trim()) { out.innerHTML = `<p class="muted">Type your name above to get your proof code.</p>`; return; }
  const code = proofCode(p.name, ids);
  out.innerHTML = `
    <div class="proof-card">
      <div><span class="muted">Name</span><strong>${escapeHtml(p.name.trim())}</strong></div>
      <div><span class="muted">Score</span><strong>${totalScore(p)} / ${maxScore()}</strong></div>
      <div><span class="muted">Levels</span><strong>${ids.length} of ${LEVELS.length}</strong></div>
      <div><span class="muted">Proof code</span><strong class="code">${code}</strong></div>
    </div>
    ${submitLink(p.name, code)}`;
}

function submitLink(name, code) {
  if (!CTF.form.url) return "";
  const params = new URLSearchParams();
  params.set(CTF.form.nameField, name.trim());
  params.set(CTF.form.codeField, code);
  return `<p style="margin-top:0.9rem"><a class="btn" target="_blank" rel="noopener" href="${CTF.form.url}?${params.toString()}">Submit to Priyanka →</a></p>`;
}

function escapeHtml(s) {
  return s.replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}

document.addEventListener("DOMContentLoaded", () => {
  renderHeader();
  renderFlagBox();
  renderHome();
});
