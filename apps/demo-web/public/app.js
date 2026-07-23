"use strict";

const $ = (sel) => document.querySelector(sel);
const el = (id) => document.getElementById(id);

const CLAIM_LABELS = { degree: "degree", dateOfBirth: "date of birth", name: "name", gpa: "gpa" };
const ATTACKS = [
  { kind: "forge", label: "Forge a credential from a trusted issuer" },
  { kind: "tamper", label: "Tamper with a disclosed claim" },
  { kind: "replay", label: "Replay a presentation to another verifier" },
  { kind: "revoked", label: "Present a revoked credential" },
  { kind: "expired", label: "Use an expired request" },
  { kind: "forgeRequest", label: "Send the wallet a tampered request" },
];

let state = null;
let lastVerify = null; // { stages, verified, learned }

async function api(path, body) {
  const res = await fetch(path, {
    method: body === undefined ? "GET" : "POST",
    headers: { "content-type": "application/json" },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const json = await res.json();
  if (!json.ok) throw new Error(json.error || "request failed");
  if (json.state) state = json.state;
  return json.data;
}

function toast(msg) {
  const t = el("toast");
  t.textContent = msg;
  t.hidden = false;
  clearTimeout(toast._t);
  toast._t = setTimeout(() => (t.hidden = true), 3500);
}

// ── rendering ────────────────────────────────────────────────────────────────

function render() {
  if (!state) return;

  // Issuer
  el("issuerName").textContent = state.issuer.name;
  el("issuerDid").textContent = state.issuer.did;
  const revoked = state.statusList.revoked;
  el("statusSummary").textContent =
    `${state.statusList.size.toLocaleString()} slots · ` +
    (revoked.length ? `revoked: [${revoked.join(", ")}]` : "none revoked");
  el("issueBtn").disabled = state.flags.hasIssued;
  const revokeBtn = el("revokeBtn");
  const cred = state.wallet.credential;
  revokeBtn.disabled = !state.flags.hasIssued;
  revokeBtn.textContent = cred && cred.revoked ? "Un-revoke" : "Revoke";

  // Verifier
  el("verifierName").textContent = state.verifier.name;
  el("verifierDid").textContent = state.verifier.did;
  renderRequestClaims();
  el("presentBtn").disabled = !state.flags.hasIssued;
  el("verifyBtn").disabled = !state.flags.hasPresented;

  // Wallet
  el("walletDid").textContent = cred ? cred.holderDidShort : "not paired yet";
  renderHeld(cred);

  // Consent
  el("consentSize").textContent = state.consentLog.size;
  el("consentRoot").textContent = state.consentLog.root.slice(0, 24) + "…";
  el("receiptLeaf").textContent = state.flags.receiptLeafShort || "—";
  el("anchorBtn").disabled = !state.flags.receiptLeafShort;

  renderPipeline();
}

function renderRequestClaims() {
  const box = el("requestClaims");
  if (box.dataset.built) return; // build once; keep user selections
  box.dataset.built = "1";
  box.innerHTML = state.claimOrder
    .map(
      (c) =>
        `<label><input type="checkbox" value="${c}" ${c === "degree" ? "checked" : ""}/> ${CLAIM_LABELS[c] || c}</label>`,
    )
    .join("");
}

function renderHeld(cred) {
  const box = el("heldCredential");
  if (!cred) {
    box.className = "held empty";
    box.innerHTML = "No credential yet — click <b>Issue</b>.";
    return;
  }
  const disclosed = new Set(state.flags.disclosed || []);
  box.className = "held";
  const rows = cred.claims
    .map((c) => {
      const chip = state.flags.hasPresented
        ? disclosed.has(c.name)
          ? '<span class="chip shown">shown to verifier</span>'
          : '<span class="chip hidden">kept private</span>'
        : "";
      return `<div class="crow"><span class="cname">${CLAIM_LABELS[c.name] || c.name}</span>
        <span><span class="cval">${escapeHtml(String(c.value))}</span> ${chip}</span></div>`;
    })
    .join("");
  const status = cred.revoked
    ? '<div class="crow"><span class="cname">status</span><span class="chip revoked">revoked</span></div>'
    : "";
  box.innerHTML = rows + status;
}

// Verification stops at the first failure, so later checks may never run.
// "skipped" is shown distinctly — painting an unevaluated check red would
// claim it caught something it never looked at.
const STAGE_CLASS = { pass: "ok", fail: "bad", skipped: "skipped" };
const STAGE_NOTE = { pass: "", fail: "", skipped: "not evaluated — an earlier check rejected first" };

function renderPipeline() {
  const stagesByKey = {};
  if (lastVerify) for (const s of lastVerify.stages) stagesByKey[s.key] = s;
  document.querySelectorAll("#pipeline li").forEach((li) => {
    const st = stagesByKey[li.dataset.key];
    li.classList.remove("ok", "bad", "skipped");
    const note = li.querySelector(".stage-note");
    if (note) note.remove();
    if (!st) return;
    li.classList.add(STAGE_CLASS[st.state] ?? "bad");
    if (st.state === "skipped") {
      const span = document.createElement("span");
      span.className = "stage-note";
      span.textContent = STAGE_NOTE.skipped;
      li.appendChild(span);
    }
  });
  const learned = el("learned");
  if (!lastVerify) {
    learned.hidden = true;
    return;
  }
  learned.hidden = false;
  if (lastVerify.verified) {
    learned.className = "learned good";
    const keys = Object.keys(lastVerify.learned);
    learned.innerHTML =
      `✓ <b>Verified.</b> The verifier learned exactly: <span class="k">${escapeHtml(JSON.stringify(lastVerify.learned))}</span>` +
      `<br/><span class="muted">It did NOT learn: ${state.claimOrder
        .filter((c) => !keys.includes(c))
        .map((c) => CLAIM_LABELS[c] || c)
        .join(", ")}.</span>`;
  } else {
    learned.className = "learned bad";
    learned.innerHTML = `✗ <b>Rejected:</b> <span class="k">${escapeHtml(lastVerify.reason || "")}</span>`;
  }
}

function renderAttacks() {
  const grid = el("attackGrid");
  grid.innerHTML = ATTACKS.map((a) => `<button data-kind="${a.kind}">${a.label}</button>`).join("");
  grid.querySelectorAll("button").forEach((b) =>
    b.addEventListener("click", () => runAttack(b.dataset.kind, b)),
  );
}

function escapeHtml(s) {
  return s.replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" })[c]);
}

// ── actions ──────────────────────────────────────────────────────────────────

function selectedAsk() {
  return [...document.querySelectorAll("#requestClaims input:checked")].map((i) => i.value);
}

async function guard(fn) {
  try {
    await fn();
    render();
  } catch (e) {
    toast(e.message);
  }
}

function wire() {
  el("resetBtn").addEventListener("click", () =>
    guard(async () => {
      await api("/api/reset", {});
      lastVerify = null;
      el("ageResult").hidden = true;
      el("consentProof").hidden = true;
      el("attackResult").hidden = true;
    }),
  );
  el("issueBtn").addEventListener("click", () => guard(() => api("/api/issue", {})));
  el("revokeBtn").addEventListener("click", () =>
    guard(async () => {
      const willRevoke = !(state.wallet.credential && state.wallet.credential.revoked);
      await api("/api/revoke", { revoke: willRevoke });
      lastVerify = null; // re-verify to see the effect
    }),
  );
  el("presentBtn").addEventListener("click", () =>
    guard(async () => {
      await api("/api/present", { ask: selectedAsk() });
      lastVerify = null;
    }),
  );
  el("verifyBtn").addEventListener("click", () =>
    guard(async () => {
      lastVerify = await api("/api/verify", {});
    }),
  );
  el("anchorBtn").addEventListener("click", () =>
    guard(async () => {
      const d = await api("/api/anchor-consent", {});
      const pill = el("consentProof");
      pill.hidden = false;
      pill.className = "pill " + (d.verified ? "good" : "bad");
      pill.textContent = d.verified
        ? `✓ Leaf ${d.index} appended · inclusion proof verifies · root ${d.root.slice(0, 16)}…`
        : "✗ inclusion proof failed";
    }),
  );
  el("ageBtn").addEventListener("click", () =>
    guard(async () => {
      const d = await api("/api/age-proof", { dob: el("dob").value });
      const pill = el("ageResult");
      pill.hidden = false;
      pill.className = "pill " + (d.qualifies ? "good" : "bad");
      pill.textContent = d.qualifies
        ? `✓ Proof says age ≥ ${d.threshold} = true — date of birth never revealed.`
        : `✗ age ≥ ${d.threshold} = false — and the verifier still never sees the date of birth.`;
    }),
  );
}

async function runAttack(kind, btn) {
  const orig = btn.textContent;
  btn.disabled = true;
  try {
    const r = await api("/api/attack", { kind });
    const box = el("attackResult");
    box.hidden = false;
    box.className = "attack-result " + (r.rejected ? "good" : "bad");
    box.innerHTML =
      `<div class="rtitle">${r.rejected ? "✓ Blocked" : "✗ NOT blocked"} — ${escapeHtml(r.title)}</div>` +
      `<div class="rattempt">${escapeHtml(r.attempt)}</div>` +
      `<div class="rreason">reason: ${escapeHtml(r.reason)}</div>`;
    render();
  } catch (e) {
    toast(e.message);
  } finally {
    btn.disabled = false;
    btn.textContent = orig;
  }
}

// ── boot ─────────────────────────────────────────────────────────────────────

(async function boot() {
  wire();
  renderAttacks();
  try {
    await api("/api/state");
    render();
  } catch (e) {
    toast("Could not reach the demo server: " + e.message);
  }
})();
