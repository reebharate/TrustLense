const contentInput = document.getElementById("content");
const senderInput = document.getElementById("sender");
const contextSelect = document.getElementById("context");
const rewriteToneSelect = document.getElementById("rewrite-tone");
const analyzeButton = document.getElementById("analyze-button");
const rewriteButton = document.getElementById("rewrite-button");
const clearButton = document.getElementById("clear-button");
const copyRewriteButton = document.getElementById("copy-rewrite-button");
const formStatus = document.getElementById("form-status");
const verdictLabel = document.getElementById("verdict-label");
const verdictSummary = document.getElementById("verdict-summary");
const verdictBadge = document.getElementById("verdict-badge");
const scoreGrid = document.getElementById("score-grid");
const tacticList = document.getElementById("tactic-list");
const entityList = document.getElementById("entity-list");
const recommendationsBox = document.getElementById("recommendations");
const timelineBox = document.getElementById("timeline");
const rewriteOutput = document.getElementById("rewrite-output");
const scenarioGrid = document.getElementById("scenario-grid");
const heroVerdict = document.getElementById("hero-verdict");
const heroSummary = document.getElementById("hero-summary");
const heroBadge = document.getElementById("hero-badge");
const heroScamBar = document.getElementById("hero-scam-bar");
const heroPrivacyBar = document.getElementById("hero-privacy-bar");
const heroCoercionBar = document.getElementById("hero-coercion-bar");

const defaultRewriteText = "A safer response draft will appear here after you prepare one.";

async function api(path, payload = {}, method = "POST") {
  const options = { method, headers: {} };
  if (method !== "GET") {
    options.headers["Content-Type"] = "application/json";
    options.body = JSON.stringify(payload);
  }
  const response = await fetch(path, options);
  return response.json();
}

function scoreCard(label, value) {
  const displayValue = typeof value === "number" ? `${value}%` : value;
  return `<article aria-label="${label} ${displayValue}"><span>${label}</span><strong>${displayValue}</strong></article>`;
}

function getRiskTone(label) {
  const normalized = label.toLowerCase();
  if (normalized.includes("high")) {
    return ["risk-high", "High risk"];
  }
  if (normalized.includes("elevated")) {
    return ["risk-medium", "Elevated risk"];
  }
  return ["risk-low", "Lower risk"];
}

function setBadge(element, label) {
  const [toneClass, text] = getRiskTone(label);
  element.className = `risk-badge ${toneClass}`;
  element.textContent = text;
}

function setStatus(message) {
  formStatus.textContent = message;
}

function setButtonState(button, isBusy, idleText, busyText) {
  button.disabled = isBusy;
  button.textContent = isBusy ? busyText : idleText;
}

function renderSignals(tactics) {
  tacticList.innerHTML = tactics.length
    ? tactics.map((tactic) => `<div class="chip">${tactic.name} | ${tactic.strength}%</div>`).join("")
    : `<div class="chip neutral-chip">No major tactic patterns were triggered.</div>`;
}

function renderEntities(entities) {
  entityList.innerHTML = entities.length
    ? entities
        .map(
          (entity) => `
            <div class="entity-item">
              <strong>${entity.type}</strong>
              <span>${entity.value}</span>
            </div>
          `
        )
        .join("")
    : `<div class="entity-empty">No sender, link, or monetary markers were extracted.</div>`;
}

function renderRecommendations(recommendations) {
  recommendationsBox.innerHTML = `
    <ul>${recommendations.map((item) => `<li>${item}</li>`).join("")}</ul>
  `;
}

function renderTimeline(timeline) {
  timelineBox.innerHTML = timeline
    .map(
      (item) => `
        <div class="timeline-item">
          <strong>${item.title}</strong>
          <p>${item.detail}</p>
        </div>
      `
    )
    .join("");
}

function resetAssessmentView() {
  verdictLabel.textContent = "Ready for review";
  verdictSummary.textContent = "The engine will return a structured safety verdict, risk scoring, and response guidance.";
  verdictBadge.className = "risk-badge risk-neutral";
  verdictBadge.textContent = "Awaiting input";

  heroBadge.className = "risk-badge risk-neutral";
  heroBadge.textContent = "Awaiting review";
  heroVerdict.textContent = "No content reviewed yet";
  heroSummary.textContent = "Submit content or load a reference example to generate an assessment.";
  heroScamBar.style.width = "0%";
  heroPrivacyBar.style.width = "0%";
  heroCoercionBar.style.width = "0%";

  scoreGrid.innerHTML = [
    scoreCard("Overall", "--"),
    scoreCard("Scam", "--"),
    scoreCard("Privacy", "--"),
    scoreCard("Coercion", "--"),
  ].join("");
  tacticList.innerHTML = `<div class="chip neutral-chip">No analysis has been run yet.</div>`;
  entityList.innerHTML = `<div class="entity-empty">Entities will appear after analysis.</div>`;
  recommendationsBox.innerHTML = `<p class="muted">Guidance will appear after the content is analyzed.</p>`;
  timelineBox.innerHTML = `
    <div class="timeline-item">
      <strong>Awaiting input</strong>
      <p>The workflow trace will populate once content is submitted.</p>
    </div>
  `;
}

function renderAnalysis(data) {
  if (data.error) {
    verdictLabel.textContent = "Unable to analyze content";
    verdictSummary.textContent = data.error;
    verdictBadge.className = "risk-badge risk-neutral";
    verdictBadge.textContent = "Review needed";
    setStatus("Add content to continue.");
    return;
  }

  verdictLabel.textContent = `${data.verdict.label} | ${Math.round(data.confidence * 100)}% confidence`;
  verdictSummary.textContent = `${data.verdict.summary} ${data.model_card.strength}`;
  setBadge(verdictBadge, data.verdict.label);
  setBadge(heroBadge, data.verdict.label);

  heroVerdict.textContent = data.verdict.label;
  heroSummary.textContent = data.verdict.summary;
  heroScamBar.style.width = `${data.risk_breakdown.scam_probability}%`;
  heroPrivacyBar.style.width = `${data.risk_breakdown.privacy_exposure}%`;
  heroCoercionBar.style.width = `${data.risk_breakdown.coercion_intensity}%`;

  scoreGrid.innerHTML = [
    scoreCard("Overall", data.risk_breakdown.overall),
    scoreCard("Scam", data.risk_breakdown.scam_probability),
    scoreCard("Privacy", data.risk_breakdown.privacy_exposure),
    scoreCard("Coercion", data.risk_breakdown.coercion_intensity),
    scoreCard("Finance", data.risk_breakdown.financial_risk),
    scoreCard("Impersonation", data.risk_breakdown.impersonation_risk),
  ].join("");

  renderSignals(data.tactics);
  renderEntities(data.suspicious_entities || []);
  renderRecommendations(data.recommendations);
  renderTimeline(data.timeline);
  setStatus("Assessment complete.");
}

async function runAnalysis() {
  const content = contentInput.value.trim();
  if (!content) {
    setStatus("Paste content to analyze.");
    contentInput.focus();
    return null;
  }

  setButtonState(analyzeButton, true, "Analyze Content", "Analyzing...");
  setStatus("Running assessment...");

  try {
    const data = await api("/api/analyze", {
      content,
      context: contextSelect.value,
      sender: senderInput.value.trim(),
    });
    renderAnalysis(data);
    return data;
  } finally {
    setButtonState(analyzeButton, false, "Analyze Content", "Analyzing...");
  }
}

async function generateRewrite() {
  const content = contentInput.value.trim();
  if (!content) {
    setStatus("Paste content before preparing a response.");
    contentInput.focus();
    return;
  }

  setButtonState(rewriteButton, true, "Prepare Safe Response", "Preparing...");
  setStatus("Generating safer response draft...");

  try {
    const data = await api("/api/rewrite", { content, tone: rewriteToneSelect.value });
    rewriteOutput.textContent = data.error
      ? data.error
      : `${data.safe_version}\n\nSuggested response:\n${data.response_template}`;
    copyRewriteButton.disabled = Boolean(data.error);
    setStatus(data.error ? "Unable to prepare response." : "Safer response draft is ready.");
  } finally {
    setButtonState(rewriteButton, false, "Prepare Safe Response", "Preparing...");
  }
}

async function copyRewrite() {
  const text = rewriteOutput.textContent.trim();
  if (!text || text === defaultRewriteText) {
    setStatus("Prepare a response draft before copying.");
    return;
  }

  try {
    await navigator.clipboard.writeText(text);
    setStatus("Safe response copied to clipboard.");
  } catch (error) {
    setStatus("Copy was not available in this browser session.");
  }
}

function clearForm() {
  contentInput.value = "";
  senderInput.value = "";
  contextSelect.value = "message";
  rewriteToneSelect.value = "professional";
  rewriteOutput.textContent = defaultRewriteText;
  copyRewriteButton.disabled = true;
  resetAssessmentView();
  setStatus("Form cleared.");
  contentInput.focus();
}

async function loadScenarioIntoForm(scenario) {
  contentInput.value = scenario.content;
  senderInput.value = scenario.sender;
  contextSelect.value = scenario.context;
  rewriteToneSelect.value = "professional";
  setStatus("Reference example loaded.");
  document.querySelector(".analyzer").scrollIntoView({ behavior: "smooth", block: "start" });
  await runAnalysis();
  await generateRewrite();
}

async function loadScenarios() {
  const data = await api("/api/demo-scenarios", {}, "GET");
  scenarioGrid.innerHTML = data.scenarios
    .map(
      (scenario, index) => `
        <article class="scenario-card">
          <span>Case ${index + 1}</span>
          <h4>${scenario.title}</h4>
          <p>${scenario.content}</p>
          <button class="secondary-button" data-scenario="${index}">Open Example</button>
        </article>
      `
    )
    .join("");

  document.querySelectorAll("[data-scenario]").forEach((button) => {
    button.addEventListener("click", () => loadScenarioIntoForm(data.scenarios[Number(button.dataset.scenario)]));
  });
}

analyzeButton.addEventListener("click", runAnalysis);
rewriteButton.addEventListener("click", generateRewrite);
clearButton.addEventListener("click", clearForm);
copyRewriteButton.addEventListener("click", copyRewrite);
document.getElementById("load-demo").addEventListener("click", async () => {
  const firstScenarioButton = document.querySelector("[data-scenario='0']");
  if (firstScenarioButton) {
    firstScenarioButton.click();
    return;
  }
  await loadScenarios();
  document.querySelector("[data-scenario='0']")?.click();
});
document.getElementById("analyze-now").addEventListener("click", () => {
  document.querySelector(".analyzer").scrollIntoView({ behavior: "smooth", block: "start" });
});

resetAssessmentView();
loadScenarios();
