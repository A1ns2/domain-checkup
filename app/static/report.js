// Loads the AI summary after the report, so the results never wait for the model
const section = document.getElementById("summary");
const text = document.getElementById("summary-text");

async function loadSummary() {
  const url = "/explanation?domain=" + encodeURIComponent(section.dataset.domain);
  try {
    const response = await fetch(url, { method: "POST" });
    if (!response.ok) throw new Error(response.status);
    // textContent, so an answer from the model can never become HTML
    const answer = await response.json();
    text.textContent = answer.summary;
    document.getElementById("summary-note").hidden = !answer.by_ai;
  } catch {
    text.textContent = "There is no summary for this report. The results below are complete without it.";
  }
}

loadSummary();
