"use strict";
const fileInput = document.getElementById("file");
const dropZone = document.getElementById("dropzone");
const scanForm = document.getElementById("scan-form");
const errorBox = document.getElementById("error");
const button = document.getElementById("scan-button");
const results = document.getElementById("results");
const rows = document.getElementById("result-rows");
const statusFilter = document.getElementById("status-filter");
let currentReport = null;

function showError(message) { errorBox.hidden = false; errorBox.textContent = message; }
function escapeHtml(value) { return String(value ?? "").replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;","\"":"&quot;","'":"&#39;"}[c])); }
function setSelectedFile(file) {
  if (!file) return;
  const transfer = new DataTransfer();
  transfer.items.add(file);
  fileInput.files = transfer.files;
  document.getElementById("upload-title").textContent = file.name;
  document.getElementById("upload-detail").textContent = `${(file.size / 1024).toFixed(1)} KiB · Ready to analyze`;
}
fileInput.addEventListener("change", () => setSelectedFile(fileInput.files[0]));
dropZone.addEventListener("keydown", event => { if (event.key === "Enter" || event.key === " ") { event.preventDefault(); fileInput.click(); } });
["dragenter", "dragover"].forEach(ev => dropZone.addEventListener(ev, event => { event.preventDefault(); dropZone.classList.add("dragging"); }));
["dragleave", "drop"].forEach(ev => dropZone.addEventListener(ev, event => { event.preventDefault(); dropZone.classList.remove("dragging"); }));
dropZone.addEventListener("drop", event => setSelectedFile(event.dataTransfer.files[0]));

function render() {
  if (!currentReport) return;
  results.hidden = false;
  document.getElementById("scan-filename").textContent = `${currentReport.filename} · ${currentReport.resource_count} resources · ${currentReport.findings.length} checks`;
  document.getElementById("disclaimer").textContent = currentReport.disclaimer;
  const summary = currentReport.summary;
  const summaryItems = [["FAIL", "Failed checks", "bad"], ["REVIEW", "Manual review", "warn"], ["PASS", "Passed checks", "good"], ["NOT_APPLICABLE", "Not applicable", ""]];
  document.getElementById("result-summary").innerHTML = summaryItems.map(([key, label, cls]) => `<div class="result-tile ${cls}"><span>${label.toUpperCase()}</span><strong>${summary[key] ?? 0}</strong></div>`).join("");
  const visible = currentReport.findings.filter(item => statusFilter.value === "ALL" || item.status === statusFilter.value);
  if (!visible.length) { rows.innerHTML = '<tr><td colspan="5">No checks match this filter.</td></tr>'; return; }
  rows.innerHTML = visible.map(item => `<tr>
    <td><span class="status-label status-${item.status}">${item.status}</span></td>
    <td><strong>${escapeHtml(item.rule_id)}</strong><div class="finding-note">${escapeHtml(item.category)}</div></td>
    <td><strong>${escapeHtml(item.resource_id)}</strong><div class="finding-note">${escapeHtml(item.resource_type)}</div></td>
    <td>${escapeHtml(item.severity)}</td>
    <td><strong>${escapeHtml(item.title)}</strong><div class="finding-note">${escapeHtml(item.message)}</div>${item.status === "FAIL" || item.status === "REVIEW" ? `<div class="finding-note"><b>Suggested fix:</b> ${escapeHtml(item.recommendation)}</div>` : ""}<div class="finding-note">${escapeHtml(item.path)}</div></td>
  </tr>`).join("");
}
statusFilter.addEventListener("change", render);
scanForm.addEventListener("submit", async event => {
  event.preventDefault();
  errorBox.hidden = true;
  results.hidden = true;
  if (!fileInput.files.length) { showError("Please choose a .yaml, .yml, or .json template."); return; }
  button.disabled = true; button.textContent = "Scanning…";
  try {
    const form = new FormData(); form.append("file", fileInput.files[0]);
    const response = await fetch("/api/scan", {method: "POST", body: form});
    const result = await response.json();
    if (!response.ok) throw new Error(typeof result.detail === "string" ? result.detail : "The template could not be scanned.");
    currentReport = result;
    statusFilter.value = "ALL";
    render();
    results.scrollIntoView({behavior: "smooth", block: "start"});
  } catch (error) { showError(error.message); }
  finally { button.disabled = false; button.textContent = "Run security scan →"; }
});
function download(name, contents, mime) {
  const blob = new Blob([contents], {type: mime});
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a"); link.href = url; link.download = name; link.click();
  setTimeout(() => URL.revokeObjectURL(url), 500);
}
document.getElementById("download-json").addEventListener("click", () => {
  if (currentReport) download("scan-results.json", JSON.stringify(currentReport, null, 2) + "\n", "application/json");
});
document.getElementById("download-csv").addEventListener("click", async () => {
  if (!currentReport || !fileInput.files.length) return;
  const form = new FormData(); form.append("file", fileInput.files[0]);
  try {
    const response = await fetch("/api/scan?format=csv", {method:"POST", body:form});
    if (!response.ok) throw new Error("CSV export failed.");
    download("scan-results.csv", await response.text(), "text/csv");
  } catch (error) { showError(error.message); }
});
