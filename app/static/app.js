(() => {
  const $ = (id) => document.getElementById(id);
  const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  const ICON = { High: "\u25B2", Medium: "\u25C6", Low: "\u25CF" };

  const verification = (f) =>
    f.origin === "detector" ? "Found by security scanner"
    : f.quote_verified ? "Quote verified in source" : "Warning: quote not found in source";

  const flagHtml = (f) => `
    <article class="card ${esc(f.severity)}">
      <h3>${esc(f.clause_ref)} <span class="sev ${esc(f.severity)}">${ICON[f.severity] || ""} ${esc(f.severity)} severity</span></h3>
      <p><strong>Playbook rule:</strong> ${esc(f.playbook_rule_id)} &middot; ${verification(f)}</p>
      <blockquote>${esc(f.contract_quote)}</blockquote>
      <p>${esc(f.violation_explanation)}</p>
      <h4>Reasoning trail</h4><ol>${f.reasoning_trail.map((t) => `<li>${esc(t)}</li>`).join("")}</ol>
      <h4>Suggested compliant language</h4><blockquote>${esc(f.replacement_language)}</blockquote>
    </article>`;

  const render = (j) => {
    const { security: s, analysis: a } = j;
    let html = "";
    if (s.hidden_content_detected || s.injection_phrases_in_visible_text.length) {
      html += `<div class="alert" role="alert"><strong>Security alert: possible prompt injection.</strong>`;
      if (s.hidden_content_detected) html += `<p>Hidden text found and excluded from analysis:</p><pre>${esc(s.hidden_content.join("\n"))}</pre>`;
      if (s.injection_phrases_in_visible_text.length) html += `<p>Suspicious visible phrases: ${esc(s.injection_phrases_in_visible_text.join(", "))}</p>`;
      html += `</div>`;
    }
    html += `<h2>Overall risk: <span class="sev ${esc(a.overall_risk)}">${ICON[a.overall_risk]} ${esc(a.overall_risk)}</span></h2><p>${esc(a.summary)}</p>`;
    html += a.flags.length ? a.flags.map(flagHtml).join("") : "<p>No conflicts with the playbook were found.</p>";
    html += `<details><summary>Raw JSON report</summary><pre>${esc(JSON.stringify(j, null, 2))}</pre></details>`;
    return html;
  };

  $("analyze-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const file = $("file").files[0];
    if (!file) return;
    const btn = $("submit"), status = $("status"), out = $("results");
    btn.disabled = true; out.innerHTML = ""; status.textContent = "Analyzing contract, please wait...";
    try {
      const body = new FormData(); body.append("file", file);
      const res = await fetch("/analyze", { method: "POST", body });
      const data = await res.json();
      if (!res.ok) throw new Error(data.detail || "Request failed");
      out.innerHTML = render(data);
      status.textContent = `Analysis complete: ${data.analysis.flags.length} finding(s), overall risk ${data.analysis.overall_risk}.`;
      out.focus();
    } catch (err) {
      status.textContent = `Error: ${err.message}`;
    } finally {
      btn.disabled = false;
    }
  });
})();
