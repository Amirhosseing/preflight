const results = document.getElementById("results");
const search = document.getElementById("search");
const filter = document.getElementById("adapter-filter");
let catalog = [];

function esc(value) {
  return String(value ?? "").replace(/[&<>"']/g, (c) => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
  }[c]));
}

function render() {
  const q = search.value.trim().toLowerCase();
  const adapter = filter.value;
  const blocks = [];
  let total = 0;
  for (const item of catalog) {
    if (adapter && item.name !== adapter) continue;
    const rules = item.rules.filter((rule) => {
      if (!q) return true;
      return [
        rule.id, rule.title, rule.description, rule.reference, item.name, item.description,
      ].join(" ").toLowerCase().includes(q);
    });
    if (!rules.length) continue;
    total += rules.length;
    blocks.push(`
      <section class="adapter-block">
        <div class="adapter-head">
          <h3>${esc(item.name)}</h3>
          <span>${esc(item.description || "")} · verified against ${esc(item.verified_version || "upstream")} · ${rules.length} shown / ${item.rules.length} total</span>
        </div>
        <div class="rule-grid">
          ${rules.map((rule) => `
            <article class="rule">
              <div class="rule-top">
                <span class="sev ${esc(rule.default_severity)}">${esc(rule.default_severity)}</span>
                <span class="rule-id">${esc(rule.id)}</span>
              </div>
              <h4>${esc(rule.title)}</h4>
              <p>${esc(rule.description)}</p>
              <div class="ref">${esc(rule.reference || "")}</div>
            </article>`).join("")}
        </div>
      </section>`);
  }
  results.innerHTML = total ? blocks.join("") : `<p class="empty">No rules match this search.</p>`;
  const count = document.getElementById("rule-count");
  if (count && catalog.length) count.textContent = catalog.reduce((n, a) => n + a.rules.length, 0);
}

async function boot() {
  try {
    const res = await fetch("rules.json", { cache: "no-cache" });
    catalog = await res.json();
    catalog.sort((a, b) => a.name.localeCompare(b.name));
    let ruleCount = 0;
    for (const item of catalog) {
      ruleCount += item.rules.length;
      const opt = document.createElement("option");
      opt.value = item.name;
      opt.textContent = `${item.name} (${item.rules.length})`;
      filter.appendChild(opt);
    }
    const statA = document.getElementById("stat-adapters");
    const statR = document.getElementById("stat-rules");
    if (statA) statA.textContent = catalog.length;
    if (statR) statR.textContent = ruleCount;
    search.addEventListener("input", render);
    filter.addEventListener("change", render);
    render();
  } catch (err) {
    results.innerHTML = `<p class="empty">Could not load the rule catalog. See <a href="https://github.com/Amirhosseing/preflight/blob/main/docs/checks.md">docs/checks.md</a>.</p>`;
  }
}

boot();
