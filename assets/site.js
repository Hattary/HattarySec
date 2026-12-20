const copy = {
    skip: "Skip to content", menu: "Menu", start: "Start learning", explore: "Explore", commands: "Commands", pathways: "Learning paths", labs: "Labs", resources: "Resources", glossary: "Glossary", about: "About", references: "References", safeLabs: "Safe labs", footerDesc: "Practical security knowledge for people who build, test and defend technology.", footerNote: "Educational use. Test only systems you own or are explicitly authorized to assess.", authorizedNotice: "Only test systems you own or have explicit written authorization to assess. These steps are intended for isolated training environments and approved staging systems.", overview: "Overview", safePractice: "Safe practice", detection: "Detection", remediation: "Remediation", scopeTitle: "Scope matters", scopeText: "Use a dedicated lab or an explicitly authorized environment. Never test an unrelated system.", pathwayNote: "Take the modules in order, write down what you learn, and practice only in a lab you control.", officialInstructions: "Use official setup instructions", sourceNote: "External resources belong to their respective publishers. HattarySec summarizes them for learning; consult the original source for authoritative and current guidance.", searchLabel: "Search HattarySec", noResults: "No matching guides found.", result: "result", results: "results",
    commandSafety: "The builder formats examples in your browser. It does not run scans or send your target to a HattarySec server. Only test systems you own or are explicitly authorized to assess.", targetLabel: "Target domain, URL or IP", targetHelp: "Use a hostname, http(s) URL or IP address. Targets are validated and safely escaped; embedded credentials are rejected.", generate: "Generate", scopeConfirm: "I own this target or have explicit permission to test it.", filterBy: "Filter by task", groupBy: "Domain", expandAll: "Expand all", collapseAll: "Collapse all", targetPromptTitle: "Add a target to begin", targetPrompt: "Your target is parsed locally. The page generates examples only; it never executes them.", commandFootnote: "Some workflows require a different input, such as an APK, cloud account or source repository. They are listed with their prerequisites instead of generating a misleading command from a URL or IP.", invalidTarget: "Enter a valid domain, http(s) URL or IP address without credentials.", confirmScope: "Confirm that you are authorized to test this target.", original: "Original input", targetType: "Target type", normalizedTarget: "Normalized target", applicableTask: "workflow", applicableTasks: "workflows", noTasks: "No workflows match the selected filter.", copyCommand: "Copy command", copied: "Copied to clipboard", copyFailed: "Clipboard access was unavailable. Select and copy the command manually.", targetMismatch: "This workflow requires a different input type.", domain: "Domain", url: "URL", ipv4: "IPv4 address", ipv6: "IPv6 address", passive: "Passive", requiresInput: "Requires another input", scopeNote: "Review scope, rate and expected impact before running any command."
};

const searchInput = document.querySelector("#site-search");
const resultsBox = document.querySelector("#search-results");
let searchItems = [];
let commandCatalog = [];
let commandTarget = null;
const commandForm = document.querySelector("#command-form");
const targetInput = document.querySelector("#target-input");
const targetError = document.querySelector("#target-error");
const scopeConfirm = document.querySelector("#scope-confirm");
const generateButton = document.querySelector("#generate-button");
const targetSummary = document.querySelector("#target-summary");
const commandControls = document.querySelector("#command-controls");
const commandResults = document.querySelector("#command-results");
const commandEmpty = document.querySelector("#command-empty");
const commandStatus = document.querySelector("#command-status");
const commandSearch = document.querySelector("#command-search");
const commandGroup = document.querySelector("#command-group");
const toggleAll = document.querySelector("#toggle-all");

function parseIPv4(host) {
  const parts = host.split(".");
  return parts.length === 4 && parts.every((part) => /^(0|[1-9]\d{0,2})$/.test(part) && Number(part) <= 255);
}

function parseIPv6(host) {
  const bare = host.replace(/^\[|\]$/g, "");
  if (!bare.includes(":")) return false;
  try {
    const parsed = new URL(`http://[${bare}]/`);
    return parsed.hostname.replace(/^\[|\]$/g, "").toLowerCase() === bare.toLowerCase();
  } catch {
    return false;
  }
}

function validDomain(host) {
  if (!host || host.length > 253 || host.includes("..")) return false;
  const labels = host.replace(/\.$/, "").split(".");
  return labels.every((label) => label.length > 0 && label.length <= 63 && /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/i.test(label));
}

function parseTarget(input) {
  const raw = input.trim();
  if (!raw || /[\u0000-\u001f\u007f]/.test(raw)) return null;
  let host = raw;
  let providedUrl = null;
  let explicitURL = false;
  if (/^[a-z][a-z\d+.-]*:\/\//i.test(raw)) {
    let parsed;
    try { parsed = new URL(raw); } catch { return null; }
    if (!/^https?:$/.test(parsed.protocol) || parsed.username || parsed.password || !parsed.hostname) return null;
    parsed.hash = "";
    host = parsed.hostname.replace(/^\[|\]$/g, "").toLowerCase();
    providedUrl = parsed.href;
    explicitURL = true;
  } else if (raw.includes("://")) return null;
  host = host.replace(/\.$/, "").toLowerCase();

  let hostType;
  if (parseIPv4(host)) hostType = "ipv4";
  else if (parseIPv6(host)) hostType = "ipv6";
  else if (validDomain(host)) hostType = "domain";
  else return null;

  const urlHost = hostType === "ipv6" ? `[${host}]` : host;
  const webUrl = providedUrl || `https://${urlHost}`;
  return { original: raw, host, hostType, providedUrl, explicitURL, webUrl };
}

function shellQuote(value) {
  return `'${String(value).replaceAll("'", "'\"'\"'")}'`;
}

function translatedText(value) { return typeof value === "string" ? value : value?.en || ""; }

function renderTargetSummary(target) {
  if (!targetSummary) return;
  targetSummary.replaceChildren();
  const typeLabel = copy[target.hostType] || target.hostType;
  const fields = [
    [copy.original, target.original],
    [copy.targetType, typeLabel],
    [copy.normalizedTarget, target.host],
    ["HTTP(S)", target.webUrl],
  ];
  for (const [label, value] of fields) {
    const chip = document.createElement("span");
    chip.className = "target-chip";
    const small = document.createElement("small");
    small.textContent = label;
    const strong = document.createElement("strong");
    strong.textContent = value;
    chip.append(small, strong);
    targetSummary.append(chip);
  }
  targetSummary.hidden = false;
}

function taskMatchesTarget(task, target) {
  if (!task.targetTypes.length) return true;
  return task.targetTypes.some((type) => {
    if (type === target.hostType) return true;
    if (type === "web") return target.hostType === "domain" || target.explicitURL;
    if (type === "url") return target.explicitURL;
    return false;
  });
}

function buildCommand(template, target) {
  const replacements = {
    URL: shellQuote(target.webUrl),
    URL_ROOT: shellQuote(target.webUrl.replace(/\/+$/, "")),
    DOMAIN: shellQuote(target.host),
    HOST: shellQuote(target.host),
  };
  return template.replace(/\{(URL_ROOT|URL|DOMAIN|HOST)\}/g, (_, key) => replacements[key]);
}

const officialToolLinks = {
  whois: "https://manpages.debian.org/bookworm/whois/whois.1.en.html",
  Nmap: "https://nmap.org/book/man.html",
  Subfinder: "https://github.com/projectdiscovery/subfinder",
  gau: "https://github.com/lc/gau",
  Katana: "https://github.com/projectdiscovery/katana",
  Nuclei: "https://docs.projectdiscovery.io/tools/nuclei/overview",
  Dalfox: "https://github.com/hahwul/dalfox",
  sqlmap: "https://github.com/sqlmapproject/sqlmap",
  Arjun: "https://github.com/s0md3v/Arjun",
  curl: "https://curl.se/docs/",
  WPScan: "https://github.com/wpscanteam/wpscan",
  ffuf: "https://github.com/ffuf/ffuf",
  "testssl.sh": "https://github.com/testssl/testssl.sh",
  httpx: "https://github.com/projectdiscovery/httpx",
};

function appendText(parent, tag, className, text) {
  const element = document.createElement(tag);
  if (className) element.className = className;
  element.textContent = text;
  parent.append(element);
  return element;
}

function makeCommandCard(task, target) {
  const card = document.createElement("details");
  card.className = "command-card";
  card.dataset.group = task.group;
  const summary = document.createElement("summary");
  const title = document.createElement("span");
  title.className = "task-title";
  appendText(title, "strong", "", translatedText(task.title));
  appendText(title, "small", "", translatedText(task.description));
  summary.append(title);
  appendText(summary, "span", "task-group", task.group);
  const risk = appendText(summary, "span", "risk-pill", task.level);
  risk.dataset.level = task.level;
  card.append(summary);

  const detail = document.createElement("div");
  detail.className = "command-detail";
  const commands = task.commands.filter((command) => !command.only || command.only.includes(target.hostType));
  const tools = [...new Set(commands.map((command) => command.tool))];
  if (tools.length) {
    const toolsLine = document.createElement("p");
    toolsLine.className = "task-tools";
    const label = document.createElement("strong");
    label.textContent = "Tools: ";
    toolsLine.append(label);
    tools.forEach((tool, index) => {
      if (index) toolsLine.append(document.createTextNode(" · "));
      const href = officialToolLinks[tool];
      if (href) {
        const toolLink = document.createElement("a");
        toolLink.href = href;
        toolLink.target = "_blank";
        toolLink.rel = "noopener noreferrer";
        toolLink.textContent = tool;
        toolsLine.append(toolLink);
      } else toolsLine.append(document.createTextNode(tool));
    });
    detail.append(toolsLine);
  }

  if (task.requirement) {
    const requirement = document.createElement("p");
    requirement.className = "requirement-note";
    requirement.textContent = translatedText(task.requirement);
    detail.append(requirement);
  }
  for (const command of commands) {
    const row = document.createElement("div");
    row.className = "command-row";
    const rowTop = document.createElement("div");
    rowTop.className = "command-row-top";
    appendText(rowTop, "strong", "", command.tool);
    appendText(rowTop, "span", "", translatedText(command.risk));
    const purpose = document.createElement("p");
    purpose.className = "command-purpose";
    purpose.textContent = translatedText(command.purpose);
    const code = document.createElement("code");
    code.textContent = buildCommand(command.template, target);
    const copyButton = document.createElement("button");
    copyButton.type = "button";
    copyButton.className = "copy-command";
    copyButton.dataset.copy = code.textContent;
    copyButton.textContent = copy.copyCommand;
    row.append(rowTop, purpose, code, copyButton);
    detail.append(row);
  }
  if (!commands.length && !task.requirement) {
    appendText(detail, "p", "requirement-note", copy.targetMismatch);
  }
  appendText(detail, "p", "command-caution", copy.scopeNote);
  card.append(detail);
  return card;
}

function renderCommandTasks(target) {
  if (!commandResults || !commandCatalog.length) return;
  commandResults.replaceChildren();
  const visibleTasks = commandCatalog.filter((task) => taskMatchesTarget(task, target));
  visibleTasks.forEach((task) => commandResults.append(makeCommandCard(task, target)));
  if (commandControls) commandControls.hidden = false;
  if (commandEmpty) commandEmpty.hidden = true;
  if (commandStatus) commandStatus.hidden = true;
  filterCommandTasks();
}

function filterCommandTasks() {
  if (!commandResults) return;
  const query = (commandSearch?.value || "").trim().toLocaleLowerCase("en");
  const group = commandGroup?.value || "all";
  let count = 0;
  commandResults.querySelectorAll(".command-card").forEach((card) => {
    const match = (group === "all" || card.dataset.group === group) && (!query || card.textContent.toLocaleLowerCase("en").includes(query));
    card.hidden = !match;
    if (match) count += 1;
  });
  if (commandStatus) {
    commandStatus.hidden = false;
    commandStatus.textContent = count ? `${count} ${count === 1 ? copy.applicableTask : copy.applicableTasks}` : copy.noTasks;
  }
  if (toggleAll) toggleAll.textContent = copy.expandAll;
}

function showTargetError(message) {
  if (!targetError) return;
  targetError.textContent = message;
  targetError.hidden = false;
  targetInput?.setAttribute("aria-invalid", "true");
}

function clearTargetError() {
  if (!targetError) return;
  targetError.hidden = true;
  targetInput?.removeAttribute("aria-invalid");
}

commandForm?.addEventListener("submit", (event) => {
  event.preventDefault();
  clearTargetError();
  const parsed = parseTarget(targetInput?.value || "");
  if (!parsed) { showTargetError(copy.invalidTarget); return; }
  if (!scopeConfirm?.checked) { showTargetError(copy.confirmScope); scopeConfirm?.focus(); return; }
  commandTarget = parsed;
  renderTargetSummary(parsed);
  renderCommandTasks(parsed);
});
targetInput?.addEventListener("input", clearTargetError);
commandSearch?.addEventListener("input", filterCommandTasks);
commandGroup?.addEventListener("change", filterCommandTasks);
toggleAll?.addEventListener("click", () => {
  const cards = [...(commandResults?.querySelectorAll(".command-card:not([hidden])") || [])];
  const shouldOpen = cards.some((card) => !card.open);
  cards.forEach((card) => { card.open = shouldOpen; });
  toggleAll.textContent = shouldOpen ? copy.collapseAll : copy.expandAll;
});
commandResults?.addEventListener("click", async (event) => {
  const button = event.target.closest("[data-copy]");
  if (!button) return;
  try {
    await navigator.clipboard.writeText(button.dataset.copy);
    if (commandStatus) { commandStatus.textContent = copy.copied; commandStatus.hidden = false; }
  } catch {
    if (commandStatus) { commandStatus.textContent = copy.copyFailed; commandStatus.hidden = false; }
  }
});

function closeResults() {
  if (!resultsBox) return;
  resultsBox.hidden = true;
}

function renderResults(query) {
  if (!resultsBox) return;
  const normalized = query.toLocaleLowerCase("en");
  const matches = searchItems.filter((item) => `${item.title} ${item.description} ${item.kind}`.toLocaleLowerCase("en").includes(normalized)).slice(0, 8);
  resultsBox.replaceChildren();
  if (!matches.length) {
    const empty = document.createElement("div");
    empty.className = "search-empty";
    empty.textContent = copy.noResults;
    resultsBox.append(empty);
  } else {
    for (const item of matches) {
      const link = document.createElement("a");
      link.href = item.url;
      const kind = document.createElement("span");
      kind.className = "search-kind";
      kind.textContent = item.kind;
      const title = document.createElement("strong");
      title.textContent = item.title;
      const description = document.createElement("small");
      description.textContent = item.description;
      link.append(kind, title, description);
      resultsBox.append(link);
    }
  }
  resultsBox.hidden = false;
}

const menuToggle = document.querySelector(".menu-toggle");
menuToggle?.addEventListener("click", () => {
  const nav = document.querySelector("#main-nav");
  const open = menuToggle.getAttribute("aria-expanded") !== "true";
  menuToggle.setAttribute("aria-expanded", String(open));
  nav?.classList.toggle("is-open", open);
});

document.querySelectorAll("#main-nav a").forEach((link) => {
  const current = `${location.pathname.replace(/index\.html$/, "").replace(/\/$/, "")}/`;
  const target = link.pathname.replace(/index\.html$/, "");
  if (target === current || (target !== "/" && current.startsWith(target))) link.setAttribute("aria-current", "page");
});

const searchShortcut = document.querySelector(".search-wrap kbd");
const platform = navigator.userAgentData?.platform || navigator.platform || "";
if (searchShortcut) searchShortcut.textContent = /Mac|iPhone|iPad|iPod/i.test(platform) ? "⌘ K" : "Ctrl K";
searchInput?.addEventListener("input", () => {
  const query = searchInput.value.trim();
  if (query.length < 2) closeResults();
  else renderResults(query);
});
searchInput?.addEventListener("focus", () => {
  if (searchInput.value.trim().length >= 2) renderResults(searchInput.value.trim());
});
searchInput?.addEventListener("keydown", (event) => {
  if (event.key === "Escape") closeResults();
  if (event.key === "ArrowDown") resultsBox?.querySelector("a")?.focus();
  if (event.key === "Enter" && !resultsBox?.hidden) {
    const firstResult = resultsBox?.querySelector("a");
    if (firstResult) { event.preventDefault(); location.href = firstResult.href; }
  }
});
resultsBox?.addEventListener("keydown", (event) => {
  if (event.key === "Escape") { closeResults(); searchInput?.focus(); }
  if (event.key === "ArrowDown" || event.key === "ArrowUp") {
    const links = [...resultsBox.querySelectorAll("a")];
    const current = links.indexOf(document.activeElement);
    const next = event.key === "ArrowDown" ? Math.min(current + 1, links.length - 1) : current <= 0 ? -1 : current - 1;
    event.preventDefault();
    if (next < 0) searchInput?.focus();
    else links[next]?.focus();
  }
  if (event.key === "Home" || event.key === "End") {
    const links = resultsBox.querySelectorAll("a");
    if (links.length) { event.preventDefault(); links[event.key === "Home" ? 0 : links.length - 1].focus(); }
  }
});
document.addEventListener("click", (event) => {
  if (!event.target.closest(".search-wrap")) closeResults();
});
document.addEventListener("keydown", (event) => {
  if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === "k") { event.preventDefault(); searchInput?.focus(); }
});

// Scroll reveal: keep the complete page in the HTML for search engines and
// assistive technology, then reveal visual blocks as they enter the viewport.
const revealTargets = document.querySelectorAll(
  ".hero-copy, .section-block > .section-heading, .category-grid > .content-card, .card-grid > .content-card, .callout, .article-example, .article-section, .article-endnote, .article-aside > .aside-card, .pathway-step, .lab-card, .resource-row, .glossary-row, .policy-grid article"
);
if ("IntersectionObserver" in window && !window.matchMedia("(prefers-reduced-motion: reduce)").matches) {
  revealTargets.forEach((element, index) => {
    element.dataset.reveal = "";
    element.style.setProperty("--reveal-delay", `${Math.min(index % 4, 2) * 55}ms`);
  });
  const revealObserver = new IntersectionObserver((entries, observer) => {
    entries.forEach((entry) => {
      if (entry.isIntersecting) {
        entry.target.classList.add("is-visible");
        observer.unobserve(entry.target);
      }
    });
  }, { rootMargin: "0px 0px -8% 0px", threshold: 0.08 });
  document.documentElement.classList.add("reveal-ready");
  revealTargets.forEach((element) => revealObserver.observe(element));
} else {
  revealTargets.forEach((element) => element.classList.add("is-visible"));
}

fetch("/search-index.json", { credentials: "same-origin" })
  .then((response) => response.ok ? response.json() : [])
  .then((data) => { searchItems = Array.isArray(data) ? data : []; })
  .catch(() => { searchItems = []; });

if (commandForm && generateButton) {
  fetch("/commands.json", { credentials: "same-origin" })
    .then((response) => response.ok ? response.json() : Promise.reject(new Error("Command catalog unavailable")))
    .then((data) => {
      commandCatalog = Array.isArray(data) ? data : [];
      generateButton.disabled = commandCatalog.length === 0;
    })
    .catch(() => {
      generateButton.disabled = true;
      showTargetError("Could not load the command catalog.");
    });
}
