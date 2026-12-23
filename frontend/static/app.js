"use strict";

const byId = (id) => document.getElementById(id);

let token = sessionStorage.getItem("godmode_token") || "";
let data = { hosts: [], events: [] };
let selected = "";
let view = "mission";

const VIEW_TITLES = {
  mission: "Mission Control",
  topology: "Digital Twin Map",
  processes: "Process X-Ray",
  containers: "Docker Fleet",
  services: "Systemd Services",
  network: "Network Intelligence",
  events: "Event Timeline",
  diagnostics: "Diagnostics",
};

const TABLE_TITLES = {
  processes: "Processes",
  containers: "Docker containers",
  services: "Systemd services",
  network: "Network, sockets & disks",
};

function el(tag, attrs = {}, children = []) {
  const node = document.createElement(tag);
  for (const [key, val] of Object.entries(attrs)) {
    if (val === undefined || val === null) continue;
    if (key === "className") {
      node.className = val;
    } else if (key === "textContent") {
      node.textContent = String(val);
    } else if (key.startsWith("data-")) {
      node.setAttribute(key, String(val));
    } else if (key === "ariaPressed") {
      node.setAttribute("aria-pressed", String(val));
    } else if (key === "ariaCurrent") {
      node.setAttribute("aria-current", String(val));
    } else if (key === "scope") {
      node.setAttribute("scope", String(val));
    } else {
      node.setAttribute(key, String(val));
    }
  }
  for (const child of Array.isArray(children) ? children : [children]) {
    if (child === null || child === undefined) continue;
    if (typeof child === "string" || typeof child === "number") {
      node.appendChild(document.createTextNode(String(child)));
    } else {
      node.appendChild(child);
    }
  }
  return node;
}

function replaceChildren(container, nodes) {
  container.replaceChildren(...nodes);
}

function showStatus(message, isSuccess = false) {
  const banner = byId("statusBanner");
  banner.textContent = message;
  banner.classList.toggle("success", isSuccess);
}

async function api(path, opts = {}) {
  const headers = {
    ...(opts.headers || {}),
  };
  if (token) {
    headers["x-godmode-token"] = token;
  }
  const response = await fetch(path, { ...opts, headers });
  if (!response.ok) {
    let detail = `HTTP ${response.status}`;
    try {
      const parsed = await response.json();
      if (parsed && typeof parsed.detail === "string") {
        detail = `${response.status}: ${parsed.detail}`;
      }
    } catch {
      const text = await response.text();
      if (text) detail = `${response.status}: ${text.slice(0, 140)}`;
    }
    throw new Error(detail);
  }
  return response.json();
}

function currentHost() {
  return data.hosts.find((host) => host.id === selected) || data.hosts[0];
}

function selectHost(id) {
  selected = id;
  render();
  refreshHistoryAndDiagnostics();
}

function buildEntry(label, value) {
  return el("div", { className: "row" }, [
    el("span", { className: "muted", textContent: label }),
    el("b", { className: "truncate", textContent: value }),
  ]);
}

function formatCellValue(value) {
  if (value === null || value === undefined) return "—";
  if (typeof value === "object") return JSON.stringify(value);
  return String(value);
}

function buildTable(items, captionText) {
  if (!items || !items.length) {
    return [el("p", { className: "notice", textContent: "No records to display." })];
  }
  const keys = [...new Set(items.flatMap((item) => Object.keys(item)))].slice(0, 9);
  const thead = el("thead", {}, [
    el(
      "tr",
      {},
      keys.map((key) => el("th", { scope: "col", textContent: key })),
    ),
  ]);
  const tbody = el(
    "tbody",
    {},
    items.slice(0, 80).map((item) =>
      el(
        "tr",
        {},
        keys.map((key) => el("td", { textContent: formatCellValue(item[key]) })),
      ),
    ),
  );
  return [
    el("table", {}, [
      el("caption", { className: "sr-only", textContent: captionText }),
      thead,
      tbody,
    ]),
  ];
}

function render() {
  const host = currentHost();
  const metrics = host?.metrics;

  const selector = byId("hostSelector");
  replaceChildren(
    selector,
    data.hosts.map((item) => {
      const option = el("option", { value: item.id, textContent: item.hostname });
      if (item.id === (host?.id || "")) {
        option.selected = true;
      }
      return option;
    }),
  );

  const onlineCount = data.hosts.filter((item) => item.online).length;
  byId("online").textContent = `${onlineCount} / ${data.hosts.length}`;

  for (const key of ["cpu", "memory", "disk"]) {
    const val = metrics ? Number(metrics[key]) : Number.NaN;
    byId(key).textContent = Number.isFinite(val) ? `${val.toFixed(1)}%` : "—";
  }

  const fleetNodes = data.hosts.length
    ? data.hosts.map((item) => {
        const isSelected = item.id === (host?.id || "");
        const card = el(
          "button",
          {
            type: "button",
            className: `host${isSelected ? " selected" : ""}`,
            "data-host": item.id,
            ariaPressed: isSelected ? "true" : "false",
          },
          [
            el("div", { className: "row" }, [
              el("b", { textContent: item.hostname }),
              el("span", {
                className: `state${item.online ? "" : " offline"}`,
                textContent: item.online ? "ONLINE" : "OFFLINE",
              }),
            ]),
            el("small", { textContent: item.os }),
            el("p", {
              textContent: `CPU ${Number(item.metrics?.cpu ?? 0).toFixed(1)}% · RAM ${Number(item.metrics?.memory ?? 0).toFixed(1)}%`,
            }),
          ],
        );
        card.addEventListener("click", () => selectHost(item.id));
        return card;
      })
    : [
        el("p", {
          className: "notice",
          textContent: "No records reported (or insufficient permissions).",
        }),
      ];
  replaceChildren(byId("fleet"), fleetNodes);

  if (host && metrics) {
    replaceChildren(byId("profile"), [
      buildEntry("OS", host.os),
      buildEntry("Kernel", host.kernel),
      buildEntry("Host ID", host.id),
      buildEntry("Uptime", `${Math.round((Number(metrics.uptime) || 0) / 3600)} hours`),
      buildEntry("Containers", String((metrics.containers || []).length)),
      buildEntry("Listening sockets", String((metrics.connections || []).length)),
    ]);
  } else {
    byId("profile").textContent = "Run an agent to report host telemetry.";
  }

  const recentNodes = data.events.length
    ? data.events.slice(0, 6).map((evt) =>
        el("div", { className: "row" }, [
          el("div", {}, [
            el("span", { className: "tag", textContent: evt.category }),
            el("br"),
            document.createTextNode(String(evt.message ?? "")),
          ]),
          el("small", { textContent: new Date((Number(evt.at) || 0) * 1000).toLocaleTimeString() }),
        ]),
      )
    : [el("p", { className: "notice", textContent: "No recent events recorded." })];
  replaceChildren(byId("recent"), recentNodes);

  const eventNodes = data.events.length
    ? data.events.map((evt) =>
        el("div", { className: "row" }, [
          el("span", {
            textContent: `${String(evt.level || "info").toUpperCase()} · ${evt.host_id} · ${evt.message}`,
          }),
          el("small", { textContent: new Date((Number(evt.at) || 0) * 1000).toLocaleString() }),
        ]),
      )
    : [el("p", { className: "notice", textContent: "No timeline events recorded." })];
  replaceChildren(byId("eventList"), eventNodes);

  const containers = (metrics?.containers || []).slice(0, 18);
  const rootNode = el("div", { className: "node" }, [
    document.createTextNode(`◈ ${host?.hostname || "NO HOST"}`),
    el("br"),
    el("small", { textContent: host?.os || "Awaiting reports" }),
  ]);
  const childNodes = containers.length
    ? containers.map((ctr) =>
        el("div", { className: "node" }, [
          document.createTextNode(`▣ ${ctr.name || "container"}`),
          el("br"),
          el("small", { textContent: ctr.state || "unknown" }),
        ]),
      )
    : [el("small", { textContent: "No Docker container data reported." })];
  replaceChildren(byId("topologyGraph"), [
    rootNode,
    el("div", { className: "nodes" }, childNodes),
  ]);

  let items = [];
  if (view === "processes") items = metrics?.processes || [];
  else if (view === "containers") items = metrics?.containers || [];
  else if (view === "services") items = metrics?.services || [];
  else if (view === "network") {
    items = [
      ...(metrics?.interfaces || []),
      ...(metrics?.connections || []),
      ...(metrics?.disks || []),
    ];
  }
  const tableTitle = TABLE_TITLES[view] || "Inventory";
  byId("tableTitle").textContent = tableTitle;
  replaceChildren(byId("tableArea"), buildTable(items, tableTitle));
}

async function refreshHistoryAndDiagnostics() {
  if (!selected) return;
  try {
    const history = await api(`/api/history/${encodeURIComponent(selected)}`);
    const samples = history.slice(-90);
    if (samples.length) {
      const bars = samples.map((sample) => {
        const cpu = Math.min(100, Math.max(2, Number(sample.cpu) || 0));
        const bar = el("div", { title: `CPU ${cpu.toFixed(1)}%` });
        bar.style.height = `${cpu}%`;
        return bar;
      });
      replaceChildren(byId("chart"), bars);
    } else {
      replaceChildren(byId("chart"), [el("small", { textContent: "No samples yet" })]);
    }

    if (view === "diagnostics") {
      const diag = await api(`/api/diagnostics/${encodeURIComponent(selected)}`);
      const nodes = diag.findings && diag.findings.length
        ? diag.findings.map((finding) =>
            el("div", { className: "row" }, [
              el("div", {}, [
                el("b", {
                  textContent: `${String(finding.severity || "info").toUpperCase()} · ${finding.title}`,
                }),
                el("p", { className: "muted", textContent: finding.detail }),
              ]),
            ]),
          )
        : [
            el("p", {
              className: "notice",
              textContent: "No issues detected by the current rules.",
            }),
          ];
      replaceChildren(byId("findings"), nodes);
    }
  } catch (err) {
    byId("error").textContent = `Refresh error: ${err.message}`;
  }
}

async function refresh() {
  try {
    const result = await api("/api/overview");
    data = result;
    if (!data.hosts.some((host) => host.id === selected)) {
      selected = data.hosts[0]?.id || "";
    }
    render();
    byId("link").textContent = "CONNECTED";
    byId("link").className = "state";
    byId("updated").textContent = `Last refreshed ${new Date().toLocaleTimeString()}`;
    byId("error").textContent = "";
    await refreshHistoryAndDiagnostics();
  } catch (err) {
    byId("link").textContent = "OFFLINE";
    byId("link").className = "state offline";
    byId("error").textContent =
      `Connection issue: ${err.message} · Configure Token if authentication is enabled.`;
  }
}

function setActiveView(nextView) {
  view = nextView;
  document.querySelectorAll("nav button").forEach((btn) => {
    const isActive = btn.dataset.view === nextView;
    btn.classList.toggle("active", isActive);
    if (isActive) {
      btn.setAttribute("aria-current", "page");
    } else {
      btn.removeAttribute("aria-current");
    }
  });
  for (const sectionId of ["mission", "topology", "records", "events", "diagnostics"]) {
    byId(sectionId).classList.add("hide");
  }
  const activeSection =
    nextView === "mission" || nextView === "topology" || nextView === "events" || nextView === "diagnostics"
      ? nextView
      : "records";
  byId(activeSection).classList.remove("hide");
  byId("viewTitle").textContent = VIEW_TITLES[nextView] || "Mission Control";
  refresh();
}

document.querySelectorAll("nav button").forEach((btn) => {
  btn.addEventListener("click", () => setActiveView(btn.dataset.view));
});

byId("hostSelector").addEventListener("change", (evt) => {
  selectHost(evt.target.value);
});

const tokenDialog = byId("tokenDialog");
const tokenInput = byId("tokenInput");

byId("tokenBtn").addEventListener("click", () => {
  tokenInput.value = token;
  if (typeof tokenDialog.showModal === "function") {
    tokenDialog.showModal();
    tokenInput.focus();
  }
});

byId("cancelTokenBtn").addEventListener("click", () => {
  tokenDialog.close();
});

byId("clearTokenBtn").addEventListener("click", () => {
  token = "";
  tokenInput.value = "";
  sessionStorage.removeItem("godmode_token");
  tokenDialog.close();
  showStatus("Token cleared for this browser tab.");
  refresh();
});

byId("tokenForm").addEventListener("submit", (evt) => {
  evt.preventDefault();
  token = tokenInput.value.trim();
  if (token) {
    sessionStorage.setItem("godmode_token", token);
    showStatus("Token saved in this browser tab.", true);
  } else {
    sessionStorage.removeItem("godmode_token");
    showStatus("Token cleared.");
  }
  tokenDialog.close();
  refresh();
});

byId("snapshot").addEventListener("click", async () => {
  if (!selected) {
    showStatus("No host selected.");
    return;
  }
  try {
    const res = await api(`/api/snapshots/${encodeURIComponent(selected)}`, { method: "POST" });
    showStatus(`Snapshot #${res.id} saved in database.`, true);
  } catch (err) {
    showStatus(`Snapshot failed: ${err.message}`);
  }
});

refresh();
setInterval(refresh, 5000);
