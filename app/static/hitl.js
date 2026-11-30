(function () {
  var root = document.getElementById("hitl");
  if (!root) return;
  var csrf = root.dataset.csrf;
  var pendingEl = document.getElementById("pending");
  var recentEl = document.getElementById("recent");
  var flashEl = document.getElementById("hitl-flash");

  function el(tag, cls, text) {
    var e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text !== undefined) e.textContent = text;
    return e;
  }

  function flash(msg, level) {
    flashEl.textContent = msg;
    flashEl.className = "flash" + (level === "error" ? " error" : "");
    flashEl.hidden = false;
  }

  function decide(id, approve, buttons) {
    buttons.forEach(function (b) { b.disabled = true; });
    fetch("/hitl/" + id + "/decision", {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf },
      body: JSON.stringify({ approve: approve }),
      credentials: "same-origin"
    })
      .then(function (r) { return r.json().then(function (j) { return { ok: r.ok, j: j }; }); })
      .then(function (res) {
        if (res.ok) flash("Request #" + id + (approve ? " approved. The agent will now complete the transfer." : " declined."));
        else flash(res.j.error || "Could not record the decision.", "error");
        load();
      })
      .catch(function () { flash("Network error.", "error"); load(); });
  }

  function renderPending(items) {
    pendingEl.textContent = "";
    if (!items.length) {
      pendingEl.appendChild(el("div", "card muted", "No transfers are waiting for your approval."));
      return;
    }
    items.forEach(function (r) {
      var card = el("div", "card");
      card.appendChild(el("h3", "", r.amount + " to " + (r.to_label || r.to)));
      card.appendChild(el("p", "muted small",
        "Requested by AI agent " + r.agent + " at " + r.created + " - from account " + r.from +
        (r.description ? " - \"" + r.description + "\"" : "") + " - request #" + r.id));
      var approve = el("button", "btn primary", "Approve");
      var deny = el("button", "btn", "Deny");
      approve.type = deny.type = "button";
      var both = [approve, deny];
      approve.addEventListener("click", function () { decide(r.id, true, both); });
      deny.addEventListener("click", function () { decide(r.id, false, both); });
      var row = el("div", "row");
      row.appendChild(approve);
      row.appendChild(deny);
      card.appendChild(row);
      pendingEl.appendChild(card);
    });
  }

  function renderRecent(items) {
    recentEl.textContent = "";
    if (!items.length) {
      var tr = el("tr");
      var td = el("td", "muted", "No decisions yet.");
      td.colSpan = 5;
      tr.appendChild(td);
      recentEl.appendChild(tr);
      return;
    }
    items.forEach(function (r) {
      var tr = el("tr");
      tr.appendChild(el("td", "", String(r.id)));
      tr.appendChild(el("td", "", r.created));
      tr.appendChild(el("td", "mono small", r.agent));
      tr.appendChild(el("td", "", r.amount + " to " + (r.to_label || r.to)));
      var st = el("td");
      st.appendChild(el("span", "tag " + (r.status === "DENIED" || r.status === "EXPIRED" ? "denied" : "gov"), r.status));
      tr.appendChild(st);
      recentEl.appendChild(tr);
    });
  }

  function load() {
    fetch("/hitl/data", { credentials: "same-origin", redirect: "manual" })
      .then(function (r) {
        if (r.status === 401 || r.type === "opaqueredirect") { window.location = "/login"; return null; }  // session terminated
        return r.json();
      })
      .then(function (d) { if (d) { renderPending(d.pending); renderRecent(d.recent); } })
      .catch(function () {});
  }

  load();
  setInterval(load, 2000);
})();
