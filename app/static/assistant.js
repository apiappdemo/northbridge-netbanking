(function () {
  var chat = document.getElementById("chat");
  if (!chat) return;
  var csrf = chat.dataset.csrf;
  var msgs = document.getElementById("msgs");
  var form = document.getElementById("chatform");
  var input = document.getElementById("chatinput");
  var send = document.getElementById("chatsend");

  // A terminated session answers 401 or redirects (303) to the login page: leave straight away. Fetches use
  // redirect:"manual" so the flash message is still waiting for the real navigation to /login.
  function gone(r) {
    if (r.status === 401 || r.type === "opaqueredirect") { window.location = "/login"; return true; }
    return false;
  }

  function add(cls, text) {
    var d = document.createElement("div");
    d.className = "msg " + cls;
    d.textContent = text;
    msgs.appendChild(d);
    msgs.scrollTop = msgs.scrollHeight;
    return d;
  }

  function addTrace(tools) {
    if (tools && tools.length) {
      add("trace", "Governed agent tools used: " + tools.map(function (t) {
        return t.name + "(" + JSON.stringify(t.args || {}) + ")";
      }).join("  ->  "));
    }
  }

  // The conversation lives on the server, so it survives a trip to the HITL tab. Restore it on page load and,
  // if the agent is still waiting on an approval, keep polling until its answer arrives.
  var restoredWait = null;
  function restore() {
    fetch("/assistant/history", { credentials: "same-origin", redirect: "manual" })
      .then(function (r) { return gone(r) || !r.ok ? null : r.json(); })
      .then(function (h) {
        if (!h || !h.messages.length) return;
        msgs.innerHTML = "";
        h.messages.forEach(function (m) {
          add(m.role === "me" ? "me" : (m.role === "err" ? "bot err" : "bot"), m.text);
          if (m.role === "bot") addTrace(m.tools);
        });
        if (h.pending) {
          send.disabled = true;
          restoredWait = add("bot pending", "Waiting for your approval on the HITL tab, then the transfer will complete...");
          poll(h.messages.length);
        }
      });
  }

  function poll(seen) {
    setTimeout(function () {
      fetch("/assistant/history", { credentials: "same-origin", redirect: "manual" })
        .then(function (r) { return gone(r) ? null : r.json(); })
        .then(function (h) {
          if (!h) return;
          if (h.pending) { poll(seen); return; }
          if (restoredWait) { restoredWait.remove(); restoredWait = null; }
          h.messages.slice(seen).forEach(function (m) {
            add(m.role === "me" ? "me" : (m.role === "err" ? "bot err" : "bot"), m.text);
            if (m.role === "bot") addTrace(m.tools);
          });
          send.disabled = false;
        })
        .catch(function () { poll(seen); });
    }, 2000);
  }

  function post(url, payload) {
    return fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf },
      body: JSON.stringify(payload || {}),
      credentials: "same-origin",
      redirect: "manual"
    });
  }

  form.addEventListener("submit", function (e) {
    e.preventDefault();
    var text = input.value.trim();
    if (!text) return;
    add("me", text);
    input.value = "";
    send.disabled = true;
    var wait = add("bot pending", "Working on it (Governed by IBM Agent Identity & Vault 2.2)...");
    post("/assistant/message", { message: text })
      .then(function (r) {
        if (gone(r)) return { gone: true };
        return r.json().then(function (j) { return { ok: r.ok, j: j }; });
      })
      .then(function (res) {
        if (res.gone) return;
        wait.remove();
        if (!res.ok) { add("bot err", res.j.error || "Something went wrong."); return; }
        add("bot", res.j.reply);
        addTrace(res.j.tools);
      })
      .catch(function () { wait.remove(); add("bot err", "Network error."); })
      .then(function () { send.disabled = false; input.focus(); });
  });

  document.getElementById("chatreset").addEventListener("click", function () {
    post("/assistant/reset").then(function () {
      msgs.innerHTML = "";
      add("bot", "New conversation started. How can I help?");
    });
  });

  restore();
})();
