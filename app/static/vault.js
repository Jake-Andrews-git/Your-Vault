(function () {
  "use strict";

  function getCsrfToken() {
    var match = document.cookie.match(/(?:^|;\s*)csrf_token=([^;]*)/);
    return match ? decodeURIComponent(match[1]) : "";
  }

  //Generate password

  function handleGenerate(btn) {
    var targetId = btn.getAttribute("data-target");
    var target = document.getElementById(targetId);
    if (!target) return;

    var confirmId = btn.getAttribute("data-confirm");
    var confirm = confirmId ? document.getElementById(confirmId) : null;

    var length = btn.getAttribute("data-length") || "20";
    var url = "/web/api/generate-password?length=" + encodeURIComponent(length);

    fetch(url, { credentials: "same-origin" })
      .then(function (r) { return r.json(); })
      .then(function (data) {
        if (data.password) {
          target.value = data.password;
          if (target.type === "password") target.type = "text";
          if (confirm) {
            confirm.value = data.password;
            if (confirm.type === "password") confirm.type = "text";
          }
          target.dispatchEvent(new Event("input", { bubbles: true }));
        }
      })
      .catch(function () {});
  }

  document.addEventListener("click", function (e) {
    var btn = e.target.closest("[data-generate]");
    if (btn) {
      e.preventDefault();
      handleGenerate(btn);
    }
  });

  // Strength feedback

  var debounceTimers = {};

  function updateStrengthUI(container, data) {
    var bar = container.querySelector(".progress-bar");
    var badge = container.querySelector(".strength-label");
    var reasonsList = container.querySelector(".strength-reasons");

    if (bar) {
      bar.style.width = data.score + "%";
      bar.setAttribute("aria-valuenow", data.score);
      bar.className = "progress-bar";
      if (data.score < 30) bar.classList.add("bg-danger");
      else if (data.score < 60) bar.classList.add("bg-warning");
      else if (data.score < 80) bar.classList.add("bg-info");
      else bar.classList.add("bg-success");
    }

    if (badge) {
      badge.textContent = data.label;
      badge.className = "strength-label badge";
      if (data.label === "Weak") badge.classList.add("text-bg-danger");
      else if (data.label === "Fair") badge.classList.add("text-bg-warning");
      else if (data.label === "Strong") badge.classList.add("text-bg-info");
      else badge.classList.add("text-bg-success");
    }

    if (reasonsList) {
      reasonsList.innerHTML = "";
      (data.reasons || []).forEach(function (r) {
        var li = document.createElement("li");
        li.textContent = r;
        reasonsList.appendChild(li);
      });
    }

    container.style.display = "block";
  }

  function checkStrength(field) {
    var container = document.getElementById(field.getAttribute("data-strength-target"));
    if (!container) return;

    var pw = field.value;
    if (!pw) {
      container.style.display = "none";
      return;
    }

    var context = field.getAttribute("data-strength") || "generic";

    fetch("/web/api/score-password", {
      method: "POST",
      credentials: "same-origin",
      headers: {
        "Content-Type": "application/json",
        "X-CSRF-Token": getCsrfToken()
      },
      body: JSON.stringify({ password: pw, context: context })
    })
      .then(function (r) { return r.json(); })
      .then(function (data) {
        if (data.score !== undefined) {
          updateStrengthUI(container, data);
        }
      })
      .catch(function () {});
  }

  document.addEventListener("input", function (e) {
    var field = e.target;
    if (!field.hasAttribute("data-strength")) return;

    var id = field.id || "default";
    clearTimeout(debounceTimers[id]);
    debounceTimers[id] = setTimeout(function () {
      checkStrength(field);
    }, 400);
  });

  // -- Theme toggle -----------------------------------------------------

  var themeToggle = document.getElementById("yv-theme-toggle");
  if (themeToggle) {
    themeToggle.addEventListener("click", function () {
      var current = document.documentElement.getAttribute("data-bs-theme");
      var next = current === "dark" ? "light" : "dark";
      document.documentElement.setAttribute("data-bs-theme", next);
      localStorage.setItem("yv-theme", next);
    });
  }

  // -- Sidebar toggle (mobile) ------------------------------------------

  document.addEventListener("click", function (e) {
    if (e.target.closest("[data-sidebar-toggle]")) {
      document.body.classList.toggle("yv-sidebar-open");
    }
    if (e.target.closest(".yv-sidebar-overlay")) {
      document.body.classList.remove("yv-sidebar-open");
    }
  });

  // -- Copy to clipboard ------------------------------------------------

  function copyPlaintext(btn, text) {
    if (!navigator.clipboard || !navigator.clipboard.writeText) return;
    navigator.clipboard.writeText(text).then(function () {
      var orig = btn.textContent;
      btn.textContent = "Copied";
      btn.classList.add("btn-success");
      btn.classList.remove("btn-primary");
      setTimeout(function () {
        btn.textContent = orig;
        btn.classList.remove("btn-success");
        btn.classList.add("btn-primary");
      }, 1600);
    });
  }

  function loadVaultSecret(pre, done) {
    var url = pre.getAttribute("data-secret-url");
    if (!url) {
      done(null);
      return;
    }
    pre.setAttribute("aria-busy", "true");
    fetch(url, { credentials: "same-origin" })
      .then(function (r) {
        if (!r.ok) throw new Error("bad status");
        return r.json();
      })
      .then(function (data) {
        pre.removeAttribute("aria-busy");
        if (data && data.plaintext !== undefined && data.plaintext !== null) {
          done(String(data.plaintext));
        } else {
          done(null);
        }
      })
      .catch(function () {
        pre.removeAttribute("aria-busy");
        done(null);
      });
  }

  function resetLazySecretOnLeave() {
    var revealBtn = document.querySelector('[data-reveal-target="yv-plaintext-pre"]');
    if (!revealBtn) return;
    var pre = document.getElementById("yv-plaintext-pre");
    if (!pre || !pre.getAttribute("data-secret-url")) return;
    var ph =
      pre.getAttribute("data-secret-placeholder") ||
      "Hidden — click Reveal to load the secret";
    if (pre.getAttribute("data-secret-loaded") !== "1") return;
    if (pre.textContent === ph) return;
    pre.textContent = ph;
    pre.setAttribute("data-secret-loaded", "0");
    pre.classList.add("yv-secret-unloaded");
    pre.classList.add("yv-masked");
    revealBtn.textContent = "Reveal";
  }

  window.addEventListener("pagehide", resetLazySecretOnLeave);
  window.addEventListener("pageshow", function (e) {
    if (e.persisted) resetLazySecretOnLeave();
  });

  document.addEventListener("DOMContentLoaded", function () {
    document.querySelectorAll("pre[data-secret-url][data-secret-autoload='1']").forEach(function (pre) {
      loadVaultSecret(pre, function (text) {
        if (text === null) {
          pre.textContent = "Could not load this note. Refresh the page.";
          return;
        }
        pre.textContent = text;
        pre.setAttribute("data-secret-loaded", "1");
        pre.classList.remove("yv-secret-unloaded");
        pre.classList.remove("yv-masked");
      });
    });
  });

  document.addEventListener("click", function (e) {
    var btn = e.target.closest("[data-copy-target]");
    if (!btn) return;
    var targetId = btn.getAttribute("data-copy-target");
    var target = document.getElementById(targetId);
    if (!target) return;

    var secretUrl = target.getAttribute("data-secret-url");
    var ph = target.getAttribute("data-secret-placeholder");
    var placeholderText =
      ph || "Hidden — click Reveal to load the secret";
    var hasRealSecret =
      target.getAttribute("data-secret-loaded") === "1" &&
      target.textContent !== placeholderText;

    if (hasRealSecret) {
      copyPlaintext(btn, target.textContent || "");
      return;
    }

    if (secretUrl) {
      loadVaultSecret(target, function (text) {
        if (text === null) return;
        copyPlaintext(btn, text);
      });
      return;
    }

    copyPlaintext(btn, target.textContent || "");
  });

  // -- Show / hide secret (lazy-loaded; never in initial HTML) ---------

  document.addEventListener("click", function (e) {
    var btn = e.target.closest("[data-reveal-target]");
    if (!btn) return;
    var targetId = btn.getAttribute("data-reveal-target");
    var pre = document.getElementById(targetId);
    if (!pre) return;

    var url = pre.getAttribute("data-secret-url");
    var ph =
      pre.getAttribute("data-secret-placeholder") ||
      "Hidden — click Reveal to load the secret";
    var hasRealSecret =
      pre.getAttribute("data-secret-loaded") === "1" &&
      pre.textContent !== ph;

    if (hasRealSecret) {
      pre.textContent = ph;
      pre.setAttribute("data-secret-loaded", "0");
      pre.classList.add("yv-secret-unloaded");
      pre.classList.add("yv-masked");
      btn.textContent = "Reveal";
      return;
    }

    if (url) {
      pre.classList.remove("yv-masked");
      btn.disabled = true;
      loadVaultSecret(pre, function (text) {
        btn.disabled = false;
        if (text === null) {
          pre.textContent = "Could not load the secret. Try again.";
          return;
        }
        pre.textContent = text;
        pre.setAttribute("data-secret-loaded", "1");
        pre.classList.remove("yv-secret-unloaded");
        btn.textContent = "Hide";
      });
      return;
    }

    var masked = pre.classList.toggle("yv-masked");
    btn.textContent = masked ? "Reveal" : "Hide";
  });

  // -- Kind-aware form toggle --------------------------------------------

  function updateKindUI(select) {
    if (!select) return;
    var isNote = select.value === "note";
    var gen = document.getElementById("generator-controls");
    var label = document.getElementById("plaintext-label");
    var header = document.getElementById("secret-card-header");
    var textarea = document.getElementById("plaintext");

    var feedbackIds = ["strength-feedback", "strength-feedback-edit"];
    feedbackIds.forEach(function (id) {
      var fb = document.getElementById(id);
      if (fb) fb.style.display = "none";
    });

    if (gen) gen.style.display = isNote ? "none" : "";
    if (label) label.textContent = isNote
      ? "Note content"
      : (textarea && textarea.placeholder ? "New Plaintext (optional)" : "Plaintext");
    if (header) header.textContent = isNote ? "Note" : "Secret";
    if (textarea) textarea.rows = isNote ? 8 : 4;
  }

  var kindSelect = document.querySelector("[data-kind-select]");
  if (kindSelect) {
    updateKindUI(kindSelect);
    kindSelect.addEventListener("change", function () {
      updateKindUI(kindSelect);
    });
  }

  // -- Onboarding callout dismiss ---------------------------------------

  document.querySelectorAll("[data-callout-key]").forEach(function (el) {
    var key = el.getAttribute("data-callout-key");
    if (localStorage.getItem("yv-dismissed-" + key)) {
      el.style.display = "none";
    }
  });

  document.addEventListener("click", function (e) {
    var btn = e.target.closest("[data-callout-dismiss]");
    if (!btn) return;
    var callout = btn.closest("[data-callout-key]");
    if (!callout) return;
    localStorage.setItem("yv-dismissed-" + callout.getAttribute("data-callout-key"), "1");
    callout.style.display = "none";
  });
})();
