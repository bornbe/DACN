/*
 * ui_enhance.js — Chuyển đổi giao diện (theme) + tiện ích Copy cho trang chi tiết.
 * Không đụng tới logic quét/API; chỉ lớp giao diện.
 */
(function () {
  "use strict";

  var STORAGE_KEY = "owasp-theme";

  function applyTheme(theme) {
    var t = theme || "dark";
    document.documentElement.setAttribute("data-theme", t);
    document.documentElement.setAttribute("data-bs-theme", t === "dark" ? "dark" : "light");
    try { localStorage.setItem(STORAGE_KEY, t); } catch (e) {}
  }

  // Áp theme đã lưu ngay khi có thể (tránh nhấp nháy)
  try {
    var saved = localStorage.getItem(STORAGE_KEY) || "dark";
    document.documentElement.setAttribute("data-theme", saved);
    document.documentElement.setAttribute("data-bs-theme", saved === "dark" ? "dark" : "light");
  } catch (e) {}

  document.addEventListener("DOMContentLoaded", function () {
    var sw = document.getElementById("themeSwitcher");
    if (sw) {
      var cur = document.documentElement.getAttribute("data-theme") || "dark";
      sw.value = cur;
      sw.addEventListener("change", function () { applyTheme(sw.value); });
    }
  });

  // Copy nội dung một ô code (payload/evidence...) vào clipboard, có phản hồi trên nút.
  window.copyFindingField = function (elementId, btn) {
    var el = document.getElementById(elementId);
    if (!el) return;
    var text = (el.textContent || "").trim();
    if (!text || text === "-") return;

    function feedback() {
      if (!btn) return;
      var old = btn.textContent;
      btn.textContent = "Đã copy ✓";
      btn.disabled = true;
      setTimeout(function () { btn.textContent = old; btn.disabled = false; }, 1200);
    }
    function fallback() {
      var ta = document.createElement("textarea");
      ta.value = text;
      ta.style.position = "fixed";
      ta.style.opacity = "0";
      document.body.appendChild(ta);
      ta.select();
      try { document.execCommand("copy"); } catch (e) {}
      document.body.removeChild(ta);
      feedback();
    }
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(feedback).catch(fallback);
    } else {
      fallback();
    }
  };
})();
