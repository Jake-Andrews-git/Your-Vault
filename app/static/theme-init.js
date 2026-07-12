(function () {
  var t = localStorage.getItem("yv-theme");
  if (!t) {
    t = window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches
      ? "dark"
      : "light";
  }
  document.documentElement.setAttribute("data-bs-theme", t);
})();
