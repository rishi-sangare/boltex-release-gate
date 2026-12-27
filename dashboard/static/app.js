// Small progressive enhancements. Every page is complete without this file.
(function () {
  "use strict";

  // Chart hover: crosshair plus a tooltip with every series at that release.
  document.querySelectorAll(".plot").forEach(function (plot) {
    var svg = plot.querySelector("svg.chart");
    var tip = plot.querySelector(".tip");
    var cross = svg && svg.querySelector(".crosshair");
    if (!svg || !tip) return;
    function hide() {
      tip.hidden = true;
      if (cross) cross.setAttribute("visibility", "hidden");
    }
    svg.querySelectorAll(".hit").forEach(function (hit) {
      hit.addEventListener("mouseenter", function () {
        var parts = (hit.getAttribute("data-tip") || "").split("|");
        tip.textContent = "";
        var head = document.createElement("b");
        head.textContent = parts[0];
        tip.appendChild(head);
        parts.slice(1).forEach(function (line) {
          var d = document.createElement("div");
          d.textContent = line;
          tip.appendChild(d);
        });
        var x = parseFloat(hit.getAttribute("data-x"));
        if (cross) {
          cross.setAttribute("x1", x);
          cross.setAttribute("x2", x);
          cross.setAttribute("visibility", "visible");
        }
        tip.hidden = false;
        var vb = svg.viewBox.baseVal;
        var scale = svg.getBoundingClientRect().width / vb.width;
        var left = x * scale + 12;
        var max = plot.clientWidth - tip.offsetWidth - 4;
        if (left > max) left = x * scale - tip.offsetWidth - 12;
        tip.style.left = Math.max(0, left) + "px";
        var top = svg.getBoundingClientRect().top - plot.getBoundingClientRect().top;
        tip.style.top = top + 20 + "px";
      });
    });
    svg.addEventListener("mouseleave", hide);
  });

  // Release page: optional filter to hide passing and skipped checks.
  var box = document.getElementById("only-attention");
  if (box) {
    box.closest("label").hidden = false;
    box.addEventListener("change", function () {
      document.body.classList.toggle("attention-only", box.checked);
      document.querySelectorAll(".file").forEach(function (f) {
        var note = f.querySelector(".all-clear");
        var wrap = f.querySelector(".table-wrap");
        var shown = f.querySelectorAll("tbody tr:not(.row-pass):not(.row-skip)").length;
        var clear = box.checked && shown === 0;
        if (note) note.hidden = !clear;
        if (wrap) wrap.hidden = clear;
      });
    });
  }
})();
