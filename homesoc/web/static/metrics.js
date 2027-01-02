// Draws the two charts on the metrics page from data embedded in the page.
// Chart.js is vendored (static/chart.umd.min.js), so nothing is fetched
// from the network and the page works fully offline.
(function () {
  "use strict";

  var holder = document.getElementById("chart-data");
  if (!holder || typeof Chart === "undefined") {
    return;
  }

  var data = JSON.parse(holder.textContent);

  Chart.defaults.color = "#8b949e";
  Chart.defaults.borderColor = "#30363d";
  Chart.defaults.font.family = "Consolas, monospace";

  function draw(id, config) {
    var canvas = document.getElementById(id);
    if (canvas) {
      new Chart(canvas.getContext("2d"), config);
    }
  }

  draw("alerts-per-day", {
    type: "bar",
    data: {
      labels: data.alerts.labels,
      datasets: [
        { label: "Alerts", data: data.alerts.values, backgroundColor: "#58a6ff" },
      ],
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      plugins: { legend: { display: false } },
      scales: { y: { beginAtZero: true, ticks: { precision: 0 } } },
    },
  });

  draw("incidents-by-severity", {
    type: "bar",
    data: {
      labels: data.incidents.labels,
      datasets: data.incidents.datasets.map(function (series) {
        return {
          label: series.label,
          data: series.data,
          backgroundColor: series.color,
        };
      }),
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      scales: {
        x: { stacked: true },
        y: { stacked: true, beginAtZero: true, ticks: { precision: 0 } },
      },
    },
  });
})();
