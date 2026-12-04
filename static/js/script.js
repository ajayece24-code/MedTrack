document.addEventListener("DOMContentLoaded", function () {
    document.addEventListener("click", function (ev) {
        const printBtn = ev.target.closest("[data-print-action]");
        if (printBtn) {
            window.print();
        }
    });

    let chartData = null;
    const chartDataEl = document.getElementById("dashboardChartData");
    if (chartDataEl) {
        try {
            chartData = JSON.parse(chartDataEl.textContent);
        } catch (err) {
            chartData = null;
        }
    }

    if (typeof Chart !== "undefined") {
        const renderedCharts = [];

        function formatPctTooltip(context) {
            const label = context.label || context.dataset.label || "";
            const val = Number(context.parsed && typeof context.parsed === "object" ? (context.parsed.x ?? context.parsed.y ?? 0) : context.parsed || 0);
            const dataArr = context.dataset.data || [];
            const total = dataArr.reduce((acc, item) => acc + Number(item || 0), 0);
            const pct = total > 0 ? ((val / total) * 100).toFixed(1) : "0.0";
            return `${label}: ${val} (${pct}%)`;
        }

        function labelsWithCounts(chart) {
            const data = chart.data;
            if (!data.labels || !data.datasets.length) return [];
            const ds = data.datasets[0];
            return data.labels.map((label, i) => {
                const value = ds.data[i] ?? 0;
                const bg = Array.isArray(ds.backgroundColor) ? ds.backgroundColor[i] : ds.backgroundColor;
                const hidden = !chart.getDataVisibility(i);
                return {
                    text: `${label} (${value})`,
                    fillStyle: bg,
                    strokeStyle: bg,
                    lineWidth: 0,
                    hidden: hidden,
                    index: i,
                };
            });
        }

        const chartCanvas = document.getElementById("equipmentChart");
        if (chartCanvas) {
            const isViewerChart = chartCanvas.dataset.viewerChart === "1";
            const statusLabels = chartData && chartData.status ? chartData.status.labels : [
                "Available",
                "In Use",
                "Under Maintenance",
                "Out of Service",
                "Missing",
                "Retired",
            ];
            const statusValues = chartData && chartData.status ? chartData.status.values : [
                Number(chartCanvas.dataset.available || 0),
                Number(chartCanvas.dataset.inUse || 0),
                Number(chartCanvas.dataset.maintenance || 0),
                Number(chartCanvas.dataset.outOfService || 0),
                Number(chartCanvas.dataset.missing || 0),
                Number(chartCanvas.dataset.retired || 0),
            ];
            renderedCharts.push(new Chart(chartCanvas, {
                type: "doughnut",
                data: {
                    labels: statusLabels,
                    datasets: [{
                        data: statusValues,
                        backgroundColor: ["#198754", "#0d6efd", "#ffc107", "#fd7e14", "#dc3545", "#6c757d"],
                        borderWidth: 2,
                        borderColor: "#ffffff",
                    }],
                },
                options: {
                    responsive: true,
                    maintainAspectRatio: !isViewerChart,
                    plugins: {
                        legend: {
                            position: "bottom",
                            labels: {
                                boxWidth: 12,
                                padding: 10,
                                font: { size: 11 },
                                generateLabels: isViewerChart ? labelsWithCounts : Chart.defaults.plugins.legend.labels.generateLabels,
                            },
                        },
                        title: { display: !isViewerChart, text: "Equipment by Status" },
                        tooltip: {
                            callbacks: {
                                label: formatPctTooltip,
                            },
                        },
                    },
                },
            }));
        }

        const deptCanvas = document.getElementById("departmentChart");
        if (deptCanvas && chartData && chartData.department) {
            const isViewerChart = deptCanvas.dataset.viewerChart === "1";
            renderedCharts.push(new Chart(deptCanvas, {
                type: "bar",
                data: {
                    labels: chartData.department.labels,
                    datasets: [{
                        label: "Equipment Count",
                        data: chartData.department.values,
                        backgroundColor: "#0d6efd",
                        borderRadius: 4,
                    }],
                },
                options: {
                    responsive: true,
                    maintainAspectRatio: !isViewerChart,
                    indexAxis: isViewerChart ? "y" : "x",
                    plugins: {
                        legend: { display: isViewerChart },
                        title: { display: !isViewerChart, text: "Equipment by Department" },
                        tooltip: {
                            callbacks: {
                                label: (ctx) => `${ctx.dataset.label}: ${ctx.parsed.x ?? ctx.parsed.y ?? 0}`,
                            },
                        },
                    },
                    scales: isViewerChart
                        ? {
                            x: { beginAtZero: true, ticks: { precision: 0, font: { size: 11 } } },
                            y: { ticks: { autoSkip: false, font: { size: 11 } } },
                        }
                        : { y: { beginAtZero: true, ticks: { precision: 0 } } },
                },
            }));
        }

        const expCanvas = document.getElementById("expenseChart");
        if (expCanvas && chartData && chartData.expenses) {
            renderedCharts.push(new Chart(expCanvas, {
                type: "bar",
                data: {
                    labels: chartData.expenses.labels,
                    datasets: [{
                        label: "Maintenance Expense ($)",
                        data: chartData.expenses.values,
                        backgroundColor: "#20c997",
                    }],
                },
                options: {
                    responsive: true,
                    plugins: {
                        legend: { display: false },
                        title: { display: true, text: "Monthly Maintenance Expenses ($)" },
                    },
                    scales: { y: { beginAtZero: true } },
                },
            }));
        }

        const compCanvas = document.getElementById("completionChart");
        if (compCanvas && chartData && chartData.completion) {
            renderedCharts.push(new Chart(compCanvas, {
                type: "bar",
                data: {
                    labels: chartData.completion.labels,
                    datasets: [{
                        label: "Work Orders",
                        data: chartData.completion.values,
                        backgroundColor: ["#6c757d", "#0dcaf0", "#0d6efd", "#ffc107", "#198754", "#dc3545"],
                    }],
                },
                options: {
                    responsive: true,
                    plugins: {
                        legend: { display: false },
                        title: { display: true, text: "Work Order Completion Statistics" },
                    },
                    scales: { y: { beginAtZero: true, ticks: { precision: 0 } } },
                },
            }));
        }

        const catCanvas = document.getElementById("categoryChart");
        if (catCanvas && chartData && chartData.category) {
            const isViewerChart = catCanvas.dataset.viewerChart === "1";
            renderedCharts.push(new Chart(catCanvas, {
                type: "pie",
                data: {
                    labels: chartData.category.labels,
                    datasets: [{
                        data: chartData.category.values,
                        backgroundColor: ["#0d6efd", "#198754", "#ffc107", "#fd7e14", "#6f42c1", "#20c997", "#6c757d"],
                        borderWidth: 2,
                        borderColor: "#ffffff",
                    }],
                },
                options: {
                    responsive: true,
                    maintainAspectRatio: !isViewerChart,
                    plugins: {
                        legend: {
                            position: "bottom",
                            labels: {
                                boxWidth: 12,
                                padding: 10,
                                font: { size: 11 },
                                generateLabels: isViewerChart ? labelsWithCounts : Chart.defaults.plugins.legend.labels.generateLabels,
                            },
                        },
                        title: { display: !isViewerChart, text: "Equipment Category Distribution" },
                        tooltip: {
                            callbacks: {
                                label: formatPctTooltip,
                            },
                        },
                    },
                },
            }));
        }

        window.addEventListener("beforeprint", function () {
            renderedCharts.forEach((c) => {
                if (c && typeof c.resize === "function") c.resize();
            });
        });
    }

    const searchInput = document.getElementById("searchInput");
    const departmentFilter = document.getElementById("departmentFilter");
    const categoryFilter = document.getElementById("categoryFilter");
    const statusFilter = document.getElementById("statusFilter");
    const resetButton = document.getElementById("resetButton");
    const rows = document.querySelectorAll(".equipment-row");
    const noResults = document.getElementById("noResults");

    if (searchInput && departmentFilter && statusFilter && resetButton && noResults) {
        function filterEquipment() {
            const searchText = searchInput.value.toLowerCase().trim();
            const selectedDepartment = departmentFilter.value;
            const selectedCategory = categoryFilter ? categoryFilter.value : "";
            const selectedStatus = statusFilter.value;
            let visibleRows = 0;

            rows.forEach(function (row) {
                const id = (row.dataset.id || "").toLowerCase();
                const name = (row.dataset.name || "").toLowerCase();
                const serial = (row.dataset.serial || "").toLowerCase();
                const department = row.dataset.department || "";
                const category = row.dataset.category || "";
                const status = row.dataset.status || "";

                const matchesSearch =
                    id.includes(searchText) ||
                    name.includes(searchText) ||
                    serial.includes(searchText);
                const matchesDepartment = selectedDepartment === "" || department === selectedDepartment;
                const matchesCategory = selectedCategory === "" || category === selectedCategory;
                const matchesStatus = selectedStatus === "" || status === selectedStatus;

                if (matchesSearch && matchesDepartment && matchesCategory && matchesStatus) {
                    row.style.display = "";
                    visibleRows++;
                } else {
                    row.style.display = "none";
                }
            });

            noResults.style.display = visibleRows === 0 ? "" : "none";
        }

        searchInput.addEventListener("input", filterEquipment);
        departmentFilter.addEventListener("change", filterEquipment);
        if (categoryFilter) {
            categoryFilter.addEventListener("change", filterEquipment);
        }
        statusFilter.addEventListener("change", filterEquipment);
        resetButton.addEventListener("click", function () {
            searchInput.value = "";
            departmentFilter.value = "";
            if (categoryFilter) {
                categoryFilter.value = "";
            }
            statusFilter.value = "";
            filterEquipment();
        });
    }

    document.querySelectorAll("form[data-confirm]").forEach(function (form) {
        form.addEventListener("submit", function (event) {
            const message = form.dataset.confirm || "Are you sure?";
            if (!window.confirm(message)) {
                event.preventDefault();
            }
        });
    });

    document.querySelectorAll("form[data-prevent-double-submit]").forEach(function (form) {
        form.addEventListener("submit", function () {
            const submitButton = form.querySelector('button[type="submit"]');
            if (submitButton) {
                submitButton.disabled = true;
            }
        });
    });

    const featureModal = document.getElementById("featureInfoModal");
    if (featureModal) {
        featureModal.addEventListener("show.bs.modal", function (event) {
            const trigger = event.relatedTarget;
            if (!trigger) return;

            const title = trigger.dataset.featureTitle || "MedTrack Module";
            const badge = trigger.dataset.featureBadge || "";
            const summary = trigger.dataset.featureSummary || "";
            const rawDetails = trigger.dataset.featureDetails || "[]";
            const actionUrl = trigger.dataset.featureActionUrl || "";
            const canAccess = trigger.dataset.featureCanAccess === "1";
            const requiresLogin = trigger.dataset.featureRequiresLogin === "1";
            const restrictedHint = trigger.dataset.featureRestrictedHint || "";
            const iconClass = trigger.dataset.featureIcon || "bi-grid";

            const titleEl = featureModal.querySelector("#featureModalTitle");
            const badgeEl = featureModal.querySelector("#featureModalBadge");
            const summaryEl = featureModal.querySelector("#featureModalSummary");
            const listEl = featureModal.querySelector("#featureModalDetails");
            const noticeEl = featureModal.querySelector("#featureModalNotice");
            const actionLink = featureModal.querySelector("#featureModalAction");
            const iconEl = featureModal.querySelector("#featureModalIcon");

            if (titleEl) titleEl.textContent = title;
            if (badgeEl) badgeEl.textContent = badge;
            if (summaryEl) summaryEl.textContent = summary;
            if (iconEl) iconEl.className = `bi ${iconClass}`;

            if (listEl) {
                listEl.innerHTML = "";
                try {
                    const details = JSON.parse(rawDetails);
                    if (Array.isArray(details)) {
                        details.forEach(function (line) {
                            const li = document.createElement("li");
                            li.className = "mb-2";
                            li.textContent = line;
                            listEl.appendChild(li);
                        });
                    }
                } catch (err) {
                    // Ignore malformed attribute JSON safely
                }
            }

            if (actionLink && noticeEl) {
                if (canAccess && actionUrl) {
                    actionLink.classList.remove("d-none");
                    actionLink.href = actionUrl;
                    actionLink.innerHTML = '<i class="bi bi-box-arrow-in-right me-1"></i>Access Module';
                    noticeEl.className = "alert alert-success small py-2 mb-0";
                    noticeEl.textContent = "Your active session has permission to open this module directly.";
                } else if (requiresLogin && actionUrl) {
                    actionLink.classList.remove("d-none");
                    actionLink.href = actionUrl;
                    actionLink.innerHTML = '<i class="bi bi-shield-lock me-1"></i>Login to Access Module';
                    noticeEl.className = "alert alert-info small py-2 mb-0";
                    noticeEl.textContent = restrictedHint || "Sign in with an authorized hospital account to access this module.";
                } else {
                    actionLink.classList.add("d-none");
                    actionLink.removeAttribute("href");
                    noticeEl.className = "alert alert-warning small py-2 mb-0";
                    noticeEl.textContent = restrictedHint || "Your current role does not include permission for this module.";
                }
            }
        });
    }

    const landingNavCollapse = document.getElementById("landingNav");
    if (landingNavCollapse && typeof bootstrap !== "undefined" && bootstrap.Collapse) {
        landingNavCollapse.querySelectorAll("a.nav-link").forEach(function (link) {
            link.addEventListener("click", function () {
                if (landingNavCollapse.classList.contains("show")) {
                    const bsCollapse = bootstrap.Collapse.getOrCreateInstance(landingNavCollapse);
                    bsCollapse.hide();
                }
            });
        });
    }

    // Phase 14C: Rush-Hour Analytics Chart.js Visualizations
    const queueAnalyticsEl = document.getElementById("queueAnalyticsData");
    if (queueAnalyticsEl && typeof Chart !== "undefined") {
        let qa = null;
        try {
            qa = JSON.parse(queueAnalyticsEl.textContent);
        } catch (err) {
            qa = null;
        }
        if (qa && !qa.insufficient_data) {
            const todayCanvas = document.getElementById("todayQueueChart");
            if (todayCanvas) {
                new Chart(todayCanvas, {
                    type: "bar",
                    data: {
                        labels: qa.hour_labels,
                        datasets: [{
                            label: "Today's Tokens",
                            data: qa.today_series,
                            backgroundColor: "#0d6efd",
                            borderRadius: 4,
                        }],
                    },
                    options: {
                        responsive: true,
                        plugins: { legend: { display: true, position: "bottom", labels: { boxWidth: 12 } } },
                        scales: { y: { beginAtZero: true, ticks: { precision: 0 } } },
                    },
                });
            }

            const crowdCanvas = document.getElementById("hourlyCrowdChart");
            if (crowdCanvas) {
                new Chart(crowdCanvas, {
                    type: "line",
                    data: {
                        labels: qa.hour_labels,
                        datasets: [{
                            label: "Avg Arrivals / Day",
                            data: qa.avg_crowd_series,
                            borderColor: "#198754",
                            backgroundColor: "rgba(25, 135, 84, 0.14)",
                            fill: true,
                            tension: 0.3,
                        }],
                    },
                    options: {
                        responsive: true,
                        plugins: { legend: { display: true, position: "bottom", labels: { boxWidth: 12 } } },
                        scales: { y: { beginAtZero: true } },
                    },
                });
            }

            const waitCanvas = document.getElementById("waitTrendChart");
            if (waitCanvas) {
                new Chart(waitCanvas, {
                    type: "line",
                    data: {
                        labels: qa.hour_labels,
                        datasets: [{
                            label: "Median Wait (Min)",
                            data: qa.median_wait_series,
                            borderColor: "#fd7e14",
                            backgroundColor: "rgba(253, 126, 20, 0.14)",
                            spanGaps: true,
                            tension: 0.3,
                        }],
                    },
                    options: {
                        responsive: true,
                        plugins: { legend: { display: true, position: "bottom", labels: { boxWidth: 12 } } },
                        scales: { y: { beginAtZero: true } },
                    },
                });
            }
        }
    }

    // Phase 14C: Safe Real-Time Polling (/api/public/queues every 15s + stale detection)
    const liveGrid = document.getElementById("liveQueuesGrid");
    if (liveGrid && liveGrid.dataset.apiUrl) {
        const pollBadge = document.getElementById("livePollBadge");
        const updatedEl = document.getElementById("liveUpdatedAt");
        const kpiOpen = document.getElementById("kpiOpenQueues");
        const kpiWait = document.getElementById("kpiTotalWaiting");
        const kpiServing = document.getElementById("kpiTotalServing");
        const refreshBtn = document.getElementById("manualQueueRefreshBtn");
        let lastSuccessMs = Number(liveGrid.dataset.initialEpoch || Date.now());

        function createEl(tag, className, textContent) {
            const node = document.createElement(tag);
            if (className) node.className = className;
            if (textContent !== undefined && textContent !== null) node.textContent = String(textContent);
            return node;
        }

        function renderQueueCards(payload) {
            liveGrid.innerHTML = "";
            const groups = payload.hospitals_grouped || [];
            if (groups.length === 0) {
                liveGrid.appendChild(createEl("div", "alert alert-light border mb-0", "No published active queues match the selected filter right now."));
                return;
            }
            groups.forEach(function (grp) {
                const section = createEl("div", "mb-4");
                const hdr = createEl("div", "d-flex justify-content-between align-items-center flex-wrap gap-2 mb-3 pb-2 border-bottom");
                const hdrLeft = createEl("div");
                const h2 = createEl("h2", "h5 fw-bold text-primary mb-0");
                h2.appendChild(createEl("i", "bi bi-hospital me-2"));
                h2.appendChild(document.createTextNode(grp.hospital_name + " "));
                if (grp.is_demo) {
                    h2.appendChild(createEl("span", "badge bg-warning text-dark ms-1", "DEMO DATA"));
                }
                hdrLeft.appendChild(h2);
                const tzLine = createEl("small", "text-muted", "Hospital Local Time: ");
                tzLine.appendChild(createEl("strong", null, grp.local_updated_at || ""));
                tzLine.appendChild(document.createTextNode(` (${grp.hospital_timezone || "UTC"})`));
                hdrLeft.appendChild(tzLine);
                hdr.appendChild(hdrLeft);
                hdr.appendChild(createEl("span", "badge bg-primary-subtle text-primary border border-primary-subtle", `${grp.queues.length} Published Queue(s)`));
                section.appendChild(hdr);

                const row = createEl("div", "row row-cols-1 row-cols-md-2 row-cols-xl-3 g-3");
                grp.queues.forEach(function (q) {
                    const col = createEl("div", "col");
                    const card = createEl("div", "card shadow-sm border-0 h-100 mt-portal-card");
                    const body = createEl("div", "card-body p-4 d-flex flex-column");

                    const top = createEl("div", "d-flex justify-content-between align-items-start gap-2 mb-2");
                    const left = createEl("div");
                    left.appendChild(createEl("h3", "h5 fw-bold mb-0", q.short_title || q.queue_name));
                    left.appendChild(createEl("small", "text-muted", `${q.department_name} · ${q.queue_type}`));

                    const statusCls = q.status === "Open" ? "bg-success" : (q.status === "Paused" ? "bg-warning text-dark" : "bg-secondary");
                    top.appendChild(left);
                    top.appendChild(createEl("span", `badge ${statusCls} flex-shrink-0`, q.status));
                    body.appendChild(top);

                    if (q.pause_reason) {
                        body.appendChild(createEl("div", "alert alert-warning py-1 px-2 small mb-2", q.pause_reason));
                    }

                    const metrics = createEl("div", "row g-2 text-center small my-2");
                    [
                        { colCls: "col-5", boxCls: "p-2 bg-primary-subtle rounded border border-primary-subtle h-100", val: q.estimated_wait_label, lbl: "Est. Wait", lblCls: "text-dark fw-semibold", valCls: "fw-bold fs-5 text-primary" },
                        { colCls: "col-3", boxCls: "p-2 bg-light rounded border h-100", val: q.waiting_count, lbl: "Waiting", lblCls: "text-muted", valCls: "fw-bold fs-5 text-dark" },
                        { colCls: "col-4", boxCls: "p-2 bg-light rounded border h-100", val: q.serving_count, lbl: "In Service", lblCls: "text-muted", valCls: "fw-bold fs-5 text-success" },
                    ].forEach(function (m) {
                        const mCol = createEl("div", m.colCls);
                        const box = createEl("div", m.boxCls);
                        box.appendChild(createEl("div", m.valCls, m.val));
                        box.appendChild(createEl("span", m.lblCls, m.lbl));
                        mCol.appendChild(box);
                        metrics.appendChild(mCol);
                    });
                    body.appendChild(metrics);

                    const foot = createEl("div", "d-flex justify-content-between align-items-center small mt-2");
                    const crowdWrap = createEl("span", null, "Crowd: ");
                    crowdWrap.appendChild(createEl("span", `badge bg-${q.crowd_tone}`, q.crowd_level));
                    foot.appendChild(crowdWrap);
                    const ctrWrap = createEl("span", "text-muted", "Active Counters: ");
                    ctrWrap.appendChild(createEl("strong", null, q.active_counters));
                    foot.appendChild(ctrWrap);
                    body.appendChild(foot);

                    const det = createEl("details", "small text-muted mt-auto pt-2 border-top");
                    const sum = createEl("summary", "text-primary fw-semibold", "How wait time is calculated");
                    sum.style.cursor = "pointer";
                    det.appendChild(sum);
                    det.appendChild(createEl("div", "mt-1", q.formula_text));
                    body.appendChild(det);

                    card.appendChild(body);
                    col.appendChild(card);
                    row.appendChild(col);
                });
                section.appendChild(row);
                liveGrid.appendChild(section);
            });
        }

        async function pollQueues() {
            try {
                const resp = await fetch(liveGrid.dataset.apiUrl, { headers: { Accept: "application/json" } });
                if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
                const data = await resp.json();
                renderQueueCards(data);
                if (kpiOpen) kpiOpen.textContent = String(data.open_queue_count ?? 0);
                if (kpiWait) kpiWait.textContent = String(data.total_waiting ?? 0);
                if (kpiServing) kpiServing.textContent = String(data.total_serving ?? 0);
                if (updatedEl && data.generated_at_utc) updatedEl.textContent = data.generated_at_utc;
                lastSuccessMs = Date.now();
                if (pollBadge) {
                    pollBadge.className = "badge bg-success-subtle text-success border border-success-subtle";
                    pollBadge.innerHTML = '<i class="bi bi-broadcast me-1"></i>Live Connected (15s auto-refresh)';
                }
            } catch (err) {
                const staleSec = Math.floor((Date.now() - lastSuccessMs) / 1000);
                if (pollBadge) {
                    if (staleSec > 90) {
                        pollBadge.className = "badge bg-danger-subtle text-danger border border-danger-subtle";
                        pollBadge.innerHTML = '<i class="bi bi-exclamation-octagon me-1"></i>Stale Data Warning — Reconnecting';
                    } else {
                        pollBadge.className = "badge bg-warning-subtle text-warning border border-warning-subtle";
                        pollBadge.innerHTML = '<i class="bi bi-arrow-repeat me-1"></i>Connection Interrupted — Retrying';
                    }
                }
            }
        }

        if (refreshBtn) {
            refreshBtn.addEventListener("click", function () {
                pollQueues();
            });
        }
        window.setInterval(pollQueues, 15000);
    }
});
