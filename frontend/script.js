
let currentScanId = null;
console.log("NEW JAVASCRIPT VERSION LOADED");
function scanUrl(path, module = "") {
    const params = new URLSearchParams();

    if (currentScanId != null) {
        params.set("scan_id", currentScanId);
    }

    if (module) {
        params.set("module", module);
    }

    return params.size ? `${path}?${params}` : path;
}

function displayValue(value) {
    if (value == null || value === "") {
        return "N/A";
    }

    return typeof value === "object"
        ? JSON.stringify(value, null, 2)
        : String(value);
}


/* ==========================================
   DASHBOARD STATISTICS
========================================== */

async function loadStats() {
    try {
        const response = await fetch(scanUrl("/api/stats"), {
            cache: "no-store"
        });

        if (!response.ok) {
            throw new Error("Failed to load statistics");
        }

        const data = await response.json();
        const statsDiv = document.getElementById("stats");

        statsDiv.innerHTML = `
            <div class="stat-card total">
                <span class="stat-label">TOTAL FINDINGS</span>
                <span class="stat-number">${data.total}</span>
                <div class="stat-bar"></div>
            </div>

            <div class="stat-card critical">
                <span class="stat-label">CRITICAL</span>
                <span class="stat-number">${data.critical}</span>
                <div class="stat-bar"></div>
            </div>

            <div class="stat-card high">
                <span class="stat-label">HIGH RISK</span>
                <span class="stat-number">${data.high}</span>
                <div class="stat-bar"></div>
            </div>

            <div class="stat-card medium">
                <span class="stat-label">MEDIUM</span>
                <span class="stat-number">${data.medium}</span>
                <div class="stat-bar"></div>
            </div>

            <div class="stat-card low">
                <span class="stat-label">LOW RISK</span>
                <span class="stat-number">${data.low}</span>
                <div class="stat-bar"></div>
            </div>
        `;

    } catch (error) {
        document.getElementById("stats").textContent =
            "Unable to load statistics.";

        console.error(error);
    }
}

/* ==========================================
   GENERIC LABELED FIELD (used by "Use AI" results)
========================================== */

function addLabeledField(parent, label, value) {

    if (value === undefined || value === null || value === "") {
        return;
    }

    const row = document.createElement("p");
    const strong = document.createElement("strong");
    strong.textContent = `${label}: `;

    row.appendChild(strong);
    row.appendChild(document.createTextNode(displayValue(value)));

    parent.appendChild(row);
}


/* ==========================================
   "USE AI" — ON-DEMAND PER-FINDING ANALYSIS
========================================== */

async function analyzeFinding(scanId, findingIndex, resultsContainer) {

    resultsContainer.replaceChildren();
    resultsContainer.appendChild(
        document.createElement("p")
    ).textContent = "Analyzing with AI...";

    try {
        const response = await fetch(
            `/api/scans/${scanId}/findings/${findingIndex}/analyze`,
            { method: "POST", cache: "no-store" }
        );

        const data = await response.json();

        if (!response.ok) {
            throw new Error(
                typeof data.detail === "string" ? data.detail : "AI analysis failed"
            );
        }

        resultsContainer.replaceChildren();

        if (data.ai_ok === false) {
            const warning = document.createElement("p");
            warning.textContent =
                data.plain_english || "AI analysis is unavailable right now.";
            warning.style.color = "#ffb347";
            warning.style.fontWeight = "bold";
            resultsContainer.appendChild(warning);
            return;
        }

        addLabeledField(resultsContainer, "Explanation", data.plain_english);

        addLabeledField(
            resultsContainer,
            "AI Severity",
            data.ai_severity
                ? `${String(data.ai_severity).toUpperCase()} (${
                    data.severity_agrees_with_module ? "agrees with module" : "differs from module"
                  })`
                : null
        );

        addLabeledField(resultsContainer, "Severity reasoning", data.severity_reasoning);
        addLabeledField(resultsContainer, "Suggested fix", data.fix_suggestion);

        if (Array.isArray(data.payload_suggestions) && data.payload_suggestions.length) {
            const label = document.createElement("p");
            const strong = document.createElement("strong");
            strong.textContent = "Suggested payloads:";
            label.appendChild(strong);
            resultsContainer.appendChild(label);

            const list = document.createElement("pre");
            list.textContent = data.payload_suggestions.join("\n");
            resultsContainer.appendChild(list);
        }

    } catch (error) {
        resultsContainer.replaceChildren();
        resultsContainer.appendChild(
            document.createElement("p")
        ).textContent = "Error: " + error.message;
        console.error(error);
    }
}
function addLabeledField(parent, label, value) {

    if (value === undefined || value === null || value === "") {
        return;
    }

    const row = document.createElement("p");
    const strong = document.createElement("strong");
    strong.textContent = `${label}: `;

    row.appendChild(strong);
    row.appendChild(document.createTextNode(displayValue(value)));

    parent.appendChild(row);
}

/* ==========================================
   VULNERABILITY FINDINGS
========================================== */

async function loadFindings(module = "") {

    const findingsDiv = document.getElementById("findings");

    try {
        const url = scanUrl("/api/findings", module);

        const response = await fetch(url, {
            cache: "no-store"
        });

        if (!response.ok) {
            throw new Error("Failed to load findings");
        }

        const findings = await response.json();

        findingsDiv.replaceChildren();

        if (findings.length === 0) {
            findingsDiv.textContent = "No vulnerabilities found.";
            return;
        }

        findings.forEach(function (finding) {

            const card = document.createElement("div");
            card.className = "finding-card";

            const header = document.createElement("div");
            header.className = "finding-header";

            const name = document.createElement("h3");

            name.textContent =
                finding.finding || "Unknown vulnerability";

            const severity = document.createElement("span");

            const level = String(
                finding.severity || "unknown"
            ).toLowerCase();

            severity.className = "severity-badge " + level;
            severity.textContent = level.toUpperCase();

            header.append(name, severity);

            const target = document.createElement("p");
            target.textContent =
                "Target: " + (finding.target || "N/A");

            const moduleText = document.createElement("p");
            moduleText.textContent =
                "Module: " + (finding.module || "N/A");

            const evidence = document.createElement("p");

            evidence.textContent =
                "Evidence: " + displayValue(finding.evidence);

            evidence.style.whiteSpace = "pre-wrap";
            evidence.style.overflowWrap = "anywhere";

            const confidence = document.createElement("p");

            confidence.textContent =
                "Confidence: " + (finding.confidence ?? "N/A");

                                    card.append(
                header,
                target,
                moduleText,
                evidence,
                confidence
            );

            // If this finding already has AI results merged in (from a
            // prior "Use AI" run), show them inline on the card.
            if (finding.ai_ok !== undefined) {

                const aiBox = document.createElement("div");
                aiBox.className = "ai-results";

                if (finding.ai_ok === false) {

                    const warning = document.createElement("p");
                    warning.textContent =
                        finding.plain_english || "AI analysis is unavailable right now.";
                    warning.style.color = "#ffb347";
                    warning.style.fontWeight = "bold";
                    aiBox.appendChild(warning);

                } else {

                    addLabeledField(aiBox, "Explanation", finding.plain_english);

                    addLabeledField(
                        aiBox,
                        "AI Severity",
                        finding.ai_severity
                            ? `${String(finding.ai_severity).toUpperCase()} (${
                                finding.severity_agrees_with_module ? "agrees with module" : "differs from module"
                              })`
                            : null
                    );

                    addLabeledField(aiBox, "Severity reasoning", finding.severity_reasoning);
                    addLabeledField(aiBox, "Suggested fix", finding.fix_suggestion);

                    if (Array.isArray(finding.payload_suggestions) && finding.payload_suggestions.length) {
                        const label = document.createElement("p");
                        const strong = document.createElement("strong");
                        strong.textContent = "Suggested payloads:";
                        label.appendChild(strong);
                        aiBox.appendChild(label);

                        const list = document.createElement("pre");
                        list.textContent = finding.payload_suggestions.join("\n");
                        aiBox.appendChild(list);
                    }
                }

                card.appendChild(aiBox);
            }

            findingsDiv.appendChild(card);
        });

    } catch (error) {
        findingsDiv.textContent =
            "Unable to load findings.";

        console.error(error);
    }
}
/* ==========================================
   USE AI — ANALYZE ALL FINDINGS FOR THIS SCAN
========================================== */

const useAiButton = document.getElementById("use-ai-btn");
const aiStatus = document.getElementById("ai-status");

if (useAiButton) {

    useAiButton.addEventListener("click", async function () {

        if (currentScanId == null) {
            aiStatus.textContent = "Please run a scan first.";
            return;
        }

        const originalText = useAiButton.textContent;
        useAiButton.disabled = true;
        useAiButton.textContent = "ANALYZING...";
        aiStatus.textContent = "Running AI analysis on all findings. This can take a while...";

        try {
            const response = await fetch(`/api/scans/${currentScanId}/analyze`, {
                method: "POST",
                cache: "no-store"
            });

            const data = await response.json();

            if (!response.ok) {
                throw new Error(
                    typeof data.detail === "string" ? data.detail : "AI analysis failed"
                );
            }

            aiStatus.textContent = "AI analysis complete.";

            await loadFindings(
                document.getElementById("module-filter")?.value || ""
            );

        } catch (error) {
            aiStatus.textContent = "Error: " + error.message;
            console.error(error);

        } finally {
            useAiButton.disabled = false;
            useAiButton.textContent = originalText;
        }
    });
}

/* ==========================================
   MODULE FILTER
========================================== */

document.getElementById("module-filter").addEventListener(
    "change",
    function (event) {
        loadFindings(event.target.value);
    }
);


/* ==========================================
   RECONNAISSANCE SCAN
========================================== */

const reconForm = document.getElementById("recon-form");

reconForm.addEventListener("submit", async function (event) {

    event.preventDefault();

    const targetUrl = document
        .getElementById("target-url")
        .value.trim();

    const resultsDiv = document.getElementById("recon-results");

    resultsDiv.textContent = "Scanning target...";

    try {
        const response = await fetch("/api/scans/recon", {
            method: "POST",

            headers: {
                "Content-Type": "application/json"
            },

            body: JSON.stringify({
                target_url: targetUrl
            })
        });

        const data = await response.json();

        if (!response.ok) {
            throw new Error(
                displayValue(data.detail || "Recon request failed")
            );
        }

        resultsDiv.replaceChildren();

        function createSection(title, items) {

            const section = document.createElement("div");
            section.className = "recon-result-card";

            const heading = document.createElement("h3");
            heading.textContent = title;

            section.appendChild(heading);

            if (items.length === 0) {

                const empty = document.createElement("p");
                empty.textContent = "None discovered";

                section.appendChild(empty);

            } else {

                items.forEach(function (item) {

                    const line = document.createElement("p");
                    line.textContent = displayValue(item);

                    section.appendChild(line);
                });
            }

            resultsDiv.appendChild(section);
        }

        const technologies = Object.entries(
            data.tech_stack || {}
        ).map(([key, value]) => `${key}: ${value}`);

        createSection(
            "Detected Technologies",
            technologies
        );

        createSection(
            "Discovered Endpoints",
            data.endpoints || []
        );

        const paramLines = (data.params || []).map(function(p) {
            const method = p.method || "GET";
            const url = p.url || "unknown URL";
            const fields = Array.isArray(p.params) ? p.params.join(", ") : "none";
            return `${method} ${url} — fields: ${fields}`;
        });

        createSection("Discovered Parameters", paramLines);

        await loadScanHistory();

    } catch (error) {

        resultsDiv.textContent =
            "Error: " + error.message;

        console.error(error);
    }
});


/* ==========================================
   SCAN HISTORY
========================================== */

async function loadScanHistory() {

    const historyBody = document.getElementById("history-body");

    try {
        const response = await fetch("/api/scans/history", {
            cache: "no-store"
        });

        if (!response.ok) {
            throw new Error("Failed to load scan history");
        }

        const scans = await response.json();

        historyBody.replaceChildren();

        if (scans.length === 0) {

            const row = document.createElement("tr");
            const cell = document.createElement("td");

            cell.colSpan = 5;
            cell.textContent = "No scans recorded yet.";

            row.appendChild(cell);
            historyBody.appendChild(row);

            return;
        }

        scans.forEach(function (scan) {

            const row = document.createElement("tr");

            const values = [
                "#" + scan.id,
                scan.target_url,
                scan.scan_type,
                scan.status,
                scan.created_at
            ];

            values.forEach(function (value, index) {

                const cell = document.createElement("td");

                cell.textContent = value ?? "N/A";

                if (index === 0) {
                    cell.className = "history-id";
                }

                if (index === 3) {
                    cell.className = "history-status";
                }

                row.appendChild(cell);
            });

            historyBody.appendChild(row);
        });

    } catch (error) {

        historyBody.replaceChildren();

        const row = document.createElement("tr");
        const cell = document.createElement("td");

        cell.colSpan = 5;
        cell.textContent = "Unable to load scan history.";

        row.appendChild(cell);
        historyBody.appendChild(row);

        console.error(error);
    }
}


/* ==========================================
   FULL VULNERABILITY SCAN
========================================== */

const fullScanButton = document.getElementById("full-scan-btn");

if (fullScanButton) {

    fullScanButton.addEventListener("click", async function () {

        const targetUrl = document
            .getElementById("target-url")
            .value.trim();

        const resultsDiv = document.getElementById("recon-results");

        if (!targetUrl) {
            resultsDiv.textContent = "Please enter a target URL.";
            return;
        }

        const originalButton = fullScanButton.innerHTML;

        fullScanButton.disabled = true;

        resultsDiv.textContent =
            "Full scan running. Please wait...";

        try {

            const response = await fetch("/api/scans/full", {
                method: "POST",

                headers: {
                    "Content-Type": "application/json"
                },

                body: JSON.stringify({
                    target_url: targetUrl
                }),

                cache: "no-store"
            });

            const data = await response.json();

            if (!response.ok) {
                throw new Error(
                    typeof data.detail === "string"
                        ? data.detail
                        : JSON.stringify(
                            data.detail || "Full scan failed"
                        )
                );
            }

            currentScanId = data.scan_id;

            resultsDiv.textContent =
                "Full scan completed. Refreshing results...";

            await Promise.all([
                loadStats(),

                loadFindings(
                    document.getElementById("module-filter")?.value || ""
                ),

                loadScanHistory()
            ]);

            resultsDiv.textContent =
                "Scan request completed. Check the findings and scan history.";

        } catch (error) {

            resultsDiv.textContent =
                "Error: " + error.message;

            console.error(error);

        } finally {

            fullScanButton.disabled = false;
            fullScanButton.innerHTML = originalButton;
        }
    });
}


/* ==========================================
   PRINT REPORT FOR CURRENT SCAN
========================================== */

document.getElementById("print-dashboard")
    ?.addEventListener("click", function () {

        if (currentScanId == null) {
            alert("Please complete a full scan first.");
            return;
        }

        window.open(
            `/api/scans/${currentScanId}/report/html`,
            "_blank"
        );
    });


/* ==========================================
   BOLA ASSESSMENT PANEL
========================================== */

const bolaForm = document.getElementById("bola-form");
const bolaResults = document.getElementById("bola-results");
const bolaScanBtn = document.getElementById("bola-scan-btn");


function bolaElement(tag, text, className) {

    const element = document.createElement(tag);

    if (text !== undefined && text !== null) {
        element.textContent = String(text);
    }

    if (className) {
        element.className = className;
    }

    return element;
}


function bolaAddField(parent, label, value) {

    if (
        value === undefined ||
        value === null ||
        value === ""
    ) {
        return;
    }

    const row = bolaElement("p");
    const heading = bolaElement("strong", `${label}: `);

    row.appendChild(heading);

    row.appendChild(
        document.createTextNode(displayValue(value))
    );

    parent.appendChild(row);
}


function bolaClearResults() {
    bolaResults.replaceChildren();
}


function bolaShowMessage(message) {

    bolaClearResults();

    bolaResults.appendChild(
        bolaElement("p", message)
    );
}


/* ==========================================
   DISPLAY BOLA FINDINGS
========================================== */

function bolaRenderFindings(data) {

    bolaClearResults();

    const scanId = data.scan_id ?? "Unknown";

    const findings = Array.isArray(data.findings)
        ? data.findings.filter(f =>
            ["bola", "bola_agent"].includes(
                String(f.module || "").toLowerCase()
            )
        )
        : [];

    bolaResults.appendChild(
        bolaElement("h3", `BOLA Scan #${scanId}`)
    );

    bolaResults.appendChild(
        bolaElement(
            "p",
            `BOLA findings: ${findings.length}`
        )
    );

    if (findings.length === 0) {

        bolaResults.appendChild(
            bolaElement("p", "No BOLA vulnerabilities found.")
        );

        return;
    }

    findings.forEach(function (finding) {

        const card = bolaElement(
            "div",
            null,
            "finding-card"
        );

        card.appendChild(
            bolaElement(
                "h3",
                finding.finding || "Unnamed finding"
            )
        );

        const level = String(
            finding.severity || "unknown"
        ).toLowerCase();

        const severity = bolaElement(
            "span",
            level.toUpperCase(),
            "severity-badge " + level
        );

        card.appendChild(severity);

        bolaAddField(card, "Target", finding.target);
        bolaAddField(card, "Module", finding.module);
        bolaAddField(card, "Confidence", finding.confidence);

        if (finding.detected_by) {

            bolaAddField(
                card,
                "Detected by",
                finding.detected_by
            );
        }

        if (finding.needs_review === true) {

            const warning = bolaElement(
                "p",
                "NEEDS HUMAN REVIEW",
                "bola-review-warning"
            );

            warning.style.fontWeight = "bold";
            warning.style.color = "#ffb347";

            card.appendChild(warning);
        }

        if (
            finding.evidence !== undefined &&
            finding.evidence !== null
        ) {

            card.appendChild(
                bolaElement("h4", "Evidence")
            );

            const evidence = bolaElement(
                "pre",
                displayValue(finding.evidence)
            );

            evidence.style.whiteSpace = "pre-wrap";
            evidence.style.overflowWrap = "anywhere";

            card.appendChild(evidence);
        }

        if (finding.plain_english) {

            bolaAddField(
                card,
                "Explanation",
                finding.plain_english
            );
        }

        if (finding.fix_suggestion) {

            bolaAddField(
                card,
                "Suggested Fix",
                finding.fix_suggestion
            );
        }

        if (finding.ai_reasoning) {

            bolaAddField(
                card,
                "AI Reasoning",
                finding.ai_reasoning
            );
        }

        bolaResults.appendChild(card);
    });
}


/* ==========================================
   BOLA SCAN REQUEST
========================================== */

if (bolaForm && bolaResults && bolaScanBtn) {

    bolaForm.addEventListener("submit", async function (event) {

        event.preventDefault();

        if (!bolaForm.reportValidity()) {
            return;
        }

        const extraPaths = document
            .getElementById("bola-extra-paths")
            .value
            .split(/\r?\n/)
            .map(path => path.trim())
            .filter(Boolean);

        const payload = {

            target_url: document
                .getElementById("bola-target-url")
                .value.trim(),

            bola_user_a_token: document
                .getElementById("bola-user-a-token")
                .value.trim(),

            bola_user_a_resource_id: document
                .getElementById("bola-user-a-resource")
                .value.trim(),

            bola_user_b_token: document
                .getElementById("bola-user-b-token")
                .value.trim(),

            bola_user_b_resource_id: document
                .getElementById("bola-user-b-resource")
                .value.trim(),

            bola_auth_header: document
                .getElementById("bola-auth-header")
                .value.trim() || "Authorization",

            use_ai_agent_for_bola: document
                .getElementById("bola-use-ai")
                .checked,

            bola_extra_paths: extraPaths.length
                ? extraPaths
                : null
        };

        // Preserve the original button and SVG icon.

        const originalBolaButton = bolaScanBtn.innerHTML;

        bolaScanBtn.disabled = true;
        bolaScanBtn.textContent = "SCANNING...";

        bolaShowMessage(
            "BOLA scan running... this can take several minutes."
        );

        try {

            const response = await fetch("/api/scans/full", {

                method: "POST",

                headers: {
                    "Content-Type": "application/json"
                },

                body: JSON.stringify(payload),

                cache: "no-store"
            });

            const data = await response.json();

            if (!response.ok) {

                const detail = data.detail;

                let message = "BOLA scan failed";

                if (typeof detail === "string") {

                    message = detail;

                } else if (detail !== undefined) {

                    message = JSON.stringify(detail);
                }

                throw new Error(message);
            }

            currentScanId = data.scan_id;
                console.log("BOLA FINDINGS:", data.findings);

            console.table(data.findings.map(f => ({
                module: f.module,
                detected_by: f.detected_by,
                finding: f.finding
            })));

            bolaRenderFindings(data);

            await Promise.all([
                loadStats(),

                loadFindings(
                    document.getElementById("module-filter")?.value || ""
                ),

                loadScanHistory()
            ]);

        } catch (error) {

            bolaShowMessage(
                `Error: ${error.message}`
            );

            console.error("BOLA scan error:", error);

        } finally {

            // Restore the original SVG icon and button text.

            bolaScanBtn.disabled = false;
            bolaScanBtn.innerHTML = originalBolaButton;
        }
    });
}


/* ==========================================
   RESET DASHBOARD (KEEP SCAN HISTORY)
========================================== */

const bolaResetBtn = document.getElementById("bola-reset-btn");

if (bolaResetBtn) {

    bolaResetBtn.addEventListener("click", function () {

        if (!confirm("Reset the dashboard to its initial state? Scan history will be preserved.")) {
            return;
        }

        // Clear the currently selected scan
        currentScanId = null;

        // Reset Reconnaissance form and results
        document.getElementById("recon-form").reset();

        document.getElementById("recon-results").textContent =
            "› Awaiting target submission...";

        // Reset BOLA form and results
        bolaForm.reset();

        document.getElementById("bola-auth-header").value =
            "Authorization";

        bolaShowMessage("› Awaiting BOLA assessment...");

        // Reset vulnerability statistics
        document.getElementById("stats").innerHTML = `
            <div class="stat-card total">
                <span class="stat-label">TOTAL FINDINGS</span>
                <span class="stat-number">0</span>
                <div class="stat-bar"></div>
            </div>

            <div class="stat-card critical">
                <span class="stat-label">CRITICAL</span>
                <span class="stat-number">0</span>
                <div class="stat-bar"></div>
            </div>

            <div class="stat-card high">
                <span class="stat-label">HIGH RISK</span>
                <span class="stat-number">0</span>
                <div class="stat-bar"></div>
            </div>

            <div class="stat-card medium">
                <span class="stat-label">MEDIUM</span>
                <span class="stat-number">0</span>
                <div class="stat-bar"></div>
            </div>

            <div class="stat-card low">
                <span class="stat-label">LOW RISK</span>
                <span class="stat-number">0</span>
                <div class="stat-bar"></div>
            </div>
        `;

        // Clear vulnerability findings
        document.getElementById("findings").replaceChildren();

        document.getElementById("findings").textContent =
            "No vulnerabilities found.";

        // Reset module filter
        document.getElementById("module-filter").value = "";

        // Clear AI status
        document.getElementById("ai-status").textContent = "";

    });

}

/* ==========================================
   INITIALIZE DASHBOARD
========================================== */

async function initializeDashboard() {

    try {

        const response = await fetch("/api/scans/history", {
            cache: "no-store"
        });

        if (response.ok) {

            const scans = await response.json();

            const latest = scans.find(scan =>

                ["full", "xss"].includes(scan.scan_type) &&

                ["completed", "incomplete"].includes(scan.status)
            );

            if (currentScanId == null && latest) {
                currentScanId = latest.id;
            }
        }

    } catch (error) {

        console.error(
            "Unable to select latest scan",
            error
        );
    }

    await Promise.all([
        loadStats(),

        loadFindings(
            document.getElementById("module-filter")?.value || ""
        ),

        loadScanHistory()
    ]);
}


initializeDashboard();
