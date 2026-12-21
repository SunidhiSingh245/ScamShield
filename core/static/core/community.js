(() => {
    const form = document.getElementById("community-filters");

    if (!form) {
        return;
    }

    const searchInput = document.getElementById("report-search");
    const channelInput = document.getElementById("report-channel");
    const levelInput = document.getElementById("report-level");

    const results = document.getElementById("community-results");
    const status = document.getElementById("search-status");

    const riskClasses = {
        Low: "low",
        Medium: "medium",
        High: "high",
        Critical: "critical",
    };

    let timer;
    let controller;
    let latestRequest = 0;

    function createElement(tag, text, className) {
        const element = document.createElement(tag);

        if (text !== undefined) {
            element.textContent = text;
        }

        if (className) {
            element.className = className;
        }

        return element;
    }

    function renderReports(reports) {
        const fragment = document.createDocumentFragment();

        for (const report of reports) {
            const card = createElement("section", undefined, "panel");

            const title = createElement("h2", report.title);

            const metadata = createElement(
                "p",
                `${report.channel} · ${report.date}`
            );

            const risk = createElement(
                "p",
                `${report.score}/100 · ${report.level} detected risk`,
                riskClasses[report.level] || ""
            );

            const description = createElement(
                "p",
                report.description,
                "report-description"
            );

            card.append(title, metadata, risk, description);

            const tags = createElement("div", undefined, "tags");

            for (const category of report.categories) {
                tags.append(
                    createElement("span", category, "tag")
                );
            }

            card.append(tags);

            if (report.domains.length > 0) {
                card.append(
                    createElement("h3", "Reported website domains")
                );

                const list = createElement("ul");

                for (const domain of report.domains) {
                    list.append(createElement("li", domain));
                }

                card.append(list);
            }

            fragment.append(card);
        }

        if (reports.length === 0) {
            const emptyCard = createElement(
                "section",
                undefined,
                "panel"
            );

            emptyCard.append(
                createElement("p", "No matching approved reports.")
            );

            fragment.append(emptyCard);
        }

        results.replaceChildren(fragment);
    }

    function invalidateRequest() {
        latestRequest += 1;

        if (controller) {
            controller.abort();
        }
    }

    async function loadReports() {
        clearTimeout(timer);
        invalidateRequest();

        const requestId = latestRequest;
        controller = new AbortController();

        const params = new URLSearchParams({
            q: searchInput.value.trim(),
            channel: channelInput.value,
            level: levelInput.value,
        });

        status.textContent = "Searching…";
        results.setAttribute("aria-busy", "true");

        try {
            const response = await fetch(
                `${form.action}?${params.toString()}`,
                {
                    signal: controller.signal,
                    headers: {
                        Accept: "application/json",
                    },
                }
            );

            if (!response.ok) {
                throw new Error("Search failed");
            }

            const data = await response.json();

            if (requestId !== latestRequest) {
                return;
            }

            renderReports(data.reports);

            status.textContent = data.total > 100
                ? `Showing the latest 100 of ${data.total} matching reports.`
                : `${data.total} matching approved report(s).`;
        } catch (error) {
            if (
                error.name !== "AbortError" &&
                requestId === latestRequest
            ) {
                status.textContent =
                    "Could not load reports. Please click Search to retry.";
            }
        } finally {
            if (requestId === latestRequest) {
                results.setAttribute("aria-busy", "false");
            }
        }
    }

    searchInput.addEventListener("input", () => {
        clearTimeout(timer);
        invalidateRequest();

        status.textContent = "Waiting for search…";
        results.setAttribute("aria-busy", "false");

        timer = setTimeout(loadReports, 300);
    });

    channelInput.addEventListener("change", loadReports);
    levelInput.addEventListener("change", loadReports);

    form.addEventListener("submit", (event) => {
        event.preventDefault();
        loadReports();
    });

    form.addEventListener("reset", () => {
        clearTimeout(timer);
        invalidateRequest();

        // Wait until the browser finishes resetting the fields.
        setTimeout(loadReports, 0);
    });

    loadReports();
})();