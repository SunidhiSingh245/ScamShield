(() => {
    const svg = document.getElementById("investigation-graph");
    const dataElement = document.getElementById("graph-data");

    if (!svg || !dataElement) {
        return;
    }

    const data = JSON.parse(dataElement.textContent);
    const reports = data.reports;

    const detailTitle = document.getElementById("graph-detail-title");
    const detailText = document.getElementById("graph-detail-text");

    const namespace = "http://www.w3.org/2000/svg";

    const colors = {
        Low: "#86efac",
        Medium: "#fde68a",
        High: "#fdba74",
        Critical: "#fca5a5",
    };

    const domains = [
        ...new Set(reports.flatMap((report) => report.domains)),
    ].sort();

    if (reports.length === 0) {
        detailTitle.textContent = "No approved reports yet";
        detailText.textContent =
            "Approve a report in Django Admin to populate the graph.";
        return;
    }

    const height = Math.max(
        500,
        Math.max(reports.length, domains.length) * 75 + 120
    );

    svg.setAttribute("viewBox", `0 0 1000 ${height}`);
    svg.style.height = `${height}px`;

    function addElement(tag, attributes, parent = svg) {
        const element = document.createElementNS(namespace, tag);

        for (const [key, value] of Object.entries(attributes)) {
            element.setAttribute(key, value);
        }

        parent.appendChild(element);
        return element;
    }

    function position(index, count) {
        if (count === 1) {
            return height / 2;
        }

        return 90 + (index * (height - 180)) / (count - 1);
    }

    function shorten(text, length) {
        return text.length > length
            ? `${text.slice(0, length)}…`
            : text;
    }

    function showDetails(title, text) {
        // textContent prevents submitted text from becoming HTML.
        detailTitle.textContent = title;
        detailText.textContent = text;
    }

    function makeInteractive(group, label, onSelect) {
        group.setAttribute("tabindex", "0");
        group.setAttribute("role", "button");
        group.setAttribute("aria-label", label);
        group.classList.add("graph-node");

        group.addEventListener("click", onSelect);

        group.addEventListener("keydown", (event) => {
            if (event.key === "Enter" || event.key === " ") {
                event.preventDefault();
                onSelect();
            }
        });
    }

    addElement("text", {
        x: 50,
        y: 35,
        class: "graph-column-title",
    }).textContent = "APPROVED REPORTS";

    addElement("text", {
        x: 670,
        y: 35,
        class: "graph-column-title",
    }).textContent = "WEBSITE DOMAINS";

    // Draw connections first so they stay behind the nodes.
    reports.forEach((report, reportIndex) => {
        report.domains.forEach((domain) => {
            const domainIndex = domains.indexOf(domain);

            addElement("line", {
                x1: 320,
                y1: position(reportIndex, reports.length),
                x2: 650,
                y2: position(domainIndex, domains.length),
                stroke: "#526b87",
                "stroke-width": 2,
            });
        });
    });

    // Report nodes.
    reports.forEach((report, index) => {
        const y = position(index, reports.length);
        const group = addElement("g", {});

        addElement("circle", {
            cx: 320,
            cy: y,
            r: 15,
            fill: colors[report.level] || "#cbd5e1",
        }, group);

        addElement("text", {
            x: 295,
            y: y + 5,
            "text-anchor": "end",
        }, group).textContent =
            `#${report.id} ${shorten(report.title, 28)}`;

        addElement("title", {}, group).textContent = report.title;

        makeInteractive(
            group,
            `Report ${report.id}: ${report.title}`,
            () => {
                const domainText = report.domains.length
                    ? report.domains.join(", ")
                    : "No website domains extracted";

                showDetails(
                    report.title,
                    `Report #${report.id} · ${report.channel} · ` +
                    `${report.score}/100 · ${report.level} detected risk. ` +
                    `Domains: ${domainText}.`
                );
            }
        );
    });

    // Domain nodes.
    domains.forEach((domain, index) => {
        const y = position(index, domains.length);
        const group = addElement("g", {});

        addElement("rect", {
            x: 635,
            y: y - 15,
            width: 30,
            height: 30,
            rx: 5,
            fill: "#67e8f9",
        }, group);

        addElement("text", {
            x: 680,
            y: y + 5,
        }, group).textContent = shorten(domain, 36);

        addElement("title", {}, group).textContent = domain;

        makeInteractive(
            group,
            `Domain: ${domain}`,
            () => {
                const relatedReports = reports.filter(
                    (report) => report.domains.includes(domain)
                );

                const reportIds = relatedReports
                    .map((report) => `#${report.id}`)
                    .join(", ");

                showDetails(
                    domain,
                    `${relatedReports.length} connected report(s) ` +
                    `in this graph: ${reportIds}. ` +
                    "A shared hostname does not prove common ownership."
                );
            }
        );
    });

    if (domains.length === 0) {
        detailTitle.textContent = "Reports have no extracted domains";
        detailText.textContent =
            "For a fictional test, include a full HTTPS link using " +
            "a reserved .example domain in a report, then approve it.";
    }
})();