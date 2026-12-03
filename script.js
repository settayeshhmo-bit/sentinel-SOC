
/* =====================================================
   SENTINEL SOC DASHBOARD
   SECURITY MONITORING & ANALYSIS ENGINE
   Version: 1.0
   ===================================================== */


/* =====================================================
   01. CONFIGURATION
   ===================================================== */

"use strict";

const CONFIG = {
    pageSize: 8,
    failedLoginThreshold: 5,
    failedLoginWindowMinutes: 10,
    defaultTimeRange: "24h"
};


/* =====================================================
   02. DOM ELEMENTS
   ===================================================== */

const elements = {

    totalEvents: document.getElementById("totalEvents"),
    criticalAlerts: document.getElementById("criticalAlerts"),
    failedLogins: document.getElementById("failedLogins"),
    monitoredHosts: document.getElementById("monitoredHosts"),

    criticalCount: document.getElementById("criticalCount"),
    highCount: document.getElementById("highCount"),
    mediumCount: document.getElementById("mediumCount"),
    lowCount: document.getElementById("lowCount"),

    eventsTableBody: document.getElementById("eventsTableBody"),
    eventCount: document.getElementById("eventCount"),

    eventSearch: document.getElementById("eventSearch"),
    severityFilter: document.getElementById("severityFilter"),

    previousPage: document.getElementById("previousPage"),
    nextPage: document.getElementById("nextPage"),
    currentPage: document.getElementById("currentPage"),

    refreshBtn: document.getElementById("refreshBtn"),

    timeFilter: document.getElementById("timeFilter"),

    incidentList: document.getElementById("incidentList"),

    incomingTraffic: document.getElementById("incomingTraffic"),
    outgoingTraffic: document.getElementById("outgoingTraffic"),
    activeConnections: document.getElementById("activeConnections"),
    suspiciousConnections: document.getElementById("suspiciousConnections"),

    eventModal: document.getElementById("eventModal"),
    eventDetails: document.getElementById("eventDetails"),
    closeModal: document.getElementById("closeModal"),

    activityChart: document.getElementById("activityChart"),
    severityChart: document.getElementById("severityChart")

};


/* =====================================================
   03. APPLICATION STATE
   ===================================================== */

const state = {

    events: [],

    currentPage: 1,

    searchQuery: "",

    severity: "all",

    timeRange: CONFIG.defaultTimeRange,

    selectedEvent: null

};


/* =====================================================
   04. SAMPLE DATA
   ===================================================== */

// These IP addresses are reserved for documentation
// and are used only as fictional demonstration data.

const SAMPLE_IPS = [
    "192.0.2.10",
    "192.0.2.25",
    "198.51.100.14",
    "198.51.100.22",
    "203.0.113.18",
    "203.0.113.45",
    "192.0.2.80",
    "198.51.100.90"
];


const EVENT_TYPES = [

    {
        type: "Successful Login",
        category: "authentication",
        severity: "Low",
        status: "Resolved",
        description: "A user successfully authenticated."
    },

    {
        type: "Failed Login",
        category: "authentication",
        severity: "Medium",
        status: "Open",
        description: "An unsuccessful authentication attempt was recorded."
    },

    {
        type: "Unusual Login Time",
        category: "authentication",
        severity: "Medium",
        status: "Investigating",
        description: "Authentication occurred outside the expected activity window."
    },

    {
        type: "Permission Change",
        category: "system",
        severity: "High",
        status: "Investigating",
        description: "A user permission configuration was modified."
    },

    {
        type: "Firewall Rule Change",
        category: "network",
        severity: "High",
        status: "Open",
        description: "A firewall configuration change was recorded."
    },

    {
        type: "Suspicious DNS Query",
        category: "network",
        severity: "Medium",
        status: "Investigating",
        description: "A DNS query matched a demonstration detection rule."
    },

    {
        type: "System Update",
        category: "system",
        severity: "Low",
        status: "Resolved",
        description: "A system update event was recorded."
    },

    {
        type: "Endpoint Alert",
        category: "endpoint",
        severity: "High",
        status: "Open",
        description: "An endpoint generated a security alert."
    },

    {
        type: "Configuration Change",
        category: "system",
        severity: "Medium",
        status: "Resolved",
        description: "A system configuration change was recorded."
    },

    {
        type: "Unusual Network Activity",
        category: "network",
        severity: "High",
        status: "Investigating",
        description: "Network activity differed from the demonstration baseline."
    }

];


const HOSTS = [
    "WORKSTATION-01",
    "WORKSTATION-02",
    "SERVER-01",
    "SERVER-02",
    "GATEWAY-01",
    "ENDPOINT-03",
    "DATABASE-01",
    "MONITOR-01"
];


/* =====================================================
   05. HELPER FUNCTIONS
   ===================================================== */

function randomNumber(min, max) {

    return Math.floor(
        Math.random() * (max - min + 1) + min
    );

}


function randomItem(array) {

    return array[
        Math.floor(Math.random() * array.length)
    ];

}


function generateId() {

    return "EVT-" +
        Date.now().toString(36).toUpperCase() +
        "-" +
        randomNumber(100, 999);

}


function formatTimestamp(date) {

    return new Intl.DateTimeFormat("en-GB", {

        year: "numeric",
        month: "short",
        day: "2-digit",

        hour: "2-digit",
        minute: "2-digit",
        second: "2-digit"

    }).format(date);

}


function escapeHTML(value) {

    return String(value).replace(
        /[&<>"']/g,
        character => ({
            "&": "&amp;",
            "<": "&lt;",
            ">": "&gt;",
            '"': "&quot;",
            "'": "&#039;"
        })[character]
    );

}


/* =====================================================
   06. EVENT GENERATOR
   ===================================================== */

function createEvent(template, options = {}) {

    const now = Date.now();

    const timestamp = options.timestamp ??
        new Date(
            now - randomNumber(0, 30 * 24 * 60) * 60000
        );

    return {

        id: generateId(),

        type: template.type,

        category: template.category,

        severity: template.severity,

        status: template.status,

        sourceIP: options.sourceIP ??
            randomItem(SAMPLE_IPS),

        host: options.host ??
            randomItem(HOSTS),

        timestamp: timestamp.toISOString(),

        description: template.description,

        suspicious: false,

        detectionReason: null,

        failedLogin: template.type === "Failed Login"

    };

}


function generateEvents() {

    const generatedEvents = [];

    // Generate 65 demonstration events.

    for (let i = 0; i < 65; i++) {

        const template = randomItem(EVENT_TYPES);

        generatedEvents.push(
            createEvent(template)
        );

    }


    // Create a controlled demonstration scenario:
    // Multiple failed logins from the same test IP.

    const demonstrationIP = "192.0.2.200";

    const currentTime = Date.now();

    for (let i = 0; i < 6; i++) {

        const timestamp = new Date(
            currentTime - (6 - i) * 60000
        );

        const failedLoginTemplate = EVENT_TYPES.find(
            event => event.type === "Failed Login"
        );

        generatedEvents.push(
            createEvent(failedLoginTemplate, {
                sourceIP: demonstrationIP,
                timestamp
            })
        );

    }


    return generatedEvents.sort(
        (a, b) =>
            new Date(b.timestamp) - new Date(a.timestamp)
    );

}


/* =====================================================
   07. SECURITY DETECTION ENGINE
   ===================================================== */

function analyzeSecurityEvents(events) {

    const analyzedEvents = events.map(event => ({

        ...event

    }));


    // Group failed login events by source IP.

    const failedLoginGroups = new Map();


    analyzedEvents.forEach(event => {

        if (!event.failedLogin) {
            return;
        }

        if (!failedLoginGroups.has(event.sourceIP)) {

            failedLoginGroups.set(
                event.sourceIP,
                []
            );

        }

        failedLoginGroups.get(event.sourceIP).push(event);

    });


    // Detect repeated failed logins within a time window.

    failedLoginGroups.forEach((group, sourceIP) => {

        const sortedGroup = group.sort(
            (a, b) =>
                new Date(a.timestamp) -
                new Date(b.timestamp)
        );


        for (
            let i = 0;
            i < sortedGroup.length;
            i++
        ) {

            const startTime = new Date(
                sortedGroup[i].timestamp
            ).getTime();

            const endTime =
                startTime +
                CONFIG.failedLoginWindowMinutes * 60000;


            const matchingEvents = sortedGroup.filter(
                event => {

                    const eventTime = new Date(
                        event.timestamp
                    ).getTime();

                    return (
                        eventTime >= startTime &&
                        eventTime <= endTime
                    );

                }
            );


            if (
                matchingEvents.length >=
                CONFIG.failedLoginThreshold
            ) {

                matchingEvents.forEach(event => {

                    event.suspicious = true;

                    event.severity = "High";

                    event.status = "Investigating";

                    event.detectionReason =
                        "Repeated failed authentication attempts from the same source IP within a 10-minute window.";

                });

                break;

            }

        }

    });


    return analyzedEvents;

}


/* =====================================================
   08. INITIALIZE SECURITY DATA
   ===================================================== */

function initializeData() {

    const rawEvents = generateEvents();

    state.events = analyzeSecurityEvents(rawEvents);

    state.currentPage = 1;

    renderDashboard();

}


/* =====================================================
   09. DASHBOARD STATISTICS
   ===================================================== */

function calculateStatistics() {

    const events = state.events;

    const total = events.length;


    const critical = events.filter(
        event => event.severity === "Critical"
    ).length;


    const high = events.filter(
        event => event.severity === "High"
    ).length;


    const medium = events.filter(
        event => event.severity === "Medium"
    ).length;


    const low = events.filter(
        event => event.severity === "Low"
    ).length;


    const failed = events.filter(
        event => event.failedLogin
    ).length;


    const hosts = new Set(
        events.map(event => event.host)
    ).size;


    return {

        total,
        critical,
        high,
        medium,
        low,
        failed,
        hosts

    };

}


function renderStatistics() {

    const stats = calculateStatistics();


    elements.totalEvents.textContent =
        stats.total.toLocaleString();


    elements.criticalAlerts.textContent =
        stats.critical.toLocaleString();


    elements.failedLogins.textContent =
        stats.failed.toLocaleString();


    elements.monitoredHosts.textContent =
        stats.hosts.toLocaleString();


    elements.criticalCount.textContent =
        stats.critical;


    elements.highCount.textContent =
        stats.high;


    elements.mediumCount.textContent =
        stats.medium;


    elements.lowCount.textContent =
        stats.low;

}


/* =====================================================
   10. EVENT FILTERING
   ===================================================== */

function getFilteredEvents() {

    const query = state.searchQuery.toLowerCase();

    return state.events.filter(event => {

        const matchesSearch = [

            event.id,
            event.type,
            event.sourceIP,
            event.host,
            event.status,
            event.severity

        ].some(value =>

            String(value)
                .toLowerCase()
                .includes(query)

        );


        const matchesSeverity =

            state.severity === "all" ||
            event.severity === state.severity;


        return matchesSearch && matchesSeverity;

    });

}


/* =====================================================
   11. EVENT TABLE RENDERING
   ===================================================== */

function renderEventsTable() {

    const filteredEvents = getFilteredEvents();

    const totalPages = Math.max(
        1,
        Math.ceil(
            filteredEvents.length / CONFIG.pageSize
        )
    );


    if (state.currentPage > totalPages) {

        state.currentPage = totalPages;

    }


    const startIndex =
        (state.currentPage - 1) *
        CONFIG.pageSize;


    const visibleEvents = filteredEvents.slice(

        startIndex,

        startIndex + CONFIG.pageSize

    );


    if (visibleEvents.length === 0) {

        elements.eventsTableBody.innerHTML = `

            <tr>

                <td colspan="7" style="text-align:center;padding:30px;">

                    No security events found.

                </td>

            </tr>

        `;

    } else {

        elements.eventsTableBody.innerHTML =
            visibleEvents.map(event => `

                <tr>

                    <td>${escapeHTML(event.id)}</td>

                    <td>${escapeHTML(event.type)}</td>

                    <td>${escapeHTML(event.sourceIP)}</td>

                    <td>

                        <span class="severity-badge ${event.severity.toLowerCase()}">

                            ${escapeHTML(event.severity)}

                        </span>

                    </td>

                    <td>${formatTimestamp(new Date(event.timestamp))}</td>

                    <td>

                        <span class="status-badge ${event.status.toLowerCase()}">

                            ${escapeHTML(event.status)}

                        </span>

                    </td>

                    <td>

                        <button
                            class="view-event-button"
                            data-event-id="${escapeHTML(event.id)}">

                            View

                        </button>

                    </td>

                </tr>

            `).join("");

    }


    const firstItem = filteredEvents.length === 0
        ? 0
        : startIndex + 1;

    const lastItem = Math.min(
        startIndex + CONFIG.pageSize,
        filteredEvents.length
    );


    elements.eventCount.textContent =
        `Showing ${firstItem}-${lastItem} of ${filteredEvents.length} events`;


    elements.currentPage.textContent =
        `${state.currentPage} / ${totalPages}`;


    elements.previousPage.disabled =
        state.currentPage <= 1;


    elements.nextPage.disabled =
        state.currentPage >= totalPages;

}


/* =====================================================
   12. EVENT DETAILS MODAL
   ===================================================== */

function showEventDetails(eventId) {

    const event = state.events.find(
        item => item.id === eventId
    );


    if (!event) {
        return;
    }


    state.selectedEvent = event;


    const detectionInformation = event.detectionReason
        ? `
            <p>
                <strong>Detection:</strong>
                ${escapeHTML(event.detectionReason)}
            </p>
        `
        : `
            <p>
                <strong>Detection:</strong>
                No matching demonstration rule triggered.
            </p>
        `;


    elements.eventDetails.innerHTML = `

        <p>
            <strong>Event ID:</strong>
            ${escapeHTML(event.id)}
        </p>

        <p>
            <strong>Event Type:</strong>
            ${escapeHTML(event.type)}
        </p>

        <p>
            <strong>Category:</strong>
            ${escapeHTML(event.category)}
        </p>

        <p>
            <strong>Source IP:</strong>
            ${escapeHTML(event.sourceIP)}
        </p>

        <p>
            <strong>Host:</strong>
            ${escapeHTML(event.host)}
        </p>

        <p>
            <strong>Severity:</strong>
            ${escapeHTML(event.severity)}
        </p>

        <p>
            <strong>Status:</strong>
            ${escapeHTML(event.status)}
        </p>

        <p>
            <strong>Timestamp:</strong>
            ${formatTimestamp(new Date(event.timestamp))}
        </p>

        <p>
            <strong>Description:</strong>
            ${escapeHTML(event.description)}
        </p>

        ${detectionInformation}

        <p>
            <strong>Detection Flag:</strong>
            ${event.suspicious ? "Suspicious" : "No rule triggered"}
        </p>

    `;


    elements.eventModal.classList.add("active");

    elements.eventModal.setAttribute(
        "aria-hidden",
        "false"
    );

}


function closeEventDetails() {

    elements.eventModal.classList.remove("active");

    elements.eventModal.setAttribute(
        "aria-hidden",
        "true"
    );

    state.selectedEvent = null;

}


/* =====================================================
   13. RECENT INCIDENTS
   ===================================================== */

function renderIncidents() {

    const incidents = state.events

        .filter(event =>

            event.suspicious ||
            event.severity === "Critical" ||
            event.severity === "High"

        )

        .sort((a, b) =>

            new Date(b.timestamp) -
            new Date(a.timestamp)

        )

        .slice(0, 5);


    if (incidents.length === 0) {

        elements.incidentList.innerHTML = `

            <p style="padding:20px;color:#8b9bb1;">

                No incidents available.

            </p>

        `;

        return;

    }


    elements.incidentList.innerHTML =
        incidents.map(event => `

            <div class="incident-item">

                <span class="incident-indicator ${event.severity.toLowerCase()}"></span>

                <div class="incident-info">

                    <strong>
                        ${escapeHTML(event.type)}
                    </strong>

                    <span>
                        ${escapeHTML(event.sourceIP)}
                        ·
                        ${escapeHTML(event.severity)}
                    </span>

                </div>

                <span class="incident-time">

                    ${formatTimestamp(new Date(event.timestamp))}

                </span>

            </div>

        `).join("");

}


/* =====================================================
   14. NETWORK SUMMARY
   ===================================================== */

function renderNetworkStatistics() {

    const suspiciousCount = state.events.filter(
        event => event.suspicious
    ).length;


    const failedCount = state.events.filter(
        event => event.failedLogin
    ).length;


    const activeHostCount = new Set(
        state.events.map(event => event.host)
    ).size;


    elements.incomingTraffic.textContent =
        `${(randomNumber(20, 150) / 10).toFixed(1)} MB/s`;


    elements.outgoingTraffic.textContent =
        `${(randomNumber(10, 100) / 10).toFixed(1)} MB/s`;


    elements.activeConnections.textContent =
        randomNumber(80, 250).toString();


    elements.suspiciousConnections.textContent =
        (suspiciousCount + Math.floor(failedCount / 10)).toString();

}


/* =====================================================
   15. CHART TIME RANGE
   ===================================================== */

function getTimeRangeMilliseconds() {

    const ranges = {

        "24h": 24 * 60 * 60 * 1000,

        "7d": 7 * 24 * 60 * 60 * 1000,

        "30d": 30 * 24 * 60 * 60 * 1000

    };

    return ranges[state.timeRange] || ranges["24h"];

}


/* =====================================================
   16. ACTIVITY CHART
   Native Canvas - No External Library Required
   ===================================================== */

function drawActivityChart() {

    const canvas = elements.activityChart;

    if (!canvas) {
        return;
    }


    const context = canvas.getContext("2d");

    const width = canvas.clientWidth;

    const height = canvas.clientHeight;


    if (!width || !height) {
        return;
    }


    const ratio = window.devicePixelRatio || 1;

    canvas.width = width * ratio;

    canvas.height = height * ratio;

    context.setTransform(
        ratio, 0, 0, ratio, 0, 0
    );


    context.clearRect(0, 0, width, height);


    const range = getTimeRangeMilliseconds();

    const now = Date.now();

    const bucketCount = 12;

    const bucketDuration = range / bucketCount;


    const buckets = Array.from(
        { length: bucketCount },
        () => 0
    );


    state.events.forEach(event => {

        const age = now - new Date(event.timestamp).getTime();

        if (age < 0 || age > range) {
            return;
        }


        const bucketIndex = Math.min(

            bucketCount - 1,

            Math.floor(age / bucketDuration)

        );


        buckets[bucketCount - 1 - bucketIndex]++;

    });


    const padding = {

        top: 15,
        right: 15,
        bottom: 30,
        left: 28

    };


    const chartWidth =
        width - padding.left - padding.right;

    const chartHeight =
        height - padding.top - padding.bottom;


    const maxValue = Math.max(
        5,
        ...buckets
    );


    // Horizontal grid lines.

    context.strokeStyle = "#26354a";

    context.lineWidth = 1;

    context.font = "10px Arial";

    context.fillStyle = "#71839a";

    context.textAlign = "right";


    for (let i = 0; i <= 4; i++) {

        const y = padding.top +
            chartHeight * i / 4;

        const label = Math.ceil(
            maxValue * (4 - i) / 4
        );


        context.beginPath();

        context.moveTo(padding.left, y);

        context.lineTo(
            width - padding.right,
            y
        );

        context.stroke();


        context.fillText(
            label.toString(),
            padding.left - 8,
            y + 3
        );

    }


    const points = buckets.map((value, index) => ({

        x: padding.left +
            (chartWidth / (bucketCount - 1)) * index,

        y: padding.top +
            chartHeight -
            (value / maxValue) * chartHeight

    }));


    // Gradient fill.

    const gradient = context.createLinearGradient(
        0,
        padding.top,
        0,
        height - padding.bottom
    );

    gradient.addColorStop(
        0,
        "rgba(38,185,213,0.25)"
    );

    gradient.addColorStop(
        1,
        "rgba(38,185,213,0.01)"
    );


    context.beginPath();

    context.moveTo(
        points[0].x,
        height - padding.bottom
    );


    points.forEach(point => {

        context.lineTo(point.x, point.y);

    });


    context.lineTo(
        points[points.length - 1].x,
        height - padding.bottom
    );

    context.closePath();

    context.fillStyle = gradient;

    context.fill();


    // Activity line.

    context.beginPath();

    points.forEach((point, index) => {

        if (index === 0) {

            context.moveTo(point.x, point.y);

        } else {

            context.lineTo(point.x, point.y);

        }

    });


    context.strokeStyle = "#26b9d5";

    context.lineWidth = 2.5;

    context.lineJoin = "round";

    context.stroke();


    // Data points.

    points.forEach(point => {

        context.beginPath();

        context.arc(
            point.x,
            point.y,
            3,
            0,
            Math.PI * 2
        );

        context.fillStyle = "#55d6ed";

        context.fill();

    });


    // X-axis labels.

    context.fillStyle = "#71839a";

    context.textAlign = "center";

    const unit = state.timeRange === "24h"
        ? "h"
        : "d";


    points.forEach((point, index) => {

        if (index % 2 !== 0 && index !== bucketCount - 1) {
            return;
        }


        const elapsed = Math.round(
            (bucketCount - 1 - index) *
            bucketDuration /
            (60 * 60 * 1000)
        );


        const label = state.timeRange === "24h"
            ? `${elapsed}h`
            : `${Math.round(elapsed / 24)}d`;


        context.fillText(
            index === bucketCount - 1
                ? "Now"
                : label,
            point.x,
            height - 8
        );

    });

}


/* =====================================================
   17. SEVERITY DONUT CHART
   ===================================================== */

function drawSeverityChart() {

    const canvas = elements.severityChart;

    if (!canvas) {
        return;
    }


    const context = canvas.getContext("2d");

    const width = canvas.clientWidth;

    const height = canvas.clientHeight;


    if (!width || !height) {
        return;
    }


    const ratio = window.devicePixelRatio || 1;

    canvas.width = width * ratio;

    canvas.height = height * ratio;

    context.setTransform(
        ratio, 0, 0, ratio, 0, 0
    );


    context.clearRect(0, 0, width, height);


    const stats = calculateStatistics();


    const values = [

        { label: "Critical", value: stats.critical, color: "#f15b6c" },

        { label: "High", value: stats.high, color: "#f18c4d" },

        { label: "Medium", value: stats.medium, color: "#f3b64c" },

        { label: "Low", value: stats.low, color: "#28c997" }

    ];


    const total = values.reduce(
        (sum, item) => sum + item.value,
        0
    );


    const centerX = width / 2;

    const centerY = height / 2;

    const radius = Math.min(
        width,
        height
    ) * 0.36;


    let startAngle = -Math.PI / 2;


    values.forEach(item => {

        if (item.value === 0 || total === 0) {
            return;
        }


        const sliceAngle =
            (item.value / total) * Math.PI * 2;


        context.beginPath();

        context.arc(
            centerX,
            centerY,
            radius,
            startAngle,
            startAngle + sliceAngle
        );


        context.strokeStyle = item.color;

        context.lineWidth = 18;

        context.lineCap = "butt";

        context.stroke();


        startAngle += sliceAngle;

    });


    if (total === 0) {

        context.beginPath();

        context.arc(
            centerX,
            centerY,
            radius,
            0,
            Math.PI * 2
        );

        context.strokeStyle = "#26354a";

        context.lineWidth = 18;

        context.stroke();

    }


    // Center text.

    context.textAlign = "center";

    context.textBaseline = "middle";

    context.fillStyle = "#e7edf7";

    context.font = "bold 23px Arial";

    context.fillText(
        total.toString(),
        centerX,
        centerY - 5
    );


    context.fillStyle = "#8b9bb1";

    context.font = "10px Arial";

    context.fillText(
        "EVENTS",
        centerX,
        centerY + 16
    );

}


/* =====================================================
   18. CHART RENDERING
   ===================================================== */

function renderCharts() {

    drawActivityChart();

    drawSeverityChart();

}


/* =====================================================
   19. MAIN DASHBOARD RENDERER
   ===================================================== */

function renderDashboard() {

    renderStatistics();

    renderEventsTable();

    renderIncidents();

    renderNetworkStatistics();

    renderCharts();

}


/* =====================================================
   20. SEARCH EVENT LISTENER
   ===================================================== */

elements.eventSearch.addEventListener(
    "input",
    event => {

        state.searchQuery = event.target.value.trim();

        state.currentPage = 1;

        renderEventsTable();

    }
);


/* =====================================================
   21. SEVERITY FILTER LISTENER
   ===================================================== */

elements.severityFilter.addEventListener(
    "change",
    event => {

        state.severity = event.target.value;

        state.currentPage = 1;

        renderEventsTable();

    }
);


/* =====================================================
   22. PAGINATION
   ===================================================== */

elements.previousPage.addEventListener(
    "click",
    () => {

        if (state.currentPage > 1) {

            state.currentPage--;

            renderEventsTable();

        }

    }
);


elements.nextPage.addEventListener(
    "click",
    () => {

        const totalPages = Math.max(

            1,

            Math.ceil(
                getFilteredEvents().length /
                CONFIG.pageSize
            )

        );


        if (state.currentPage < totalPages) {

            state.currentPage++;

            renderEventsTable();

        }

    }
);


/* =====================================================
   23. EVENT DETAILS LISTENER
   ===================================================== */

elements.eventsTableBody.addEventListener(
    "click",
    event => {

        const button = event.target.closest(
            "[data-event-id]"
        );

        if (!button) {
            return;
        }


        showEventDetails(
            button.dataset.eventId
        );

    }
);


/* =====================================================
   24. MODAL CONTROLS
   ===================================================== */

elements.closeModal.addEventListener(
    "click",
    closeEventDetails
);


elements.eventModal.addEventListener(
    "click",
    event => {

        if (event.target === elements.eventModal) {

            closeEventDetails();

        }

    }
);


document.addEventListener(
    "keydown",
    event => {

        if (event.key === "Escape") {

            closeEventDetails();

        }

    }
);


/* =====================================================
   25. REFRESH DASHBOARD
   ===================================================== */

elements.refreshBtn.addEventListener(
    "click",
    () => {

        elements.refreshBtn.disabled = true;

        elements.refreshBtn.textContent =
            "Refreshing...";


        setTimeout(() => {

            state.searchQuery = "";

            state.severity = "all";

            state.currentPage = 1;


            elements.eventSearch.value = "";

            elements.severityFilter.value = "all";


            initializeData();


            elements.refreshBtn.textContent =
                "↻ Refresh Data";

            elements.refreshBtn.disabled = false;

        }, 350);

    }
);


/* =====================================================
   26. TIME RANGE FILTER
   ===================================================== */

elements.timeFilter.addEventListener(
    "change",
    event => {

        state.timeRange = event.target.value;

        renderCharts();

    }
);


/* =====================================================
   27. WINDOW RESIZE
   ===================================================== */

let resizeTimeout;


window.addEventListener(
    "resize",
    () => {

        clearTimeout(resizeTimeout);


        resizeTimeout = setTimeout(() => {

            renderCharts();

        }, 150);

    }
);


/* =====================================================
   28. APPLICATION STARTUP
   ===================================================== */

function initializeApplication() {

    initializeData();

    console.log(
        "SENTINEL SOC Dashboard initialized successfully."
    );

    console.log(
        "Security analysis engine is running in DEMO mode."
    );

}


document.addEventListener(
    "DOMContentLoaded",
    initializeApplication
);

