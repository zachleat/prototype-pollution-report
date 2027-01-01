import { mkdir, readdir, readFile, writeFile } from "node:fs/promises";
import { faCircleCheck as faCircleCheckRegular, faCircleXmark } from "@fortawesome/free-regular-svg-icons";
import { faArrowDown, faArrowUp, faArrowUpRightFromSquare, faBook, faBoxOpen, faBug, faCircleCheck, faCircleInfo, faCircleXmark as faCircleXmarkSolid, faCloud, faCloudBolt, faCloudRain, faCloudShowersHeavy, faCloudSun, faCube, faDiagramProject, faShieldHalved, faSun } from "@fortawesome/free-solid-svg-icons";
import frameworks from "./frameworks.js";
import { unverified, verified } from "./logos.js";

const SNAPSHOTS = new URL("./data/snapshots/", import.meta.url);
const snapshotFiles = (await readdir(SNAPSHOTS)).filter(name => name.endsWith(".json")).sort();
const snapshots = (await Promise.all(snapshotFiles.map(async name => JSON.parse(await readFile(new URL(name, SNAPSHOTS), "utf8"))))).flat();
const malware = JSON.parse(await readFile(new URL("./data/malware.json", import.meta.url), "utf8"));
const dependencies = JSON.parse(await readFile(new URL("./data/dependencies.json", import.meta.url), "utf8"));
const OUTPUT = new URL("./index.html", import.meta.url);

const SEVERITIES = ["critical", "high", "moderate", "low"];
// Forecast by weighted vulnerability score, like an air-quality report: the first bucket whose `max` the score fits under.
// Each bucket borrows a severity pill color.
const FORECAST = [
	{ id: "clear", label: "Clear", max: 0, icon: faSun, severity: "none" },
	{ id: "partly-cloudy", label: "Partly cloudy", max: 24, icon: faCloudSun, severity: "low" },
	{ id: "cloudy", label: "Cloudy", max: 124, icon: faCloud, severity: "moderate" },
	{ id: "rain", label: "Rain", max: 249, icon: faCloudRain, severity: "severe" },
	{ id: "heavy-rain", label: "Heavy rain", max: 624, icon: faCloudShowersHeavy, severity: "critical" },
	{ id: "storms", label: "Storms", max: Infinity, icon: faCloudBolt, severity: "extreme" },
];
const SEVERITY_POINTS = { critical: 10, high: 6, moderate: 3, low: 1 };
const forecastScore = counts => Object.entries(SEVERITY_POINTS).reduce((sum, [sev, points]) => sum + (counts[sev] ?? 0) * points, 0);
const rankPill = index => {
	let { id, label, severity } = FORECAST[index];
	return `<span class="badge rank ${severity}"><svg class="weather" role="img" aria-label="${label}"><use href="#weather-${id}"/></svg></span>`;
};
const forecastRank = counts => FORECAST.findIndex(f => forecastScore(counts) <= f.max);
const forecast = counts => {
	let index = forecastRank(counts);
	return `<td class="forecast" title="${FORECAST[index].label}">${rankPill(index)}</td>`;
};
const forecastLegend = `<ul class="keys legend">${FORECAST.map(({ label }, i) => `<li>${rankPill(i)}${label}</li>`).join("")}</ul>`;

// Change since the snapshot closest to three weeks before the latest: red up arrow for more, green down arrow for fewer.
const delta = (total, previous) => {
	let change = previous == null ? 0 : total - previous;
	if (!change) {
		return "";
	}
	let direction = change > 0 ? "up" : "down";
	return `<span class="delta ${direction}" title="${change > 0 ? "Up" : "Down"} ${num(Math.abs(change))} since ${formatDate(baseline)}"><svg class="trend" aria-hidden="true"><use href="#trend-${direction}"/></svg>${num(Math.abs(change))}</span>`;
};

// Age of a published version as of the latest snapshot.
const age = published => {
	if (!published) {
		return "";
	}
	let days = Math.round((time(latestDate) - time(published)) / 864e5);
	let label = days <= 30 ? `${days}d` : Math.round(days / 30.44) <= 12 ? `${Math.round(days / 30.44)}mo` : `${Math.round(days / 365.25 * 2) / 2}y`;
	return ` <span class="badge age" title="Published ${formatDate(published)}">${label}</span>`;
};

// Links to the report npm shows on the version's page.
const provenanceBadge = (s, name, version) => s.provenance?.includes(name) ? ` <a class="badge provenance" href="https://www.npmjs.com/package/${esc(name)}/v/${esc(version)}#provenance" aria-label="Published with provenance" title="Published with provenance">${kindIcon("provenance")}</a>` : "";
const missingProvenance = (s, name) => s.provenance && !s.provenance.includes(name) ? ` <span class="badge provenance" role="img" aria-label="Published without provenance" title="Published without provenance">${kindIcon("no-provenance")}</span>` : "";
// Snapshots from before provenance was collected show a dash.
const provenanceCount = s => s.provenance ? `${Math.round(s.provenance.length / s.packageCount * 100)}%${s.provenance.length ? `<br><span class="third-party">(${num(s.provenance.length)})</span>` : ""}` : `<span class="muted">—</span>`;

// Fallback data only gets the outdated treatment once it's more than three days older than the latest collection.
const isOutdated = date => date && time(latestDate) - time(date) > 3 * 864e5;
const stale = date => !isOutdated(date) ? "" : ` <span class="badge stale" title="Collection failed on ${formatDate(latestDate)}; showing data from ${formatDate(date)}">outdated</span>`;

const SUPPORT = {
	default: { label: "Default", icon: faCircleCheck },
	yes: { label: "Optional", icon: faCircleCheckRegular },
	no: { label: "No", icon: faCircleXmark },
};
const REQUEST_TIME_WARNING = "Code runs on request (by default)";
const cautionIcon = label => `<svg class="support warn" role="img" aria-label="${esc(label)}"><title>${esc(label)}</title><use href="#support-warn"/></svg>`;
// Frameworks that run server code per request by default get a warning next to their name.
// Left off when there are no vulnerabilities to warn about.
const requestTimeCaution = (f, total) => f.requestTime === "default" && total !== 0 ? cautionIcon(REQUEST_TIME_WARNING) : "";

// `warn` adds a separate exclamation after defaults that add risk.
const support = (value, { warn } = {}) => {
	let caution = warn && value === "default" ? cautionIcon(warn) : "";
	return `<td><svg class="icon support ${value}" aria-hidden="true"><use href="#support-${value}"/></svg>${SUPPORT[value].label}${caution}</td>`;
};

const CREATE_AUDIT = {
	shown: { icon: "default", label: "Shown" },
	partial: { icon: "warn", label: "Hidden" },
	hidden: { icon: "no", label: "Hidden", extra: " hidden" },
};
const createAudit = audit => {
	if (!audit) {
		return "<td></td>";
	}
	if (audit.label) {
		return `<td class="muted">${esc(audit.label)}</td>`;
	}
	let { icon, label, extra = "" } = CREATE_AUDIT[audit.status];
	let tool = "";
	if (audit.tool) {
		let at = audit.tool.lastIndexOf("@");
		let [name, version] = [audit.tool.slice(0, at), audit.tool.slice(at + 1)];
		tool = `<span class="third-party sub"><a href="https://www.npmjs.com/package/${esc(name)}/v/${esc(version)}">${esc(audit.tool)}</a></span>`;
	}
	return `<td title="${esc(audit.how)}"><svg class="icon support ${icon}${extra}" aria-hidden="true"><use href="#support-${icon}"/></svg>${label}${tool}${audit.manual ? `<span class="third-party sub">${audit.manualUrl ? `<a href="${esc(audit.manualUrl)}"><svg class="docs" aria-hidden="true"><use href="#docs"/></svg>${esc(audit.manual)}<svg class="external" aria-hidden="true"><use href="#external"/></svg></a>` : esc(audit.manual)}</span>` : ""}</td>`;
};

const esc = s => String(s).replace(/[&<>"']/g, c => `&#${c.charCodeAt(0)};`);
const num = n => (n ?? "—").toLocaleString("en-US");
const compact = (n, opts) => new Intl.NumberFormat("en-US", { notation: "compact", ...opts }).format(n).toLowerCase();
const time = d => new Date(`${d}T00:00:00Z`).getTime();
const formatDate = (d, opts = { month: "short", day: "numeric", year: "numeric" }) =>
	new Intl.DateTimeFormat("en-US", { timeZone: "UTC", ...opts }).format(time(d));

const dates = [...new Set(snapshots.map(s => s.date))].sort();
const latestDate = dates.at(-1);
const distance = d => Math.abs(time(d) - (time(latestDate) - 21 * 864e5));
const baseline = dates.slice(0, -1).reduce((best, d) => distance(d) < distance(best) ? d : best, dates[0]);
const collectedAt = snapshots.filter(s => s.date === latestDate && s.collectedAt).map(s => s.collectedAt).sort().at(-1);
const lastUpdated = collectedAt
	? `<time datetime="${collectedAt}">${new Intl.DateTimeFormat("en-US", { timeZone: "UTC", dateStyle: "medium", timeStyle: "short" }).format(new Date(collectedAt))} UTC</time>`
	: formatDate(latestDate);
// The fixed-width badge is filled in by script, relative to the viewer's clock.
const sinceBadge = collectedAt ? ` <time class="badge age since" title="Last updated" datetime="${collectedAt}">&nbsp;</time>` : "";
const byKey = new Map(snapshots.map(s => [`${s.date}|${s.framework}`, s]));
const get = (date, id) => byKey.get(`${date}|${id}`);
const series = frameworks.map((f, i) => ({ ...f, slot: i + 1 }));
const seriesVars = mode => series.map(f => `--series-${f.slot}: ${f.color[mode]};`).join("\n\t\t");

const symbol = (id, { icon: [w, h, , , d] }) => `<symbol id="${id}" viewBox="0 0 ${w} ${h}"><path d="${d}"/></symbol>`;
const sprite = `<svg class="sprite" aria-hidden="true">${[
	...series.map(f => symbol(`icon-${f.id}`, f.icon)),
	...Object.entries(SUPPORT).map(([key, { icon }]) => symbol(`support-${key}`, icon)),
	symbol("support-warn", faCircleInfo),
	symbol("support-vulnerable", faCircleXmarkSolid),
	...FORECAST.map(({ id, icon }) => symbol(`weather-${id}`, icon)),
	symbol("trend-up", faArrowUp),
	symbol("trend-down", faArrowDown),
	symbol("bundle", faBoxOpen),
	symbol("kind-package", faCube),
	symbol("kind-vulnerability", faBug),
	symbol("kind-dependency", faDiagramProject),
	symbol("kind-advisory", faShieldHalved),
	symbol("kind-provenance", verified),
	symbol("kind-no-provenance", unverified),
	symbol("docs", faBook),
	symbol("external", faArrowUpRightFromSquare),
].join("")}</svg>`;
const kindIcon = kind => `<svg class="kind ${kind}" aria-hidden="true"><use href="#kind-${kind}"/></svg>`;
const icon = f => `<svg class="icon" aria-hidden="true" style="fill:var(--series-${f.slot})"><use href="#icon-${f.id}"/></svg>`;

// Only the most severe pill is labeled; the rest show counts, with the severity in the tooltip.
const pills = counts => SEVERITIES.filter(sev => counts[sev]).map((sev, i) => i ? ` <span class="badge ${sev}" title="${num(counts[sev])} ${sev}">${num(counts[sev])}</span>` : ` <span class="badge ${sev}">${sev}<span class="count">${num(counts[sev])}</span></span>`).join("");
// Colored counts only; the table header carries the severity key.
const severityCounts = counts => SEVERITIES.filter(sev => counts[sev]).map(sev => {
	let label = `${num(counts[sev])} ${sev}`;
	return `<span class="badge ${sev}" role="img" aria-label="${label}" title="${label}">${num(counts[sev])}</span>`;
}).join(" ");
const packagePills = p => p.vulnerabilities ? pills(p.vulnerabilities) : ` <span class="badge ${p.severity}">${p.severity}</span>`;
// Bundled copies per bundler version, sorted by bundler then version; older snapshots key by bundler name and only know which names were vulnerable.
const bundles = s => Object.entries(s.vendored || {}).map(([key, deps]) => {
	let at = key.lastIndexOf("@");
	let parent = at > 0 ? key.slice(0, at) : key;
	let specs = Object.values(deps);
	let affected = s.vendoredAffected?.[key] ?? specs.filter(spec => s.vulnerablePackages.some(p => p.vendoredBy === parent && spec.startsWith(`${p.name}@`)));
	return { parent, version: at > 0 ? key.slice(at + 1) : "", specs, affected };
}).sort((a, b) => a.parent.localeCompare(b.parent) || a.version.localeCompare(b.version, undefined, { numeric: true }));

// Bundled packages count once per unique version across bundlers.
const bundledCount = (s, field) => new Set(bundles(s).flatMap(b => b[field])).size;
const officialAffected = s => s.vulnerablePackages.filter(p => !p.vendoredBy && s.packages[p.name]).length;
// The frameworks whose vendored copies are vulnerable, which accounts for everything npm audit misses.
const vulnerableBundlers = s => {
	let names = new Set(Object.entries(s.vendoredAffected || {}).filter(([, specs]) => specs.length).map(([key]) => key.slice(0, key.lastIndexOf("@"))));
	return series.filter(f => names.has(f.id));
};
// Vulnerabilities in vendored packages, which npm audit can't see; snapshots don't split the count when a tree has several bundlers.
const missingVulnerabilities = s => {
	let missing = s.vulnerabilities.total - (s.nonVendoredVulnerabilities ?? s.vulnerabilities).total;
	return missing ? `<span class="third-party missing"><strong>${num(missing)}</strong> from ${vulnerableBundlers(s).map(f => `${icon(f)}${esc(f.name)}`).join(" + ")}</span>` : `<span class="muted">—</span>`;
};

function linearScale(max, count = 5) {
	let raw = Math.max(max, 1) / count;
	let mag = 10 ** Math.floor(Math.log10(raw));
	let norm = raw / mag;
	let step = (norm <= 1 ? 1 : norm <= 2 ? 2 : norm <= 5 ? 5 : 10) * mag;
	let top = Math.ceil(Math.max(max, 1) / step) * step;
	return { ticks: Array.from({ length: top / step + 1 }, (_, i) => i * step), ratio: v => v / top };
}

// Charts and sparklines render at both scales, and the outlier checkbox picks which one shows.
const OUTLIER = "gatsby";
const outlierName = frameworks.find(f => f.id === OUTLIER)?.name;
const outlierToggle = outlierName ? `<label class="toggle"><input type="checkbox" class="include-outlier" checked disabled> Include ${esc(outlierName)} in y-axis scale</label>` : "";
const scales = [{ id: "all" }, ...(outlierName ? [{ id: "trimmed", skip: OUTLIER }] : [])];

// Failed collections are `null` gaps; dates a framework wasn't collected on are `undefined`, which lines skip over.
const chartRows = value => dates.map(date => ({ date, values: series.map(f => {
	let s = get(date, f.id);
	return s ? (s.error ? null : value(s) ?? null) : undefined;
}) }));
// `skip` leaves a framework's values out of the scale, so its chart overflows.
const rowsMax = (rows, skip) => Math.max(...rows.flatMap(r => r.values.filter((v, i) => v != null && series[i].id !== skip)));
const timeX = (left, right) => d => left + (time(latestDate) === time(dates[0]) ? 0.5 : (time(d) - time(dates[0])) / (time(latestDate) - time(dates[0]))) * right;

// `alt` rows show beneath the main value, muted, only where they differ.
const dataTable = (rows, label, nameOf, alt) => `<details>
		<summary>${esc(label)} data table</summary>
		${alt ? `<p class="note">${esc(alt.label)} counts in parentheses where they differ.</p>` : ""}
		<div class="scroll"><table>
			<thead><tr><th>Date</th>${series.map(f => `<th class="n">${esc(nameOf(f))}</th>`).join("")}</tr></thead>
			<tbody>${rows.map((r, j) => `<tr><td>${formatDate(r.date)}</td>${r.values.map((v, i) => {
				let other = alt?.rows[j].values[i];
				return `<td class="n">${num(v)}${other != null && other !== v ? `<br><span class="third-party">(${num(other)})</span>` : ""}</td>`;
			}).join("")}</tr>`).join("")}</tbody>
		</table></div>
	</details>`;

// A framework's value over time, on a scale shared by every framework for that value, with gaps where collection failed.
const sparkline = (f, value) => scales.map(({ id, skip }) => sparklineAt(f, value, skip, id)).join("");
const sparklineAt = (f, value, skip, scale) => {
	// Zero sits just above the bottom edge so its stroke isn't clipped; the fill still runs to the edge, hidden under the stroke and outline at 0.
	let [w, h, pad, base] = [60, 16, 1.5, 0.5];
	let valuesOf = f => dates.map(d => (s => s ? (s.error ? null : value(s) ?? null) : undefined)(get(d, f.id)));
	let values = valuesOf(f);
	let max = Math.max(1, ...series.filter(f => f.id !== skip).flatMap(valuesOf).filter(v => v != null));
	let span = time(latestDate) - time(dates[0]) || 1;
	let points = values.map((v, j) => v == null ? null : [((time(dates[j]) - time(dates[0])) / span * w).toFixed(1), (h - base - v / max * (h - pad - base)).toFixed(1)]);
	let kept = points.filter((p, j) => values[j] !== undefined);
	let segments = kept.reduce((all, p, j) => (p && (kept[j - 1] ? all.at(-1).push(p) : all.push([p])), all), []);
	let line = segments.map(s => s.map(([x, y], k) => `${k ? "L" : "M"}${x},${y}`).join("")).join("");
	let area = segments.map(s => `M${s[0][0]},${h}${s.map(([x, y]) => `L${x},${y}`).join("")}L${s.at(-1)[0]},${h}Z`).join("");
	let color = `var(--series-${f.slot})`;
	// Values past a scale that leaves them out run over the top edge.
	let overflows = values.some(v => v > max) ? " overflows" : "";
	return `<svg class="sparkline scale-${scale}${overflows}" viewBox="0 0 ${w} ${h}" preserveAspectRatio="none" aria-hidden="true"><path d="${area}" class="area" style="fill:${color}"/><path d="${line}" vector-effect="non-scaling-stroke" style="stroke:${color}"/></svg>`;
};

const SW = 240;
const SH = 150;
const SM = { top: 12, right: 40, bottom: 24, left: 40 };

// One panel per framework: the first measure (solid) on the right axis, the second (dotted) on the left, and an optional third (dashed) sharing the first's axis.
// Each axis is shared across frameworks so sizes stay comparable.
function smallMultiples({ id, title, kind, description, measures, nameOf = f => f.name, versionOf, order = [] }) {
	let x = timeX(SM.left, SW - SM.left - SM.right);
	let scaled = skip => measures.map(m => {
		let rows = chartRows(m.value);
		let { ticks, ratio } = linearScale(rowsMax(rows, skip), 3);
		return { ...m, rows, ticks, y: v => SH - SM.bottom - ratio(v) * (SH - SM.top - SM.bottom) };
	});
	let [primary, secondary, alt] = scaled();
	let pathFor = ({ rows, y }, i) => rows.filter(r => r.values[i] !== undefined).map((r, j, kept) => r.values[i] == null ? "" : `${j && kept[j - 1].values[i] != null ? "L" : "M"}${x(r.date).toFixed(1)},${y(r.values[i]).toFixed(1)}`).join("");

	// Panels follow `order` (framework ids), with anything missing from it at the end.
	let rank = f => order.includes(f.id) ? order.indexOf(f.id) : Infinity;
	let panelsFor = skip => {
		let [primary, secondary, alt] = scaled(skip);
		return series.toSorted((a, b) => rank(a) - rank(b)).map(f => {
			let i = series.indexOf(f);
			let color = `var(--series-${f.slot})`;
			let present = primary.rows.filter(r => r.values[i] != null);
			let { y } = primary;
			let area = present.length ? `M${x(present[0].date).toFixed(1)},${y(0)}${present.map(r => `L${x(r.date).toFixed(1)},${y(r.values[i]).toFixed(1)}`).join("")}L${x(present.at(-1).date).toFixed(1)},${y(0)}Z` : "";
			// The dashed value only shows in the tooltip where it differs from the solid one.
			let altValue = j => alt && alt.rows[j].values[i] !== primary.rows[j].values[i] ? alt.rows[j].values[i] : null;
			let versions = versionOf ? primary.rows.map(r => {
				let snap = get(r.date, f.id);
				return snap && !snap.error ? versionOf(snap) : undefined;
			}) : [];
			let points = primary.rows.map((r, j) => ({ x: x(r.date), label: formatDate(r.date), version: versions[j], values: [r.values[i], altValue(j), secondary.rows[j].values[i]] })).filter(p => p.values.some(v => v != null));
			// Mark where the major version changes (0.x counts by minor), labeling the first one at the left edge.
			let major = v => v && (v.startsWith("0.") ? v.split(".").slice(0, 2).join(".") : v.split(".")[0]);
			let changes = versions.flatMap((v, j) => {
				let prev = versions.slice(0, j).findLast(Boolean);
				return v && major(v) !== major(prev) ? [{ x: x(primary.rows[j].date), label: `v${major(v)}`, first: !prev }] : [];
			});
			// Drop a label that would run into the next one (about 5 units per character at this size).
			let versionMarks = changes.map((c, k) => {
				let next = changes[k + 1];
				let fits = !next || c.x + 3 + c.label.length * 5 + 2 <= next.x;
				return (c.first ? "" : `<line class="version-mark" x1="${c.x.toFixed(1)}" x2="${c.x.toFixed(1)}" y1="${SM.top}" y2="${SH - SM.bottom}"/>`)
					+ (fits ? `<text class="tick version" x="${(c.x + 3).toFixed(1)}" y="${SM.top - 4}">${esc(c.label)}</text>` : "");
			}).join("");
			// Tooltips use a measure's shorter `tooltip` label when it has one.
			let labels = [{ name: primary.label, singular: primary.singular, color }, { name: alt?.tooltip ?? alt?.label, color, style: "dashed" }, { name: secondary.label, singular: secondary.singular, color, style: "dotted" }];
			return `<div class="panel">
				<h3>${icon(f)}${esc(nameOf(f))}${requestTimeCaution(f, present.at(-1)?.values[i])}</h3>
				<div class="plot${f.id === skip ? " overflows" : ""}">
					<svg viewBox="0 0 ${SW} ${SH}" role="img" aria-label="${esc(`${nameOf(f)}: ${title}`)}" tabindex="0" data-labels="${esc(JSON.stringify(labels))}" data-points="${esc(JSON.stringify(points))}">
						${primary.ticks.map(t => `<line class="grid" x1="${SM.left}" x2="${SW - SM.right}" y1="${y(t)}" y2="${y(t)}"/><text class="tick" x="${SW - SM.right + 6}" y="${y(t)}" dominant-baseline="middle">${num(t)}</text>`).join("")}
						${secondary.ticks.map(t => `<text class="tick secondary" x="${SM.left - 6}" y="${secondary.y(t)}" text-anchor="end" dominant-baseline="middle">${compact(t)}</text>`).join("")}
						<line class="axis" x1="${SM.left}" x2="${SW - SM.right}" y1="${y(0)}" y2="${y(0)}"/>
						<text class="tick" x="${SM.left}" y="${SH - 6}">${formatDate(dates[0], { month: "short", year: "2-digit" })}</text>
						<text class="tick" x="${SW - SM.right}" y="${SH - 6}" text-anchor="end">${formatDate(latestDate, { month: "short", year: "2-digit" })}</text>
						${versionMarks}
						<path d="${area}" class="area" style="fill:${color}"/>
						<path d="${pathFor(secondary, i)}" class="line dotted" style="stroke:${color}"/>
						${alt ? `<path d="${pathFor({ rows: alt.rows, y }, i)}" class="line dashed" style="stroke:${color}"/>` : ""}
						<path d="${pathFor(primary, i)}" class="line" style="stroke:${color}"/>
						<line class="crosshair" y1="${SM.top}" y2="${SH - SM.bottom}" visibility="hidden"/>
					</svg>
					<div class="tooltip-anchor"></div>
					<div class="tooltip" hidden></div>
				</div>
			</div>`;
		}).join("");
	};

	return `<figure class="chart" id="${id}">
	<figcaption>
		<h3>${kind ? kindIcon(kind) : ""}${esc(title)}</h3>
		${description ? `<p>${esc(description)}</p>` : ""}
		<ul class="keys"><li><i class="dotted"></i>${esc(secondary.label)} (left axis)</li><li><i></i>${esc(primary.label)} (right axis)</li>${alt ? `<li><i class="dashed"></i>${esc(alt.label)} (right axis)</li>` : ""}</ul>
	</figcaption>
	${scales.map(({ id, skip }) => `<div class="multiples scale-${id}">${panelsFor(skip)}</div>`).join("")}
	${outlierToggle}
	<div class="stack">${dataTable(primary.rows, primary.label, nameOf, alt)}${dataTable(secondary.rows, secondary.label, nameOf)}</div>
</figure>`;
}

// Average vulnerability total over the last two months breaks ties; frameworks without data sort last.
const recentDates = dates.filter(d => time(d) >= time(latestDate) - 60 * 864e5);
const recentAverage = (f, pick) => {
	let totals = recentDates.map(d => get(d, f.id)).filter(s => s && !s.error).map(s => pick(s)?.vulnerabilities.total).filter(n => n != null);
	return totals.length ? totals.reduce((a, b) => a + b, 0) / totals.length : Infinity;
};

// A framework whose latest collection failed falls back to its most recent successful snapshot, flagged as outdated.
let latest = series
	.map(f => ({ f, date: dates.findLast(d => get(d, f.id) && !get(d, f.id).error) }))
	.filter(({ date }) => date)
	.map(({ f, date }) => ({ f, date, s: get(date, f.id) }))
	.sort((a, b) => a.s.vulnerabilities.total - b.s.vulnerabilities.total || recentAverage(a.f, s => s) - recentAverage(b.f, s => s));
let latestCore = latest
	.filter(({ s }) => s.core)
	.toSorted((a, b) => a.s.core.vulnerabilities.total - b.s.core.vulnerabilities.total || recentAverage(a.f, s => s.core) - recentAverage(b.f, s => s.core));

// Pearson correlation coefficient.
let pearson = pairs => {
	let n = pairs.length;
	let [mx, my] = [0, 1].map(k => pairs.reduce((sum, p) => sum + p[k], 0) / n);
	let [sxy, sxx, syy] = pairs.reduce(([a, b, c], [x, y]) => [a + (x - mx) * (y - my), b + (x - mx) ** 2, c + (y - my) ** 2], [0, 0, 0]);
	return sxx && syy ? sxy / Math.sqrt(sxx * syy) : null;
};
let correlation = pairs => {
	let r = pearson(pairs);
	return r == null ? "" : `<li>Across these ${pairs.length} frameworks, dependencies and vulnerabilities correlate at r = ${r.toFixed(2)}.</li>`;
};

// Each advisory counts once across frameworks, and stays null until every snapshot lists its advisory ids; a failed collection falls back to the framework's last good one.
let trend = dates.flatMap(date => {
	let snaps = latest.map(({ f }) => get(dates.findLast(d => d <= date && get(d, f.id) && !get(d, f.id).error), f.id));
	let listsIds = s => s.vulnerablePackages.every(p => p.advisories);
	return snaps.length && snaps.every(Boolean) ? [{ date, value: snaps.every(listsIds) ? new Set(snaps.flatMap(s => s.vulnerablePackages.flatMap(p => p.advisories))).size : null, dependencies: snaps.reduce((sum, s) => sum + s.dependencies, 0), vulnerabilities: snaps.reduce((sum, s) => sum + s.vulnerabilities.total, 0) }] : [];
});
let uniqueTrend = trend.filter(p => p.value != null);
let counted = (n, one, many) => `<strong>${num(n)}</strong> ${n === 1 ? one : many}`;
// The scale leaves out the outlier, so its bar is cut off.
let mostVulnerable = Math.max(1, ...latest.filter(({ f }) => f.id !== OUTLIER).map(({ s }) => s.vulnerabilities.total));
let vulnerabilityBars = latest.map(({ f, s }) => ({ f, count: s.vulnerabilities.total, severities: SEVERITIES.map(sev => ({ sev, n: s.vulnerabilities[sev] })).filter(({ n }) => n) })).sort((a, b) => b.count - a.count).map(({ f, count, severities }) => {
	let title = `${f.name}: ${num(count)} ${count === 1 ? "vulnerability" : "vulnerabilities"}${count ? ` (${severities.map(({ sev, n }) => `${num(n)} ${sev}`).join(", ")})` : ""}`;
	let modifier = count > mostVulnerable ? " overflows" : count ? "" : " empty";
	return `<li title="${esc(title)}"><span class="value strong">${num(count)}</span><span class="bar${modifier}" style="--share:${Math.min(1, count / mostVulnerable).toFixed(3)}${count ? "" : `;background:var(--series-${f.slot})`}">${severities.map(({ sev, n }) => `<i class="${sev}" style="${count > mostVulnerable ? `--share:${(n / mostVulnerable).toFixed(3)}` : `flex-grow:${n}`}"></i>`).join("")}</span><svg class="icon" role="img" aria-label="${esc(f.name)}" style="fill:var(--series-${f.slot})"><use href="#icon-${f.id}"/></svg></li>`;
}).join("");
let officialNames = new Set(latest.flatMap(({ s }) => Object.keys(s.packages)));
// Shown once every framework's snapshot lists its dependencies' names.
let affectedDependencies = latest.every(({ s }) => s.vulnerableDependencies) ? new Set(latest.flatMap(({ s }) => Object.keys(s.vulnerableDependencies).filter(name => !officialNames.has(name)))).size : null;
// Summed across frameworks to match the bar chart, so a package shared by two frameworks counts twice.
let totalVulnerabilities = latest.reduce((sum, { s }) => sum + s.vulnerabilities.total, 0);
let affectedSummary = uniqueTrend.length ? `<p class="note summary">${kindIcon("vulnerability")}${counted(totalVulnerabilities, "total vulnerability", "total vulnerabilities")} from ${kindIcon("advisory")}${counted(uniqueTrend.at(-1).value, "unique advisory", "unique advisories")}${affectedDependencies == null ? "" : ` affecting ${kindIcon("dependency")}${counted(affectedDependencies, "dependency", "dependencies")}`}</p>` : "";
let affectedChart = uniqueTrend.length ? `<div class="note affected">
		<ul class="bars" aria-label="Vulnerabilities by framework">${vulnerabilityBars}</ul>
		<p>${kindIcon("vulnerability")}Vulnerabilities by framework</p>
		<p>${SEVERITIES.map(sev => `<span class="badge ${sev} key">${sev}</span>`).join(" ")}</p>
	</div>` : "";
let trendChart = (points, { name, singular, kind, step = 100 }) => {
	if (points.length < 2) {
		return "";
	}
	let values = points.map(p => p.value);
	let [start, end] = [time(points[0].date), time(points.at(-1).date)];
	let [startMonth, endMonth] = [points[0], points.at(-1)].map(p => formatDate(p.date, { month: "short", year: "numeric" }));
	// The axis runs from 5% below the lowest value to 5% above the highest, rounded outward to the nearest `step`.
	let min = Math.floor(Math.min(...values) * 0.95 / step) * step;
	let max = Math.ceil(Math.max(1, ...values) * 1.05 / step) * step;
	let color = "var(--text-2)";
	let plot = (shape, [w, h, top, right, bottom, left]) => {
		let x = date => (time(date) - start) / (end - start) * (w - left - right) + left;
		let y = v => h - bottom - (v - min) / (max - min) * (h - top - bottom);
		let path = points.map((p, k) => `${k ? "L" : "M"}${x(p.date).toFixed(1)},${y(p.value).toFixed(1)}`).join("");
		return `<div class="plot ${shape}">
			<svg viewBox="0 0 ${w} ${h}" role="img" aria-label="${esc(name)} over time, from ${num(values[0])} to ${num(values.at(-1))}" tabindex="0" data-labels="${esc(JSON.stringify([{ name, singular, color }]))}" data-points="${esc(JSON.stringify(points.map(p => ({ x: x(p.date), label: formatDate(p.date), values: [p.value] }))))}">
				${[min, max].map(t => `<line class="grid" x1="${left}" x2="${w - right}" y1="${y(t)}" y2="${y(t)}"/><text class="tick" x="${left - 6}" y="${y(t)}" text-anchor="end" dominant-baseline="middle">${compact(t, { maximumFractionDigits: 1 })}</text>`).join("")}
				<text class="tick" x="${left}" y="${h - 8}">${startMonth}</text>
				${endMonth === startMonth ? "" : `<text class="tick" x="${w - right}" y="${h - 8}" text-anchor="end">${endMonth}</text>`}
				<path d="${path}" class="line" style="stroke:${color}"/>
				<line class="crosshair" y1="${top}" y2="${h - bottom}" visibility="hidden"/>
			</svg>
			<div class="tooltip-anchor"></div>
			<div class="tooltip" hidden></div>
		</div>`;
	};
	// At full page width the tall plot matches the bar chart’s height and puts both baselines level; the wide one is for single-column layouts.
	return `<div class="trend-chart">
		${plot("tall", [240, 179, 8, 8, 27, 36])}
		${plot("wide", [360, 120, 8, 8, 27, 36])}
		<p class="note">${kindIcon(kind)}${esc(name)}</p>
	</div>`;
};
let vulnerabilitiesChart = trendChart(trend.map(({ date, vulnerabilities }) => ({ date, value: vulnerabilities })), { name: "Vulnerabilities (total)", kind: "vulnerability" });
let advisoriesChart = trendChart(uniqueTrend, { name: "Unique advisories", singular: "Unique advisory", kind: "advisory" });
let dependenciesChart = trendChart(trend.map(({ date, dependencies }) => ({ date, value: dependencies })), { name: "Total Dependencies Used", kind: "dependency", step: 1000 });

let rowClass = (date, tint) => {
	let classes = [isOutdated(date) && "outdated", tint && `tint-${tint}`].filter(Boolean);
	return classes.length ? ` class="${classes.join(" ")}"` : "";
};

let renderingTable = `<div class="scroll"><table class="scoreboard compact grouped">
	<thead>
		<tr>
			<th rowspan="2">Framework</th>
			<th rowspan="2" class="audit">Shows npm audit</th>
			<th colspan="2" class="group">Rendering</th>
			<th colspan="2" class="group">Navigation</th>
		</tr>
		<tr>
			<th>Build-time (static)</th>
			<th>Request-time</th>
			<th>MPA</th>
			<th>SPA</th>
		</tr>
	</thead>
	<tbody>${series.toSorted((a, b) => a.name.localeCompare(b.name)).map(f => `<tr>
		<th scope="row">${icon(f)}${esc(f.name)}</th>
		${createAudit(f.createAudit)}
		${support(f.static)}
		${support(f.requestTime, { warn: REQUEST_TIME_WARNING })}
		${support(f.mpa)}
		${support(f.spa)}
	</tr>`).join("")}</tbody>
</table></div>`;

// Older snapshots store only a count, without the names.
let flagCount = value => Array.isArray(value) ? value.length : value;
let flagId = (f, flag) => `${f.id}-${flag}`;

// Passing a framework links each count to its list of names.
let dependencyDetails = ({ dependencyDetails: w }, f) => {
	if (!w) {
		return `<span class="muted">—</span>`;
	}
	let line = (value, label, flag) => {
		let text = `<strong>${num(flagCount(value))}</strong> ${label}`;
		return f && value.length ? `<a href="#${flagId(f, flag)}">${text}</a>` : text;
	};
	return `<div class="third-party">
		<div>${line(w.installScripts, flagCount(w.installScripts) === 1 ? "install script" : "install scripts", "install-scripts")}</div>
		<div>${line(w.deprecated, "deprecated", "deprecated")}</div>
	</div>`;
};

const MAX_VIA = 2;
let flagList = (f, value, label, flag) => {
	if (!value?.length) {
		return "";
	}
	return `<li class="bundled-heading" id="${flagId(f, flag)}">${label}</li>${value.map(key => {
		let [, prefix, spec] = key.match(/^(platform builds of )?(.+)$/);
		let at = spec.lastIndexOf("@");
		let name = spec.slice(0, at);
		let version = spec.slice(at + 1);
		let via = dependencies[f.id]?.flagSources?.[key] || [];
		let more = via.length - MAX_VIA;
		return `<li class="bundled">${prefix ?? ""}<a href="https://www.npmjs.com/package/${esc(name)}/v/${esc(version)}">${esc(name)}</a> <span class="muted">${esc(version)}</span>${via.length ? ` <span class="muted" title="${esc(via.join(", "))}">via ${via.slice(0, MAX_VIA).map(esc).join(", ")}${more > 0 ? `, and ${num(more)} more` : ""}</span>` : ""}</li>`;
	}).join("")}`;
};

let scoreboard = `<div class="scroll"><table class="scoreboard">
	<thead><tr>
		<th>Forecast</th>
		<th>Framework</th>
		<th class="n">${kindIcon("vulnerability")}Vulnerabilities<br>${SEVERITIES.map(sev => `<span class="badge ${sev} key">${sev}</span>`).join(" ")}</th>
		<th>Over Time</th>
		<th class="n">${kindIcon("vulnerability")}Vulnerabilities missing<br>from npm audit</th>
		<th class="n">${kindIcon("advisory")}GitHub<br>Advisories</th>
		<th class="n">${kindIcon("package")}Packages<br><span class="third-party">(Vulnerable)</span></th>
		<th class="n">${kindIcon("provenance")}With<br>Provenance</th>
		<th class="n">${kindIcon("dependency")}Dependencies<br>Used</th>
		<th class="n">${kindIcon("dependency")}Dependency<br>Flags</th>
	</tr></thead>
	<tbody>${latest.map(({ f, s, date }) => `<tr${rowClass(date, FORECAST[forecastRank(s.vulnerabilities)].severity)}>
		${forecast(s.vulnerabilities)}
		<th scope="row">${icon(f)}${esc(f.name)}${requestTimeCaution(f, s.vulnerabilities.total)}${stale(date)}</th>
		<td class="n strong"><span class="total">${num(s.vulnerabilities.total)}</span>${delta(s.vulnerabilities.total, get(baseline, f.id)?.vulnerabilities?.total)}<br>${severityCounts(s.vulnerabilities)}</td>
		<td class="spark">${sparkline(f, s => s.vulnerabilities.total)}</td>
		<td class="n">${missingVulnerabilities(s)}</td>
		<td class="n">${num(s.advisories.total)}</td>
		<td class="n">${num(s.packageCount)}<br><span class="third-party">(${num(officialAffected(s))})</span></td>
		<td class="n">${provenanceCount(s)}</td>
		<td class="n">${num(s.dependencies)}</td>
		<td class="n">${dependencyDetails(s, f)}</td>
	</tr>`).join("")}</tbody>
</table></div>`;

let vulnerableIcon = total => {
	let [id, extra, label] = total > 0 ? ["vulnerable", " vulnerable", "Vulnerable"] : ["default", "", "No vulnerabilities"];
	return `<svg class="support status${extra}" role="img" aria-label="${label}"><title>${label}</title><use href="#support-${id}"/></svg>`;
};

let coreScoreboard = `<div class="scroll"><table class="scoreboard">
	<thead><tr>
		<th>Status</th>
		<th>${kindIcon("package")}Package</th>
		<th class="n">${kindIcon("vulnerability")}Vulnerabilities<br>${SEVERITIES.map(sev => `<span class="badge ${sev} key">${sev}</span>`).join(" ")}</th>
		<th>Over Time</th>
		<th class="n">${kindIcon("vulnerability")}Vulnerabilities missing<br>from npm audit</th>
		<th class="n">${kindIcon("advisory")}GitHub<br>Advisories</th>
		<th class="n">${kindIcon("dependency")}Dependencies<br>Used</th>
		<th class="n">${kindIcon("dependency")}Dependency<br>Flags</th>
	</tr></thead>
	<tbody>${latestCore.map(({ f, date, s, s: { core, published } }) => `<tr${rowClass(date, core.vulnerabilities.total > 0 && "critical")}>
		<td>${vulnerableIcon(core.vulnerabilities.total)}</td>
		<th scope="row">${icon(f)}<a href="https://www.npmjs.com/package/${esc(core.name)}/v/${esc(core.version)}">${esc(core.name)}</a>${provenanceBadge(s, core.name, core.version)}${missingProvenance(s, core.name)}${requestTimeCaution(f, core.vulnerabilities.total)} <span class="muted">${esc(core.version)}</span>${age(published?.[core.name])}${stale(date)}</th>
		<td class="n strong"><span class="total">${num(core.vulnerabilities.total)}</span>${delta(core.vulnerabilities.total, get(baseline, f.id)?.core?.vulnerabilities.total)}<br>${severityCounts(core.vulnerabilities)}</td>
		<td class="spark">${sparkline(f, s => s.core?.vulnerabilities.total)}</td>
		<td class="n">${missingVulnerabilities(core)}</td>
		<td class="n">${num(core.advisories.total)}</td>
		<td class="n">${num(core.dependencies)}</td>
		<td class="n">${dependencyDetails(core)}</td>
	</tr>`).join("")}</tbody>
</table></div>`;


let details = latest.map(({ f, s, date }) => `<details class="ecosystem">
	<summary>${icon(f)}${esc(f.name)}${stale(date)}: ${((affected, bundled, bundledAffected) => {
		let official = `${num(affected)} of ${num(s.packageCount)} official`;
		let percent = `(${Math.round(affected / s.packageCount * 100)}%)`;
		return bundledAffected ? `${official} ${percent} and ${num(bundledAffected)} of ${num(bundled)} bundled (${Math.round(bundledAffected / bundled * 100)}%) packages affected` : `${official} packages ${percent} affected`;
	})(officialAffected(s), bundledCount(s, "specs"), bundledCount(s, "affected"))}</summary>
	<ul class="packages">${Object.entries(s.packages).sort(([a], [b]) => (s.published?.[a] || "9999").localeCompare(s.published?.[b] || "9999")).map(([name, version]) => {
		let vuln = s.vulnerablePackages.find(p => p.name === name && !p.vendoredBy);
		let bundling = Object.entries(s.vendoredUsers || {}).filter(([, users]) => users[name]).map(([parent, users]) => ` <span class="badge bundling" title="${parent === name ? "Bundles its dependencies" : `Installs ${esc(parent)}, which bundles its dependencies`}"><svg class="bundle" aria-hidden="true"><use href="#bundle"/></svg>${esc(parent)}${parent === name ? "" : ` ${users[name].map(esc).join(", ")}`}</span>`).join("");
		let published = age(s.published?.[name]).trim();
		return `<li>${published ? `${published} ` : ""}${vuln ? `${packagePills(vuln).trim()} ` : ""}<a href="https://www.npmjs.com/package/${esc(name)}/v/${esc(version)}">${esc(name)}</a>${provenanceBadge(s, name, version)}${missingProvenance(s, name)} <span class="muted">${esc(version)}</span>${bundling}</li>`;
	}).join("")}${bundles(s).map(({ parent, version, specs, affected }) => {
		let clean = specs.length - affected.length;
		return `<li class="bundled-heading">Bundled by <span class="badge bundling"><svg class="bundle" aria-hidden="true"><use href="#bundle"/></svg>${esc(parent)}${version && !s.packages[parent] ? ` ${esc(version)}` : ""}</span></li>` + affected.map(spec => {
			let name = spec.slice(0, spec.lastIndexOf("@"));
			let p = s.vulnerablePackages.find(p => p.name === name);
			return `<li class="bundled">${p ? `${packagePills(p).trim()} ` : ""}<a href="https://www.npmjs.com/package/${esc(name)}/v/${esc(spec.slice(name.length + 1))}">${esc(name)}</a> <span class="muted">${esc(spec.slice(name.length + 1))}</span></li>`;
		}).join("") + (clean ? `<li class="bundled"><em><code>${esc(parent)}</code> bundled ${num(clean)} more deps without vulnerabilities, not shown here.</em></li>` : "");
	}).join("")}${flagList(f, s.dependencyDetails?.installScripts, "Dependencies with install scripts", "install-scripts")}${flagList(f, s.dependencyDetails?.deprecated, "Deprecated dependencies", "deprecated")}${f.exclude?.length ? `<li class="bundled-heading">Excluded</li>${f.exclude.map(name => `<li class="bundled"><a href="https://www.npmjs.com/package/${esc(name)}">${esc(name)}</a></li>`).join("")}` : ""}</ul>
	${Object.values(s.unresolvedVendored || {}).map(unresolved => `<!-- <p class="note">Not published to npm, so not checked: ${unresolved.map(esc).join(", ")}.</p> -->`).join("")}
</details>`).join("");

// Records have no incident field, so a framework's records within a week of each other count as one incident.
let incidents = series.flatMap(f => {
	let groups = [];
	for (let record of malware[f.id] || []) {
		let previous = groups.at(-1)?.records.at(-1);
		if (previous && time(record.published) - time(previous.published) <= 7 * 864e5) {
			groups.at(-1).records.push(record);
		} else {
			groups.push({ f, records: [record] });
		}
	}
	return groups;
}).sort((a, b) => b.records[0].published.localeCompare(a.records[0].published));

let malwareDates = records => new Intl.DateTimeFormat("en-US", { timeZone: "UTC", month: "short", day: "numeric", year: "numeric" }).formatRange(time(records[0].published), time(records.at(-1).published));
let malwareUrl = ({ id, ghsa }) => ghsa ? `https://github.com/advisories/${ghsa}` : `https://osv.dev/vulnerability/${id}`;
let malwareList = incidents.map(({ f, records }) => {
	let packages = new Set(records.map(r => r.name)).size;
	return `<details class="ecosystem">
	<summary>${icon(f)}${esc(f.name)}: ${num(packages)} ${packages === 1 ? "package" : "packages"} compromised, reported ${malwareDates(records)}</summary>
	<ul class="packages">${records.map(r => `<li><a href="${esc(malwareUrl(r))}">${esc(r.name)}</a> <span class="muted">${r.versions.length ? r.versions.map(esc).join(", ") : "all versions"}</span></li>`).join("")}</ul>
</details>`;
}).join("");
// Hidden until more than one ecosystem has past malware.
let malwareSection = new Set(incidents.map(({ f }) => f.id)).size > 1 ? `<hgroup id="malware">
		<h3>Past Malware</h3>
		<p class="note">Malicious versions published under each framework’s own package names. Dependencies aren’t included, and these don’t count toward the vulnerability totals.</p>
	</hgroup>
	<div class="stack">
		${malwareList}
		<p class="footnote">Only includes malware reported to <a href="https://osv.dev/">OSV.dev</a>, under package names each framework owns today. Dates are when each report was published.</p>
	</div>` : "";

const TOP_CAUSES = 20;

let causes = new Map();
for (let { f, s } of latest) {
	for (let { name, severity, affected } of s.rootCauses || []) {
		causes.set(name, [...(causes.get(name) || []), { f, severity, affected }]);
	}
}
let totalAffected = uses => uses.reduce((sum, { affected }) => sum + affected, 0);
let unknownPill = `<span class="badge unknown" role="img" aria-label="Not collected yet" title="Not collected yet">?</span>`;
let frameworkHeadings = `<tr>${latest.map(({ f }) => `<th class="cause" title="${esc(f.name)}"><svg class="icon" role="img" aria-label="${esc(f.name)}" style="fill:var(--series-${f.slot})"><use href="#icon-${f.id}"/></svg></th>`).join("")}</tr>`;
let installedNames = new Map(Object.entries(dependencies).map(([id, { dependencies, others }]) => [id, new Set([...Object.keys(dependencies), ...others])]));
let uncounted = (f, name) => {
	let names = installedNames.get(f.id);
	return !names ? unknownPill : names.has(name) ? `<span class="badge zero" title="${esc(f.name)}: installed, not a cause">0</span>` : `<span class="absent" title="${esc(f.name)}: not installed">–</span>`;
};
// Snapshots from before root causes were collected don't have any, so the section waits for data.
let rootCauseRows = [...causes]
	.sort(([a, x], [b, y]) => y.length - x.length || totalAffected(y) - totalAffected(x) || a.localeCompare(b))
	.slice(0, TOP_CAUSES)
	.map(([name, uses]) => `<tr>
		<th scope="row"><a href="https://www.npmjs.com/package/${esc(name)}">${esc(name)}</a></th>
		<td class="n strong">${num(uses.length)}</td>
		<td class="n">${num(totalAffected(uses))}</td>
		${latest.map(({ f: framework, s }) => {
			if (!s.rootCauses) {
				return `<td class="cause">${unknownPill}</td>`;
			}
			let use = uses.find(({ f }) => f === framework);
			return `<td class="cause">${use ? `<span class="badge ${use.severity}" role="img" aria-label="${num(use.affected)} affected, ${use.severity}" title="${esc(framework.name)}: ${num(use.affected)} affected, ${use.severity}">${num(use.affected)}</span>` : uncounted(framework, name)}</td>`;
		}).join("")}
	</tr>`).join("");
let rootCauses = rootCauseRows && `<section class="card" id="causes">
	<hgroup>
		<h2>Root Causes</h2>
		<p class="note">The ${TOP_CAUSES} dependencies behind vulnerabilities in the most ecosystems.</p>
	</hgroup>
	<div class="stack">
		<div class="scroll"><table class="scoreboard compact">
			<thead>
				<tr>
					<th rowspan="2">${kindIcon("dependency")}Dependency</th>
					<th rowspan="2" class="n">Frameworks<br>affected</th>
					<th rowspan="2" class="n">Total<br>Vulnerabilities</th>
					<th colspan="${latest.length}" class="cause">${kindIcon("vulnerability")}Vulnerabilities in each framework ${SEVERITIES.map(sev => `<span class="badge ${sev} key">${sev}</span>`).join(" ")}</th>
				</tr>
				${frameworkHeadings}
			</thead>
			<tbody>${rootCauseRows}</tbody>
		</table></div>
		<p class="footnote">Root causes are packages with their own advisories. Each count is the vulnerable packages it’s behind in that ecosystem, including itself, colored by its worst advisory there. One vulnerable package can have several causes, so counts overlap. A 0 means the dependency is installed without being a cause, and a – means it isn’t installed.</p>
	</div>
</section>

`;

const TOP_SHARED = 20;
// The nearest official packages above a dependency, following its users up the tree by name.
let installedBy = ({ f, s }, name) => {
	let tree = dependencies[f.id].dependencies;
	let official = new Set();
	let seen = new Set([name]);
	for (let current of seen) {
		for (let user of tree[current]?.users || []) {
			if (s.packages[user]) {
				official.add(user);
			} else {
				seen.add(user);
			}
		}
	}
	return [...official].sort();
};
let shared = new Map();
for (let { f, s } of latest) {
	for (let name of Object.keys(dependencies[f.id]?.dependencies || {})) {
		let entry = shared.get(name) || { frameworks: 0, uses: new Map(), official: new Set() };
		let official = installedBy({ f, s }, name);
		entry.frameworks += official.length ? 1 : 0;
		entry.uses.set(f.id, official);
		official.forEach(user => entry.official.add(user));
		shared.set(name, entry);
	}
}
let unknownText = `<span class="muted" title="Not collected yet">?</span>`;
const MAX_NAMES = 10;
let usedBy = ({ uses }) => latest.map(({ f }) => {
	if (!dependencies[f.id]) {
		return `<td class="cause">${unknownText}</td>`;
	}
	let official = uses.get(f.id);
	if (!official) {
		return `<td class="cause"><span class="absent" title="${esc(f.name)}: not installed">–</span></td>`;
	}
	if (!official.length) {
		return `<td class="cause"><span class="muted" title="${esc(f.name)}: installed, but not through an official package">0</span></td>`;
	}
	let more = official.length - MAX_NAMES;
	return `<td class="cause"><span title="${esc(`${f.name}: ${official.slice(0, MAX_NAMES).join(", ")}${more > 0 ? `, and ${num(more)} more` : ""}`)}">${num(official.length)}</span></td>`;
}).join("");
let rankedShared = [...shared]
	.sort(([a, x], [b, y]) => y.frameworks - x.frameworks || y.official.size - x.official.size || a.localeCompare(b));
// Ties with the last row's framework count all show.
let topShared = rankedShared.filter(([, { frameworks }]) => frameworks >= (rankedShared[TOP_SHARED - 1]?.[1].frameworks ?? 1));
let sharedRows = topShared
	.map(([name, entry]) => `<tr>
		<th scope="row"><a href="https://www.npmjs.com/package/${esc(name)}">${esc(name)}</a></th>
		<td class="n strong">${num(entry.frameworks)}</td>
		<td class="n">${num(entry.official.size)}</td>
		${usedBy(entry)}
	</tr>`).join("");

let failures = snapshots.filter(s => s.error);

let html = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Prototype Pollution Report</title>
<meta name="description" content="npm audit results over time for official framework packages.">
<style>
:root {
	color-scheme: light;
	--page: #f9f9f7;
	--surface: #fcfcfb;
	--text: #0b0b0b;
	--text-2: #52514e;
	--muted: #898781;
	--grid: #e1e0d9;
	--axis: #c3c2b7;
	--border: rgba(11, 11, 11, 0.1);
	${seriesVars("light")}
	--caution: #e3b85e;
	--good: #0ca30c;
	--critical: #d03b3b;
	--serious: #ec835a;
	--extreme: #821a28;
	--severe: #ed8433;
	--sun: #ffd60a;
	--warning: #fab219;
}
@media (prefers-color-scheme: dark) {
	:root:not([data-theme="light"]) {
		color-scheme: dark;
		--page: #0d0d0d;
		--surface: #1a1a19;
		--text: #f0efec;
		--text-2: #c3c2b7;
		--grid: #2c2c2a;
		--axis: #383835;
		--border: rgba(255, 255, 255, 0.1);
		${seriesVars("dark")}
		--caution: #c7a560;
	}
}
:root[data-theme="dark"] {
	color-scheme: dark;
	--page: #0d0d0d;
	--surface: #1a1a19;
	--text: #f0efec;
	--text-2: #c3c2b7;
	--grid: #2c2c2a;
	--axis: #383835;
	--border: rgba(255, 255, 255, 0.1);
	${seriesVars("dark")}
	--caution: #c7a560;
}
/* Registered so it inherits as a computed length, keeping table cells (smaller font) aligned with page padding. */
@property --page-pad-inline { syntax: "<length>"; inherits: true; initial-value: 0px; }
* { box-sizing: border-box; }
body {
	margin: 0;
	background: var(--page);
	color: var(--text);
	font-family: system-ui, -apple-system, "Segoe UI", sans-serif;
	line-height: 1.5;
}
main { --page-pad-inline: 1em; max-width: 64em; margin-inline: auto; padding: 2em var(--page-pad-inline) 4em; }
h1 { font-size: 1.75em; line-height: 1.2; margin: 0; }
h2 { font-size: 1.125em; margin: 0; }
h3 { font-size: 1em; margin: 0; }
p { margin: 0; }
a { color: inherit; }
.muted, figcaption p, .note { color: var(--text-2); }
.note { font-size: 0.875em; max-width: 46em; }
/* One gap between groups; each group sets its own tighter gap. */
header, hgroup, figcaption { display: flex; flex-direction: column; gap: 0.5em; }
header { margin-block-end: 2em; }
hgroup { margin: 0; }
section { margin: 0 0 2em; }
/* The sticky nav stays above hovered charts. */
header.demo-nav { z-index: 3; }
/* Anchor targets clear the sticky nav. */
[id] { scroll-margin-block-start: 4em; }
.toc { font-size: 0.875em; margin-block-end: 2em; }
.toc ol { display: flex; flex-wrap: wrap; gap: 0.5em; list-style: none; margin: 0; padding: 0; }
.toc a { display: block; padding: 0.25em 0.75em; border-radius: 4px; background: var(--surface); box-shadow: inset 0 0 0 1px var(--axis); color: var(--text-2); font-weight: 500; text-decoration: none; }
.toc a:is(:hover, :focus-visible) { color: var(--text); box-shadow: inset 0 0 0 1px var(--text-2); }
.card {
	background: var(--surface);
	border: 1px solid var(--border);
	border-radius: 12px;
	padding: 1.5em var(--page-pad-inline);
	display: flex;
	flex-direction: column;
	gap: 2em;
}
/* Bleed past main's inline padding to the viewport edge on small screens. */
@media (width < 40em) {
	.card { margin-inline: calc(-1 * var(--page-pad-inline)); border-inline: 0; border-radius: 0; }
}
figure { margin: 0; display: flex; flex-direction: column; gap: 1.25em; }
.stack { display: flex; flex-direction: column; gap: 0.75em; }
.footnotes, .footnote { color: var(--text-2); font-size: 0.8125em; max-width: 46em; margin: 0; }
.footnotes { padding-inline-start: 1.25em; }
.footnotes, .footnotes ul { display: flex; flex-direction: column; gap: 0.25em; }
.footnotes ul { margin-block-start: 0.25em; }
.sprite { position: absolute; width: 0; height: 0; }
.delta { font-size: 0.8125em; font-weight: 500; margin-inline-start: 0.375em; white-space: nowrap; }
.delta.up { color: var(--critical); }
.delta.down { color: var(--good); }
/* Font Awesome arrows are 384 wide by 512 tall, so match that ratio to avoid side padding. */
.trend { width: 0.6em; height: 0.8em; vertical-align: -0.05em; margin-inline-end: 0.1em; fill: currentColor; }
.weather { width: 1.125em; height: 1.125em; vertical-align: -0.2em; }
.support { width: 1em; height: 1em; vertical-align: -0.125em; fill: var(--good); }
.support.status { width: 1.25em; height: 1.25em; vertical-align: -0.25em; }
.support.no { fill: var(--muted); }
.support:is(.no.hidden, .vulnerable) { fill: var(--critical); }
.support.warn { fill: var(--caution); margin-inline-start: 0.375em; }
.footnote .support.warn { margin-inline: 0 0.25em; }
/* Positioned so the sparkline fills the row's height inside the cell's block padding. */
td.spark { position: relative; width: 5.2em; padding-inline: 0; }
/* Reserves two lines so sparklines match across tables whose other cells have only one. */
td.spark::before { content: ""; display: block; height: 2lh; }
.sparkline { position: absolute; inset-block-start: 0.4em; inset-inline-start: 0; width: 100%; height: calc(100% - 0.8em); outline: 1px solid var(--border); outline-offset: -1px; border-radius: 4px; fill: none; stroke-width: 1.5; stroke-linejoin: round; stroke-linecap: round; }
.icon.support.warn { margin-inline-start: 0; }
.icon { width: 1.375em; height: 1.375em; vertical-align: -0.3em; margin-inline-end: 0.5em; overflow: visible; }
.missing { display: inline-flex; align-items: center; gap: 0.4em; }
.missing .icon { margin: 0; }
.plot { position: relative; anchor-scope: --point; }
/* Overflowing charts sit beneath their neighbors, and a hovered or focused chart rises so its tooltip stays on top. */
.plot:not(.overflows) { z-index: 1; }
.plot:is(:hover, :focus-within) { z-index: 2; }
/* Script moves this to the hovered point; the fixed tooltip anchors beside it and flips sides at the viewport edge, since it is wider than the plot. */
.tooltip-anchor { position: absolute; inset-block: 0; width: 0; anchor-name: --point; }
.plot svg { display: block; width: 100%; height: auto; overflow: visible; }
.plot svg:focus-visible { outline: 2px solid var(--text-2); outline-offset: 4px; border-radius: 4px; }
.grid { stroke: var(--grid); stroke-width: 1; }
.axis { stroke: var(--axis); stroke-width: 1; }
.tick { fill: var(--muted); font-size: 11px; font-variant-numeric: tabular-nums; }
.line { fill: none; stroke-width: 2; stroke-linejoin: round; stroke-linecap: round; }
.dot { stroke: var(--surface); stroke-width: 2; }
/* Charts scale without the outlier while its checkbox is unchecked. */
/* Checkboxes stay in sync, so either one decides. */
:root:has(.include-outlier:checked) .scale-trimmed, :root:not(:has(.include-outlier:checked)) .scale-all { display: none; }
.toggle { align-self: flex-end; color: var(--text-2); font-size: 0.875em; }
label:has([disabled]) { opacity: .65; }
.multiples { display: grid; grid-template-columns: repeat(auto-fill, minmax(180px, 1fr)); gap: 1.5em; }
/* Block padding keeps focus outlines inside the scroller, and the next chart peeks in to hint at scrolling. */
@media (width < 40em) {
	.multiples { grid-template-columns: none; grid-auto-flow: column; grid-auto-columns: 60%; gap: 1em; overflow-x: auto; overscroll-behavior-x: contain; scroll-snap-type: x mandatory; padding: 0.5em var(--page-pad-inline); scroll-padding-inline: var(--page-pad-inline); margin-inline: calc(-1 * var(--page-pad-inline)); }
	.panel { scroll-snap-align: start; }
}
.panel h3 { font-size: 0.875em; font-weight: 500; margin: 0 0 0.5em; }
/* Overflowing sparklines sit beneath the rows they run into. */
.sparkline { z-index: 1; }
.sparkline.overflows { overflow: visible; z-index: 0; opacity: 0.35; }
.plot.overflows svg { opacity: 0.35; }
.line.dotted { stroke-dasharray: 0 4; }
.line.dashed { stroke-dasharray: 5 4; stroke-linecap: butt; }
.keys i.dotted, .tooltip i.dotted { height: 0; background: none; border-top: 2px dotted currentColor; }
/* Drawn as a gradient so short keys still show clear gaps, matching the chart's dash pattern. */
.keys i.dashed, .tooltip i.dashed { width: 18px; background: repeating-linear-gradient(90deg, currentColor 0 5px, transparent 5px 9px); }
.tick.secondary { opacity: 0.7; }
.keys { display: flex; flex-wrap: wrap; gap: 0.25em 1em; list-style: none; padding: 0; margin: 0; color: var(--text-2); font-size: 0.8125em; }
.keys li { display: flex; align-items: center; gap: 0.4em; }
.keys i, .tooltip i { width: 12px; height: 2px; border-radius: 1px; }
.keys i { color: var(--text-2); background: currentColor; }
.area { opacity: 0.28; }
.version-mark { stroke: var(--axis); stroke-width: 1; stroke-dasharray: 2 2; }
.tick.version { font-size: 8px; }
.crosshair { stroke: var(--axis); stroke-width: 1; }
.tooltip {
	position: fixed;
	z-index: 1;
	position-anchor: --point;
	top: anchor(top);
	left: anchor(right);
	margin-inline-start: 12px;
	position-try-fallbacks: flip-inline;
	pointer-events: none;
	background: var(--surface);
	border: 1px solid var(--border);
	border-radius: 8px;
	box-shadow: 0 4px 16px rgba(0, 0, 0, 0.12);
	padding: 0.5em 0.75em;
	font-size: 0.8125em;
	white-space: nowrap;
}
.tooltip .date { color: var(--text-2); margin-block-end: 0.25em; }
.tooltip .row { display: flex; align-items: center; gap: 0.5em; }
.tooltip i { width: 12px; height: 2px; border-radius: 1px; }
.tooltip b { font-variant-numeric: tabular-nums; min-width: 2.5em; }
.tooltip span { color: var(--text-2); }
.scroll { overflow-x: auto; }
/* Tables run to the card edge, with outer cells padded to match the page. */
.card .scroll { margin-inline: calc(-1 * var(--page-pad-inline)); }
.card .scroll :is(th, td):first-child { padding-inline-start: var(--page-pad-inline); }
.card .scroll :is(th, td):last-child { padding-inline-end: var(--page-pad-inline); }
table { border-collapse: collapse; width: 100%; font-size: 0.875em; }
table.compact { width: auto; min-width: 100%; }
/* Each column group starts with extra space, and its header underline stops short so groups read apart. */
table.grouped tbody > tr > :is(:nth-child(2), :nth-child(3), :nth-child(5)),
table.grouped thead > tr:last-child > :is(:nth-child(1), :nth-child(3)),
th.group, th.audit { padding-inline-start: 2em; }
th.group { text-align: center; border-block-end: 0; background: linear-gradient(var(--axis), var(--axis)) right bottom / calc(100% - 2em) 1px no-repeat; }
thead th[rowspan] { vertical-align: bottom; }
th, td { padding: 0.4em 0.6em; text-align: start; border-block-end: 1px solid var(--grid); white-space: nowrap; }
thead th { color: var(--text-2); font-weight: 500; }
tbody th { font-weight: 500; }
tbody tr[class*="tint-"] { background: color-mix(in srgb, var(--tint) 8%, transparent); }
tbody tr.tint-none { background: light-dark(#fff, transparent); }
.tint-low { --tint: #c3c2b7; }
.tint-moderate { --tint: #fccd3f; }
.tint-severe { --tint: var(--severe); }
.tint-critical { --tint: var(--critical); }
.tint-extreme { --tint: var(--extreme); }
tbody tr.outdated { opacity: 0.6; }
tbody tr.outdated > :is(th, td) { background: light-dark(rgb(227 184 94 / 0.08), rgb(199 165 96 / 0.1)); }
.n { text-align: end; font-variant-numeric: tabular-nums; }
.strong { font-weight: 600; }
.total { font-size: 1.375em; line-height: 1; }
.third-party { color: var(--muted); font-size: 0.8125em; font-weight: 400; }
/* Block so its own line height applies instead of the cell's. */
.sub { display: block; line-height: 1.1; margin-block-start: 0.25em; }
summary { cursor: pointer; color: var(--text-2); font-size: 0.875em; }
.ecosystem summary { color: var(--text); font-size: 0.9375em; }
.cause { text-align: center; padding-inline: 0.3em; }
.cause .icon { margin: 0; }
.badge.zero { color: var(--text-2); box-shadow: inset 0 0 0 1px var(--axis); }
.absent { color: var(--muted); opacity: 0.6; }
.packages { columns: 18em; list-style: disc; padding: 0; margin: 0.75em 0 0; font-size: 0.8125em; }
/* Each item gets its own margin, not padding on the list, so markers stay inside every column. */
.packages li { break-inside: avoid; padding-block: 0.1em; margin-inline-start: 1.25em; }
.packages .bundled-heading { list-style: none; margin-inline-start: 0; font-weight: 600; padding-block-start: 0.5em; break-after: avoid; }
/* Severity pills wrap between pills, never inside one. */
/* A fixed line height keeps severity and forecast pills the same height wherever they sit. */
.badge { display: inline-flex; align-items: center; line-height: 1.5; white-space: nowrap; font-size: 0.875em; padding: 0 0.4em; border-radius: 4px; color: #fff; }
.badge.critical { background: var(--critical); }
.badge.high { background: var(--serious); color: #0b0b0b; }
.badge.extreme { background: var(--extreme); }
.badge.severe { background: var(--severe); color: #0b0b0b; }
.badge.moderate { background: var(--warning); color: #0b0b0b; }
.badge.low { background: #c3c2b7; color: #0b0b0b; }
.badge.rank.low { background: #e5e3d2; box-shadow: inset 0 0 0 1px #c3c2b7; }
.badge.rank.moderate { background: #fccd3f; }
/* An inset shadow outlines the pill without changing its height. */
/* A translucent tint stays subtle on both light and dark surfaces. */
.badge.none { background: rgb(255 214 10 / 0.12); color: var(--text); box-shadow: inset 0 0 0 1px var(--sun); }
/* The width is reserved before script fills in the text. */
.badge.since { min-width: 4.5em; justify-content: center; }
h1 .badge { font-size: 0.5em; vertical-align: middle; }
.badge.age, .badge.bundling, .badge.unknown { color: var(--text-2); font-weight: 500; box-shadow: inset 0 0 0 1px var(--axis); }
/* A translucent purple stays subtle in both modes. */
/* Header pills are a key, not data, so they sit back. */
.badge.stale { background: var(--caution); color: #0b0b0b; font-weight: 600; }
.badge.key { opacity: 0.65; }
.badge.bundling { background: rgb(100 108 255 / 0.14); }
.badge.provenance { padding: 0; vertical-align: -0.125em; }
.badge.provenance .kind { margin: 0; }
.badge.rank { font-size: 1.25em; }
/* A zero-width space gives the icon-only pill the same height and baseline as the text pills. */
.badge.rank::before { content: "\\200b"; }
/* The divider runs the full pill height since pills have no block padding. */
.badge .count { font-weight: 600; padding-inline-start: 0.4em; margin-inline-start: 0.4em; border-inline-start: 1px solid color-mix(in srgb, currentColor 40%, transparent); }
.badge.rank .weather { fill: currentColor; }
.note.summary { font-size: 1.25em; }
.overview { display: grid; grid-template-columns: minmax(0, 1fr); align-items: start; gap: 1.5em 2em; margin-block: 0.5em; }
.trend-chart .tall { display: none; }
@media (width >= 32em) {
	.overview { grid-template-columns: repeat(3, minmax(0, 1fr)); column-gap: 1.5em; }
	.overview .affected { grid-column: 1 / -1; }
	.trend-chart .tall { display: block; }
	.trend-chart .wide { display: none; }
}
@media (width >= 56em) {
	.overview { grid-template-columns: minmax(0, 2fr) repeat(3, minmax(0, 1fr)); }
	.overview .affected { grid-column: auto; }
}
.affected { display: flex; flex-direction: column; gap: 0.5em; max-width: none; }
.bars { display: flex; align-items: flex-end; gap: 2px; margin: 0; padding: 0; list-style: none; }
.bars li { flex: 1 1 0; min-width: 0; display: flex; flex-direction: column; align-items: center; line-height: 1.3; font-variant-numeric: tabular-nums; }
/* Reversed so the worst severity sits on the baseline. */
.bar { display: flex; flex-direction: column-reverse; gap: 1px; overflow: hidden; inline-size: 75%; block-size: max(2px, calc(var(--share) * 5em)); border-start-start-radius: 4px; border-start-end-radius: 4px; }
.bar i { flex: 0 1 0; }
.bar .critical { background: var(--critical); }
.bar .high { background: var(--serious); }
.bar .moderate { background: var(--warning); }
.bar .low { background: #c3c2b7; }
.bar.empty { block-size: 1px; }
/* A bar taller than the scale runs past full height (5em), then fades out. */
.bar.overflows { block-size: 7em; mask-image: linear-gradient(transparent, #000 40%); }
/* Segments keep the shared scale, so only the top is cut off. */
.bar.overflows i { flex: none; block-size: calc(var(--share) * 5em); }
.bars .icon { box-sizing: content-box; width: 1.125em; height: 1.125em; margin: 0; padding-block-start: 0.35em; }
.trend-chart { display: flex; flex-direction: column; gap: 0.4375em; }
.affected p, .trend-chart .note { text-align: center; }
.bundle, .docs, .kind { width: 1em; height: 1em; vertical-align: -0.125em; margin-inline-end: 0.3em; fill: currentColor; }
.kind.provenance { fill: var(--good); }
.kind.no-provenance { fill: var(--critical); }
.external { width: 0.75em; height: 0.75em; margin-inline-start: 0.3em; fill: currentColor; }
.badge.rank.none .weather { fill: light-dark(#f9cc05, var(--sun)); }
</style>
</head>
<body>
${sprite}
<!-- zachleat nav (2026-09-15) -->
<style>
.demo-nav{all:initial;--demo-nav-bg:light-dark(#f4f6f4b3,#1e201eb3);--demo-nav-bg-solid:light-dark(#fff,#1b1b1b);--demo-nav-text:light-dark(#222,#f2f2f2);--demo-nav-muted:light-dark(#525252,#a9a9a9);--demo-nav-border:light-dark(#d2ded2,#2f3a2f);--demo-nav-green:light-dark(#4caf50,#6cc470);--demo-nav-primary:light-dark(#3c603c,#9ccf9f);--demo-nav-accent:light-dark(#f525e9,#ff6df5);--demo-nav-icon-bg:light-dark(#0000000d,#ffffff14);--demo-nav-radius:.25em;--demo-nav-font:Lato, Numero, system-ui, -apple-system, sans-serif;--demo-nav-font-mono:Consolas, Monaco, ui-monospace, monospace;box-sizing:border-box;isolation:isolate;color-scheme:light dark;background-color:var(--demo-nav-bg);border-block-end:1px solid var(--demo-nav-border);color:var(--demo-nav-text);font-family:var(--demo-nav-font);text-align:start;flex-wrap:wrap;align-items:center;gap:.5em 1.5em;padding:.75em clamp(.75em,3vw,1.5em);line-height:1.4;display:flex}.demo-nav *,.demo-nav :before,.demo-nav :after{all:unset;display:revert;box-sizing:border-box}.demo-nav a{color:var(--demo-nav-text);cursor:pointer;text-decoration:underline;text-decoration-color:var(--demo-nav-green);text-underline-offset:.2em;text-decoration-thickness:.09em}.demo-nav a:hover,.demo-nav a:focus,.demo-nav a:active{color:var(--demo-nav-green)}.demo-nav a:focus-visible{outline:2px solid var(--demo-nav-accent);outline-offset:3px;border-radius:var(--demo-nav-radius)}@media (height>=30em){.demo-nav{z-index:1;position:sticky;top:0}@supports (backdrop-filter:blur(1px)){.demo-nav{backdrop-filter:saturate(180%)blur(10px)}}}.demo-nav.demo-nav-static{position:static}.demo-nav .demo-nav-icon{border-radius:var(--demo-nav-icon-radius,var(--demo-nav-radius));background-color:var(--demo-nav-icon-bg);object-fit:contain;flex-shrink:0;width:1.15em;height:1.15em;display:block;overflow:hidden}.demo-nav .demo-nav-home{color:var(--demo-nav-primary);flex-shrink:0;align-items:center;gap:.4em;font-weight:700;text-decoration:none;display:inline-flex}.demo-nav .demo-nav-home:hover{color:var(--demo-nav-green);text-underline-offset:.2em;text-decoration:underline}.demo-nav .demo-nav-suffix{color:var(--demo-nav-muted);font-weight:400}.demo-nav .demo-nav-home .demo-nav-icon{border-radius:var(--demo-nav-icon-radius,50%);width:1.6em;height:1.6em}.demo-nav .demo-nav-heading{flex:12em;min-width:0}.demo-nav .demo-nav-title{color:var(--demo-nav-text);margin:0;font-size:1em;font-weight:700;line-height:1.3;display:block}.demo-nav .demo-nav-description{color:var(--demo-nav-muted);text-wrap:pretty;margin:0;font-size:.8125em;display:block}.demo-nav .demo-nav-links{flex-wrap:wrap;justify-content:flex-end;align-items:center;gap:.25em 1em;max-width:24em;margin-inline-start:auto;font-size:.875em;display:flex}.demo-nav .demo-nav-links a{align-items:center;gap:.4em;display:inline-flex}.demo-nav .demo-nav-code{font-family:var(--demo-nav-font-mono);font-size:.9em}.demo-nav .demo-nav-skip{clip-path:inset(50%);white-space:nowrap;width:1px;height:1px;margin:-1px;padding:0;position:absolute;overflow:hidden}.demo-nav .demo-nav-skip:focus-visible{clip-path:none;background-color:var(--demo-nav-bg-solid);width:auto;height:auto;margin:0;padding:.25em .5em;position:static;overflow:visible}@media (width<=30em){.demo-nav .demo-nav-links{flex-basis:100%;justify-content:flex-start;max-width:none;margin-inline-start:0}}@media print{.demo-nav{border-block-end-width:0}.demo-nav .demo-nav-links,.demo-nav .demo-nav-skip{display:none}}
</style>
<header class="demo-nav">
	<a class="demo-nav-skip" href="#main">Skip to content</a>
	<a class="demo-nav-home" href="https://www.zachleat.com/">
		<img class="demo-nav-icon" src="https://v1.indieweb-avatar.11ty.dev/https%3A%2F%2Fwww.zachleat.com%2F/" alt="" width="48" height="48" decoding="async">
		<span>zachleat</span>
	</a>
	<nav class="demo-nav-links" aria-label="Demo links">
		<a href="https://www.zachleat.com/web/npm-audit-report/"><img class="demo-nav-icon" src="https://v1.indieweb-avatar.11ty.dev/https%3A%2F%2Fwww.zachleat.com%2Fweb%2Fnpm-audit-report%2F/" alt="" width="24" height="24" decoding="async">Blog Post</a>
		<a href="https://github.com/zachleat/prototype-pollution-report"><img class="demo-nav-icon" src="https://v1.indieweb-avatar.11ty.dev/https%3A%2F%2Fgithub.com%2Fzachleat%2Fprototype-pollution-report/" alt="" width="24" height="24" decoding="async">Source</a>
		<a href="https://www.zachleat.com/projects/"><img class="demo-nav-icon" src="https://v1.indieweb-avatar.11ty.dev/https%3A%2F%2Fwww.zachleat.com%2Fprojects%2F/" alt="" width="24" height="24" decoding="async">All Projects</a>
	</nav>
</header>
<!-- /zachleat nav -->
<main id="main">
<header>
	<h1>Prototype Pollution Report${sinceBadge}</h1>
	${affectedSummary}
	<div class="overview">
	${affectedChart}
	${vulnerabilitiesChart}
	${advisoriesChart}
	${dependenciesChart}
	</div>
	<p class="note">Every non-deprecated package published by each framework’s npm organization, installed fresh and checked with <code>npm audit</code> every day. Last updated${sinceBadge} ${lastUpdated}.</p>
</header>

<nav class="toc" aria-label="Table of contents">
	<ol>
		<li><a href="#ecosystem">Ecosystem Scoreboard</a></li>
${rootCauses && `		<li><a href="#causes">Root Causes</a></li>
`}		<li><a href="#shared">Shared Dependencies</a></li>
		<li><a href="#packages">Full Package Lists</a></li>
		<li><a href="#core">Core-only Scoreboard</a></li>
		<li><a href="#architecture">Architecture Overview</a></li>
	</ol>
</nav>

<section class="card" id="ecosystem">
	<hgroup>
		<h2>Ecosystem Scoreboard</h2>
		<p class="note">As of ${formatDate(latestDate)}, sorted by fewest vulnerabilities.</p>
	</hgroup>
	<div class="stack">
		${scoreboard}
		${forecastLegend}
		${outlierToggle}
		<ul class="footnotes">
			<li>Forecasts weight each vulnerability by severity (${Object.entries(SEVERITY_POINTS).map(([sev, points]) => `${sev} ${points}`).join(", ")}) and rank the total from clear to storms.</li>
			<li>Past dates only count advisories published by that date.</li>
			<li>Ties are broken by the lowest average vulnerability count over the last two months.</li>
			${correlation(latest.map(({ s }) => [s.dependencies, s.vulnerabilities.total]))}
			<li>Vulnerabilities are affected packages in the install tree, as reported by <code>npm audit</code>. Next.js and Vite bundle many dependencies into their published code, and those are checked too wherever they appear in the install tree. Raw npm audit leaves them out. Note that Vite’s bundled dependencies run in its dev server and at build time, not when serving production requests.</li>
			<li>Advisories are distinct GitHub security advisories matched anywhere in the install tree. One advisory can flag every package that depends on the affected one, and one package can have several advisories, so this can be higher or lower than Vulnerabilities.</li>
			<li>Dependencies are unique <code>name@version</code> pairs across the whole ecosystem, installed together in one tree. Shared dependencies count once per version. Platform-specific builds of a native package (one per OS and CPU) count once.</li>
			<li>Dependency flags count installed packages that run scripts on install or are deprecated today. Bundled dependencies aren’t included.</li>
			<li>Provenance counts official packages whose checked version has an <a href="https://docs.npmjs.com/generating-provenance-statements">npm provenance attestation</a>, which links it to the source commit and workflow that built it. It doesn’t mean the code is safe, and it doesn’t affect forecasts.</li>
			<li>Snapshots are fresh installs, which pick up the newest patch releases each package allows.</li>
			<li>Each ecosystem also installs its core package’s required peer dependencies, like Vite for SvelteKit or React for Next.js, and its core package’s version of Vite (or the latest Vite, if the core doesn’t use it), so older versions from stale packages don’t displace it. Peer dependencies of other official packages aren’t installed.</li>
		</ul>
	</div>
	${smallMultiples({ id: "vulnerabilities", title: "Vulnerabilities over time (all official packages)", kind: "vulnerability", order: latest.map(({ f }) => f.id), measures: [{ label: "Vulnerabilities", singular: "Vulnerability", value: s => s.vulnerabilities.total }, { label: "Dependencies", singular: "Dependency", value: s => s.dependencies }, { label: "Raw npm audit (bundled dependencies not counted)", tooltip: "Raw npm audit", value: s => s.nonVendoredVulnerabilities?.total ?? s.vulnerabilities.total }] })}
	${failures.length ? `<p class="note">Missing data, where the install failed: ${failures.map(s => `${esc(series.find(f => f.id === s.framework)?.name ?? s.framework)} on ${formatDate(s.date)}`).join(", ")}.</p>` : ""}
</section>

${rootCauses}<section class="card" id="shared">
	<hgroup>
		<h2>Shared Dependencies</h2>
		<p class="note">The ${num(topShared.length)} dependencies that official packages in the most frameworks install, directly or through other packages.</p>
	</hgroup>
	<div class="stack">
		<div class="scroll"><table class="scoreboard compact">
			<thead>
				<tr>
					<th rowspan="2">${kindIcon("dependency")}Dependency</th>
					<th rowspan="2" class="n">Frameworks<br>used</th>
					<th rowspan="2" class="n">Total<br>Packages</th>
					<th colspan="${latest.length}" class="cause">${kindIcon("package")}Official packages in each framework</th>
				</tr>
				${frameworkHeadings}
			</thead>
			<tbody>${sharedRows}</tbody>
		</table></div>
		<p class="footnote">Each count is the official packages that install the dependency, either directly or through third-party packages. An official package that only gets it through another official package isn’t counted. A 0 means the dependency is installed but not through an official package, and a – means it isn’t installed. Platform-specific builds and bundled dependencies aren’t included.</p>
	</div>
</section>

<section class="card" id="packages">
	<h2>Full Package Lists</h2>
	<div class="stack">
		${details}
	</div>
	${malwareSection}
</section>

<section class="card" id="core">
	<hgroup>
		<h2>Core-only Scoreboard</h2>
		<p class="note">Each framework’s main package installed on its own. As of ${formatDate(latestDate)}, sorted by fewest vulnerabilities.</p>
	</hgroup>
	<div class="stack">
		${coreScoreboard}
		${outlierToggle}
		<ul class="footnotes">
			<li>Ties are broken by the lowest average vulnerability count over the last two months.</li>
			${correlation(latestCore.map(({ s: { core } }) => [core.dependencies, core.vulnerabilities.total]))}
			<li>Includes required peer dependencies, like Vite and Svelte for SvelteKit.</li>
			<li>Note that Vite’s bundled dependencies run in its dev server and at build time, not when serving production requests.</li>
		</ul>
	</div>
	${smallMultiples({ id: "core-vulnerabilities", title: "Vulnerabilities over time (core package only)", kind: "vulnerability", order: latestCore.map(({ f }) => f.id), measures: [{ label: "Vulnerabilities", singular: "Vulnerability", value: s => s.core?.vulnerabilities.total }, { label: "Dependencies", singular: "Dependency", value: s => s.core?.dependencies }, { label: "Raw npm audit (bundled dependencies not counted)", tooltip: "Raw npm audit", value: s => s.core?.nonVendoredVulnerabilities?.total ?? s.core?.vulnerabilities.total }], nameOf: f => f.coreName ?? f.name, versionOf: s => s.core?.version })}
</section>

<section class="card" id="architecture">
	<h2>Architecture Overview</h2>
	<div class="stack">
		${renderingTable}
		<p class="footnote">In a static build, server dependencies are limited to the build machine. A ReDoS in a Markdown parser might slow down a build, but visitors can’t trigger it. ${cautionIcon(REQUEST_TIME_WARNING)}Request-time code runs on a live server, where anyone loading a page can reach it. Note that client dependencies ship to the browser either way, so their vulnerabilities can affect both Build-time and Request-time projects.</p>
		<p class="footnote">npm is the only package manager that audits on install at all. pnpm and Yarn audit only when you ask, with <code>pnpm audit</code> or <code>yarn npm audit</code> — and each create tool here prompts to ask which package manager is preferred.</p>
		<p class="footnote">Furthermore, many create tools swallow npm’s install output, so new projects start without ever seeing its vulnerability warnings while using npm. <em>Shows npm audit</em> marks the frameworks that leave <code>npm audit</code> results visible.</p>
		<p class="footnote">There are two ways it disappears. <code>npm install --no-audit</code> skips the audit entirely, which is what <code>create-gatsby</code> does. More often the audit still runs and the create tool captures its output: <code>create-astro</code>, <code>create-preact</code> and the TanStack CLI discard it, <code>create-nuxt</code> and <code>ng new</code> print it only when the install fails, and <code>sv create</code> clears the log once the install succeeds. Running <code>npm audit</code> manually will show the same warnings the tool hid.</p>
	</div>
</section>
</main>
<script type="module">
// Keeps every outlier checkbox in sync.
const toggles = document.querySelectorAll(".include-outlier");
for (const toggle of toggles) {
	toggle.disabled = false;
	toggle.addEventListener("change", () => toggles.forEach(other => other.checked = toggle.checked));
}

for (const time of document.querySelectorAll("time.since")) {
	const hours = Math.round((Date.now() - new Date(time.dateTime)) / 36e5);
	time.textContent = hours < 1 ? "<1h ago" : new Intl.RelativeTimeFormat("en-US", { style: "narrow" }).format(-hours, "hour");
}

for (const svg of document.querySelectorAll("svg[data-points]")) {
	const points = JSON.parse(svg.dataset.points);
	const labels = JSON.parse(svg.dataset.labels);
	const anchor = svg.parentElement.querySelector(".tooltip-anchor");
	const tooltip = svg.parentElement.querySelector(".tooltip");
	const crosshair = svg.querySelector(".crosshair");
	let index = -1;

	function show(i) {
		index = Math.max(0, Math.min(points.length - 1, i));
		const p = points[index];
		crosshair.setAttribute("x1", p.x);
		crosshair.setAttribute("x2", p.x);
		crosshair.removeAttribute("visibility");

		const date = document.createElement("div");
		date.className = "date";
		date.textContent = p.version ? p.label + " · " + p.version : p.label;
		const rows = p.values
			.map((value, k) => ({ value, ...labels[k] }))
			.filter(r => r.value != null)
			.map(({ value, name: label, singular, color, style }) => {
				const row = document.createElement("div");
				row.className = "row";
				const key = document.createElement("i");
				if (style) {
					key.classList.add(style);
				}
				key.style[style ? "color" : "background"] = color;
				const b = document.createElement("b");
				b.textContent = value.toLocaleString("en-US");
				const name = document.createElement("span");
				name.textContent = value === 1 && singular ? singular : label;
				row.append(key, b, name);
				return row;
			});
		tooltip.replaceChildren(date, ...rows);
		tooltip.hidden = false;
		anchor.style.left = p.x / svg.viewBox.baseVal.width * 100 + "%";
	}

	function hide() {
		crosshair.setAttribute("visibility", "hidden");
		tooltip.hidden = true;
	}

	svg.addEventListener("pointermove", e => {
		const x = (e.clientX - svg.getBoundingClientRect().left) * svg.viewBox.baseVal.width / svg.clientWidth;
		let nearest = 0;
		points.forEach((p, i) => { if (Math.abs(p.x - x) < Math.abs(points[nearest].x - x)) nearest = i; });
		if (nearest !== index) show(nearest);
	});
	svg.addEventListener("pointerleave", () => { index = -1; hide(); });
	svg.addEventListener("focus", () => show(points.length - 1));
	svg.addEventListener("blur", hide);
	svg.addEventListener("keydown", e => {
		if (e.key === "ArrowLeft" || e.key === "ArrowRight") {
			e.preventDefault();
			show(index + (e.key === "ArrowLeft" ? -1 : 1));
		}
	});
}
</script>
</body>
</html>
`;

await writeFile(OUTPUT, html);
console.log(`Wrote index.html (${dates.length} dates)`);

const API = new URL("./api/", import.meta.url);
const origin = `https://${(await readFile(new URL("./CNAME", import.meta.url), "utf8")).trim()}`;
const vulnCounts = v => ({ low: v?.low ?? 0, moderate: v?.moderate ?? 0, high: v?.high ?? 0, critical: v?.critical ?? 0, total: v?.total ?? 0 });
await mkdir(API, { recursive: true });
let apiIndex = [];
for (let f of frameworks) {
	let s = snapshots.findLast(s => s.framework === f.id && !s.error);
	if (!s) {
		continue;
	}
	let vulnerable = new Map(s.vulnerablePackages.map(p => [p.name, p]));
	let packages = Object.fromEntries(Object.keys(s.packages).sort().map(name => {
		let p = vulnerable.get(name);
		return [name, { version: s.packages[name], ...(s.provenance && { provenance: s.provenance.includes(name) }), vulnerabilities: vulnCounts(p?.vulnerabilities), ...(p ? p.advisories && { advisories: p.advisories } : { advisories: [] }) }];
	}));
	let core = s.core && { name: s.core.name, version: s.core.version, vulnerabilities: vulnCounts(s.core.vulnerabilities) };
	await writeFile(new URL(`${f.id}.json`, API), JSON.stringify({ framework: f.id, date: s.date, collectedAt: s.collectedAt, core, packages }));
	apiIndex.push({ id: f.id, name: f.name, date: s.date, url: `${origin}/api/${f.id}.json` });
}
await writeFile(new URL("index.json", API), JSON.stringify({ frameworks: apiIndex }));
console.log(`Wrote api/ (${apiIndex.length} frameworks)`);
