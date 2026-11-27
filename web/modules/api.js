(function () {
window.PacketWatch = window.PacketWatch || {};
const PacketWatch = window.PacketWatch;

PacketWatch.animateMetric = function animateMetric(element, target, formatter) {
  if (!element) return;
  if (window.matchMedia("(prefers-reduced-motion: reduce)").matches) {
    element.textContent = formatter(target);
    return;
  }
  cancelAnimationFrame(element._metricFrame);
  const startValue = Number(element.dataset.metricValue);
  const from = Number.isFinite(startValue) ? startValue : 0;
  const started = performance.now();
  const duration = 520;
  const kpi = element.closest(".kpi");
  kpi?.classList.add("is-updating");
  const step = (now) => {
    const progress = Math.min(1, (now - started) / duration);
    const eased = 1 - (1 - progress) ** 3;
    element.textContent = formatter(from + (target - from) * eased);
    if (progress < 1) element._metricFrame = requestAnimationFrame(step);
    else {
      element.textContent = formatter(target);
      element.dataset.metricValue = String(target);
      kpi?.classList.remove("is-updating");
    }
  };
  element.dataset.metricValue = String(from);
  element._metricFrame = requestAnimationFrame(step);
};

PacketWatch.resetCamera = function resetCamera(view = PacketWatch.state.view) {
  Object.assign(PacketWatch.state, PacketWatch.cameraPresets[view] || PacketWatch.cameraPresets.overview);
};

PacketWatch.refresh = async function refresh() {
  const requestId = ++PacketWatch.state.flowLoadId;
  PacketWatch.state.flowLoading = false;
  PacketWatch.state.refreshing = true;
  const flowView = PacketWatch.$("#flow-view");
  if (flowView) {
    flowView.setAttribute("aria-busy", "true");
    flowView.classList.add("is-filtering");
  }
  const params = new URLSearchParams({
    alpha: PacketWatch.state.alpha, top_n: 8, page: PacketWatch.state.page, page_size: PacketWatch.state.pageSize,
    group: PacketWatch.state.group, protocol: PacketWatch.state.protocol, search: PacketWatch.state.search,
    aggregation: "median", log_scale: PacketWatch.state.logScale,
  });
  try {
    const response = await fetch(`/api/dashboard?${params}`);
    const data = await response.json();
    if (!response.ok) throw new Error(data.detail || data.error || "Dashboard data could not be loaded.");
    if (requestId !== PacketWatch.state.flowLoadId) return;
    PacketWatch.state.data = data;
    PacketWatch.render(data);
  } catch (error) {
    if (requestId === PacketWatch.state.flowLoadId) {
      const notices = PacketWatch.$("#notices");
      if (notices) notices.innerHTML = `<div class="notice">${PacketWatch.esc(error.message)}</div>`;
    }
  } finally {
    if (requestId === PacketWatch.state.flowLoadId) {
      PacketWatch.state.refreshing = false;
      if (flowView) {
        flowView.setAttribute("aria-busy", "false");
        flowView.classList.remove("is-filtering");
      }
      if (PacketWatch.state.data?.table) PacketWatch.updateFlowFooter(PacketWatch.state.data.table);
    }
  }
};

PacketWatch.renderOverview = function renderOverview(data) {
  const counts = data?.counts || { all: 0, normal: 0, malicious: 0 };
  const test = data?.test || { difference: 0, alpha: PacketWatch.state.alpha, p: 1, significant: false };
  const total = Number(counts.all) || 0;
  const malicious = Number(counts.malicious) || 0;
  const difference = Number(test.difference) || 0;
  const pValue = Number(test.p);
  const alpha = Number(test.alpha) || PacketWatch.state.alpha;
  const pDescription = pValue < .001 ? "p < .001" : `p = ${PacketWatch.fmt(pValue, 3)}`;
  const finding = PacketWatch.$("#finding-text");
  const findingPanel = PacketWatch.$(".finding");
  const totalValue = PacketWatch.$("#overview-total");
  const maliciousShare = PacketWatch.$("#overview-malicious-share");

  if (findingPanel) findingPanel.dataset.significant = String(Boolean(test.significant));
  if (finding) {
    if (test.significant) {
      const higher = difference < 0 ? "Malicious-labeled" : "Normal-labeled";
      const lower = difference < 0 ? "Normal-labeled" : "Malicious-labeled";
      finding.textContent = `At α ${PacketWatch.fmt(alpha, 2)}, ${higher} flows average ${PacketWatch.compact(Math.abs(difference))} more packets than ${lower} flows (${pDescription}).`;
    } else {
      finding.textContent = `At α ${PacketWatch.fmt(alpha, 2)}, mean packet counts do not differ clearly; the observed gap is ${PacketWatch.compact(Math.abs(difference))} packets.`;
    }
  }
  if (totalValue) PacketWatch.animateMetric(totalValue, total, (value) => PacketWatch.number.format(Math.round(value)));
  if (maliciousShare) {
    const share = total ? malicious / total * 100 : 0;
    PacketWatch.animateMetric(maliciousShare, share, (value) => `${PacketWatch.fmt(value, 1)}%`);
  }
};

PacketWatch.renderIntegratedOverview = function renderIntegratedOverview(data) {
  const normal = Number(data?.counts?.normal) || 0;
  const malicious = Number(data?.counts?.malicious) || 0;
  const comparisonSample = PacketWatch.$("#comparison-sample-text");
  if (comparisonSample) comparisonSample.textContent = `${PacketWatch.number.format(normal)} normal · ${PacketWatch.number.format(malicious)} malicious-labeled`;
  const classDonut = PacketWatch.$("#class-donut");
  const total = normal + malicious;
  if (classDonut) {
    const normalShare = total ? normal / total * 100 : 0;
    classDonut.style.setProperty("--normal-share", `${normalShare}%`);
    classDonut.setAttribute("aria-label", `${PacketWatch.fmt(normalShare, 1)} percent normal`);
  }
  const comparison = PacketWatch.$("#class-comparison");
  if (comparison) {
    const packets = data?.packets || {};
    const rows = [
      ["Mean packets / flow", PacketWatch.fmt(packets.normal?.mean, 1), PacketWatch.fmt(packets.malicious?.mean, 1)],
      ["Median packets / flow", PacketWatch.compact(packets.normal?.median), PacketWatch.compact(packets.malicious?.median)],
    ].map(([label, normalValue, maliciousValue]) =>
      `<div class="comparison-row"><span>${label}</span><b>${normalValue}</b><b>${maliciousValue}</b></div>`).join("");
    const test = data?.test || {};
    const pValue = Number(test.p);
    const pText = pValue < .001 ? "p < .001" : `p = ${PacketWatch.fmt(pValue, 3)}`;
    const difference = Number(test.difference) || 0;
    const resultText = test.significant
      ? `Mean packet difference is statistically significant at α ${PacketWatch.fmt(Number(test.alpha) || .05, 2)}`
      : `No statistically significant mean packet difference at α ${PacketWatch.fmt(Number(test.alpha) || .05, 2)}`;
    comparison.innerHTML =
      `<div class="comparison-columns"><span>MEASURE</span><b>NORMAL</b><b>MALICIOUS-LABELED</b></div>` +
      `<div class="comparison-rows">${rows}</div>` +
      `<div class="comparison-result ${test.significant ? "is-significant" : "is-nonsignificant"}"><strong>${resultText}</strong><span>Normal minus malicious mean gap: ${difference > 0 ? "+" : ""}${PacketWatch.fmt(difference, 1)} packets · ${pText} · Cohen's d ${PacketWatch.fmt(Number(test.cohens_d) || 0, 2)}</span></div>`;
  }

  const packetPreview = PacketWatch.$("#packet-preview");
  if (packetPreview) {
    const edges = data?.distribution?.edges || [];
    const normalBins = data?.distribution?.normal || [];
    const maliciousBins = data?.distribution?.malicious || [];
    const packets = data?.packets || {};
    const box = data?.box || {};
    const max = Math.max(1, ...normalBins, ...maliciousBins);
    const bars = normalBins.map((normalValue, index) => {
      const maliciousValue = Number(maliciousBins[index]) || 0;
      const x = 14 + index * 28;
      const normalHeight = Math.max(1, (Number(normalValue) || 0) / max * 74);
      const maliciousHeight = Math.max(1, maliciousValue / max * 74);
      return `<rect class="normal" x="${x}" y="${104 - normalHeight}" width="9" height="${normalHeight.toFixed(1)}"/>` +
        `<rect class="malicious" x="${x + 11}" y="${104 - maliciousHeight}" width="9" height="${maliciousHeight.toFixed(1)}"/>`;
    }).join("");
    const mid = Math.floor(Math.max(0, edges.length - 1) / 2);
    const labels = [
      `<text x="14" y="126">${PacketWatch.esc(PacketWatch.fmt(edges[0] ?? 0, 0))}</text>`,
      `<text x="210" y="126">${PacketWatch.esc(PacketWatch.fmt(edges[mid] ?? 0, 0))}</text>`,
      `<text x="404" y="126" text-anchor="end">${PacketWatch.esc(PacketWatch.fmt(edges[edges.length - 1] ?? 0, 0))}</text>`,
    ].join("");
    const meanNormal = Number(packets.normal?.mean) || 0;
    const meanMalicious = Number(packets.malicious?.mean) || 0;
    const medianNormal = Number(packets.normal?.median) || 0;
    const medianMalicious = Number(packets.malicious?.median) || 0;
    const barMax = Math.max(meanNormal, meanMalicious, medianNormal, medianMalicious, 1);
    const boxWidth = (values) => {
      const [low, q1, median, q3, high] = values || [0, 0, 0, 0, 0];
      const scaleMax = Math.max(...(box.normal || []), ...(box.malicious || []), 1);
      return {
        low: low / scaleMax * 100, q1: q1 / scaleMax * 100,
        median: median / scaleMax * 100, q3: q3 / scaleMax * 100,
        high: high / scaleMax * 100,
      };
    };
    const normalBox = boxWidth(box.normal);
    const maliciousBox = boxWidth(box.malicious);
    const meanMedianBars = [
      ["MEAN · N", meanNormal, "normal"],
      ["MEAN · M", meanMalicious, "malicious"],
      ["MEDIAN · N", medianNormal, "normal"],
      ["MEDIAN · M", medianMalicious, "malicious"],
    ].map(([label, value, group]) =>
      `<div class="packet-bar-row"><span>${label}</span><div class="packet-bar-track"><i class="${group}" style="width:${Number(value) / barMax * 100}%"></i></div><b>${PacketWatch.compact(Number(value))}</b></div>`
    ).join("");
    packetPreview.innerHTML =
      `<svg class="packet-chart-preview" viewBox="0 0 420 132" role="img" aria-label="Packet-count distribution comparing normal and malicious-labeled flows">` +
      `<line class="chart-baseline" x1="10" y1="105" x2="410" y2="105"/><g class="packet-bars">${bars}</g><g class="chart-labels">${labels}</g></svg>` +
      `<div class="chart-legend"><span><i class="legend-dot normal"></i> Normal</span><span><i class="legend-dot malicious"></i> Malicious-labeled</span><span class="chart-unit">% of class</span></div>` +
      `<div class="packet-diagnostics" aria-label="Packet averages and percentile ranges">` +
      `<div class="packet-bars-compare" role="img" aria-label="Mean and median total packet counts for normal and malicious-labeled flows"><span>MEAN / MEDIAN PACKETS</span>${meanMedianBars}</div>` +
      `<div class="packet-boxes"><span>P05–P95 RANGE</span>` +
      `<div class="packet-box normal" style="--range-start:${normalBox.low}%;--range-end:${normalBox.high}%" role="img" aria-label="Normal packet count distribution: P05 ${PacketWatch.compact(box.normal?.[0] ?? 0)}, median ${PacketWatch.compact(box.normal?.[2] ?? 0)}, P95 ${PacketWatch.compact(box.normal?.[4] ?? 0)}"><i style="left:${normalBox.q1}%;width:${Math.max(1, normalBox.q3 - normalBox.q1)}%"></i><b style="left:${normalBox.median}%"></b></div>` +
      `<div class="packet-box malicious" style="--range-start:${maliciousBox.low}%;--range-end:${maliciousBox.high}%" role="img" aria-label="Malicious packet count distribution: P05 ${PacketWatch.compact(box.malicious?.[0] ?? 0)}, median ${PacketWatch.compact(box.malicious?.[2] ?? 0)}, P95 ${PacketWatch.compact(box.malicious?.[4] ?? 0)}"><i style="left:${maliciousBox.q1}%;width:${Math.max(1, maliciousBox.q3 - maliciousBox.q1)}%"></i><b style="left:${maliciousBox.median}%"></b></div></div>` +
      `</div>`;
  }

  const protocolPreview = PacketWatch.$("#protocol-preview");
  if (protocolPreview) {
    const protocols = data?.protocols || { names: [], normal: [], malicious: [] };
    const rows = protocols.names.slice(0, 5).map((name, index) => {
      const normalPercent = Math.max(0, Number(protocols.normal[index]) || 0);
      const maliciousPercent = Math.max(0, Number(protocols.malicious[index]) || 0);
      const normalWidth = Math.min(100, normalPercent);
      const maliciousWidth = Math.min(100, maliciousPercent);
      return `<div class="protocol-preview-row"><b>${PacketWatch.esc(name.toUpperCase())}</b>` +
        `<div class="protocol-share normal" role="img" aria-label="Normal: ${PacketWatch.fmt(normalPercent, 1)} percent"><i style="width:${normalWidth}%"></i><span>${PacketWatch.fmt(normalPercent, 1)}%</span></div>` +
        `<div class="protocol-share malicious" role="img" aria-label="Malicious-labeled: ${PacketWatch.fmt(maliciousPercent, 1)} percent"><i style="width:${maliciousWidth}%"></i><span>${PacketWatch.fmt(maliciousPercent, 1)}%</span></div></div>`;
    }).join("");
    protocolPreview.innerHTML =
      `<div class="protocol-preview-key"><span><i class="legend-dot normal"></i> Normal</span><span><i class="legend-dot malicious"></i> Malicious-labeled</span></div>` +
      (rows || '<div class="overview-empty">No protocol data available.</div>');
  }

};

PacketWatch.render = function render(data) {
  const packets = data?.packets || { normal: { mean: 0 }, malicious: { mean: 0 } };
  const test = data?.test || { difference: 0, p: 1, t: 0, ci: [0, 0], cohens_d: 0, effect: "negligible", significant: false };

  PacketWatch.renderOverview(data);
  PacketWatch.renderIntegratedOverview(data);
  const source = PacketWatch.$("#source"); const sourceDetail = PacketWatch.$("#source-detail");
  if (source) source.textContent = (data?.source || "Synthetic demo data").toUpperCase();
  if (sourceDetail) sourceDetail.textContent = data?.source || "Synthetic demo data";
  const pValue = PacketWatch.$("#p-value"); if (pValue) pValue.textContent = Number(test.p || 1) < .001 ? "< .001" : PacketWatch.fmt(Number(test.p || 1), 4);
  const tStat = PacketWatch.$("#t-stat"); if (tStat) tStat.textContent = PacketWatch.fmt(Number(test.t || 0), 3);
  const ci = PacketWatch.$("#ci"); if (ci) ci.textContent = `[${PacketWatch.fmt(Number(test.ci?.[0] ?? 0))}, ${PacketWatch.fmt(Number(test.ci?.[1] ?? 0))}]`;
  const ciLabel = PacketWatch.$("#ci-label");
  if (ciLabel) ciLabel.textContent = `${Math.round((1 - Number(test.alpha ?? .05)) * 100)}% CI`;
  const effect = PacketWatch.$("#effect"); if (effect) effect.textContent = `${PacketWatch.fmt(Number(test.cohens_d || 0), 3)} · ${test.effect || "negligible"}`;
  const testDecision = PacketWatch.$("#test-decision"); if (testDecision) { testDecision.textContent = test.significant ? "SIGNIFICANT · REJECT H₀" : "NOT SIGNIFICANT · FAIL TO REJECT H₀"; testDecision.classList.toggle("nonsig", !test.significant); }
  const researchP = PacketWatch.$("#research-p-value");
  if (researchP) researchP.textContent = Number(test.p || 1) < .001 ? "< .001" : PacketWatch.fmt(Number(test.p || 1), 4);
  const researchDecision = PacketWatch.$("#research-test-decision");
  if (researchDecision) researchDecision.textContent = test.significant ? "Statistically significant" : "Not statistically significant";
  const researchGap = PacketWatch.$("#research-gap");
  if (researchGap) researchGap.textContent = `${Number(test.difference || 0) >= 0 ? "+" : ""}${PacketWatch.fmt(Number(test.difference || 0), 1)} pkts`;
  const researchEffect = PacketWatch.$("#research-effect");
  if (researchEffect) researchEffect.textContent = PacketWatch.fmt(Number(test.cohens_d || 0), 2);
  const researchEffectSize = PacketWatch.$("#research-effect-size");
  if (researchEffectSize) researchEffectSize.textContent = `${test.effect || "negligible"} effect size`;
  const duration = data?.duration || {};
  const bytes = data?.bytes || {};
  const box = data?.box || {};
  for (const group of ["normal", "malicious"]) {
    const durationValue = PacketWatch.$(`#duration-${group}`);
    if (durationValue) durationValue.textContent = `${PacketWatch.fmt(duration[group], 3)} s`;
    const sentValue = PacketWatch.$(`#sent-${group}`);
    if (sentValue) sentValue.textContent = `${PacketWatch.compact(Number(bytes[group]?.[0]) || 0)} B`;
    const receivedValue = PacketWatch.$(`#received-${group}`);
    if (receivedValue) receivedValue.textContent = `${PacketWatch.compact(Number(bytes[group]?.[1]) || 0)} B`;
    const rangeValue = PacketWatch.$(`#range-${group}`);
    if (rangeValue) rangeValue.textContent = `${PacketWatch.compact(box[group]?.[0] ?? 0)}–${PacketWatch.compact(box[group]?.[4] ?? 0)}`;
    const minMaxValue = PacketWatch.$(`#packet-minmax-${group}`);
    if (minMaxValue) minMaxValue.textContent = `${PacketWatch.compact(packets[group]?.min ?? 0)}–${PacketWatch.compact(packets[group]?.max ?? 0)}`;
    const stdValue = PacketWatch.$(`#packet-std-${group}`);
    if (stdValue) stdValue.textContent = PacketWatch.compact(packets[group]?.std ?? 0);
  }
  const researchDuration = PacketWatch.$("#research-duration");
  if (researchDuration) researchDuration.textContent = `${PacketWatch.fmt(duration.normal, 3)} / ${PacketWatch.fmt(duration.malicious, 3)} s`;
  const researchSent = PacketWatch.$("#research-sent");
  if (researchSent) researchSent.textContent = `${PacketWatch.compact(Number(bytes.normal?.[0]) || 0)} / ${PacketWatch.compact(Number(bytes.malicious?.[0]) || 0)} B`;
  const researchReceived = PacketWatch.$("#research-received");
  if (researchReceived) researchReceived.textContent = `${PacketWatch.compact(Number(bytes.normal?.[1]) || 0)} / ${PacketWatch.compact(Number(bytes.malicious?.[1]) || 0)} B`;
  const researchRange = PacketWatch.$("#research-range");
  if (researchRange) researchRange.textContent = `${PacketWatch.compact(box.normal?.[0] ?? 0)}–${PacketWatch.compact(box.normal?.[4] ?? 0)} / ${PacketWatch.compact(box.malicious?.[0] ?? 0)}–${PacketWatch.compact(box.malicious?.[4] ?? 0)}`;
  PacketWatch.renderTable(data?.table || { page: 1, page_size: 5, pages: 1, total: 0, records: [] });
  PacketWatch.renderNotices(data || { source: "Synthetic demo data", duplicates: 0, issues: [] });
  PacketWatch.state.sceneStarted = performance.now();
  PacketWatch.updateSceneLabels();
  PacketWatch.drawScene();
};

PacketWatch.renderNotices = function renderNotices(data) {
  const notices = [];
  if (data.source.startsWith("Synthetic")) {
    notices.push('<div class="notice demo">Synthetic demo data. Add UNSW-NB15 CSV files beside app.py or in data/ for real analysis.</div>');
  }
  if (data.duplicates && !PacketWatch.duplicateNoticeDismissed) {
    notices.push(`<div id="duplicate-notice" class="notice demo duplicate-notice">Removed ${PacketWatch.number.format(data.duplicates)} duplicate record(s).</div>`);
    if (!PacketWatch.duplicateNoticeShown) {
      PacketWatch.duplicateNoticeShown = true;
      window.setTimeout(() => {
        const duplicateNotice = PacketWatch.$("#duplicate-notice");
        if (!duplicateNotice) {
          PacketWatch.duplicateNoticeDismissed = true;
          return;
        }
        duplicateNotice.classList.add("is-fading");
        window.setTimeout(() => {
          duplicateNotice.remove();
          PacketWatch.duplicateNoticeDismissed = true;
        }, 850);
      }, 6000);
    }
  }
  for (const issue of data.issues || []) notices.push(`<div class="notice">${PacketWatch.esc(issue)}</div>`);
  const noticesEl = PacketWatch.$("#notices");
  if (noticesEl) noticesEl.innerHTML = notices.join("");
};

PacketWatch.flowRows = function flowRows(records, table) {
  return records.map((record, index) => {
    const malicious = record.group === "Malicious";
    const packets = (Number(record.spkts) || 0) + (Number(record.dpkts) || 0);
    const category = malicious ? record.attack_cat || "Unclassified" : "—";
    const rowIndex = (table.page - 1) * table.page_size + index;
    return `<tr class="flow-row">` +
      `<td class="flow-id">#${String(rowIndex + 1).padStart(5, "0")}</td>` +
      `<td><span class="flow-class ${malicious ? "is-malicious" : "is-normal"}">${malicious ? "Malicious-labeled" : "Normal"}</span></td>` +
      `<td class="flow-category" title="${PacketWatch.esc(category)}">${PacketWatch.esc(category)}</td>` +
      `<td class="flow-protocol">${PacketWatch.esc(record.proto || "unknown")}</td>` +
      `<td class="flow-value flow-packets">${PacketWatch.number.format(packets)}</td>` +
      `<td class="flow-value">${PacketWatch.fmt(record.dur, 3)} s</td>` +
      `<td class="flow-value">${PacketWatch.compact((Number(record.sbytes) || 0) + (Number(record.dbytes) || 0))}</td>` +
      `</tr>`;
  }).join("");
};

PacketWatch.updateFlowFooter = function updateFlowFooter(table) {
  const first = table.total ? 1 : 0;
  const last = Math.min(table.page * table.page_size, table.total);
  const tableCount = PacketWatch.$("#table-count"); if (tableCount) tableCount.textContent = `${PacketWatch.number.format(first)}–${PacketWatch.number.format(last)} / ${PacketWatch.number.format(table.total)}`;
  const flowTotal = PacketWatch.$("#flow-total");
  if (flowTotal) flowTotal.textContent = `${PacketWatch.number.format(table.total)} ${table.total === 1 ? "FLOW" : "FLOWS"}`;
  const nextPage = PacketWatch.$("#next-page");
  if (nextPage) {
    nextPage.disabled = PacketWatch.state.refreshing || PacketWatch.state.flowLoading || table.page >= table.pages;
    nextPage.textContent = PacketWatch.state.flowLoading
      ? "Loading…"
      : table.page >= table.pages ? "All records loaded" : "Load more";
  }
};

PacketWatch.renderTable = function renderTable(table) {
  const deck = PacketWatch.$("#flow-deck");
  const protocolFilter = PacketWatch.$("#protocol-filter");
  const selectedProtocol = PacketWatch.state.protocol;
  if (protocolFilter) {
    protocolFilter.innerHTML = '<option value="All">All</option>' + (table.protocols || []).map((protocol) => `<option value="${PacketWatch.esc(protocol)}">${PacketWatch.esc(protocol.toUpperCase())}</option>`).join("");
    protocolFilter.value = selectedProtocol;
  }
  if (deck) {
    deck.innerHTML = table.records.length ? PacketWatch.flowRows(table.records, table) : '<tr class="flow-empty"><td colspan="7">No flows match these filters.</td></tr>';
    deck.closest(".flow-table-wrap").scrollTop = 0;
  }
  PacketWatch.updateFlowFooter(table);
};

PacketWatch.loadMoreFlows = async function loadMoreFlows() {
  const table = PacketWatch.state.data?.table;
  if (!table || PacketWatch.state.refreshing || PacketWatch.state.flowLoading || PacketWatch.state.page >= table.pages) return;

  const requestId = ++PacketWatch.state.flowLoadId;
  const page = PacketWatch.state.page + 1;
  PacketWatch.state.flowLoading = true;
  PacketWatch.updateFlowFooter(table);
  const params = new URLSearchParams({
    alpha: PacketWatch.state.alpha, top_n: 8, page, page_size: PacketWatch.state.pageSize,
    group: PacketWatch.state.group, protocol: PacketWatch.state.protocol, search: PacketWatch.state.search,
    aggregation: "median", log_scale: PacketWatch.state.logScale,
  });
  try {
    const response = await fetch(`/api/dashboard?${params}`);
    const data = await response.json();
    if (!response.ok) throw new Error(data.detail || data.error || "More flows could not be loaded.");
    if (requestId !== PacketWatch.state.flowLoadId) return;
    PacketWatch.state.page = page;
    PacketWatch.state.data = data;
    const deck = PacketWatch.$("#flow-deck");
    if (deck) {
      deck.querySelector(".flow-empty")?.remove();
      deck.insertAdjacentHTML("beforeend", PacketWatch.flowRows(data.table.records, data.table));
    }
    PacketWatch.updateFlowFooter(data.table);
    PacketWatch.updateSceneLabels();
  } catch (error) {
    if (requestId === PacketWatch.state.flowLoadId) {
      const notices = PacketWatch.$("#notices");
      if (notices) notices.innerHTML = `<div class="notice">${PacketWatch.esc(error.message)}</div>`;
    }
  } finally {
    if (requestId === PacketWatch.state.flowLoadId) {
      PacketWatch.state.flowLoading = false;
      if (PacketWatch.state.data) PacketWatch.updateFlowFooter(PacketWatch.state.data.table);
    }
  }
};
})();
