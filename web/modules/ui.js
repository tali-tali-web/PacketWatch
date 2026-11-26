(function () {
window.PacketWatch = window.PacketWatch || {};
const PacketWatch = window.PacketWatch;

PacketWatch.updateSceneLabels = function updateSceneLabels() {
  document.body.dataset.view = PacketWatch.state.view;
  const activeTab = document.body.dataset.dashboardTab || "dashboard";
  document.querySelectorAll(".dashboard-tab").forEach((tab) => {
    const selected = tab.dataset.dashboardTab === activeTab;
    tab.setAttribute("aria-selected", String(selected));
    tab.tabIndex = selected ? 0 : -1;
  });
  const tabPanel = PacketWatch.$("#overview-board");
  if (tabPanel) tabPanel.setAttribute("aria-labelledby", activeTab === "dashboard" ? "dashboard-tab" : "research-tab");
  const details = {
    overview: ["NORMAL TRAFFIC", "MALICIOUS-LABELED"],
    packets: ["NORMAL FLOWS", "MALICIOUS FLOWS"],
    protocols: ["NORMAL MIX", "MALICIOUS MIX"],
  }[PacketWatch.state.view];
  const sceneLabelA = PacketWatch.$("#scene-label-a"); if (sceneLabelA) sceneLabelA.textContent = details[0];
  const sceneLabelB = PacketWatch.$("#scene-label-b"); if (sceneLabelB) sceneLabelB.textContent = details[1];
  const sceneTitle = PacketWatch.$("#scene-title");
  if (sceneTitle) sceneTitle.textContent = PacketWatch.state.view === "overview"
    ? activeTab === "dashboard" ? "Traffic log" : "Packet-count analysis"
    : PacketWatch.sceneInfo[PacketWatch.state.view][1];
  const sceneKicker = PacketWatch.$("#scene-kicker"); if (sceneKicker) sceneKicker.textContent = PacketWatch.state.view === "overview" && activeTab === "dashboard"
    ? "UNSW-NB15 / FILTERABLE FLOW RECORDS"
    : PacketWatch.sceneInfo[PacketWatch.state.view][0];
  const scene = PacketWatch.$("#scene"); if (scene) scene.setAttribute("aria-label", `${PacketWatch.sceneInfo[PacketWatch.state.view][1]} view`);
  const scaleControl = PacketWatch.$("#scale-control"); if (scaleControl) scaleControl.hidden = PacketWatch.state.view !== "packets";
  const sceneNote = PacketWatch.$("#scene-note"); if (sceneNote) { sceneNote.textContent = "DRAG TO ROTATE · SCROLL TO ZOOM"; sceneNote.hidden = PacketWatch.state.view === "overview"; }
  const backButton = PacketWatch.$("#back-to-overview"); if (backButton) backButton.hidden = PacketWatch.state.view === "overview";
  const footerHint = PacketWatch.$(".footer-hint");
  if (footerHint) footerHint.textContent = PacketWatch.state.view === "overview"
    ? activeTab === "dashboard" ? "FILTER RECORDS · LOAD MORE TO CONTINUE" : "COMPARE CLASSES · OPEN A CHART FOR DETAIL"
    : "HOVER MARKS FOR DATA · DRAG TO ROTATE";
  const sceneCoordinates = PacketWatch.$(".scene-coordinates");
  if (sceneCoordinates) sceneCoordinates.hidden = PacketWatch.state.view === "overview";
  const sceneAxis = PacketWatch.$("#scene-axis");
  if (sceneAxis) {
    sceneAxis.textContent = PacketWatch.state.view === "packets"
      ? "PACKETS PER FLOW · BAR HEIGHT = % OF CLASS · RANGES USE LOWER–UPPER BOUND"
      : PacketWatch.state.view === "protocols"
        ? "PROTOCOL · BAR HEIGHT = % OF CLASS"
        : "";
  }
  const sceneCanvas = PacketWatch.$("#scene-canvas"); if (sceneCanvas) sceneCanvas.hidden = PacketWatch.state.view === "overview";
  if (sceneCanvas) {
    const canvasDescriptions = {
      overview: "Traffic analysis overview.",
      packets: "Packet volume histogram. Labels show ranges of total packets per flow; bar heights show the percentage of each traffic class in each range.",
      protocols: "Protocol share chart. Bar heights show the percentage of each traffic class by protocol.",
    };
    sceneCanvas.setAttribute("aria-label", canvasDescriptions[PacketWatch.state.view]);
  }
  const sceneVignette = PacketWatch.$("#scene-vignette"); if (sceneVignette) sceneVignette.hidden = PacketWatch.state.view === "overview";
  document.querySelectorAll(".scene-label").forEach((label) => { label.hidden = PacketWatch.state.view === "overview"; });
  const overviewBoard = PacketWatch.$("#overview-board"); if (overviewBoard) overviewBoard.hidden = false;
  const sceneHelp = PacketWatch.$("#scene-help"); if (sceneHelp) sceneHelp.hidden = PacketWatch.state.view === "overview";
  const counts = PacketWatch.state.data?.counts || {};
  const sceneValueA = PacketWatch.$("#scene-value-a"); if (sceneValueA) sceneValueA.textContent = PacketWatch.number.format(counts.normal || 0);
  const sceneValueB = PacketWatch.$("#scene-value-b"); if (sceneValueB) sceneValueB.textContent = PacketWatch.number.format(counts.malicious || 0);
};

PacketWatch.switchView = function switchView(view) {
  if (view !== PacketWatch.state.view) PacketWatch.resetCamera(view);
  PacketWatch.state.view = view;
  if (document.activeElement === PacketWatch.canvas && !PacketWatch.state.dragging) PacketWatch.canvas.blur();
  PacketWatch.updateSceneLabels();
  PacketWatch.syncInspectorState();
  PacketWatch.state.sceneStarted = performance.now();
  cancelAnimationFrame(PacketWatch.frame);
  if (view !== "overview") {
    PacketWatch.resizeCanvas();
  }
  if (view !== "overview" && !PacketWatch.reducedMotion.matches) {
    cancelAnimationFrame(PacketWatch.frame);
    PacketWatch.frame = requestAnimationFrame(PacketWatch.animate);
  } else if (view !== "overview") PacketWatch.drawScene();
};

PacketWatch.syncInspectorState = function syncInspectorState() {
  const toggle = document.getElementById("inspector-toggle");
  const closeButton = document.querySelector(".inspector-close");
  if (!toggle) return;
  const isMobile = window.matchMedia("(max-width: 520px)").matches;
  const canShow = isMobile && !(PacketWatch.state.view === "overview" && document.body.dataset.dashboardTab === "dashboard");
  if (!canShow) document.body.classList.remove("inspector-open");
  const open = canShow && document.body.classList.contains("inspector-open");
  toggle.hidden = !canShow;
  toggle.setAttribute("aria-expanded", String(open));
  const toggleText = toggle.querySelector(".inspector-toggle-text"); if (toggleText) toggleText.textContent = open ? "Hide data" : "Data";
  toggle.setAttribute("aria-label", open ? "Close analysis and supporting data panel" : "Open analysis and supporting data panel");
  if (closeButton) {
    closeButton.hidden = !canShow || !open;
    closeButton.setAttribute("aria-expanded", String(open));
  }
};

PacketWatch.init = function init() {
  PacketWatch.resizeCanvas();
  if (document.activeElement === PacketWatch.canvas) PacketWatch.canvas.blur();
  PacketWatch.updateSceneLabels();
  PacketWatch.refresh();
  if (!PacketWatch.reducedMotion.matches && PacketWatch.state.view !== "overview") {
    PacketWatch.frame = requestAnimationFrame(PacketWatch.animate);
  }

  const inspectorToggle = document.getElementById("inspector-toggle");
  const inspector = document.getElementById("data-inspector");
  const closeButton = document.querySelector(".inspector-close");
  const setInspectorOpen = (open) => {
    document.body.classList.toggle("inspector-open", open);
    PacketWatch.syncInspectorState();
  };

  inspectorToggle?.addEventListener("click", () => {
    setInspectorOpen(!document.body.classList.contains("inspector-open"));
  });
  closeButton?.addEventListener("click", () => setInspectorOpen(false));

  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape" && document.body.classList.contains("inspector-open")) setInspectorOpen(false);
  });

  document.addEventListener("pointerdown", (event) => {
    if (!document.body.classList.contains("inspector-open")) return;
    const target = event.target;
    if (inspector?.contains(target) || inspectorToggle?.contains(target)) return;
    setInspectorOpen(false);
  });

  window.addEventListener("resize", () => PacketWatch.syncInspectorState());
  PacketWatch.syncInspectorState();

  PacketWatch.$("#overview-board")?.addEventListener("click", (event) => {
    const button = event.target.closest("[data-open-view]");
    if (button) PacketWatch.switchView(button.dataset.openView);
  });
  inspector?.addEventListener("click", (event) => {
    const button = event.target.closest("[data-open-view]");
    if (button) PacketWatch.switchView(button.dataset.openView);
  });
  const setDashboardTab = (tabName) => {
    if (!["dashboard", "research"].includes(tabName)) return;
    document.body.dataset.dashboardTab = tabName;
    if (PacketWatch.state.view !== "overview") PacketWatch.switchView("overview");
    else {
      PacketWatch.updateSceneLabels();
      PacketWatch.syncInspectorState();
    }
  };
  document.querySelectorAll(".dashboard-tab").forEach((tab) => {
    tab.addEventListener("click", () => setDashboardTab(tab.dataset.dashboardTab));
    tab.addEventListener("keydown", (event) => {
      if (event.key !== "ArrowLeft" && event.key !== "ArrowRight") return;
      event.preventDefault();
      const next = tab.dataset.dashboardTab === "dashboard" ? "research" : "dashboard";
      setDashboardTab(next);
      document.getElementById(`${next}-tab`)?.focus();
    });
  });
  PacketWatch.$("#back-to-overview")?.addEventListener("click", () => PacketWatch.switchView("overview"));

  const alphaSelect = document.getElementById("alpha");
  alphaSelect?.addEventListener("change", (event) => { PacketWatch.state.alpha = Number(event.target.value); PacketWatch.state.page = 1; PacketWatch.refresh(); });
  const logScale = document.getElementById("log-scale");
  logScale?.addEventListener("change", (event) => {
    PacketWatch.state.logScale = event.target.checked;
    PacketWatch.state.page = 1;
    PacketWatch.refresh();
  });
  const groupFilter = document.getElementById("group-filter");
  groupFilter?.addEventListener("change", (event) => { PacketWatch.state.group = event.target.value; PacketWatch.state.page = 1; PacketWatch.refresh(); });
  const protocolFilter = document.getElementById("protocol-filter");
  protocolFilter?.addEventListener("change", (event) => { PacketWatch.state.protocol = event.target.value; PacketWatch.state.page = 1; PacketWatch.refresh(); });
  const flowSearch = document.getElementById("flow-search");
  flowSearch?.addEventListener("input", (event) => {
    PacketWatch.state.search = event.target.value.trim();
    PacketWatch.state.page = 1;
    PacketWatch.state.flowLoadId++;
    PacketWatch.state.flowLoading = false;
    if (PacketWatch.state.data) PacketWatch.updateFlowFooter(PacketWatch.state.data.table);
    window.clearTimeout(PacketWatch.flowSearchTimer);
    PacketWatch.flowSearchTimer = window.setTimeout(PacketWatch.refresh, 250);
  });

  const prevPage = document.getElementById("prev-page");
  prevPage?.addEventListener("click", () => {
    if (PacketWatch.state.page > 1) {
      PacketWatch.state.page -= 1;
      PacketWatch.refresh();
    }
  });
  const nextPage = document.getElementById("next-page");
  nextPage?.addEventListener("click", PacketWatch.loadMoreFlows);
  const flowTable = document.getElementById("flow-deck");
  const flowTableWrap = flowTable?.closest(".flow-table-wrap");
  flowTableWrap?.addEventListener("scroll", (event) => {
    const deck = event.currentTarget;
    if (deck.scrollHeight - deck.scrollTop - deck.clientHeight < 120) {
      PacketWatch.loadMoreFlows();
    }
  }, { passive: true });

  const canvas = PacketWatch.canvas;
  canvas?.addEventListener("pointerdown", (event) => {
    PacketWatch.state.dragging = true;
    PacketWatch.state.lastX = event.clientX;
    PacketWatch.state.lastY = event.clientY;
    canvas.setPointerCapture(event.pointerId);
  });
  canvas?.addEventListener("pointermove", (event) => {
    if (!PacketWatch.state.dragging) return;
    PacketWatch.state.angle -= (event.clientX - PacketWatch.state.lastX) * .009;
    PacketWatch.state.tilt = Math.max(-.8, Math.min(.25, PacketWatch.state.tilt + (event.clientY - PacketWatch.state.lastY) * .005));
    PacketWatch.state.lastX = event.clientX;
    PacketWatch.state.lastY = event.clientY;
    if (PacketWatch.reducedMotion.matches) PacketWatch.drawScene();
  });
  canvas?.addEventListener("pointerup", () => { PacketWatch.state.dragging = false; });
  canvas?.addEventListener("pointercancel", () => { PacketWatch.state.dragging = false; });
  canvas?.addEventListener("keydown", (event) => {
    if (document.activeElement !== canvas) return;
    const step = event.shiftKey ? .22 : .12;
    const isZoomKey = event.key === "+" || event.key === "=" || event.key === "-" || event.key === "_";
    if (["ArrowLeft", "ArrowRight", "ArrowUp", "ArrowDown", "Home", "PageUp", "PageDown"].includes(event.key) || isZoomKey) {
      event.preventDefault();
    }
    if (event.key === "ArrowLeft") PacketWatch.state.angle += step;
    if (event.key === "ArrowRight") PacketWatch.state.angle -= step;
    if (event.key === "ArrowUp") PacketWatch.state.tilt = Math.max(-.8, PacketWatch.state.tilt - .08);
    if (event.key === "ArrowDown") PacketWatch.state.tilt = Math.min(.25, PacketWatch.state.tilt + .08);
    if (event.key === "+" || event.key === "=" || event.key === "PageUp") PacketWatch.state.zoom = Math.max(.72, Math.min(1.45, PacketWatch.state.zoom + .06));
    if (event.key === "-" || event.key === "_" || event.key === "PageDown") PacketWatch.state.zoom = Math.max(.72, Math.min(1.45, PacketWatch.state.zoom - .06));
    if (event.key === "Home") {
      PacketWatch.state.angle = 0;
      PacketWatch.state.tilt = PacketWatch.cameraPresets[PacketWatch.state.view].tilt;
      PacketWatch.state.zoom = 1;
    }
    if (PacketWatch.reducedMotion.matches) PacketWatch.drawScene();
  });
  canvas?.addEventListener("wheel", (event) => {
    event.preventDefault();
    PacketWatch.state.zoom = Math.max(.72, Math.min(1.45, PacketWatch.state.zoom - Math.sign(event.deltaY) * .05));
    if (PacketWatch.reducedMotion.matches) PacketWatch.drawScene();
  }, { passive: false });

  window.addEventListener("resize", () => {
    PacketWatch.resizeCanvas();
  });
  PacketWatch.reducedMotion.addEventListener("change", () => {
    cancelAnimationFrame(PacketWatch.frame);
    if (PacketWatch.reducedMotion.matches) PacketWatch.drawScene();
    else if (PacketWatch.state.view !== "overview") PacketWatch.frame = requestAnimationFrame(PacketWatch.animate);
  });

  document.addEventListener("visibilitychange", () => {
    cancelAnimationFrame(PacketWatch.frame);
    if (!document.hidden && !PacketWatch.reducedMotion.matches && PacketWatch.state.view !== "overview") {
      PacketWatch.frame = requestAnimationFrame(PacketWatch.animate);
    }
  });
};
})();
