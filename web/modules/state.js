(function () {
window.PacketWatch = window.PacketWatch || {};
const PacketWatch = window.PacketWatch;

PacketWatch.$ = (selector) => document.querySelector(selector);
PacketWatch.number = new Intl.NumberFormat("en-US");
PacketWatch.reducedMotion = window.matchMedia("(prefers-reduced-motion: reduce)");
PacketWatch.state = {
  view: "overview", page: 1, pageSize: 5, group: "All", protocol: "All", search: "",
  alpha: .05, logScale: true, data: null, angle: 0, tilt: -.22, zoom: 1,
  dragging: false, lastX: 0, lastY: 0, pointer: null, sceneStarted: 0,
  flowLoading: false, refreshing: false, flowLoadId: 0,
};
PacketWatch.flowSearchTimer = 0;
PacketWatch.sceneInfo = {
  overview: ["DATASET ANALYSIS / QUICK READ", "Traffic overview"],
  packets: ["DISTRIBUTION / EXTRUDED PACKET BINS", "Packet volume"],
  protocols: ["PROTOCOL MIX / TRAFFIC COMPOSITION", "Protocol signatures"],
};
PacketWatch.cameraPresets = {
  overview: { angle: 0, tilt: -.22, zoom: 1 },
  packets: { angle: 0, tilt: .4, zoom: 1 },
  protocols: { angle: 0, tilt: .4, zoom: 1 },
};
PacketWatch.canvas = PacketWatch.$("#scene-canvas");
PacketWatch.ctx = PacketWatch.canvas ? PacketWatch.canvas.getContext("2d") : null;
PacketWatch.width = 0;
PacketWatch.height = 0;
PacketWatch.pixelRatio = 1;
PacketWatch.frame = 0;
PacketWatch.previousTime = 0;
PacketWatch.ambientFrame = 0;
PacketWatch.resumeAmbient = () => {};
PacketWatch.sfxEnabled = false;
PacketWatch.audioContext = null;
PacketWatch.lastSfxAt = 0;
PacketWatch.lastSfxX = 0;
PacketWatch.lastSfxY = 0;
PacketWatch.duplicateNoticeShown = false;
PacketWatch.duplicateNoticeDismissed = false;
})();
