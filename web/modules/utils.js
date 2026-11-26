(function () {
window.PacketWatch = window.PacketWatch || {};
const PacketWatch = window.PacketWatch;

PacketWatch.esc = function esc(value) {
  return String(value ?? "").replace(/[&<>\"']/g, (char) => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
  })[char]);
};

PacketWatch.fmt = function fmt(value, digits = 1) {
  return Number.isFinite(Number(value)) ? Number(value).toLocaleString("en-US", { maximumFractionDigits: digits }) : "—";
};

PacketWatch.compact = function compact(value) {
  return new Intl.NumberFormat("en-US", { notation: "compact", maximumFractionDigits: 1 }).format(value);
};

PacketWatch.animateNumber = function animateNumber(element, target) {
  if (PacketWatch.reducedMotion.matches) {
    element.textContent = PacketWatch.number.format(target);
    return;
  }
  const start = performance.now();
  const duration = 850;
  const from = Number(element.dataset.value || 0);
  element.dataset.value = String(target);
  const tick = (time) => {
    const progress = Math.min(1, (time - start) / duration);
    const eased = 1 - (1 - progress) ** 4;
    element.textContent = PacketWatch.number.format(Math.round(from + (target - from) * eased));
    if (progress < 1) requestAnimationFrame(tick);
  };
  requestAnimationFrame(tick);
};
})();
