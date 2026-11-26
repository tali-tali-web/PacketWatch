(function () {
window.PacketWatch = window.PacketWatch || {};
const PacketWatch = window.PacketWatch;

PacketWatch.project = function project(point, scale = 1) {
  const cosY = Math.cos(PacketWatch.state.angle), sinY = Math.sin(PacketWatch.state.angle);
  const cosX = Math.cos(PacketWatch.state.tilt), sinX = Math.sin(PacketWatch.state.tilt);
  const x = point.x * cosY - point.z * sinY;
  const z = point.x * sinY + point.z * cosY;
  const y = point.y * cosX - z * sinX;
  const depth = point.y * sinX + z * cosX;
  const camera = 18;
  const perspective = camera / (camera - depth);
  const unit = Math.min(PacketWatch.width, PacketWatch.height) * .105 * PacketWatch.state.zoom * scale;
  return { x: PacketWatch.width * .51 + x * unit * perspective, y: PacketWatch.height * .53 - y * unit * perspective, depth, perspective };
};

PacketWatch.polygon = function polygon(points, color, alpha = 1) {
  PacketWatch.ctx.beginPath();
  points.forEach((point, index) => index ? PacketWatch.ctx.lineTo(point.x, point.y) : PacketWatch.ctx.moveTo(point.x, point.y));
  PacketWatch.ctx.closePath();
  PacketWatch.ctx.globalAlpha = alpha;
  PacketWatch.ctx.fillStyle = color;
  PacketWatch.ctx.fill();
  PacketWatch.ctx.globalAlpha = 1;
};

PacketWatch.line3d = function line3d(a, b, color, alpha = 1, lineWidth = 1) {
  const p = PacketWatch.project(a), q = PacketWatch.project(b);
  PacketWatch.ctx.beginPath();
  PacketWatch.ctx.moveTo(p.x, p.y);
  PacketWatch.ctx.lineTo(q.x, q.y);
  PacketWatch.ctx.strokeStyle = color;
  PacketWatch.ctx.globalAlpha = alpha;
  PacketWatch.ctx.lineWidth = lineWidth;
  PacketWatch.ctx.stroke();
  PacketWatch.ctx.globalAlpha = 1;
};

PacketWatch.drawFloor = function drawFloor() {
  for (let x = -6; x <= 6; x += 1) PacketWatch.line3d({ x, y: -2.35, z: -4 }, { x, y: -2.35, z: 4 }, "#8a9b8b", .11);
  for (let z = -4; z <= 4; z += 1) PacketWatch.line3d({ x: -6, y: -2.35, z }, { x: 6, y: -2.35, z }, "#8a9b8b", .11);
  PacketWatch.line3d({ x: -6, y: -2.35, z: 0 }, { x: 6, y: -2.35, z: 0 }, "#c9f36a", .28, 1.2);
};

PacketWatch.drawCube = function drawCube(x, z, h, color, time, phase) {
  const w = .22, d = .25, bottom = -2.35, top = bottom + h;
  const points = [
    { x: x-w, y: bottom, z: z-d }, { x: x+w, y: bottom, z: z-d },
    { x: x+w, y: top, z: z-d }, { x: x-w, y: top, z: z-d },
    { x: x-w, y: bottom, z: z+d }, { x: x+w, y: bottom, z: z+d },
    { x: x+w, y: top, z: z+d }, { x: x-w, y: top, z: z+d },
  ].map((point) => PacketWatch.project(point));
  const faces = [
    { points: [0,1,2,3], color, shade: .55 },
    { points: [1,5,6,2], color, shade: .78 },
    { points: [3,2,6,7], color, shade: 1 },
  ];
  faces.forEach((face) => PacketWatch.polygon(face.points.map((index) => points[index]), face.color, face.shade));
  const topFace = [3,2,6,7].map((index) => points[index]);
  PacketWatch.ctx.save();
  PacketWatch.ctx.shadowColor = color;
  PacketWatch.ctx.shadowBlur = 12;
  PacketWatch.polygon(topFace, color, .86);
  PacketWatch.ctx.restore();
  const point = PacketWatch.project({ x, y: top + .1 + Math.sin(time * .003 + phase) * .12, z });
  const beamBase = PacketWatch.project({ x, y: top, z });
  PacketWatch.ctx.beginPath();
  PacketWatch.ctx.moveTo(beamBase.x, beamBase.y);
  PacketWatch.ctx.lineTo(point.x, point.y - 5);
  PacketWatch.ctx.strokeStyle = color;
  PacketWatch.ctx.globalAlpha = .18 + .12 * Math.sin(time * .002 + phase);
  PacketWatch.ctx.lineWidth = 1;
  PacketWatch.ctx.stroke();
  PacketWatch.ctx.globalAlpha = 1;
  const halo = PacketWatch.ctx.createRadialGradient(point.x, point.y, 0, point.x, point.y, 10);
  halo.addColorStop(0, `${color}cc`);
  halo.addColorStop(1, `${color}00`);
  PacketWatch.ctx.fillStyle = halo;
  PacketWatch.ctx.fillRect(point.x - 10, point.y - 10, 20, 20);
  PacketWatch.ctx.beginPath();
  PacketWatch.ctx.arc(point.x, point.y, 2, 0, Math.PI * 2);
  PacketWatch.ctx.fillStyle = "#f4ffd8";
  PacketWatch.ctx.shadowColor = color;
  PacketWatch.ctx.shadowBlur = 12;
  PacketWatch.ctx.fill();
  PacketWatch.ctx.shadowBlur = 0;
};

PacketWatch.drawClassSymbol = function drawClassSymbol(x, y, z, isMalicious) {
  const point = PacketWatch.project({ x, y, z });
  const ctx = PacketWatch.ctx;
  ctx.save();
  ctx.lineWidth = 1.4;
  ctx.strokeStyle = isMalicious ? "#ff765e" : "#c9f36a";
  ctx.fillStyle = "#111817";
  ctx.beginPath();
  if (isMalicious) {
    ctx.moveTo(point.x, point.y - 4);
    ctx.lineTo(point.x + 4, point.y);
    ctx.lineTo(point.x, point.y + 4);
    ctx.lineTo(point.x - 4, point.y);
    ctx.closePath();
  } else {
    ctx.arc(point.x, point.y, 3.4, 0, Math.PI * 2);
  }
  ctx.fill();
  ctx.stroke();
  ctx.restore();
};

PacketWatch.drawBars = function drawBars(time) {
  const data = PacketWatch.state.data;
  if (!data) return;
  PacketWatch.drawFloor();
  let groups;
  if (PacketWatch.state.view === "packets") {
    groups = data.distribution.normal.map((normal, index) => ({
      x: (index - 7) * .68,
      normal,
      malicious: data.distribution.malicious[index],
    }));
    PacketWatch.$("#scene-value-a").textContent = `${PacketWatch.fmt(data.packets.normal.median, 0)} MEDIAN PKTS`;
    PacketWatch.$("#scene-value-b").textContent = `${PacketWatch.fmt(data.packets.malicious.median, 0)} MEDIAN PKTS`;
  } else {
    const names = data.protocols.names;
    groups = names.map((name, index) => ({
      x: (index - (names.length - 1) / 2) * 1.18,
      normal: data.protocols.normal[index],
      malicious: data.protocols.malicious[index],
      name,
    }));
    PacketWatch.$("#scene-value-a").textContent = `${data.protocols.names.length} PROTOCOLS`;
    PacketWatch.$("#scene-value-b").textContent = "SHARE BY CLASS";
  }
  const values = groups.flatMap((group) => [group.normal, group.malicious]);
  const maximum = Math.max(...values, 1);
  const floor = -2.35;
  const elapsed = PacketWatch.reducedMotion.matches ? 1000 : Math.max(0, time - PacketWatch.state.sceneStarted);
  const progress = 1 - (1 - Math.min(1, elapsed / 780)) ** 3;
  const columns = [];
  groups.forEach((group, index) => {
    const factor = PacketWatch.state.logScale && PacketWatch.state.view === "packets"
      ? Math.log1p(Math.max(0, group.normal)) / Math.log1p(maximum)
      : group.normal / maximum;
    const maliciousFactor = PacketWatch.state.logScale && PacketWatch.state.view === "packets"
      ? Math.log1p(Math.max(0, group.malicious)) / Math.log1p(maximum)
      : group.malicious / maximum;
    const normalHeight = (.16 + factor * 3) * progress;
    const maliciousHeight = (.16 + maliciousFactor * 3) * progress;
    columns.push(
      { x: group.x, z: -.68, height: normalHeight, color: "#c9f36a", phase: index, malicious: false, depth: PacketWatch.project({ x: group.x, y: floor + normalHeight / 2, z: -.68 }).depth },
      { x: group.x, z: .68, height: maliciousHeight, color: "#ff765e", phase: index + 2.5, malicious: true, depth: PacketWatch.project({ x: group.x, y: floor + maliciousHeight / 2, z: .68 }).depth },
    );
  });
  columns.sort((a, b) => a.depth - b.depth).forEach((column) => {
    PacketWatch.drawCube(column.x, column.z, column.height, column.color, time, column.phase);
    if (PacketWatch.state.view === "packets") {
      PacketWatch.drawClassSymbol(column.x, floor + column.height + .18, column.z, column.malicious);
    }
  });
  groups.forEach((group, index) => {
    const label = PacketWatch.state.view === "packets"
      ? `${PacketWatch.fmt(data.distribution.edges[index], 1)}–${PacketWatch.fmt(data.distribution.edges[index + 1], 1)}`
      : group.name;
    const p = PacketWatch.project({ x: group.x, y: floor - .22, z: 0 });
    PacketWatch.ctx.save();
    PacketWatch.ctx.fillStyle = "#849088";
    PacketWatch.ctx.font = PacketWatch.state.view === "packets" ? "8px monospace" : "9px monospace";
    PacketWatch.ctx.textAlign = "center";
    PacketWatch.ctx.fillText(label, p.x, p.y);
    PacketWatch.ctx.restore();
  });
};

PacketWatch.drawNetwork = function drawNetwork(time) {
  const count = 84;
  const radius = 3.25;
  const normalShare = PacketWatch.state.data
    ? PacketWatch.state.data.counts.normal / PacketWatch.state.data.counts.all
    : .5;
  const golden = Math.PI * (3 - Math.sqrt(5));
  const points = [];
  for (let i = 0; i < count; i++) {
    const y = 1 - (i / (count - 1)) * 2;
    const r = Math.sqrt(1 - y * y);
    const theta = golden * i;
    points.push({ x: Math.cos(theta) * r * radius, y: y * radius, z: Math.sin(theta) * r * radius });
  }
  const centerX = PacketWatch.width * .5;
  const centerY = PacketWatch.height * .53;
  const globeRadius = Math.min(PacketWatch.width, PacketWatch.height) * .34 * PacketWatch.state.zoom;
  const surface = PacketWatch.ctx.createRadialGradient(
    centerX - globeRadius * .25, centerY - globeRadius * .32, globeRadius * .08,
    centerX, centerY, globeRadius,
  );
  surface.addColorStop(0, "#26302a55");
  surface.addColorStop(.72, "#1a22201c");
  surface.addColorStop(1, "#10151600");
  PacketWatch.ctx.save();
  PacketWatch.ctx.beginPath();
  PacketWatch.ctx.arc(centerX, centerY, globeRadius, 0, Math.PI * 2);
  PacketWatch.ctx.fillStyle = surface;
  PacketWatch.ctx.fill();
  PacketWatch.ctx.strokeStyle = "#b8c5b52b";
  PacketWatch.ctx.lineWidth = 1;
  PacketWatch.ctx.stroke();
  PacketWatch.ctx.restore();

  const rearGrid = [];
  const frontGrid = [];
  const addGridRing = (samples) => {
    const projected = samples.map((point) => ({ ...PacketWatch.project(point), world: point }));
    for (let i = 0; i < projected.length - 1; i++) {
      const a = projected[i];
      const b = projected[i + 1];
      const segment = { a, b };
      ((a.depth + b.depth) / 2 >= 0 ? frontGrid : rearGrid).push(segment);
    }
  };
  for (let latitude = -2; latitude <= 2; latitude++) {
    const phi = latitude * Math.PI / 7;
    const ringRadius = Math.cos(phi) * radius;
    const y = Math.sin(phi) * radius;
    const samples = [];
    for (let i = 0; i <= 96; i++) {
      const theta = i / 96 * Math.PI * 2;
      samples.push({ x: Math.cos(theta) * ringRadius, y, z: Math.sin(theta) * ringRadius });
    }
    addGridRing(samples);
  }
  for (let meridian = 0; meridian < 10; meridian++) {
    const theta = meridian / 10 * Math.PI;
    const samples = [];
    for (let i = 0; i <= 64; i++) {
      const phi = -Math.PI / 2 + i / 64 * Math.PI;
      const ringRadius = Math.cos(phi) * radius;
      samples.push({ x: Math.cos(theta) * ringRadius, y: Math.sin(phi) * radius, z: Math.sin(theta) * ringRadius });
    }
    addGridRing(samples);
  }
  const drawGridSegments = (segments, color, alpha, dash) => {
    PacketWatch.ctx.save();
    PacketWatch.ctx.beginPath();
    for (const { a, b } of segments) {
      PacketWatch.ctx.moveTo(a.x, a.y);
      PacketWatch.ctx.lineTo(b.x, b.y);
    }
    PacketWatch.ctx.strokeStyle = color;
    PacketWatch.ctx.globalAlpha = alpha;
    PacketWatch.ctx.lineWidth = .7;
    PacketWatch.ctx.setLineDash(dash);
    PacketWatch.ctx.stroke();
    PacketWatch.ctx.restore();
  };
  drawGridSegments(rearGrid, "#9dad9d", .16, [2, 5]);

  const projected = points.map((point, index) => ({
    ...point,
    world: point,
    index,
    ...PacketWatch.project(point),
    color: (index * 37 % count) < count * normalShare ? "#c9f36a" : "#ff765e",
  }));
  const links = [];
  projected.forEach((point, index) => {
    const nearest = projected
      .filter((target) => target.index !== index)
      .map((target) => ({
        target,
        distance: (point.world.x - target.world.x) ** 2 + (point.world.y - target.world.y) ** 2 + (point.world.z - target.world.z) ** 2,
      }))
      .sort((a, b) => a.distance - b.distance)
      .slice(0, 2);
    nearest.forEach(({ target }) => {
      if (point.index < target.index) links.push({ point, target, depth: (point.depth + target.depth) / 2 });
    });
  });
  links.sort((a, b) => a.depth - b.depth).forEach(({ point, target, depth }) => {
    if (depth >= 0) return;
    PacketWatch.ctx.beginPath();
    PacketWatch.ctx.moveTo(point.x, point.y);
    PacketWatch.ctx.lineTo(target.x, target.y);
    PacketWatch.ctx.strokeStyle = depth >= 0 ? "#a4b99e" : "#87958a";
    PacketWatch.ctx.globalAlpha = depth >= 0 ? .24 : .1;
    PacketWatch.ctx.lineWidth = depth >= 0 ? .8 : .55;
    PacketWatch.ctx.setLineDash(depth >= 0 ? [] : [2, 3]);
    PacketWatch.ctx.stroke();
  });
  drawGridSegments(frontGrid, "#9dad9d", .3, []);
  PacketWatch.ctx.setLineDash([]);
  links.forEach(({ point, target, depth }) => {
    if (depth < 0) return;
    PacketWatch.ctx.beginPath();
    PacketWatch.ctx.moveTo(point.x, point.y);
    PacketWatch.ctx.lineTo(target.x, target.y);
    PacketWatch.ctx.strokeStyle = "#a4b99e";
    PacketWatch.ctx.globalAlpha = .24;
    PacketWatch.ctx.lineWidth = .8;
    PacketWatch.ctx.stroke();
  });
  PacketWatch.ctx.setLineDash([]);

  projected.sort((a, b) => a.depth - b.depth).forEach((point) => {
    const front = point.depth >= 0;
    PacketWatch.ctx.beginPath();
    PacketWatch.ctx.arc(point.x, point.y, front ? 2 : 1.35, 0, Math.PI * 2);
    PacketWatch.ctx.fillStyle = point.color;
    PacketWatch.ctx.globalAlpha = front ? .92 : .3;
    PacketWatch.ctx.fill();
    PacketWatch.ctx.globalAlpha = 1;
  });

  for (let pulse = 0; pulse < 5; pulse++) {
    const link = links[(pulse * 17) % links.length];
    if (!link || link.depth < 0) continue;
    const progress = (time / 2200 + pulse * .23) % 1;
    const x = link.point.x + (link.target.x - link.point.x) * progress;
    const y = link.point.y + (link.target.y - link.point.y) * progress;
    PacketWatch.ctx.beginPath();
    PacketWatch.ctx.arc(x, y, 1.5, 0, Math.PI * 2);
    PacketWatch.ctx.fillStyle = "#f4ffd8";
    PacketWatch.ctx.fill();
  }
};

PacketWatch.drawScene = function drawScene(time = 0) {
  if (!PacketWatch.width || !PacketWatch.height || PacketWatch.state.view === "overview") return;
  PacketWatch.ctx.clearRect(0, 0, PacketWatch.width, PacketWatch.height);
  PacketWatch.drawBars(time);
};

PacketWatch.resizeCanvas = function resizeCanvas() {
  const canvas = PacketWatch.canvas;
  if (!canvas) return;
  const rect = canvas.getBoundingClientRect();
  if (!rect.width || !rect.height) return;
  PacketWatch.width = rect.width;
  PacketWatch.height = rect.height;
  PacketWatch.pixelRatio = Math.min(window.devicePixelRatio || 1, 1.6);
  canvas.width = Math.round(PacketWatch.width * PacketWatch.pixelRatio);
  canvas.height = Math.round(PacketWatch.height * PacketWatch.pixelRatio);
  PacketWatch.ctx.setTransform(PacketWatch.pixelRatio, 0, 0, PacketWatch.pixelRatio, 0, 0);
  PacketWatch.drawScene();
};

PacketWatch.animateSceneEntry = function animateSceneEntry() {
  const scene = document.querySelector(".scene");
  if (!scene) return;
  scene.classList.remove("scene-arrive");
  void scene.offsetWidth;
  scene.classList.add("scene-arrive");
};

PacketWatch.animate = function animate(time) {
  const elapsed = PacketWatch.previousTime ? time - PacketWatch.previousTime : 16;
  PacketWatch.previousTime = time;
  PacketWatch.drawScene(time);
  if (PacketWatch.state.view !== "overview" && !document.hidden && !PacketWatch.reducedMotion.matches) PacketWatch.frame = requestAnimationFrame(PacketWatch.animate);
};

PacketWatch.installAmbient = function installAmbient() {
  const bg = PacketWatch.$("#signal-field");
  if (!bg) return;
  const bgctx = bg.getContext("2d");
  let points = [];
  let bgWidth = 0, bgHeight = 0, ratio = 1;
  const renderBackground = () => {
    bgctx.clearRect(0, 0, bgWidth, bgHeight);
    points.forEach((point, index) => {
      if (!PacketWatch.reducedMotion.matches) {
        point.x += point.vx; point.y += point.vy;
        if (point.x < 0 || point.x > bgWidth) point.vx *= -1;
        if (point.y < 0 || point.y > bgHeight) point.vy *= -1;
      }
      for (let i = index + 1; i < points.length; i++) {
        const other = points[i], distance = Math.hypot(point.x - other.x, point.y - other.y);
        if (distance < 150) {
          bgctx.beginPath(); bgctx.moveTo(point.x, point.y); bgctx.lineTo(other.x, other.y);
          bgctx.strokeStyle = `rgba(150,179,147,${(1 - distance / 150) * .12})`; bgctx.stroke();
        }
      }
      bgctx.beginPath(); bgctx.arc(point.x, point.y, 1.2, 0, Math.PI * 2);
      bgctx.fillStyle = "#c9f36a44"; bgctx.fill();
    });
    if (!PacketWatch.reducedMotion.matches && !document.hidden) PacketWatch.ambientFrame = requestAnimationFrame(renderBackground);
  };
  PacketWatch.resumeAmbient = () => {
    cancelAnimationFrame(PacketWatch.ambientFrame);
    if (!PacketWatch.reducedMotion.matches && !document.hidden) PacketWatch.ambientFrame = requestAnimationFrame(renderBackground);
  };
  const resize = () => {
    bgWidth = innerWidth; bgHeight = innerHeight; ratio = Math.min(devicePixelRatio || 1, 1.25);
    bg.width = bgWidth * ratio; bg.height = bgHeight * ratio;
    bgctx.setTransform(ratio, 0, 0, ratio, 0, 0);
    points = Array.from({ length: Math.max(22, Math.min(46, Math.floor(bgWidth * bgHeight / 34000))) }, () => ({
      x: Math.random() * bgWidth, y: Math.random() * bgHeight,
      vx: (Math.random() - .5) * .12, vy: (Math.random() - .5) * .12,
    }));
    renderBackground();
  };
  resize();
  window.addEventListener("resize", resize, { passive: true });
  document.addEventListener("visibilitychange", PacketWatch.resumeAmbient);
};
})();
