'use strict';

// Zero-dependency layout worker for ThreatIntelAggro Graph Explorer.
// Computes balanced organic (Barnes-Hut + component packing), radial ego, and structured lane layouts.

self.onmessage = event => {
  const msg = event.data;
  if (!msg || !msg.nodes) return;
  const { jobId, mode, nodes, edges, seedIds, typeOrder } = msg;
  const n = nodes.length;
  if (n === 0) {
    self.postMessage({ type: 'done', jobId, mode, positions: new Float32Array(0), groups: [] });
    return;
  }

  const adj = Array.from({ length: n }, () => []);
  for (let i = 0; i < edges.length; i++) {
    const e = edges[i];
    if (e.s === e.t) continue;
    adj[e.s].push(e.t);
    adj[e.t].push(e.s);
  }

  let result;
  if (mode === 'radial') {
    result = layoutRadial(nodes, edges, adj, seedIds || [], typeOrder || {});
  } else if (mode === 'lanes') {
    result = layoutLanes(nodes, adj, typeOrder || {});
  } else {
    result = layoutOrganic(jobId, nodes, edges, adj, typeOrder || {});
  }

  const transfer = [result.positions.buffer];
  self.postMessage({ type: 'done', jobId, mode, positions: result.positions, groups: result.groups || [] }, transfer);
};

function seededUnit(index, salt) {
  let x = (index + 1) * 374761393 + salt * 668265263;
  x = (x ^ (x >>> 13)) * 1274126177;
  x = x ^ (x >>> 16);
  return (x >>> 0) / 4294967295;
}

function findComponents(n, adj) {
  const compOf = new Int32Array(n).fill(-1);
  const components = [];
  const queue = new Int32Array(n);
  for (let i = 0; i < n; i++) {
    if (compOf[i] !== -1) continue;
    let head = 0, tail = 0;
    queue[tail++] = i;
    const cid = components.length;
    compOf[i] = cid;
    const members = [];
    while (head < tail) {
      const u = queue[head++];
      members.push(u);
      const nb = adj[u];
      for (let j = 0; j < nb.length; j++) {
        const v = nb[j];
        if (compOf[v] === -1) {
          compOf[v] = cid;
          queue[tail++] = v;
        }
      }
    }
    components.push(members);
  }
  components.sort((a, b) => b.length - a.length);
  for (let cid = 0; cid < components.length; cid++) {
    const members = components[cid];
    for (let j = 0; j < members.length; j++) compOf[members[j]] = cid;
  }
  return { components, compOf };
}

function removeOverlaps(x, y, radii, iterations, padding) {
  const n = x.length;
  if (n < 2) return;
  let maxR = 24;
  for (let i = 0; i < n; i++) if (radii[i] > maxR) maxR = radii[i];
  const cellSize = Math.max(48, maxR * 2 + padding + 8);
  const grid = new Map();

  for (let iter = 0; iter < iterations; iter++) {
    grid.clear();
    for (let i = 0; i < n; i++) {
      const cx = Math.floor(x[i] / cellSize);
      const cy = Math.floor(y[i] / cellSize);
      const key = cx * 73856093 ^ cy * 19349663;
      let bucket = grid.get(key);
      if (!bucket) { bucket = []; grid.set(key, bucket); }
      bucket.push(i);
    }

    let moved = false;
    for (let i = 0; i < n; i++) {
      const cx = Math.floor(x[i] / cellSize);
      const cy = Math.floor(y[i] / cellSize);
      for (let ox = -1; ox <= 1; ox++) {
        for (let oy = -1; oy <= 1; oy++) {
          const bucket = grid.get((cx + ox) * 73856093 ^ (cy + oy) * 19349663);
          if (!bucket) continue;
          for (let b = 0; b < bucket.length; b++) {
            const j = bucket[b];
            if (j <= i) continue;
            let dx = x[j] - x[i];
            let dy = y[j] - y[i];
            let dist = Math.hypot(dx, dy);
            const minDist = radii[i] + radii[j] + padding;
            if (dist < minDist) {
              if (dist < 0.01) {
                const angle = seededUnit(i * 31 + j, iter + 7) * Math.PI * 2;
                dx = Math.cos(angle);
                dy = Math.sin(angle);
                dist = 1;
              }
              const push = (minDist - dist) * 0.52;
              const ux = dx / dist;
              const uy = dy / dist;
              x[i] -= ux * push;
              y[i] -= uy * push;
              x[j] += ux * push;
              y[j] += uy * push;
              moved = true;
            }
          }
        }
      }
    }
    if (!moved) break;
  }
}

function detectCommunities(n, adj, degrees) {
  const comm = new Int32Array(n);
  const order = new Int32Array(n);
  for (let i = 0; i < n; i++) {
    comm[i] = i;
    order[i] = i;
  }
  order.sort((a, b) => degrees[a] - degrees[b] || a - b);

  const scores = new Map();
  for (let iter = 0; iter < 10; iter++) {
    let changed = false;
    for (let k = 0; k < n; k++) {
      const u = iter % 2 === 0 ? order[k] : order[n - 1 - k];
      const nb = adj[u];
      if (nb.length === 0) continue;
      scores.clear();
      for (let j = 0; j < nb.length; j++) {
        const v = nb[j];
        const lbl = comm[v];
        const w = 1 / Math.sqrt(degrees[v] + 1);
        scores.set(lbl, (scores.get(lbl) || 0) + w);
      }
      let bestLbl = comm[u];
      let bestScore = -1;
      for (const [lbl, sc] of scores.entries()) {
        if (sc > bestScore + 1e-9 || (Math.abs(sc - bestScore) <= 1e-9 && lbl < bestLbl)) {
          bestScore = sc;
          bestLbl = lbl;
        }
      }
      if (bestLbl !== comm[u]) {
        comm[u] = bestLbl;
        changed = true;
      }
    }
    if (!changed) break;
  }

  const counts = new Map();
  for (let i = 0; i < n; i++) counts.set(comm[i], (counts.get(comm[i]) || 0) + 1);
  const sortedLabels = [...counts.entries()].sort((a, b) => b[1] - a[1] || a[0] - b[0]);
  const remap = new Map();
  sortedLabels.forEach(([lbl], idx) => remap.set(lbl, idx));
  const commId = new Int32Array(n);
  for (let i = 0; i < n; i++) commId[i] = remap.get(comm[i]);
  return { commId, commCount: sortedLabels.length };
}

function layoutOrganic(jobId, nodes, edges, adj, typeOrder) {
  const n = nodes.length;
  const x = new Float64Array(n);
  const y = new Float64Array(n);
  const vx = new Float64Array(n);
  const vy = new Float64Array(n);
  const radii = new Float64Array(n);
  const degrees = new Int32Array(n);
  for (let i = 0; i < n; i++) {
    radii[i] = nodes[i].r || 14;
    degrees[i] = adj[i].length;
  }

  const { commId, commCount } = detectCommunities(n, adj, degrees);
  const { components, compOf } = findComponents(n, adj);
  const compCx = new Float64Array(components.length);
  const compCy = new Float64Array(components.length);

  // Place component centers in a 16:10 golden-angle spiral sized by sqrt(component size)
  let accumArea = 0;
  for (let cid = 0; cid < components.length; cid++) {
    const members = components[cid];
    const compRadius = Math.max(120, Math.sqrt(members.length) * 68);
    if (cid === 0) {
      compCx[cid] = 0;
      compCy[cid] = 0;
      accumArea = compRadius * compRadius;
    } else {
      const r = Math.sqrt(accumArea) * 1.48 + compRadius * 0.9;
      const angle = cid * 2.399963229728653;
      compCx[cid] = Math.cos(angle) * r * 1.25;
      compCy[cid] = Math.sin(angle) * r * 0.85;
      accumArea += compRadius * compRadius * 1.35;
    }

    // Seed nodes within component by community sector + entity type + degree radius
    const sorted = members.slice().sort((a, b) => commId[a] - commId[b] || degrees[b] - degrees[a]);
    const count = sorted.length;
    const localComms = new Map();
    for (let k = 0; k < count; k++) {
      const c = commId[sorted[k]];
      if (!localComms.has(c)) localComms.set(c, localComms.size);
    }
    const localCommTotal = Math.max(1, localComms.size);
    for (let k = 0; k < count; k++) {
      const idx = sorted[k];
      const cSlot = localComms.get(commId[idx]) || 0;
      const tOrd = typeOrder[nodes[idx].type] ?? 7;
      const commAngle = (cSlot / localCommTotal) * Math.PI * 2;
      const typeJitter = ((tOrd / 14) - 0.5) * (Math.PI / Math.max(2, localCommTotal)) + (seededUnit(idx, 3) - 0.5) * 0.45;
      const baseAngle = commAngle + typeJitter;
      const ring = count === 1 ? 0 : (24 + Math.sqrt(k + 1) * 44);
      x[idx] = compCx[cid] + Math.cos(baseAngle) * ring;
      y[idx] = compCy[cid] + Math.sin(baseAngle) * ring;
    }
  }

  // Flat Quadtree buffers for Barnes-Hut repulsion
  const maxQtNodes = Math.max(64, n * 6);
  const qtCx = new Float64Array(maxQtNodes);
  const qtCy = new Float64Array(maxQtNodes);
  const qtHalf = new Float64Array(maxQtNodes);
  const qtMass = new Float64Array(maxQtNodes);
  const qtComX = new Float64Array(maxQtNodes);
  const qtComY = new Float64Array(maxQtNodes);
  const qtBody = new Int32Array(maxQtNodes);
  const qtChild = new Int32Array(maxQtNodes * 4);
  let qtCount = 0;

  function qtAlloc(cx, cy, half) {
    if (qtCount >= maxQtNodes) return -1;
    const id = qtCount++;
    qtCx[id] = cx;
    qtCy[id] = cy;
    qtHalf[id] = half;
    qtMass[id] = 0;
    qtComX[id] = 0;
    qtComY[id] = 0;
    qtBody[id] = -1;
    const base = id * 4;
    qtChild[base] = -1;
    qtChild[base + 1] = -1;
    qtChild[base + 2] = -1;
    qtChild[base + 3] = -1;
    return id;
  }

  function qtQuadrant(nodeId, px, py) {
    return (px >= qtCx[nodeId] ? 1 : 0) + (py >= qtCy[nodeId] ? 2 : 0);
  }

  function qtInsert(rootId, bodyIdx) {
    let curr = rootId;
    const px = x[bodyIdx];
    const py = y[bodyIdx];
    const m = 1 + degrees[bodyIdx] * 0.25;
    for (let depth = 0; depth < 24; depth++) {
      const totalM = qtMass[curr] + m;
      qtComX[curr] = (qtComX[curr] * qtMass[curr] + px * m) / totalM;
      qtComY[curr] = (qtComY[curr] * qtMass[curr] + py * m) / totalM;
      qtMass[curr] = totalM;

      if (qtBody[curr] === -1 && qtChild[curr * 4] === -1 && qtChild[curr * 4 + 1] === -1 && qtChild[curr * 4 + 2] === -1 && qtChild[curr * 4 + 3] === -1) {
        qtBody[curr] = bodyIdx;
        return;
      }

      if (qtBody[curr] !== -1) {
        const prev = qtBody[curr];
        qtBody[curr] = -1;
        const half = qtHalf[curr] * 0.5;
        if (half < 0.5) return;
        const qPrev = qtQuadrant(curr, x[prev], y[prev]);
        const cBase = curr * 4;
        if (qtChild[cBase + qPrev] === -1) {
          const sx = (qPrev & 1) ? half : -half;
          const sy = (qPrev & 2) ? half : -half;
          qtChild[cBase + qPrev] = qtAlloc(qtCx[curr] + sx, qtCy[curr] + sy, half);
        }
        const prevChild = qtChild[cBase + qPrev];
        if (prevChild !== -1) {
          const pm = 1 + degrees[prev] * 0.25;
          qtComX[prevChild] = x[prev];
          qtComY[prevChild] = y[prev];
          qtMass[prevChild] = pm;
          qtBody[prevChild] = prev;
        }
      }

      const half = qtHalf[curr] * 0.5;
      if (half < 0.5) return;
      const q = qtQuadrant(curr, px, py);
      const base = curr * 4;
      if (qtChild[base + q] === -1) {
        const sx = (q & 1) ? half : -half;
        const sy = (q & 2) ? half : -half;
        qtChild[base + q] = qtAlloc(qtCx[curr] + sx, qtCy[curr] + sy, half);
      }
      curr = qtChild[base + q];
      if (curr === -1) return;
    }
  }

  const stack = new Int32Array(256);
  const iters = n <= 200 ? 170 : n <= 1200 ? 125 : 90;
  const progressIter = Math.floor(iters * 0.45);
  const thetaSq = 0.64; // theta = 0.8
  const repulseK = n <= 250 ? 6800 : n <= 1200 ? 5600 : 4800;
  const fx = new Float64Array(n);
  const fy = new Float64Array(n);

  const commSumX = new Float64Array(commCount);
  const commSumY = new Float64Array(commCount);
  const commMemberCount = new Int32Array(commCount);
  for (let i = 0; i < n; i++) commMemberCount[commId[i]]++;

  for (let iter = 0; iter < iters; iter++) {
    const alpha = 1 - iter / iters;
    const temp = Math.max(0.08, alpha * alpha);
    fx.fill(0);
    fy.fill(0);
    commSumX.fill(0);
    commSumY.fill(0);
    for (let i = 0; i < n; i++) {
      const c = commId[i];
      commSumX[c] += x[i];
      commSumY[c] += y[i];
    }

    // Build Barnes-Hut tree
    let minX = Infinity, maxX = -Infinity, minY = Infinity, maxY = -Infinity;
    for (let i = 0; i < n; i++) {
      if (x[i] < minX) minX = x[i];
      if (x[i] > maxX) maxX = x[i];
      if (y[i] < minY) minY = y[i];
      if (y[i] > maxY) maxY = y[i];
    }
    const half = Math.max(100, (maxX - minX) * 0.55, (maxY - minY) * 0.55);
    qtCount = 0;
    const root = qtAlloc((minX + maxX) * 0.5, (minY + maxY) * 0.5, half);
    for (let i = 0; i < n; i++) qtInsert(root, i);

    // Repulsion pass
    for (let i = 0; i < n; i++) {
      let sp = 0;
      stack[sp++] = root;
      const xi = x[i];
      const yi = y[i];
      while (sp > 0) {
        const nodeId = stack[--sp];
        const m = qtMass[nodeId];
        if (m === 0) continue;
        const dx = xi - qtComX[nodeId];
        const dy = yi - qtComY[nodeId];
        const distSq = dx * dx + dy * dy + 25;
        const width = qtHalf[nodeId] * 2;
        if (qtBody[nodeId] !== -1 || (width * width) / distSq < thetaSq) {
          if (qtBody[nodeId] !== i) {
            const f = (repulseK * m) / distSq;
            const invDist = 1 / Math.sqrt(distSq);
            fx[i] += dx * invDist * f;
            fy[i] += dy * invDist * f;
          }
        } else {
          const base = nodeId * 4;
          for (let q = 0; q < 4; q++) {
            const c = qtChild[base + q];
            if (c !== -1 && sp < stack.length) stack[sp++] = c;
          }
        }
      }
    }

    // Spring attraction pass (tight intra-community, weaker/longer cross-community)
    for (let e = 0; e < edges.length; e++) {
      const edge = edges[e];
      const s = edge.s;
      const t = edge.t;
      if (s === t) continue;
      const dx = x[t] - x[s];
      const dy = y[t] - y[s];
      const dist = Math.hypot(dx, dy) || 0.01;
      const sameComm = commId[s] === commId[t];
      const baseIdeal = radii[s] + radii[t] + 68 + 10 * Math.sqrt(degrees[s] + degrees[t]);
      const ideal = sameComm ? baseIdeal : baseIdeal * 1.65;
      const strength = sameComm ? (edge.co ? 0.025 : 0.14) : (edge.co ? 0.008 : 0.032);
      const delta = (dist - ideal) * strength;
      const ux = dx / dist;
      const uy = dy / dist;
      fx[s] += ux * delta;
      fy[s] += uy * delta;
      fx[t] -= ux * delta;
      fy[t] -= uy * delta;
    }

    // Mild component + community centroid gravity + integration
    const maxStep = 34 * temp + 4;
    for (let i = 0; i < n; i++) {
      const cid = compOf[i];
      const c = commId[i];
      const cCnt = Math.max(1, commMemberCount[c]);
      const ccx = commSumX[c] / cCnt;
      const ccy = commSumY[c] / cCnt;
      fx[i] += (compCx[cid] - x[i]) * 0.012 + (ccx - x[i]) * 0.016;
      fy[i] += (compCy[cid] - y[i]) * 0.012 + (ccy - y[i]) * 0.016;
      vx[i] = (vx[i] + fx[i] * 0.42) * 0.68;
      vy[i] = (vy[i] + fy[i] * 0.42) * 0.68;
      const step = Math.hypot(vx[i], vy[i]);
      if (step > maxStep) {
        const s = maxStep / step;
        vx[i] *= s;
        vy[i] *= s;
      }
      x[i] += vx[i];
      y[i] += vy[i];
    }

    if (iter === progressIter && n > 120) {
      const preview = new Float32Array(n * 2);
      for (let i = 0; i < n; i++) {
        preview[i * 2] = x[i];
        preview[i * 2 + 1] = y[i];
      }
      self.postMessage({ type: 'progress', jobId, positions: preview }, [preview.buffer]);
    }
  }

  removeOverlaps(x, y, radii, 16, 26);

  // Post-layout tight bounding-box component packing so small islands never leave empty canvas voids
  if (components.length > 1) {
    const boxes = components.map(members => {
      let cMinX = Infinity, cMaxX = -Infinity, cMinY = Infinity, cMaxY = -Infinity;
      for (let j = 0; j < members.length; j++) {
        const idx = members[j];
        const pad = radii[idx] + 14;
        if (x[idx] - pad < cMinX) cMinX = x[idx] - pad;
        if (x[idx] + pad > cMaxX) cMaxX = x[idx] + pad;
        if (y[idx] - pad < cMinY) cMinY = y[idx] - pad;
        if (y[idx] + pad > cMaxY) cMaxY = y[idx] + pad;
      }
      return { members, minX: cMinX, maxX: cMaxX, minY: cMinY, maxY: cMaxY, w: cMaxX - cMinX, h: cMaxY - cMinY };
    });

    const main = boxes[0];
    const mainCx = (main.minX + main.maxX) * 0.5;
    const mainCy = (main.minY + main.maxY) * 0.5;
    for (let j = 0; j < main.members.length; j++) {
      const idx = main.members[j];
      x[idx] -= mainCx;
      y[idx] -= mainCy;
    }

    const gap = 90;
    const mainHalfW = main.w * 0.5;
    const mainHalfH = main.h * 0.5;
    const shelfWidth = Math.max(680, main.w);
    let cursorX = -mainHalfW;
    let cursorY = mainHalfH + gap;
    let rowMaxH = 0;

    for (let c = 1; c < boxes.length; c++) {
      const b = boxes[c];
      if (cursorX > -mainHalfW && cursorX + b.w > mainHalfW + 120 && cursorX + b.w > -mainHalfW + shelfWidth) {
        cursorX = -mainHalfW;
        cursorY += rowMaxH + gap;
        rowMaxH = 0;
      }
      const dx = cursorX - b.minX;
      const dy = cursorY - b.minY;
      for (let j = 0; j < b.members.length; j++) {
        const idx = b.members[j];
        x[idx] += dx;
        y[idx] += dy;
      }
      cursorX += b.w + gap;
      if (b.h > rowMaxH) rowMaxH = b.h;
    }
  }

  // Re-center combined bounding box around origin
  let allMinX = Infinity, allMaxX = -Infinity, allMinY = Infinity, allMaxY = -Infinity;
  for (let i = 0; i < n; i++) {
    if (x[i] - radii[i] < allMinX) allMinX = x[i] - radii[i];
    if (x[i] + radii[i] > allMaxX) allMaxX = x[i] + radii[i];
    if (y[i] - radii[i] < allMinY) allMinY = y[i] - radii[i];
    if (y[i] + radii[i] > allMaxY) allMaxY = y[i] + radii[i];
  }
  const centerX = (allMinX + allMaxX) * 0.5;
  const centerY = (allMinY + allMaxY) * 0.5;
  const positions = new Float32Array(n * 2);
  for (let i = 0; i < n; i++) {
    positions[i * 2] = x[i] - centerX;
    positions[i * 2 + 1] = y[i] - centerY;
  }
  return { positions, groups: [] };
}

function layoutRadial(nodes, edges, adj, seedIds, typeOrder) {
  const n = nodes.length;
  const x = new Float64Array(n);
  const y = new Float64Array(n);
  const radii = new Float64Array(n);
  const degrees = new Int32Array(n);
  for (let i = 0; i < n; i++) {
    radii[i] = nodes[i].r || 14;
    degrees[i] = adj[i].length;
  }

  const dist = new Int32Array(n).fill(-1);
  const parent = new Int32Array(n).fill(-1);
  const queue = new Int32Array(n);
  let head = 0, tail = 0;

  let seeds = seedIds.filter(idx => idx >= 0 && idx < n);
  if (seeds.length === 0) {
    let best = 0;
    for (let i = 1; i < n; i++) if (degrees[i] > degrees[best]) best = i;
    seeds = [best];
  }

  for (let k = 0; k < seeds.length; k++) {
    const s = seeds[k];
    if (dist[s] !== -1) continue;
    dist[s] = 0;
    queue[tail++] = s;
  }

  while (head < tail) {
    const u = queue[head++];
    const nb = adj[u];
    for (let j = 0; j < nb.length; j++) {
      const v = nb[j];
      if (dist[v] === -1) {
        dist[v] = dist[u] + 1;
        parent[v] = u;
        queue[tail++] = v;
      }
    }
  }

  // Place seeds at center
  if (seeds.length === 1) {
    x[seeds[0]] = 0;
    y[seeds[0]] = 0;
  } else {
    const seedR = Math.max(46, seeds.length * 16);
    for (let k = 0; k < seeds.length; k++) {
      const a = (k / seeds.length) * Math.PI * 2;
      x[seeds[k]] = Math.cos(a) * seedR;
      y[seeds[k]] = Math.sin(a) * seedR;
    }
  }

  // Group reached non-seed nodes by BFS hop layer
  const layers = new Map();
  const unreached = [];
  for (let i = 0; i < n; i++) {
    if (dist[i] === 0) continue;
    if (dist[i] < 0) { unreached.push(i); continue; }
    let list = layers.get(dist[i]);
    if (!list) { list = []; layers.set(dist[i], list); }
    list.push(i);
  }

  const nodeAngle = new Float64Array(n);
  let currentOuterRadius = seeds.length > 1 ? Math.max(120, seeds.length * 22 + 90) : 185;
  const sortedLayerNums = [...layers.keys()].sort((a, b) => a - b);

  for (const layerNum of sortedLayerNums) {
    const layerNodes = layers.get(layerNum);
    if (layerNum === 1) {
      // Group by entity type so typed sectors read cleanly
      layerNodes.sort((a, b) => {
        const ta = typeOrder[nodes[a].type] ?? 99;
        const tb = typeOrder[nodes[b].type] ?? 99;
        if (ta !== tb) return ta - tb;
        return degrees[b] - degrees[a];
      });
    } else {
      layerNodes.sort((a, b) => {
        const pa = parent[a] >= 0 ? nodeAngle[parent[a]] : 0;
        const pb = parent[b] >= 0 ? nodeAngle[parent[b]] : 0;
        if (Math.abs(pa - pb) > 1e-4) return pa - pb;
        return (typeOrder[nodes[a].type] ?? 99) - (typeOrder[nodes[b].type] ?? 99);
      });
    }

    const total = layerNodes.length;
    const minChord = 64;
    const capacity = Math.max(8, Math.floor((2 * Math.PI * currentOuterRadius) / minChord));
    const ringsNeeded = Math.max(1, Math.ceil(total / capacity));

    let placed = 0;
    for (let ring = 0; ring < ringsNeeded; ring++) {
      const r = currentOuterRadius + ring * 68;
      const ringCap = Math.max(1, Math.floor((2 * Math.PI * r) / minChord));
      const sliceCount = ring === ringsNeeded - 1 ? total - placed : Math.min(total - placed, ringCap);
      const startOffset = (ring % 2) * (Math.PI / Math.max(sliceCount, 1));
      for (let k = 0; k < sliceCount; k++) {
        const idx = layerNodes[placed++];
        const a = startOffset + (k / Math.max(1, sliceCount)) * Math.PI * 2;
        nodeAngle[idx] = a;
        x[idx] = Math.cos(a) * r;
        y[idx] = Math.sin(a) * r;
      }
    }
    currentOuterRadius += ringsNeeded * 68 + 62;
  }

  // Place disconnected nodes (if any) cleanly along an outer halo
  if (unreached.length > 0) {
    const rBase = currentOuterRadius + 60;
    const minChord = 64;
    let placed = 0;
    let ring = 0;
    while (placed < unreached.length) {
      const r = rBase + ring * 68;
      const cap = Math.max(8, Math.floor((2 * Math.PI * r) / minChord));
      const count = Math.min(unreached.length - placed, cap);
      for (let k = 0; k < count; k++) {
        const idx = unreached[placed++];
        const a = (k / count) * Math.PI * 2;
        x[idx] = Math.cos(a) * r;
        y[idx] = Math.sin(a) * r;
      }
      ring++;
    }
  }

  removeOverlaps(x, y, radii, 10, 14);

  const positions = new Float32Array(n * 2);
  for (let i = 0; i < n; i++) {
    positions[i * 2] = x[i];
    positions[i * 2 + 1] = y[i];
  }
  return { positions, groups: [] };
}

function layoutLanes(nodes, adj, typeOrder) {
  const n = nodes.length;
  const x = new Float64Array(n);
  const y = new Float64Array(n);
  const byType = new Map();
  for (let i = 0; i < n; i++) {
    const t = nodes[i].type;
    let list = byType.get(t);
    if (!list) { list = []; byType.set(t, list); }
    list.push(i);
  }

  const orderedTypes = [...byType.entries()].sort((a, b) => (typeOrder[a[0]] ?? 99) - (typeOrder[b[0]] ?? 99));

  // Initial order within each type by degree + label
  for (const [, list] of orderedTypes) {
    list.sort((a, b) => adj[b].length - adj[a].length || (nodes[a].label < nodes[b].label ? -1 : 1));
  }

  // Assign preliminary normalized rank to run 2-sweep barycenter ordering
  const rank = new Float64Array(n);
  for (const [, list] of orderedTypes) {
    for (let i = 0; i < list.length; i++) rank[list[i]] = (i + 0.5) / list.length;
  }
  for (let sweep = 0; sweep < 2; sweep++) {
    for (const [, list] of orderedTypes) {
      const bary = new Map();
      for (let i = 0; i < list.length; i++) {
        const u = list[i];
        const nb = adj[u];
        if (nb.length === 0) { bary.set(u, rank[u]); continue; }
        let sum = 0;
        for (let j = 0; j < nb.length; j++) sum += rank[nb[j]];
        bary.set(u, sum / nb.length);
      }
      list.sort((a, b) => bary.get(a) - bary.get(b));
      for (let i = 0; i < list.length; i++) rank[list[i]] = (i + 0.5) / list.length;
    }
  }

  const colPitch = 152;
  const rowPitch = 78;
  const blockPadX = 44;
  const blockPadY = 58;
  const targetRows = Math.max(8, Math.min(20, Math.ceil(Math.sqrt(n * 0.65))));

  const blocks = orderedTypes.map(([type, list]) => {
    const subCols = Math.max(1, Math.ceil(list.length / targetRows));
    const rows = Math.ceil(list.length / subCols);
    return {
      type,
      label: nodes[list[0]].typeLabel,
      list,
      subCols,
      rows,
      width: subCols * colPitch,
      height: rows * rowPitch + 42
    };
  });

  // Pack blocks into balanced horizontal bands targeting ~16:10 total layout
  const totalBlockArea = blocks.reduce((acc, b) => acc + (b.width + blockPadX) * (b.height + blockPadY), 0);
  const targetRowWidth = Math.max(960, Math.sqrt(totalBlockArea * 1.6));
  const blockRows = [];
  let curRow = [];
  let curW = 0;
  for (const block of blocks) {
    if (curRow.length > 0 && curW + block.width > targetRowWidth) {
      blockRows.push(curRow);
      curRow = [];
      curW = 0;
    }
    curRow.push(block);
    curW += block.width + blockPadX;
  }
  if (curRow.length > 0) blockRows.push(curRow);

  const groups = [];
  let cursorY = 0;
  for (const row of blockRows) {
    const rowHeight = Math.max(...row.map(b => b.height));
    let cursorX = 0;
    for (const block of row) {
      groups.push({
        type: block.type,
        label: `${block.label.toUpperCase()} (${block.list.length})`,
        x: cursorX,
        y: cursorY,
        width: block.width,
        height: rowHeight
      });
      for (let i = 0; i < block.list.length; i++) {
        const idx = block.list[i];
        const col = Math.floor(i / block.rows);
        const r = i % block.rows;
        x[idx] = cursorX + colPitch * 0.5 + col * colPitch;
        y[idx] = cursorY + 48 + r * rowPitch;
      }
      cursorX += block.width + blockPadX;
    }
    cursorY += rowHeight + blockPadY;
  }

  // Center around origin
  let minX = Infinity, maxX = -Infinity, minY = Infinity, maxY = -Infinity;
  for (let i = 0; i < n; i++) {
    if (x[i] < minX) minX = x[i];
    if (x[i] > maxX) maxX = x[i];
    if (y[i] < minY) minY = y[i];
    if (y[i] > maxY) maxY = y[i];
  }
  const cx = (minX + maxX) * 0.5;
  const cy = (minY + maxY) * 0.5;
  for (const g of groups) {
    g.x -= cx;
    g.y -= cy;
  }
  const positions = new Float32Array(n * 2);
  for (let i = 0; i < n; i++) {
    positions[i * 2] = x[i] - cx;
    positions[i * 2 + 1] = y[i] - cy;
  }
  return { positions, groups };
}
