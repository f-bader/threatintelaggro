(() => {
  const TYPE_COLORS = {
    source: { fill: '#12323b', stroke: '#54c9dc' },
    article: { fill: '#172e49', stroke: '#71aaf8' },
    vendor: { fill: '#18382e', stroke: '#62c99b' },
    product: { fill: '#193b42', stroke: '#58c7c4' },
    industry: { fill: '#34321d', stroke: '#c7bd65' },
    actor: { fill: '#3d2027', stroke: '#f07882' },
    malware: { fill: '#3b2040', stroke: '#dc82e8' },
    campaign: { fill: '#302448', stroke: '#b09af4' },
    vulnerability: { fill: '#432d1b', stroke: '#f0a45c' },
    country: { fill: '#40331a', stroke: '#e6be63' },
    ioc: { fill: '#282442', stroke: '#a99afa' },
    technique: { fill: '#1e2c48', stroke: '#829df4' },
    detection: { fill: '#1b3a36', stroke: '#68cfb8' },
    recommendation: { fill: '#303b1f', stroke: '#b6d76d' }
  };

  const LANDSCAPE_TYPES = new Set([
    'article', 'vendor', 'product', 'actor', 'malware', 'campaign', 'vulnerability', 'technique', 'detection'
  ]);

  let activeTeardown = null;

  function initialize() {
    activeTeardown?.();
    activeTeardown = null;

    const form = document.getElementById('graph-filter-form');
    if (!form) return;

    const ac = new AbortController();
    const signal = ac.signal;

    // Wire type preset buttons even when the graph is currently empty
    form.querySelectorAll('[data-type-preset]').forEach(button => {
      button.addEventListener('click', () => {
        const preset = button.dataset.typePreset;
        const boxes = [...form.querySelectorAll('input[name="TypesInput"]')];
        boxes.forEach(box => {
          if (preset === 'all') box.checked = true;
          else if (preset === 'none') box.checked = false;
          else if (preset === 'landscape') box.checked = LANDSCAPE_TYPES.has(box.value);
        });
        form.requestSubmit();
      }, { signal });
    });

    const canvas = form.querySelector('[data-graph-canvas]');
    const payloadScript = form.querySelector('[data-graph-payload]');
    if (!canvas || !payloadScript) {
      activeTeardown = () => ac.abort();
      return;
    }

    let payload;
    try {
      payload = JSON.parse(payloadScript.textContent || '{}');
    } catch {
      activeTeardown = () => ac.abort();
      return;
    }
    if (!Array.isArray(payload.nodes) || payload.nodes.length === 0) {
      activeTeardown = () => ac.abort();
      return;
    }

    const wrap = canvas.closest('.graph-canvas-wrap');
    const minimapWrap = form.querySelector('[data-graph-minimap-wrap]');
    const minimapToggle = form.querySelector('[data-graph-minimap-toggle]');
    const minimap = form.querySelector('[data-graph-minimap]');
    const statusEl = form.querySelector('[data-graph-status]');
    const countChip = form.querySelector('[data-graph-count-chip]');
    const legendSummary = form.querySelector('[data-graph-legend-summary]');
    const groupLeavesCheckbox = form.querySelector('[data-graph-group-leaves]');
    const findInput = form.querySelector('[data-graph-find]');
    const findCountEl = form.querySelector('[data-graph-find-count]');
    const layoutButtons = [...form.querySelectorAll('[data-graph-layout]')];

    const inspectorLabel = document.querySelector('[data-inspector-label]');
    const inspectorType = document.querySelector('[data-inspector-type]');
    const inspectorCategory = document.querySelector('[data-inspector-category]');
    const inspectorSource = document.querySelector('[data-inspector-source]');
    const inspectorStatus = document.querySelector('[data-inspector-status]');
    const inspectorDetails = document.querySelector('[data-inspector-details]');
    const inspectorActions = document.querySelector('[data-inspector-actions]');
    const inspectorLinksHeading = document.querySelector('[data-inspector-links-heading]');
    const evidenceList = document.querySelector('[data-inspector-evidence]');

    const ctx = canvas.getContext('2d');
    const miniCtx = minimap?.getContext('2d') || null;
    if (!ctx) {
      activeTeardown = () => ac.abort();
      return;
    }

    // Raw data stores (growable via Expand 1-Hop)
    const rawNodeMap = new Map();
    const rawEdgeMap = new Map();
    for (const n of payload.nodes) rawNodeMap.set(n.id, { ...n });
    for (const e of payload.edges) rawEdgeMap.set(e.id, { ...e });

    const typeOrder = {};
    (payload.types || []).forEach((t, i) => { typeOrder[t.key] = i; });

    // State
    let layoutMode = wrap?.dataset.defaultLayout || (payload.scope === 'search' ? 'radial' : 'organic');
    let groupLeaves = rawNodeMap.size > 150;
    if (groupLeavesCheckbox) groupLeavesCheckbox.checked = groupLeaves;
    const expandedClusters = new Set();

    let viewNodes = [];
    let viewEdges = [];
    let viewNodeById = new Map();
    let adjEdges = new Map();
    let neighborIds = new Map();
    let edgeCurveMap = new Map();
    let laneGroups = [];

    // World coordinates keyed by node ID so positions survive expand/re-group
    const savedCoords = new Map();

    // Spatial hash for O(1) hover/click hit-testing
    const CELL_SIZE = 72;
    const spatialGrid = new Map();

    // Camera state: screen = (world - cam.x) * cam.scale + width / 2
    const cam = { x: 0, y: 0, scale: 1 };
    let minFitScale = 0.05;
    let cssW = Math.max(300, wrap?.clientWidth || 800);
    let cssH = Math.max(300, wrap?.clientHeight || 540);
    let dpr = Math.min(2, window.devicePixelRatio || 1);

    let selectedId = payload.firstSelectedId || payload.nodes[0]?.id || null;
    let spotlightId = null;
    let hoveredId = null;
    let minimapCollapsed = false;
    const findMatchSet = new Set();
    let findMatches = [];
    let findCursor = 0;
    let rafId = 0;
    let animId = 0;
    let drawPending = false;
    let activeWorker = null;
    let currentJobId = 0;
    let disposed = false;

    function setStatus(text) {
      if (!statusEl) return;
      if (!text) {
        statusEl.hidden = true;
        statusEl.textContent = '';
      } else {
        statusEl.textContent = text;
        statusEl.hidden = false;
      }
    }

    function nodeRadius(node) {
      if (node.isCluster) {
        return Math.min(26, Math.max(15, 13 + Math.log2((node.count || 4) + 1) * 2.8));
      }
      return Math.min(24, Math.max(10, 10 + Math.log2((node.degree || 1) + 1) * 3.1));
    }

    function formatClusterLabel(type, typeLabel, count) {
      if (type === 'ioc') {
        const prefix = 'IOC · ';
        const subtype = typeLabel?.startsWith(prefix) ? typeLabel.slice(prefix.length).trim() : '';
        return subtype ? `+${count} IOCs (${subtype})` : `+${count} IOCs`;
      }
      return `+${count} ${pluralizeType(typeLabel)}`;
    }

    function pluralizeType(label) {
      if (!label) return 'Items';
      if (label.endsWith('y') && !/[aeiou]y$/i.test(label)) return label.slice(0, -1) + 'ies';
      if (label.endsWith('s')) return label;
      return label + 's';
    }

    function rebuildViewGraph() {
      // Compute raw degrees
      const rawDegree = new Map();
      for (const id of rawNodeMap.keys()) rawDegree.set(id, 0);
      const rawIncident = new Map();
      for (const e of rawEdgeMap.values()) {
        if (!rawNodeMap.has(e.source) || !rawNodeMap.has(e.target)) continue;
        rawDegree.set(e.source, (rawDegree.get(e.source) || 0) + 1);
        if (e.source !== e.target) {
          rawDegree.set(e.target, (rawDegree.get(e.target) || 0) + 1);
        }
        if (!rawIncident.has(e.source)) rawIncident.set(e.source, []);
        if (!rawIncident.has(e.target)) rawIncident.set(e.target, []);
        rawIncident.get(e.source).push(e);
        if (e.source !== e.target) rawIncident.get(e.target).push(e);
      }

      const collapsedLeafIds = new Set();
      const clusters = [];
      const clusterEdges = [];

      if (groupLeaves) {
        const buckets = new Map();
        for (const node of rawNodeMap.values()) {
          if ((rawDegree.get(node.id) || 0) !== 1) continue;
          const inc = rawIncident.get(node.id);
          if (!inc || inc.length === 0) continue;
          const edge = inc[0];
          const parentId = edge.source === node.id ? edge.target : edge.source;
          if ((rawDegree.get(parentId) || 0) <= 1) continue;
          const key = `${parentId}\u001f${node.type}`;
          if (expandedClusters.has(key)) continue;
          if (!buckets.has(key)) buckets.set(key, { parentId, type: node.type, typeLabel: node.typeLabel, items: [] });
          buckets.get(key).items.push({ node, edge });
        }

        for (const [key, bucket] of buckets.entries()) {
          if (bucket.items.length < 4) continue;
          const clusterId = `cluster:${key}`;
          const members = bucket.items.map(item => item.node);
          for (const m of members) collapsedLeafIds.add(m.id);
          const count = members.length;
          const shortType = pluralizeType(bucket.typeLabel);
          const clusterLabel = formatClusterLabel(bucket.type, bucket.typeLabel, count);
          clusters.push({
            id: clusterId,
            clusterKey: key,
            isCluster: true,
            parentId: bucket.parentId,
            type: bucket.type,
            typeLabel: `${bucket.typeLabel} group`,
            label: clusterLabel,
            shortLabel: clusterLabel,
            details: `${count} single-link ${bucket.typeLabel.toLowerCase()} items attached to ${rawNodeMap.get(bucket.parentId)?.label || bucket.parentId}. Double-click or click Expand to inspect individually.`,
            count,
            degree: count,
            members,
            x: 0,
            y: 0
          });
          clusterEdges.push({
            id: `cluster-edge:${key}`,
            source: bucket.parentId,
            target: clusterId,
            label: `${count} grouped ${bucket.typeLabel.toLowerCase()} links`,
            kind: 'cluster',
            evidenceTitle: `Grouped ${count} leaf entities`,
            evidenceCount: count
          });
        }
      }

      viewNodes = [];
      viewNodeById = new Map();

      for (const node of rawNodeMap.values()) {
        if (collapsedLeafIds.has(node.id)) continue;
        const saved = savedCoords.get(node.id);
        const clone = {
          ...node,
          degree: rawDegree.get(node.id) || node.degree || 1,
          x: saved ? saved.x : 0,
          y: saved ? saved.y : 0
        };
        clone.r = nodeRadius(clone);
        viewNodes.push(clone);
        viewNodeById.set(clone.id, clone);
      }

      for (const c of clusters) {
        const saved = savedCoords.get(c.id);
        if (saved) { c.x = saved.x; c.y = saved.y; }
        c.r = nodeRadius(c);
        viewNodes.push(c);
        viewNodeById.set(c.id, c);
      }

      viewEdges = [];
      for (const e of rawEdgeMap.values()) {
        if (!viewNodeById.has(e.source) || !viewNodeById.has(e.target)) continue;
        viewEdges.push({ ...e });
      }
      for (const ce of clusterEdges) {
        if (viewNodeById.has(ce.source) && viewNodeById.has(ce.target)) viewEdges.push(ce);
      }

      // Adjacency + parallel edge curvature index
      adjEdges = new Map();
      neighborIds = new Map();
      for (const n of viewNodes) {
        adjEdges.set(n.id, []);
        neighborIds.set(n.id, new Set());
      }
      const pairBuckets = new Map();
      for (const e of viewEdges) {
        adjEdges.get(e.source)?.push(e);
        adjEdges.get(e.target)?.push(e);
        neighborIds.get(e.source)?.add(e.target);
        neighborIds.get(e.target)?.add(e.source);
        const pk = e.source < e.target ? `${e.source}\u001f${e.target}` : `${e.target}\u001f${e.source}`;
        if (!pairBuckets.has(pk)) pairBuckets.set(pk, []);
        pairBuckets.get(pk).push(e);
      }

      edgeCurveMap = new Map();
      for (const list of pairBuckets.values()) {
        if (list.length <= 1) continue;
        for (let i = 0; i < list.length; i++) {
          const e = list[i];
          const sign = e.source < e.target ? 1 : -1;
          const offset = (i - (list.length - 1) / 2) * 20 * sign;
          edgeCurveMap.set(e.id, offset);
        }
      }

      // Ensure selectedId points to a visible node (or its cluster if collapsed)
      if (selectedId && !viewNodeById.has(selectedId)) {
        const ownerCluster = clusters.find(c => c.members.some(m => m.id === selectedId));
        selectedId = ownerCluster ? ownerCluster.id : (viewNodes[0]?.id || null);
      } else if (!selectedId && viewNodes.length > 0) {
        selectedId = viewNodes[0].id;
      }
      if (spotlightId && !viewNodeById.has(spotlightId)) spotlightId = null;

      updateCountsDisplay();
    }

    function updateCountsDisplay() {
      const nCount = viewNodes.length;
      const eCount = viewEdges.length;
      const rawN = rawNodeMap.size;
      const suffix = nCount < rawN ? ` (${rawN} TOTAL)` : '';
      if (countChip) countChip.textContent = `${nCount} NODES · ${eCount} LINKS${suffix}`;
      if (legendSummary) legendSummary.textContent = `${nCount} NODES / ${eCount} LINKS`;
    }

    function rebuildSpatialGrid() {
      spatialGrid.clear();
      for (let i = 0; i < viewNodes.length; i++) {
        const node = viewNodes[i];
        const minCx = Math.floor((node.x - node.r) / CELL_SIZE);
        const maxCx = Math.floor((node.x + node.r) / CELL_SIZE);
        const minCy = Math.floor((node.y - node.r) / CELL_SIZE);
        const maxCy = Math.floor((node.y + node.r) / CELL_SIZE);
        for (let cx = minCx; cx <= maxCx; cx++) {
          for (let cy = minCy; cy <= maxCy; cy++) {
            const key = `${cx},${cy}`;
            let bucket = spatialGrid.get(key);
            if (!bucket) { bucket = []; spatialGrid.set(key, bucket); }
            bucket.push(node);
          }
        }
      }
    }

    function hitTest(worldX, worldY) {
      const cx = Math.floor(worldX / CELL_SIZE);
      const cy = Math.floor(worldY / CELL_SIZE);
      const pad = Math.max(4, 5 / Math.max(0.2, cam.scale));
      let best = null;
      let bestDist = Infinity;
      for (let ox = -1; ox <= 1; ox++) {
        for (let oy = -1; oy <= 1; oy++) {
          const bucket = spatialGrid.get(`${cx + ox},${cy + oy}`);
          if (!bucket) continue;
          for (let i = 0; i < bucket.length; i++) {
            const node = bucket[i];
            const dist = Math.hypot(worldX - node.x, worldY - node.y);
            if (dist <= node.r + pad && dist < bestDist) {
              best = node;
              bestDist = dist;
            }
          }
        }
      }
      return best;
    }

    function screenToWorld(sx, sy) {
      return {
        x: (sx - cssW * 0.5) / cam.scale + cam.x,
        y: (sy - cssH * 0.5) / cam.scale + cam.y
      };
    }

    function worldToScreen(wx, wy) {
      return {
        x: (wx - cam.x) * cam.scale + cssW * 0.5,
        y: (wy - cam.y) * cam.scale + cssH * 0.5
      };
    }

    function computeBounds() {
      if (viewNodes.length === 0) return { minX: -200, maxX: 200, minY: -200, maxY: 200 };
      let minX = Infinity, maxX = -Infinity, minY = Infinity, maxY = -Infinity;
      for (const n of viewNodes) {
        const pad = n.r + 48;
        if (n.x - pad < minX) minX = n.x - pad;
        if (n.x + pad > maxX) maxX = n.x + pad;
        if (n.y - pad < minY) minY = n.y - pad;
        if (n.y + pad > maxY) maxY = n.y + pad;
      }
      for (const g of laneGroups) {
        if (g.x - 20 < minX) minX = g.x - 20;
        if (g.x + g.width + 20 > maxX) maxX = g.x + g.width + 20;
        if (g.y - 24 < minY) minY = g.y - 24;
        if (g.y + g.height + 20 > maxY) maxY = g.y + g.height + 20;
      }
      return { minX, maxX, minY, maxY };
    }

    function fitGraph(animate = false) {
      if (viewNodes.length === 0) return;
      const b = computeBounds();
      const bw = Math.max(80, b.maxX - b.minX);
      const bh = Math.max(80, b.maxY - b.minY);
      const topPad = 56;
      const showMini = viewNodes.length > 100 && cssW > 650 && !minimapCollapsed;
      const bottomPad = showMini ? 96 : 48;
      const sidePad = 42;
      const scaleX = Math.max(40, cssW - sidePad * 2) / bw;
      const scaleY = Math.max(40, cssH - topPad - bottomPad) / bh;
      const targetScale = Math.min(1.6, Math.max(0.015, Math.min(scaleX, scaleY)));
      const targetX = (b.minX + b.maxX) * 0.5;
      const targetY = (b.minY + b.maxY) * 0.5 + (bottomPad - topPad) * 0.5 / targetScale;
      minFitScale = Math.min(0.08, targetScale);
      if (animate) animateCamera(targetX, targetY, targetScale);
      else {
        cam.x = targetX;
        cam.y = targetY;
        cam.scale = targetScale;
        requestDraw();
      }
    }

    function animateCamera(tx, ty, ts) {
      cancelAnimationFrame(animId);
      const sx = cam.x, sy = cam.y, ss = cam.scale;
      const start = performance.now();
      const duration = 260;
      const step = now => {
        if (disposed) return;
        const p = Math.min(1, (now - start) / duration);
        const ease = 1 - Math.pow(1 - p, 3);
        cam.x = sx + (tx - sx) * ease;
        cam.y = sy + (ty - sy) * ease;
        cam.scale = ss + (ts - ss) * ease;
        requestDraw();
        if (p < 1) animId = requestAnimationFrame(step);
      };
      animId = requestAnimationFrame(step);
    }

    function focusCameraOnNode(node, minScale = 0.95) {
      if (!node) return;
      animateCamera(node.x, node.y, Math.max(cam.scale, minScale));
    }

    // Fallback layout if Worker is blocked or fails
    function runFallbackLayout() {
      const n = viewNodes.length;
      if (n === 0) return;
      const cols = Math.max(1, Math.ceil(Math.sqrt(n * 1.4)));
      const pitch = 110;
      const rows = Math.ceil(n / cols);
      for (let i = 0; i < n; i++) {
        const col = i % cols;
        const row = Math.floor(i / cols);
        viewNodes[i].x = (col - (cols - 1) * 0.5) * pitch;
        viewNodes[i].y = (row - (rows - 1) * 0.5) * pitch;
        savedCoords.set(viewNodes[i].id, { x: viewNodes[i].x, y: viewNodes[i].y });
      }
      laneGroups = [];
      rebuildSpatialGrid();
      fitGraph(false);
    }

    function applyLayoutPositions(posArray, groups, fitAfter) {
      for (let i = 0; i < viewNodes.length; i++) {
        const x = posArray[i * 2];
        const y = posArray[i * 2 + 1];
        if (!Number.isFinite(x) || !Number.isFinite(y)) continue;
        viewNodes[i].x = x;
        viewNodes[i].y = y;
        savedCoords.set(viewNodes[i].id, { x, y });
      }
      laneGroups = groups || [];
      rebuildSpatialGrid();
      if (fitAfter) fitGraph(false);
      else requestDraw();
    }

    function runLayout(fitAfter = true) {
      currentJobId++;
      const jobId = currentJobId;
      laneGroups = [];
      if (viewNodes.length === 0) return;

      const indexById = new Map(viewNodes.map((n, i) => [n.id, i]));
      const workerNodes = viewNodes.map(n => ({ type: n.type, typeLabel: n.typeLabel, label: n.label, r: n.r }));
      const workerEdges = [];
      for (const e of viewEdges) {
        const s = indexById.get(e.source);
        const t = indexById.get(e.target);
        if (s !== undefined && t !== undefined) workerEdges.push({ s, t, co: e.kind === 'co-mention' });
      }

      const seedIndices = [];
      if (selectedId && indexById.has(selectedId)) seedIndices.push(indexById.get(selectedId));
      if (payload.scope === 'search' && payload.search) {
        const needle = payload.search.toLowerCase();
        viewNodes.forEach((n, i) => {
          if (n.label.toLowerCase() === needle && !seedIndices.includes(i)) seedIndices.push(i);
        });
      }

      if (activeWorker) {
        activeWorker.terminate();
        activeWorker = null;
      }

      let worker;
      try {
        worker = new Worker('/js/graph-layout-worker.js');
      } catch {
        setStatus('');
        runFallbackLayout();
        return;
      }

      activeWorker = worker;
      setStatus(`COMPUTING ${layoutMode.toUpperCase()} LAYOUT (${viewNodes.length} NODES)…`);

      worker.onmessage = event => {
        if (disposed || event.data?.jobId !== currentJobId) return;
        const msg = event.data;
        if (msg.type === 'progress') {
          applyLayoutPositions(msg.positions, [], fitAfter);
        } else if (msg.type === 'done') {
          applyLayoutPositions(msg.positions, msg.groups, fitAfter);
          setStatus('');
          worker.terminate();
          if (activeWorker === worker) activeWorker = null;
        }
      };

      worker.onerror = () => {
        if (disposed || jobId !== currentJobId) return;
        setStatus('');
        worker.terminate();
        if (activeWorker === worker) activeWorker = null;
        runFallbackLayout();
      };

      worker.postMessage({
        jobId,
        mode: layoutMode,
        nodes: workerNodes,
        edges: workerEdges,
        seedIds: seedIndices,
        typeOrder
      });
    }

    function updateInspector(node) {
      if (!node || !inspectorLabel) return;
      inspectorLabel.textContent = node.label || '';
      inspectorType.textContent = (node.typeLabel || '').toUpperCase();
      inspectorDetails.textContent = node.details || 'No additional entity description is available.';
      const meta = [
        node.category,
        node.source,
        node.iocStatus ? `IOC · ${node.iocStatus}` : '',
        `${node.degree || 0} link${node.degree === 1 ? '' : 's'}`
      ].filter(Boolean);
      if (inspectorCategory) inspectorCategory.textContent = meta[0] || '';
      if (inspectorSource) inspectorSource.textContent = meta[1] || '';
      if (inspectorStatus) inspectorStatus.textContent = meta.slice(2).join(' · ');

      if (inspectorActions) {
        inspectorActions.replaceChildren();
        if (node.isCluster) {
          const expandBtn = document.createElement('button');
          expandBtn.type = 'button';
          expandBtn.className = 'small-action';
          expandBtn.textContent = `EXPAND ${node.count} ITEMS`;
          expandBtn.addEventListener('click', () => expandCluster(node));
          inspectorActions.append(expandBtn);
        } else {
          const specs = [
            ['INBOX ↗', node.inboxHref, false],
            ['DETECTIONS ↗', node.detectionsHref, false],
            ['IOCS ↗', node.iocsHref, false],
            ['SOURCE ↗', node.externalHref, true],
            ['FOCUS 1-HOP', node.focusHref, false]
          ];
          for (const [label, href, external] of specs) {
            if (!href) continue;
            const link = document.createElement('a');
            link.className = 'small-action';
            link.href = href;
            link.textContent = label;
            if (external) { link.target = '_blank'; link.rel = 'noopener noreferrer'; }
            inspectorActions.append(link);
          }
          const expandBtn = document.createElement('button');
          expandBtn.type = 'button';
          expandBtn.className = 'small-action';
          expandBtn.textContent = 'EXPAND 1-HOP';
          expandBtn.addEventListener('click', () => expandNodeInPlace(node.id));
          inspectorActions.append(expandBtn);
        }
      }

      if (evidenceList) {
        evidenceList.replaceChildren();
        if (node.isCluster) {
          if (inspectorLinksHeading) inspectorLinksHeading.textContent = `GROUPED ENTITIES (${node.members.length})`;
          node.members.slice(0, 24).forEach(member => {
            const row = document.createElement('div'); row.className = 'graph-evidence-item';
            const mark = document.createElement('span'); mark.className = 'graph-evidence-mark';
            const content = document.createElement('div');
            const jump = document.createElement('button'); jump.type = 'button'; jump.className = 'graph-evidence-link';
            const strong = document.createElement('strong'); strong.textContent = member.label;
            jump.append(strong);
            jump.addEventListener('click', () => {
              expandCluster(node, member.id);
            });
            const small = document.createElement('small'); small.textContent = `${member.typeLabel}${member.iocStatus ? ` · ${member.iocStatus}` : ''}`;
            content.append(jump, small);
            row.append(mark, content);
            evidenceList.append(row);
          });
        } else {
          if (inspectorLinksHeading) inspectorLinksHeading.textContent = 'SUPPORTING LINKS';
          const inc = (adjEdges.get(node.id) || []).slice(0, 20);
          inc.forEach(edge => {
            const peerId = edge.source === node.id ? edge.target : edge.source;
            const peerNode = viewNodeById.get(peerId);
            const peerLabel = peerNode?.label || peerId;
            const row = document.createElement('div'); row.className = 'graph-evidence-item';
            const mark = document.createElement('span'); mark.className = 'graph-evidence-mark';
            const content = document.createElement('div');
            const jump = document.createElement('button'); jump.type = 'button'; jump.className = 'graph-evidence-link';
            jump.dataset.jumpNode = peerId;
            const strong = document.createElement('strong'); strong.textContent = `${edge.label} → ${peerLabel}`;
            jump.append(strong);
            const small = document.createElement('small');
            small.textContent = `${edge.evidenceTitle} · ${edge.evidenceCount} evidence record${edge.evidenceCount === 1 ? '' : 's'}`;
            content.append(jump, small);
            row.append(mark, content);
            evidenceList.append(row);
          });
        }
      }
    }

    function selectNode(node, { focusCamera = false, activateSpotlight = true } = {}) {
      if (!node) return;
      selectedId = node.id;
      if (activateSpotlight) spotlightId = node.id;
      updateInspector(node);
      if (focusCamera) focusCameraOnNode(node);
      else requestDraw();
    }

    function expandCluster(clusterNode, selectMemberId = null) {
      if (!clusterNode?.clusterKey) return;
      expandedClusters.add(clusterNode.clusterKey);
      // Seed expanded members in a small arc near the cluster position
      const parent = viewNodeById.get(clusterNode.parentId);
      const baseAngle = parent ? Math.atan2(clusterNode.y - parent.y, clusterNode.x - parent.x) : 0;
      const members = clusterNode.members || [];
      const spread = Math.min(Math.PI * 1.4, Math.max(0.5, members.length * 0.14));
      members.forEach((m, idx) => {
        if (!savedCoords.has(m.id)) {
          const offsetAngle = members.length === 1 ? 0 : (idx / (members.length - 1) - 0.5) * spread;
          const ring = 44 + Math.floor(idx / 8) * 52;
          savedCoords.set(m.id, {
            x: clusterNode.x + Math.cos(baseAngle + offsetAngle) * ring,
            y: clusterNode.y + Math.sin(baseAngle + offsetAngle) * ring
          });
        }
      });
      rebuildViewGraph();
      rebuildSpatialGrid();
      if (selectMemberId && viewNodeById.has(selectMemberId)) {
        selectNode(viewNodeById.get(selectMemberId), { focusCamera: true, activateSpotlight: true });
      } else if (members[0] && viewNodeById.has(members[0].id)) {
        selectNode(viewNodeById.get(members[0].id), { focusCamera: false, activateSpotlight: true });
      } else {
        requestDraw();
      }
    }

    async function expandNodeInPlace(nodeId) {
      const originNode = viewNodeById.get(nodeId);
      if (!originNode) return;
      setStatus('EXPANDING 1-HOP NEIGHBORS…');
      try {
        const url = new URL(form.action || window.location.href, window.location.origin);
        const params = new URLSearchParams(new FormData(form));
        params.set('handler', 'ExpandNode');
        params.set('nodeId', nodeId);
        url.search = params.toString();
        const res = await fetch(url, { signal });
        if (!res.ok) throw new Error('Expand failed');
        const extra = await res.json();
        if (disposed) return;

        let added = 0;
        const incomingNodes = extra.nodes || [];
        incomingNodes.forEach((n, idx) => {
          if (!rawNodeMap.has(n.id)) {
            rawNodeMap.set(n.id, { ...n });
            const angle = (idx / Math.max(1, incomingNodes.length)) * Math.PI * 2;
            const ring = 110 + Math.floor(idx / 12) * 58;
            savedCoords.set(n.id, {
              x: originNode.x + Math.cos(angle) * ring,
              y: originNode.y + Math.sin(angle) * ring
            });
            added++;
          }
        });
        for (const e of (extra.edges || [])) {
          if (!rawEdgeMap.has(e.id)) {
            rawEdgeMap.set(e.id, { ...e });
          }
        }
        rebuildViewGraph();
        rebuildSpatialGrid();
        const current = viewNodeById.get(nodeId);
        if (current) selectNode(current, { focusCamera: false, activateSpotlight: true });
        setStatus(added > 0 ? `+${added} NEIGHBORS MERGED` : 'NO ADDITIONAL 1-HOP NODES');
        setTimeout(() => { if (!disposed) setStatus(''); }, 1800);
      } catch {
        if (!disposed) setStatus('');
      }
    }

    function drawArrowHead(c, x, y, angle, size) {
      c.beginPath();
      c.moveTo(x, y);
      c.lineTo(x - Math.cos(angle - 0.42) * size, y - Math.sin(angle - 0.42) * size);
      c.lineTo(x - Math.cos(angle + 0.42) * size, y - Math.sin(angle + 0.42) * size);
      c.closePath();
      c.fill();
    }

    function renderScene(targetCtx, width, height, camera, forExport = false) {
      targetCtx.save();
      targetCtx.fillStyle = '#0c1117';
      targetCtx.fillRect(0, 0, width, height);

      // Subtle dark-console dot grid aligned to world space
      const gridStepWorld = 40;
      const gridStepScreen = gridStepWorld * camera.scale;
      if (gridStepScreen >= 12 && gridStepScreen <= 160 && !forExport) {
        const leftW = (-width * 0.5) / camera.scale + camera.x;
        const rightW = (width * 0.5) / camera.scale + camera.x;
        const topW = (-height * 0.5) / camera.scale + camera.y;
        const bottomW = (height * 0.5) / camera.scale + camera.y;
        const startX = Math.floor(leftW / gridStepWorld) * gridStepWorld;
        const startY = Math.floor(topW / gridStepWorld) * gridStepWorld;
        targetCtx.fillStyle = '#212b35';
        for (let wx = startX; wx <= rightW; wx += gridStepWorld) {
          const sx = (wx - camera.x) * camera.scale + width * 0.5;
          for (let wy = startY; wy <= bottomW; wy += gridStepWorld) {
            const sy = (wy - camera.y) * camera.scale + height * 0.5;
            targetCtx.fillRect(sx, sy, 1.2, 1.2);
          }
        }
      }

      const activeFocusId = hoveredId || spotlightId;
      const focusNeighbors = activeFocusId ? (neighborIds.get(activeFocusId) || new Set()) : null;

      // View frustum bounds in world space for culling
      const marginW = 140 / Math.max(0.05, camera.scale);
      const vMinX = camera.x - (width * 0.5) / camera.scale - marginW;
      const vMaxX = camera.x + (width * 0.5) / camera.scale + marginW;
      const vMinY = camera.y - (height * 0.5) / camera.scale - marginW;
      const vMaxY = camera.y + (height * 0.5) / camera.scale + marginW;

      // Lane group boxes & headers (Lanes mode)
      if (layoutMode === 'lanes' && laneGroups.length > 0) {
        targetCtx.save();
        for (const g of laneGroups) {
          if (g.x + g.width < vMinX || g.x > vMaxX || g.y + g.height < vMinY || g.y > vMaxY) continue;
          const sx = (g.x - camera.x) * camera.scale + width * 0.5;
          const sy = (g.y - camera.y) * camera.scale + height * 0.5;
          const sw = g.width * camera.scale;
          const sh = g.height * camera.scale;
          const colors = TYPE_COLORS[g.type] || { fill: '#13232a', stroke: '#57c5d9' };
          targetCtx.fillStyle = 'rgba(16, 22, 29, 0.58)';
          targetCtx.strokeStyle = 'rgba(55, 72, 86, 0.55)';
          targetCtx.lineWidth = 1;
          targetCtx.fillRect(sx, sy, sw, sh);
          targetCtx.strokeRect(sx, sy, sw, sh);
          if (sw > 46) {
            targetCtx.fillStyle = colors.stroke;
            targetCtx.font = `600 ${Math.max(8, Math.min(11, Math.round(10 * Math.sqrt(camera.scale))))}px ui-monospace, SFMono-Regular, Menlo, monospace`;
            targetCtx.textAlign = 'left';
            targetCtx.textBaseline = 'top';
            targetCtx.fillText(g.label, sx + 8, sy + 6, Math.max(10, sw - 16));
          }
        }
        targetCtx.restore();
      }

      // Draw edges (dimmed first, highlighted second)
      const denseMode = viewEdges.length > 700 && camera.scale < 0.35;
      const drawArrow = camera.scale >= 0.58 && viewEdges.length <= 650;
      const highlightedEdgeLabels = [];

      function drawEdgeList(wantHighlighted) {
        for (let i = 0; i < viewEdges.length; i++) {
          const e = viewEdges[i];
          const isHigh = activeFocusId ? (e.source === activeFocusId || e.target === activeFocusId) : false;
          if (isHigh !== wantHighlighted) continue;
          const src = viewNodeById.get(e.source);
          const tgt = viewNodeById.get(e.target);
          if (!src || !tgt) continue;
          if ((src.x < vMinX && tgt.x < vMinX) || (src.x > vMaxX && tgt.x > vMaxX) ||
              (src.y < vMinY && tgt.y < vMinY) || (src.y > vMaxY && tgt.y > vMaxY)) continue;

          const sx1 = (src.x - camera.x) * camera.scale + width * 0.5;
          const sy1 = (src.y - camera.y) * camera.scale + height * 0.5;
          const sx2 = (tgt.x - camera.x) * camera.scale + width * 0.5;
          const sy2 = (tgt.y - camera.y) * camera.scale + height * 0.5;
          const dx = sx2 - sx1;
          const dy = sy2 - sy1;
          const len = Math.hypot(dx, dy);
          const rS = src.r * camera.scale;
          const rT = tgt.r * camera.scale;
          if (len <= rS + rT + 2) continue;

          const ux = dx / len;
          const uy = dy / len;
          const startX = sx1 + ux * rS;
          const startY = sy1 + uy * rS;
          const endX = sx2 - ux * rT;
          const endY = sy2 - uy * rT;

          let alpha = activeFocusId ? (isHigh ? 0.94 : 0.1) : (denseMode ? 0.2 : 0.62);
          if (e.kind === 'co-mention' && !isHigh) alpha *= 0.65;

          targetCtx.save();
          targetCtx.globalAlpha = alpha;
          if (e.kind === 'co-mention') targetCtx.setLineDash([4, 4]);
          targetCtx.strokeStyle = isHigh ? '#78dcf0' : e.kind === 'cluster' ? '#628a99' : e.kind === 'co-mention' ? '#7a8793' : '#46616e';
          targetCtx.fillStyle = targetCtx.strokeStyle;
          targetCtx.lineWidth = isHigh ? Math.max(1.4, Math.min(2.4, 1.8 * camera.scale)) : e.kind === 'cluster' ? 1.5 : denseMode ? 0.75 : 1.1;

          const curveOffset = (edgeCurveMap.get(e.id) || 0) * camera.scale;
          targetCtx.beginPath();
          targetCtx.moveTo(startX, startY);
          let endAngle = Math.atan2(dy, dx);
          let labelX = (startX + endX) * 0.5;
          let labelY = (startY + endY) * 0.5;
          if (Math.abs(curveOffset) > 1) {
            const mx = (startX + endX) * 0.5 - uy * curveOffset;
            const my = (startY + endY) * 0.5 + ux * curveOffset;
            targetCtx.quadraticCurveTo(mx, my, endX, endY);
            endAngle = Math.atan2(endY - my, endX - mx);
            labelX = 0.25 * startX + 0.5 * mx + 0.25 * endX;
            labelY = 0.25 * startY + 0.5 * my + 0.25 * endY;
          } else {
            targetCtx.lineTo(endX, endY);
          }
          targetCtx.stroke();

          if ((isHigh || drawArrow) && len > 28) {
            targetCtx.setLineDash([]);
            const arrowSize = isHigh ? 6.5 : 5;
            drawArrowHead(targetCtx, endX, endY, endAngle, arrowSize);
          }
          if (isHigh && !forExport && camera.scale >= 0.7 && len > 82 && e.label) {
            highlightedEdgeLabels.push({ x: labelX, y: labelY, text: e.label });
          }
          targetCtx.restore();
        }
      }

      drawEdgeList(false);
      if (activeFocusId) drawEdgeList(true);

      // Draw nodes in viewport
      const visibleNodes = [];
      for (let i = 0; i < viewNodes.length; i++) {
        const node = viewNodes[i];
        if (node.x + node.r < vMinX || node.x - node.r > vMaxX || node.y + node.r < vMinY || node.y - node.r > vMaxY) continue;
        visibleNodes.push(node);
      }

      // Draw dimmed nodes first, then focused/selected nodes on top
      function drawNodesPass(wantFocus) {
        for (let i = 0; i < visibleNodes.length; i++) {
          const node = visibleNodes[i];
          const isSelected = node.id === selectedId;
          const isHovered = node.id === hoveredId;
          const isMatch = findMatchSet.has(node.id);
          const isNeighbor = focusNeighbors ? focusNeighbors.has(node.id) : false;
          const isLit = !activeFocusId || node.id === activeFocusId || isNeighbor || isSelected || isMatch;
          const isPriorityPass = isSelected || isHovered || isMatch || node.id === activeFocusId || isNeighbor;
          if (isPriorityPass !== wantFocus) continue;

          const sx = (node.x - camera.x) * camera.scale + width * 0.5;
          const sy = (node.y - camera.y) * camera.scale + height * 0.5;
          const sr = Math.max(2.2, node.r * camera.scale);
          const colors = TYPE_COLORS[node.type] || { fill: '#13232a', stroke: '#57c5d9' };

          targetCtx.save();
          targetCtx.globalAlpha = isLit ? 1 : 0.16;

          if (node.isCluster) {
            // Double-ring / badge style for grouped leaf collection nodes
            targetCtx.beginPath();
            targetCtx.arc(sx, sy, sr, 0, Math.PI * 2);
            targetCtx.fillStyle = '#11222a';
            targetCtx.fill();
            targetCtx.lineWidth = isSelected || isHovered ? 2.4 : 1.6;
            targetCtx.strokeStyle = isSelected ? '#dff7fa' : colors.stroke;
            targetCtx.setLineDash([3, 2]);
            targetCtx.stroke();
            targetCtx.setLineDash([]);
            if (sr >= 8) {
              targetCtx.fillStyle = '#dff7fa';
              targetCtx.font = `600 ${Math.max(8, Math.min(11, Math.round(sr * 0.65)))}px ui-monospace, SFMono-Regular, Menlo, monospace`;
              targetCtx.textAlign = 'center';
              targetCtx.textBaseline = 'middle';
              targetCtx.fillText(`+${node.count}`, sx, sy + 0.5);
            }
          } else {
            targetCtx.beginPath();
            targetCtx.arc(sx, sy, sr, 0, Math.PI * 2);
            targetCtx.fillStyle = isSelected ? '#1b3038' : colors.fill;
            targetCtx.fill();
            targetCtx.lineWidth = isSelected || isHovered ? 2.4 : Math.max(1, Math.min(1.9, 1.5 * Math.sqrt(camera.scale)));
            targetCtx.strokeStyle = isSelected ? '#dff7fa' : isHovered ? '#ffffff' : colors.stroke;
            targetCtx.stroke();
          }
          if (isMatch) {
            targetCtx.beginPath();
            targetCtx.arc(sx, sy, sr + 4, 0, Math.PI * 2);
            targetCtx.strokeStyle = '#f0c45c';
            targetCtx.lineWidth = 2;
            targetCtx.stroke();
          }
          targetCtx.restore();
        }
      }

      drawNodesPass(false);
      drawNodesPass(true);

      // Semantic Zoom + Screen-Space Collision-Culled Labels
      const labelCandidates = [];
      for (let i = 0; i < visibleNodes.length; i++) {
        const node = visibleNodes[i];
        const isHov = node.id === hoveredId;
        const isSel = node.id === selectedId;
        const isMatch = findMatchSet.has(node.id);
        const isNbr = focusNeighbors ? focusNeighbors.has(node.id) : false;
        const sr = node.r * camera.scale;

        let priority = 0;
        if (isHov) priority = 100000;
        else if (isSel) priority = 90000;
        else if (isMatch) priority = 70000 + (node.degree || 0);
        else if (isNbr) priority = 50000 + (node.degree || 0);
        else if (node.isCluster && camera.scale >= 0.25) priority = 20000 + (node.count || 0);
        else if (camera.scale >= 0.62 || sr >= 7 || (node.degree || 0) >= 5) priority = node.degree || 1;
        else continue;

        if (activeFocusId && !isHov && !isSel && !isMatch && !isNbr && camera.scale < 0.7) continue;
        labelCandidates.push({ node, priority, isHigh: isHov || isSel || isMatch || isNbr });
      }

      labelCandidates.sort((a, b) => b.priority - a.priority);
      const maxLabels = camera.scale < 0.3 ? 45 : camera.scale < 0.65 ? 110 : 240;
      const placedBoxes = [];
      const fontSize = Math.max(9, Math.min(11, Math.round(10 * Math.min(1.1, Math.max(0.85, camera.scale)))));
      targetCtx.font = `500 ${fontSize}px ui-monospace, SFMono-Regular, Menlo, monospace`;
      targetCtx.textAlign = 'center';
      targetCtx.textBaseline = 'top';

      let drawnLabels = 0;
      for (let i = 0; i < labelCandidates.length && drawnLabels < maxLabels; i++) {
        const { node, isHigh } = labelCandidates[i];
        const sx = (node.x - camera.x) * camera.scale + width * 0.5;
        const sy = (node.y - camera.y) * camera.scale + height * 0.5;
        const sr = Math.max(3, node.r * camera.scale);
        const text = node.shortLabel || node.label || '';
        if (!text) continue;

        const textW = Math.min(220, targetCtx.measureText(text).width);
        const boxW = textW + 10;
        const boxH = fontSize + 6;
        const left = sx - boxW * 0.5;
        const top = sy + sr + 5;
        const right = left + boxW;
        const bottom = top + boxH;

        if (right < 0 || left > width || bottom < 0 || top > height) continue;

        let overlaps = false;
        for (let b = 0; b < placedBoxes.length; b++) {
          const box = placedBoxes[b];
          if (left < box[2] + 4 && right > box[0] - 4 && top < box[3] + 3 && bottom > box[1] - 3) {
            overlaps = true;
            break;
          }
        }
        if (overlaps) continue;
        placedBoxes.push([left, top, right, bottom]);
        drawnLabels++;

        targetCtx.save();
        targetCtx.globalAlpha = !activeFocusId || isHigh ? 1 : 0.72;
        targetCtx.fillStyle = isHigh ? 'rgba(13, 25, 32, 0.94)' : 'rgba(12, 17, 23, 0.86)';
        targetCtx.fillRect(left, top, boxW, boxH);
        if (isHigh) {
          targetCtx.strokeStyle = node.id === selectedId ? '#79d8ea' : '#3d5663';
          targetCtx.lineWidth = 1;
          targetCtx.strokeRect(left, top, boxW, boxH);
        }
        targetCtx.fillStyle = isHigh ? '#eef6fa' : '#d5dee6';
        targetCtx.fillText(text, sx, top + 3, 214);
        targetCtx.restore();
      }

      // Inline relationship pills for spotlighted edges when zoomed in
      if (highlightedEdgeLabels.length > 0) {
        targetCtx.font = '500 8px ui-monospace, SFMono-Regular, Menlo, monospace';
        targetCtx.textAlign = 'center';
        targetCtx.textBaseline = 'middle';
        let drawnEdges = 0;
        for (let i = 0; i < highlightedEdgeLabels.length && drawnEdges < 16; i++) {
          const item = highlightedEdgeLabels[i];
          const textW = Math.min(140, targetCtx.measureText(item.text).width);
          const boxW = textW + 8;
          const boxH = 14;
          const left = item.x - boxW * 0.5;
          const top = item.y - boxH * 0.5;
          const right = left + boxW;
          const bottom = top + boxH;
          if (right < 0 || left > width || bottom < 0 || top > height) continue;
          let overlaps = false;
          for (let b = 0; b < placedBoxes.length; b++) {
            const box = placedBoxes[b];
            if (left < box[2] + 3 && right > box[0] - 3 && top < box[3] + 2 && bottom > box[1] - 2) {
              overlaps = true;
              break;
            }
          }
          if (overlaps) continue;
          placedBoxes.push([left, top, right, bottom]);
          drawnEdges++;
          targetCtx.save();
          targetCtx.fillStyle = 'rgba(11, 18, 24, 0.9)';
          targetCtx.strokeStyle = 'rgba(87, 197, 217, 0.42)';
          targetCtx.lineWidth = 0.8;
          targetCtx.fillRect(left, top, boxW, boxH);
          targetCtx.strokeRect(left, top, boxW, boxH);
          targetCtx.fillStyle = '#9fe3f0';
          targetCtx.fillText(item.text, item.x, item.y + 0.5, 136);
          targetCtx.restore();
        }
      }

      targetCtx.restore();
    }

    function renderMinimap() {
      if (!minimap || !miniCtx || !minimapWrap) return;
      const eligible = viewNodes.length > 100 && cssW > 650;
      minimapWrap.hidden = !eligible;
      minimap.hidden = !eligible || minimapCollapsed;
      if (minimapToggle) {
        minimapToggle.textContent = minimapCollapsed ? 'MAP' : 'HIDE MAP';
        minimapToggle.setAttribute('aria-expanded', String(!minimapCollapsed));
      }
      if (!eligible || minimapCollapsed) return;

      const mw = minimap.width;
      const mh = minimap.height;
      miniCtx.clearRect(0, 0, mw, mh);
      miniCtx.fillStyle = '#0a0f14';
      miniCtx.fillRect(0, 0, mw, mh);

      const b = computeBounds();
      const bw = Math.max(1, b.maxX - b.minX);
      const bh = Math.max(1, b.maxY - b.minY);
      const mScale = Math.min((mw - 12) / bw, (mh - 12) / bh);
      const ox = (mw - bw * mScale) * 0.5 - b.minX * mScale;
      const oy = (mh - bh * mScale) * 0.5 - b.minY * mScale;

      for (let i = 0; i < viewNodes.length; i++) {
        const n = viewNodes[i];
        const colors = TYPE_COLORS[n.type] || { stroke: '#57c5d9' };
        miniCtx.fillStyle = n.id === selectedId ? '#ffffff' : colors.stroke;
        miniCtx.fillRect(n.x * mScale + ox - 1, n.y * mScale + oy - 1, n.id === selectedId ? 3 : 2, n.id === selectedId ? 3 : 2);
      }

      // Current viewport rectangle
      const vLeft = cam.x - (cssW * 0.5) / cam.scale;
      const vTop = cam.y - (cssH * 0.5) / cam.scale;
      const vWidth = cssW / cam.scale;
      const vHeight = cssH / cam.scale;
      miniCtx.strokeStyle = '#62cbe0';
      miniCtx.lineWidth = 1;
      miniCtx.strokeRect(vLeft * mScale + ox, vTop * mScale + oy, vWidth * mScale, vHeight * mScale);
    }

    function drawFrame() {
      drawPending = false;
      if (disposed) return;
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      renderScene(ctx, cssW, cssH, cam, false);
      renderMinimap();
    }

    function requestDraw() {
      if (drawPending || disposed) return;
      drawPending = true;
      rafId = requestAnimationFrame(drawFrame);
    }

    function syncCanvasSize() {
      if (!wrap) return;
      const rect = wrap.getBoundingClientRect();
      cssW = Math.max(240, Math.round(rect.width));
      cssH = Math.max(240, Math.round(rect.height));
      dpr = Math.min(2, window.devicePixelRatio || 1);
      canvas.width = Math.round(cssW * dpr);
      canvas.height = Math.round(cssH * dpr);
      requestDraw();
    }

    const resizeObserver = typeof ResizeObserver === 'function' ? new ResizeObserver(syncCanvasSize) : null;
    if (resizeObserver && wrap) resizeObserver.observe(wrap);
    window.addEventListener('resize', syncCanvasSize, { signal });

    // Pointer interaction (pan, drag node, hover, click, double-click, wheel zoom)
    let pointerState = null;

    canvas.addEventListener('pointerdown', event => {
      if (event.button !== 0) return;
      cancelAnimationFrame(animId);
      const rect = canvas.getBoundingClientRect();
      const sx = event.clientX - rect.left;
      const sy = event.clientY - rect.top;
      const w = screenToWorld(sx, sy);
      const hit = hitTest(w.x, w.y);

      pointerState = {
        pointerId: event.pointerId,
        startClientX: event.clientX,
        startClientY: event.clientY,
        moved: false,
        dragNode: hit,
        nodeStartX: hit ? hit.x : 0,
        nodeStartY: hit ? hit.y : 0,
        camStartX: cam.x,
        camStartY: cam.y
      };
      canvas.setPointerCapture?.(event.pointerId);
      if (hit) canvas.classList.add('dragging');
      else canvas.classList.add('panning');
    }, { signal });

    canvas.addEventListener('pointermove', event => {
      const rect = canvas.getBoundingClientRect();
      const sx = event.clientX - rect.left;
      const sy = event.clientY - rect.top;

      if (pointerState && pointerState.pointerId === event.pointerId) {
        const dx = event.clientX - pointerState.startClientX;
        const dy = event.clientY - pointerState.startClientY;
        if (!pointerState.moved && Math.hypot(dx, dy) > 4) pointerState.moved = true;

        if (pointerState.dragNode && pointerState.moved) {
          const node = pointerState.dragNode;
          node.x = pointerState.nodeStartX + dx / cam.scale;
          node.y = pointerState.nodeStartY + dy / cam.scale;
          savedCoords.set(node.id, { x: node.x, y: node.y });
          rebuildSpatialGrid();
          requestDraw();
        } else if (!pointerState.dragNode && pointerState.moved) {
          cam.x = pointerState.camStartX - dx / cam.scale;
          cam.y = pointerState.camStartY - dy / cam.scale;
          requestDraw();
        }
        return;
      }

      const w = screenToWorld(sx, sy);
      const hit = hitTest(w.x, w.y);
      const nextHover = hit ? hit.id : null;
      if (nextHover !== hoveredId) {
        hoveredId = nextHover;
        canvas.classList.toggle('hovering', Boolean(hit));
        canvas.title = hit ? `${hit.label} · ${hit.typeLabel} (${hit.degree} links)` : '';
        requestDraw();
      }
    }, { signal });

    function finishPointer(event) {
      if (!pointerState || pointerState.pointerId !== event.pointerId) return;
      const wasMoved = pointerState.moved;
      const hit = pointerState.dragNode;
      pointerState = null;
      canvas.classList.remove('dragging', 'panning');

      if (!wasMoved) {
        if (hit) {
          selectNode(hit, { focusCamera: false, activateSpotlight: true });
        } else if (spotlightId) {
          spotlightId = null;
          requestDraw();
        }
      }
    }

    canvas.addEventListener('pointerup', finishPointer, { signal });
    canvas.addEventListener('pointercancel', finishPointer, { signal });
    canvas.addEventListener('pointerleave', () => {
      if (hoveredId && !pointerState) {
        hoveredId = null;
        canvas.classList.remove('hovering');
        requestDraw();
      }
    }, { signal });

    canvas.addEventListener('dblclick', event => {
      const rect = canvas.getBoundingClientRect();
      const w = screenToWorld(event.clientX - rect.left, event.clientY - rect.top);
      const hit = hitTest(w.x, w.y);
      if (!hit) return;
      if (hit.isCluster) expandCluster(hit);
      else expandNodeInPlace(hit.id);
    }, { signal });

    canvas.addEventListener('wheel', event => {
      event.preventDefault();
      cancelAnimationFrame(animId);
      const rect = canvas.getBoundingClientRect();
      const sx = event.clientX - rect.left;
      const sy = event.clientY - rect.top;
      const before = screenToWorld(sx, sy);
      const factor = Math.pow(1.0016, -event.deltaY);
      const nextScale = Math.min(4.0, Math.max(minFitScale * 0.4, cam.scale * factor));
      cam.scale = nextScale;
      cam.x = before.x - (sx - cssW * 0.5) / nextScale;
      cam.y = before.y - (sy - cssH * 0.5) / nextScale;
      requestDraw();
    }, { passive: false, signal });

    canvas.addEventListener('keydown', event => {
      if (event.key === '+' || event.key === '=') {
        event.preventDefault();
        cam.scale = Math.min(4.0, cam.scale * 1.25);
        requestDraw();
      } else if (event.key === '-' || event.key === '_') {
        event.preventDefault();
        cam.scale = Math.max(minFitScale * 0.4, cam.scale / 1.25);
        requestDraw();
      } else if (event.key === '0') {
        event.preventDefault();
        fitGraph(true);
      }
    }, { signal });

    // Minimap navigation
    let miniPan = false;
    function panFromMinimap(clientX, clientY) {
      if (!minimap) return;
      const rect = minimap.getBoundingClientRect();
      const b = computeBounds();
      const bw = Math.max(1, b.maxX - b.minX);
      const bh = Math.max(1, b.maxY - b.minY);
      const mScale = Math.min((minimap.width - 12) / bw, (minimap.height - 12) / bh);
      const ox = (minimap.width - bw * mScale) * 0.5 - b.minX * mScale;
      const oy = (minimap.height - bh * mScale) * 0.5 - b.minY * mScale;
      const mx = (clientX - rect.left) / Math.max(1, rect.width) * minimap.width;
      const my = (clientY - rect.top) / Math.max(1, rect.height) * minimap.height;
      cam.x = (mx - ox) / mScale;
      cam.y = (my - oy) / mScale;
      requestDraw();
    }
    minimap?.addEventListener('pointerdown', e => { miniPan = true; minimap.setPointerCapture?.(e.pointerId); panFromMinimap(e.clientX, e.clientY); }, { signal });
    minimap?.addEventListener('pointermove', e => { if (miniPan) panFromMinimap(e.clientX, e.clientY); }, { signal });
    minimap?.addEventListener('pointerup', () => { miniPan = false; }, { signal });
    minimap?.addEventListener('pointercancel', () => { miniPan = false; }, { signal });

    // HUD & tool controls
    layoutButtons.forEach(btn => {
      btn.addEventListener('click', () => {
        const nextMode = btn.dataset.graphLayout;
        if (!nextMode || nextMode === layoutMode) return;
        layoutMode = nextMode;
        layoutButtons.forEach(b => b.classList.toggle('is-active', b.dataset.graphLayout === layoutMode));
        runLayout(true);
      }, { signal });
    });

    groupLeavesCheckbox?.addEventListener('change', () => {
      groupLeaves = Boolean(groupLeavesCheckbox.checked);
      expandedClusters.clear();
      rebuildViewGraph();
      runLayout(true);
    }, { signal });

    minimapToggle?.addEventListener('click', () => {
      minimapCollapsed = !minimapCollapsed;
      renderMinimap();
    }, { signal });

    function updateFindMatches() {
      findMatchSet.clear();
      findMatches = [];
      findCursor = 0;
      const needle = (findInput?.value || '').trim().toLowerCase();
      if (!needle) {
        if (findCountEl) { findCountEl.hidden = true; findCountEl.textContent = ''; }
        requestDraw();
        return;
      }
      findMatches = viewNodes
        .filter(n => (n.label || '').toLowerCase().includes(needle))
        .sort((a, b) => (b.degree || 0) - (a.degree || 0));
      for (const m of findMatches) findMatchSet.add(m.id);
      if (findCountEl) {
        findCountEl.textContent = findMatches.length > 0 ? `0/${findMatches.length}` : '0';
        findCountEl.hidden = false;
      }
      requestDraw();
    }

    findInput?.addEventListener('input', updateFindMatches, { signal });
    findInput?.addEventListener('keydown', event => {
      if (event.key !== 'Enter') return;
      event.preventDefault();
      event.stopPropagation();
      if (findMatches.length === 0) updateFindMatches();
      if (findMatches.length === 0) return;
      const idx = findCursor % findMatches.length;
      const target = findMatches[idx];
      findCursor = (idx + 1) % findMatches.length;
      if (findCountEl) {
        findCountEl.textContent = `${idx + 1}/${findMatches.length}`;
        findCountEl.hidden = false;
      }
      selectNode(target, { focusCamera: true, activateSpotlight: true });
    }, { signal });
    form.addEventListener('submit', event => {
      if (document.activeElement === findInput) {
        event.preventDefault();
        event.stopImmediatePropagation();
      }
    }, { capture: true, signal });

    form.querySelector('[data-graph-zoom="in"]')?.addEventListener('click', () => {
      cam.scale = Math.min(4.0, cam.scale * 1.32);
      requestDraw();
    }, { signal });
    form.querySelector('[data-graph-zoom="out"]')?.addEventListener('click', () => {
      cam.scale = Math.max(minFitScale * 0.4, cam.scale / 1.32);
      requestDraw();
    }, { signal });
    form.querySelector('[data-graph-fit]')?.addEventListener('click', () => fitGraph(true), { signal });
    form.querySelector('[data-graph-center]')?.addEventListener('click', () => {
      const target = viewNodeById.get(selectedId);
      if (target) focusCameraOnNode(target, 1.05);
    }, { signal });

    // Supporting links click -> select & focus camera on peer node
    evidenceList?.addEventListener('click', event => {
      const button = event.target.closest('[data-jump-node]');
      if (!button) return;
      const target = viewNodeById.get(button.dataset.jumpNode);
      if (target) selectNode(target, { focusCamera: true, activateSpotlight: true });
    }, { signal });

    // Initial inspector expand button binding
    form.querySelector('[data-inspector-expand]')?.addEventListener('click', event => {
      const id = event.currentTarget.dataset.inspectorExpand;
      if (id) expandNodeInPlace(id);
    }, { signal });

    // Export high-resolution PNG of current view
    form.querySelector('.graph-export-image')?.addEventListener('click', () => {
      const exportW = Math.max(1600, cssW * 2);
      const exportH = Math.max(1000, cssH * 2);
      const out = document.createElement('canvas');
      out.width = exportW;
      out.height = exportH;
      const octx = out.getContext('2d');
      if (!octx) return;
      const scaleFactor = Math.min(exportW / cssW, exportH / cssH);
      renderScene(octx, exportW, exportH, { x: cam.x, y: cam.y, scale: cam.scale * scaleFactor }, true);
      const link = document.createElement('a');
      link.href = out.toDataURL('image/png');
      link.download = 'threat-intel-graph.png';
      link.click();
    }, { signal });

    activeTeardown = () => {
      disposed = true;
      ac.abort();
      resizeObserver?.disconnect();
      cancelAnimationFrame(rafId);
      cancelAnimationFrame(animId);
      if (activeWorker) {
        activeWorker.terminate();
        activeWorker = null;
      }
    };

    // Boot graph
    rebuildViewGraph();
    syncCanvasSize();
    if (selectedId && viewNodeById.has(selectedId)) {
      updateInspector(viewNodeById.get(selectedId));
    }
    runLayout(true);
  }

  document.addEventListener('DOMContentLoaded', initialize);
  document.addEventListener('review-filter-updated', initialize);
})();
