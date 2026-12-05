(function () {
  'use strict';

  /* ========================================================================
     1. AUTHENTIC NIDS INFRASTRUCTURE DATA, INTRUSION SCENARIOS & SHAP
     ======================================================================== */
  const NETWORK_NODES = {
    wan: {
      id: 'WAN-Edge-01',
      label: 'PERIMETER EDGE',
      cidr: '198.51.100.0/24',
      role: 'Dual-chassis border router terminating external ISP uplinks and routing raw frames across the optical SPAN bridge.',
      proto: 'TCP 72% / UDP 21%',
      pps: 'Header Mirror',
      status: 'Ingress Active',
      statusColor: 'var(--accent-blue)',
      pos: [-7.4, 0, 12.0],
      height: 3.1
    },
    tap: {
      id: 'Optical-SPAN-Tap',
      label: 'OPTICAL TAP',
      cidr: '10.24.0.10/32',
      role: 'Out-of-band passive fiber splitter extracting 64-byte L2–L4 headers with out-of-band header mirroring.',
      proto: '64B Header Mirror',
      pps: 'Header Mirror',
      status: 'SPAN Active',
      statusColor: 'var(--status-safe)',
      pos: [-3.2, 0, 7.0],
      height: 2.2
    },
    core: {
      id: 'Core-NIDS-Engine',
      label: 'INTELLIGENCE CORE',
      cidr: '10.24.0.1/24',
      role: 'Central hybrid ML inference tower (Random Forest + XGBoost + LSTM + Transformer) computing live SHAP feature attributions.',
      proto: '41-Feature Vectors',
      pps: '41 Features',
      status: 'Inference Healthy',
      statusColor: 'var(--status-safe)',
      pos: [1.6, 0, 0.0],
      height: 4.4
    },
    app: {
      id: 'App-Gateway-02',
      label: 'WEB CLUSTER',
      cidr: '10.24.12.0/24',
      role: 'Public-facing reverse-proxy and API server cluster protected by real-time SYN-backlog anomaly thresholds.',
      proto: 'HTTPS 88% / TCP 12%',
      pps: 'TCP / HTTPS',
      status: 'Monitored',
      statusColor: 'var(--status-safe)',
      pos: [-6.8, 0, 2.2],
      height: 2.7
    },
    auth: {
      id: 'Auth-Directory-DB',
      label: 'IDENTITY VAULT',
      cidr: '10.24.20.0/24',
      role: 'Federated SSO identity server and SSH bastion rack continuously audited for brute-force & R2L intrusion bursts.',
      proto: 'LDAPS 64% / SSH 36%',
      pps: 'LDAPS / SSH',
      status: 'Monitored',
      statusColor: 'var(--status-safe)',
      pos: [7.2, 0, 4.6],
      height: 2.9
    },
    hpc: {
      id: 'Subnets-HPC-A',
      label: 'COMPUTE RACK',
      cidr: '10.24.64.0/20',
      role: 'High-density compute rack executing academic research workloads; isolated against stealth lateral port sweeps.',
      proto: 'TCP 61% / RDMA 39%',
      pps: 'TCP / RDMA',
      status: 'Verified Baseline',
      statusColor: 'var(--status-safe)',
      pos: [7.6, 0, -5.8],
      height: 3.4
    },
    vault: {
      id: 'Storage-Vault-01',
      label: 'DATA VAULT',
      cidr: '10.24.80.0/24',
      role: 'Encrypted dataset storage array receiving scheduled TLS 1.3 baseline replication from Subnets-HPC-A.',
      proto: 'TLS 1.3 (99%)',
      pps: 'TLS 1.3',
      status: 'Verified Baseline',
      statusColor: 'var(--status-safe)',
      pos: [-5.2, 0, -7.2],
      height: 2.6
    },
    soc: {
      id: 'SOC-Relay',
      label: 'SOC TELEMETRY',
      cidr: '10.24.99.0/28',
      role: 'Alert broker streaming prioritized severity_weight * confidence verdicts and SHAP bars to the operator console.',
      proto: 'gRPC / Syslog-TLS',
      pps: 'gRPC / Syslog',
      status: 'Console Synced',
      statusColor: 'var(--accent-blue)',
      pos: [2.2, 0, -9.8],
      height: 2.4
    }
  };

  const ATTACK_SCENARIOS = {
    syn: {
      id: 'ALT-9402',
      badge: 'ALT-9402 // DoS: SYN Flood',
      conduitIndex: 1, // wan -> app
      targetNode: 'app',
      conduitLabel: 'WAN-Edge-01 → App-Gateway-02',
      metric: 'syn_ack_ratio: 0.98 (Half-Open Burst)',
      shapHeights: [0.95, 0.78, 0.56, 0.34, 0.22],
      shapDrivers: [
        { label: 'syn_ack_ratio', val: '+0.44 SHAP', pct: 95, cls: 'alert' },
        { label: 'dst_host_srv_count', val: '+0.31 SHAP', pct: 76, cls: 'alert' },
        { label: 'serror_rate', val: '+0.18 SHAP', pct: 52, cls: 'alert' }
      ],
      ensembleScores: [
        { label: 'P(DoS // SYN Flood)', val: '0.994', pct: 99, cls: 'alert' },
        { label: 'P(Probe // Port Scan)', val: '0.004', pct: 4, cls: '' },
        { label: 'P(Normal Baseline)', val: '0.002', pct: 2, cls: 'safe' }
      ]
    },
    probe: {
      id: 'ALT-9408',
      badge: 'ALT-9408 · Probe: Stealth Port Scan',
      conduitIndex: 2, // wan -> hpc
      targetNode: 'hpc',
      conduitLabel: 'WAN-Edge-01 → Subnets-HPC-A',
      metric: 'dst_host_srv_count: 255 (Sequential Sweep)',
      shapHeights: [0.91, 0.70, 0.48, 0.38, 0.19],
      shapDrivers: [
        { label: 'dst_host_srv_count', val: '+0.39 SHAP', pct: 91, cls: 'alert' },
        { label: 'duration (0.001s)', val: '+0.27 SHAP', pct: 68, cls: 'alert' },
        { label: 'protocol_type (TCP-SYN)', val: '+0.16 SHAP', pct: 46, cls: '' }
      ],
      ensembleScores: [
        { label: 'P(Probe // Port Scan)', val: '0.962', pct: 96, cls: 'alert' },
        { label: 'P(DoS // SYN Flood)', val: '0.021', pct: 6, cls: '' },
        { label: 'P(Normal Baseline)', val: '0.017', pct: 4, cls: 'safe' }
      ]
    },
    ssh: {
      id: 'ALT-9415',
      badge: 'ALT-9415 // R2L: SSH Brute-Force',
      conduitIndex: 3, // wan -> auth
      targetNode: 'auth',
      conduitLabel: 'WAN-Edge-01 → Auth-Directory-DB',
      metric: 'serror_rate: 0.89 (420 Auth Retries/min)',
      shapHeights: [0.88, 0.74, 0.44, 0.58, 0.27],
      shapDrivers: [
        { label: 'serror_rate', val: '+0.36 SHAP', pct: 88, cls: 'alert' },
        { label: 'src_bytes (412B)', val: '+0.29 SHAP', pct: 72, cls: 'alert' },
        { label: 'syn_ack_ratio', val: '+0.14 SHAP', pct: 41, cls: '' }
      ],
      ensembleScores: [
        { label: 'P(R2L // SSH Brute-Force)', val: '0.981', pct: 98, cls: 'alert' },
        { label: 'P(Probe // Port Scan)', val: '0.011', pct: 4, cls: '' },
        { label: 'P(Normal Baseline)', val: '0.008', pct: 3, cls: 'safe' }
      ]
    }
  };

  const FLOW_DRAWER_DATA = {
    'ALT-9402': {
      header: 'ALT-9402 · DoS: SYN Flood',
      badge: 'DoS',
      badgeCls: 'badge-solid-critical',
      src: '198.51.100.14',
      dst: '10.24.12.10',
      proto: 'TCP',
      verdict: 'Attack · DoS',
      conf: '99.4%',
      prio: 'Critical',
      status: 'Open',
      bars: ATTACK_SCENARIOS.syn.shapDrivers
    },
    'ALT-9408': {
      header: 'ALT-9408 · Probe: Stealth Port Scan',
      badge: 'Probe',
      badgeCls: 'badge-solid-warn',
      src: '198.51.100.27',
      dst: '10.24.64.12',
      proto: 'TCP',
      verdict: 'Attack · Probe',
      conf: '96.2%',
      prio: 'High',
      status: 'Open',
      bars: ATTACK_SCENARIOS.probe.shapDrivers
    },
    'ALT-9415': {
      header: 'ALT-9415 · R2L: SSH Brute-Force',
      badge: 'R2L',
      badgeCls: 'badge-solid-critical',
      src: '198.51.100.52',
      dst: '10.24.20.14',
      proto: 'SSH / TCP',
      verdict: 'Attack · R2L',
      conf: '98.1%',
      prio: 'High',
      status: 'Investigating',
      bars: ATTACK_SCENARIOS.ssh.shapDrivers
    },
    'ALT-9419': {
      header: 'ALT-9419 · DoS: UDP Flood',
      badge: 'DoS',
      badgeCls: 'badge-solid-critical',
      src: '198.51.100.41',
      dst: '10.24.12.10',
      proto: 'UDP',
      verdict: 'Attack · DoS',
      conf: '97.6%',
      prio: 'High',
      status: 'Open',
      bars: ATTACK_SCENARIOS.syn.shapDrivers
    },
    'FLW-9380': {
      header: 'FLW-9380 · Normal Baseline',
      badge: 'Normal',
      badgeCls: 'badge-solid-safe',
      src: '10.24.64.12',
      dst: '10.24.80.14',
      proto: 'TLS 1.3',
      verdict: 'Normal',
      conf: '99.8%',
      prio: 'Low',
      status: 'Cleared',
      bars: [
        { label: 'src_bytes', val: '-0.48 SHAP', pct: 86, cls: '' },
        { label: 'syn_ack_ratio', val: '-0.31 SHAP', pct: 64, cls: '' },
        { label: 'serror_rate', val: '-0.19 SHAP', pct: 42, cls: '' }
      ]
    },
    'FLW-9384': {
      header: 'FLW-9384 · Normal Baseline',
      badge: 'Normal',
      badgeCls: 'badge-solid-safe',
      src: '10.24.12.10',
      dst: '10.24.80.14',
      proto: 'TLS 1.3',
      verdict: 'Normal',
      conf: '99.5%',
      prio: 'Low',
      status: 'Cleared',
      bars: [
        { label: 'src_bytes', val: '-0.44 SHAP', pct: 80, cls: '' },
        { label: 'dst_host_srv_count', val: '-0.28 SHAP', pct: 56, cls: '' },
        { label: 'serror_rate', val: '-0.15 SHAP', pct: 35, cls: '' }
      ]
    }
  };

  /* ========================================================================
     2. 7-CHAPTER SPATIAL JOURNEY STATE
     ======================================================================== */
  const prefersReducedMotion = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;

  const state = {
    scrollT: 0,
    savedScrollY: 0,
    activeScene: 0,
    activeScenario: 'syn',
    attackActive: false,
    attackTarget: null,
    activeMlStage: 0,
    hoveredNode: null,
    selectedNode: 'core',
    loginActive: false,
    loginBoost: 0,
    introActive: false,
    mouseX: 0,
    mouseY: 0,
    lookAt: { x: 1.0, y: 1.6, z: 2.0 },
    rafId: null
  };

  let endActiveIntro = null;

  const SCENE_META = [
    { zone: 'DIGITAL NETWORK',     status: 'PERIMETER ONLINE',   pulse: '' },
    { zone: 'SERVER CLUSTERS',     status: '8 RACKS LINKED',     pulse: '' },
    { zone: 'LIVE DATA STREAMS',   status: 'HEADER MIRROR',      pulse: '' },
    { zone: 'ATTACK ISOLATION',    status: 'DOME ACTIVE',        pulse: 'alert' },
    { zone: 'NIDS ENGINE',         status: '4-MODEL SCORING',    pulse: '' },
    { zone: 'EXPLAINABLE AI',      status: 'SHAP ATTRIBUTION',   pulse: 'ml' },
    { zone: 'NIDS CONSOLE',        status: 'MONITORING',         pulse: '' }
  ];

  const stageEl = document.getElementById('spatial-stage');
  const hoverTag = document.getElementById('node-hover-tag');

  /* ========================================================================
     3. BRAND-NEW 3D SERVER METROPOLIS & PACKET OBSERVATORY (THREE.JS)
     ======================================================================== */
  function bootSpatialWorld() {
    if (typeof THREE !== 'undefined') {
      try {
        const testCanvas = document.createElement('canvas');
        if (testCanvas.getContext('webgl') || testCanvas.getContext('experimental-webgl')) {
          initThreeCyberWorld();
          return;
        }
      } catch (err) {
        // Fallback to 3D-projected 2D Canvas renderer
      }
    }
    initCanvas2DFallback();
  }

  function initThreeCyberWorld() {
    const scene = new THREE.Scene();
    scene.background = new THREE.Color(0xf9f9ff);
    scene.fog = null;

    const camera = new THREE.PerspectiveCamera(42, window.innerWidth / window.innerHeight, 0.1, 180);
    camera.position.set(-7.6, 6.2, 24.5);

    const renderer = new THREE.WebGLRenderer({
      antialias: true,
      alpha: true,
      powerPreference: 'high-performance'
    });
    const isLowPower = navigator.hardwareConcurrency && navigator.hardwareConcurrency <= 4;
    const maxDpr = isLowPower ? 1 : (window.innerWidth > 1600 ? 1.5 : Math.min(window.devicePixelRatio || 1, 1.5));
    renderer.setSize(window.innerWidth, window.innerHeight);
    renderer.setPixelRatio(maxDpr);
    renderer.shadowMap.enabled = false;
    renderer.domElement.style.width = '100%';
    renderer.domElement.style.height = '100%';
    renderer.domElement.style.opacity = '1';
    stageEl.appendChild(renderer.domElement);

    /* --- ARCHITECTURAL STUDIO LIGHTING & DEPTH SHADOWS --- */
    const hemiLight = new THREE.HemisphereLight(0xffffff, 0xcbd5e1, 1.05);
    scene.add(hemiLight);

    const keyLight = new THREE.DirectionalLight(0xffffff, 0.82);
    keyLight.position.set(16, 28, 18);
    keyLight.castShadow = false;
    keyLight.shadow.mapSize.set(1024, 1024);
    keyLight.shadow.camera.near = 2;
    keyLight.shadow.camera.far = 85;
    const dShadow = 22;
    keyLight.shadow.camera.left = -dShadow;
    keyLight.shadow.camera.right = dShadow;
    keyLight.shadow.camera.top = dShadow;
    keyLight.shadow.camera.bottom = -dShadow;
    keyLight.shadow.bias = -0.0005;
    scene.add(keyLight);

    const rimLight = new THREE.DirectionalLight(0x38bdf8, 0.45);
    rimLight.position.set(-18, 10, -20);
    scene.add(rimLight);

    /* --- 7-STAGE CINEMATIC CAMERA SPLINE --- */
    const cameraSpline = new THREE.CatmullRomCurve3([
      new THREE.Vector3(-7.6, 6.2, 24.5),   // 01 Hero: Panorama of full server campus + Core spire
      new THREE.Vector3(-9.2, 4.6, 14.2),   // 02 Infrastructure: Moving past WAN-Edge & Optical-Tap racks
      new THREE.Vector3(-3.8, 4.0, 11.2),   // 03 Live Data: Close along fiber bridges & traveling photon packets
      new THREE.Vector3(-2.4, 6.8, 15.8),   // 04 Suspicious Activity: Elevated framing across all 3 threat targets
      new THREE.Vector3(4.2, 3.8, 8.0),     // 05 NIDS Detection: Orbiting Core-NIDS-Engine containment spire
      new THREE.Vector3(5.4, 3.6, -4.6),    // 06 SHAP Analysis: Inside 3D Tensor Slates & dynamic SHAP bar matrix
      new THREE.Vector3(-1.0, 9.6, 16.5)    // 07 Platform & Dashboard Reveal: Command overlook of unified topology
    ]);

    const lookAtSpline = new THREE.CatmullRomCurve3([
      new THREE.Vector3(1.2, 1.5, 0.8),     // 01 Looking across perimeter toward Core spire
      new THREE.Vector3(-1.0, 1.4, 2.8),    // 02 Focused on server racks & bridge links
      new THREE.Vector3(1.4, 1.3, 0.4),     // 03 Following packet streams into Core-NIDS
      new THREE.Vector3(0.8, 1.2, 0.6),     // 04 Full visibility of App, Auth & HPC attack lanes
      new THREE.Vector3(1.6, 2.1, 0.0),     // 05 Centered on NIDS Core telemetry rings
      new THREE.Vector3(1.6, 2.0, -11.5),   // 06 Looking into 3D SHAP tensor columns
      new THREE.Vector3(1.0, 1.2, -1.5)     // 07 High architectural overview
    ]);

    /* --- ARCHITECTURAL GROUND PLANE & PRECISION TELEMETRY GRID --- */
    const floorMat = new THREE.MeshStandardMaterial({
      color: 0xf4f7fc,
      roughness: 0.92,
      metalness: 0.04
    });
    const floor = new THREE.Mesh(new THREE.PlaneGeometry(140, 140), floorMat);
    floor.rotation.x = -Math.PI / 2;
    floor.position.y = -0.02;
    floor.receiveShadow = true;
    scene.add(floor);

    const gridMajor = new THREE.GridHelper(90, 45, 0xcbd5e1, 0xe2e8f0);
    gridMajor.position.y = 0.005;
    gridMajor.material.transparent = true;
    gridMajor.material.opacity = 0.65;
    scene.add(gridMajor);

    // Engineering tick marks along floor grid edges
    const tickVerts = [];
    for (let t = -24; t <= 24; t += 4) {
      tickVerts.push(t, 0.01, -24.6, t, 0.01, -24.0);
      tickVerts.push(t, 0.01, 24.0, t, 0.01, 24.6);
      tickVerts.push(-24.6, 0.01, t, -24.0, 0.01, t);
      tickVerts.push(24.0, 0.01, t, 24.6, 0.01, t);
    }
    const tickGeo = new THREE.BufferGeometry();
    tickGeo.setAttribute('position', new THREE.Float32BufferAttribute(tickVerts, 3));
    const tickMat = new THREE.LineBasicMaterial({ color: 0x94a3b8, transparent: true, opacity: 0.45 });
    scene.add(new THREE.LineSegments(tickGeo, tickMat));

    // Subtle concentric range rings engraved on the floor around Core-NIDS-Engine
    [4.2, 8.6, 13.5, 19.0].forEach((radius, idx) => {
      const ringGeo = new THREE.RingGeometry(radius - 0.035, radius + 0.035, 96);
      const ringMat = new THREE.MeshBasicMaterial({
        color: idx % 2 === 0 ? 0x94a3b8 : 0x38bdf8,
        side: THREE.DoubleSide,
        transparent: true,
        opacity: idx % 2 === 0 ? 0.34 : 0.28
      });
      const ring = new THREE.Mesh(ringGeo, ringMat);
      ring.rotation.x = -Math.PI / 2;
      ring.position.set(1.6, 0.015, 0.0);
      scene.add(ring);
    });

    /* --- OUTER SKYLINE: 56 ARCHITECTURAL PERIMETER SERVER MONOLITHS --- */
    const skylineMat = new THREE.MeshStandardMaterial({
      color: 0xe6ecf5,
      roughness: 0.55,
      metalness: 0.1
    });
    const skylineEdgeMat = new THREE.MeshBasicMaterial({
      color: 0xcbd5e1,
      wireframe: true,
      transparent: true,
      opacity: 0.35
    });
    const skyPositions = [];
    for (let i = 0; i < 56; i++) {
      const angle = (i / 56) * Math.PI * 2;
      const dist = 20 + (i % 4) * 4.2;
      const sx = 1.6 + Math.cos(angle) * dist;
      const sz = Math.sin(angle) * dist - 2.0;
      // Keep direct Hero camera corridor clear
      if (sz > 15 && sx < -2 && sx > -13) continue;
      const h = 1.8 + ((i * 37) % 10) * 0.48;
      skyPositions.push({ x: sx, z: sz, h, w: 0.95 + (i % 3) * 0.35 });
    }
    const skyGeo = new THREE.BoxGeometry(1, 1, 1);
    const skyMesh = new THREE.InstancedMesh(skyGeo, skylineMat, skyPositions.length);
    const skyDummy = new THREE.Object3D();
    skyPositions.forEach((p, idx) => {
      skyDummy.position.set(p.x, p.h * 0.5, p.z);
      skyDummy.scale.set(p.w, p.h, p.w);
      skyDummy.updateMatrix();
      skyMesh.setMatrixAt(idx, skyDummy.matrix);
    });
    skyMesh.receiveShadow = true;
    scene.add(skyMesh);

    /* --- FLOATING AMBIENT TELEMETRY DATA NODES (SUBTLE DEPTH PARTICLES) --- */
    const dustCount = 260;
    const dustGeo = new THREE.BoxGeometry(0.06, 0.06, 0.06);
    const dustMat = new THREE.MeshBasicMaterial({ color: 0x38bdf8, transparent: true, opacity: 0.45 });
    const dustMesh = new THREE.InstancedMesh(dustGeo, dustMat, dustCount);
    const dustBase = [];
    for (let i = 0; i < dustCount; i++) {
      const x = (Math.random() - 0.5) * 38;
      const y = 0.8 + Math.random() * 7.5;
      const z = (Math.random() - 0.5) * 42;
      dustBase.push({ x, y, z, phase: Math.random() * Math.PI * 2, speed: 0.4 + Math.random() * 0.6 });
      skyDummy.position.set(x, y, z);
      skyDummy.scale.set(1, 1, 1);
      skyDummy.updateMatrix();
      dustMesh.setMatrixAt(i, skyDummy.matrix);
    }
    scene.add(dustMesh);

    /* --- 8 DETAILED 3D SERVER STRUCTURES & CORE INTELLIGENCE TOWER --- */
    const nodeObjects = {};
    const raycastTargets = [];

    const navyMat = new THREE.MeshStandardMaterial({ color: 0x0f2540, roughness: 0.48, metalness: 0.18 });
    const rackShellMat = new THREE.MeshStandardMaterial({ color: 0x1e3a5f, roughness: 0.46, metalness: 0.20 });
    const slateSteelMat = new THREE.MeshStandardMaterial({ color: 0x334155, roughness: 0.45, metalness: 0.22 });
    const plinthMat = new THREE.MeshStandardMaterial({ color: 0xffffff, roughness: 0.65, metalness: 0.06 });

    function buildServerRackTower(key, info) {
      const group = new THREE.Group();
      group.position.set(info.pos[0], 0, info.pos[2]);

      const h = info.height;
      const isCore = key === 'core';

      // Precision circular stepped architectural plinth (zero faceted shadow acne)
      const plinth = new THREE.Mesh(
        new THREE.CylinderGeometry(isCore ? 2.15 : 1.18, isCore ? 2.38 : 1.34, 0.22, 36),
        plinthMat
      );
      plinth.position.y = 0.11;
      plinth.receiveShadow = true;
      group.add(plinth);

      // Luminous base trim ring
      const baseGlowMat = new THREE.MeshBasicMaterial({
        color: isCore ? 0x38bdf8 : 0x1d4ed8,
        transparent: true,
        opacity: 0.78
      });
      const baseRing = new THREE.Mesh(
        new THREE.RingGeometry(isCore ? 2.24 : 1.22, isCore ? 2.34 : 1.30, 48),
        baseGlowMat
      );
      baseRing.rotation.x = -Math.PI / 2;
      baseRing.position.y = 0.225;
      group.add(baseRing);

      if (isCore) {
        // CENTRAL NIDS MONITORING SPIRE: Circular base + 4 Structural Struts + Lattice Crystal + 3 Gimbal Rings
        const lowerChassis = new THREE.Mesh(new THREE.CylinderGeometry(1.12, 1.32, 0.95, 32), navyMat);
        lowerChassis.position.y = 0.70;
        lowerChassis.castShadow = true;
        group.add(lowerChassis);

        // 4 sleek vertical architectural frame pillars framing the inspection core
        for (let p = 0; p < 4; p++) {
          const ang = (p / 4) * Math.PI * 2 + Math.PI / 4;
          const pillar = new THREE.Mesh(new THREE.BoxGeometry(0.11, 2.75, 0.11), rackShellMat);
          pillar.position.set(Math.cos(ang) * 1.02, 2.48, Math.sin(ang) * 1.02);
          group.add(pillar);
        }

        const topCap = new THREE.Mesh(new THREE.CylinderGeometry(1.16, 1.02, 0.30, 32), navyMat);
        topCap.position.y = 3.96;
        topCap.castShadow = true;
        group.add(topCap);

        const coreCrystalMat = new THREE.MeshStandardMaterial({
          color: 0x1d4ed8,
          emissive: 0x1d4ed8,
          emissiveIntensity: 0.38,
          roughness: 0.22,
          metalness: 0.28
        });
        const coreCrystal = new THREE.Mesh(new THREE.IcosahedronGeometry(0.64, 1), coreCrystalMat);
        coreCrystal.position.y = 2.52;
        coreCrystal.add(new THREE.Mesh(
          new THREE.IcosahedronGeometry(0.74, 1),
          new THREE.MeshBasicMaterial({ color: 0x38bdf8, wireframe: true, transparent: true, opacity: 0.45 })
        ));
        group.add(coreCrystal);

        const g1 = new THREE.Mesh(
          new THREE.TorusGeometry(1.62, 0.032, 14, 72),
          new THREE.MeshBasicMaterial({ color: 0x0f2540, transparent: true, opacity: 0.75 })
        );
        g1.position.y = 2.52;
        g1.rotation.x = Math.PI / 3;

        const g2 = new THREE.Mesh(
          new THREE.TorusGeometry(1.94, 0.025, 14, 72),
          new THREE.MeshBasicMaterial({ color: 0x1d4ed8, transparent: true, opacity: 0.65 })
        );
        g2.position.y = 2.52;
        g2.rotation.y = Math.PI / 4;

        const g3 = new THREE.Mesh(
          new THREE.TorusGeometry(2.26, 0.018, 14, 84),
          new THREE.MeshBasicMaterial({ color: 0x38bdf8, transparent: true, opacity: 0.58 })
        );
        g3.position.y = 2.52;
        g3.rotation.x = -Math.PI / 2.4;

        group.add(g1, g2, g3);

        const hitBox = new THREE.Mesh(
          new THREE.CylinderGeometry(1.8, 1.8, 4.4, 12),
          new THREE.MeshBasicMaterial({ visible: false })
        );
        hitBox.position.y = 2.2;
        hitBox.userData = { nodeKey: key };
        group.add(hitBox);
        raycastTargets.push(hitBox);

        nodeObjects[key] = {
          group,
          beaconMat: baseGlowMat,
          accentMat: coreCrystalMat,
          coreCrystal,
          gimbals: [g1, g2, g3],
          shieldDome: null
        };
      } else {
        // RAZOR-SHARP MULTI-BLADE SERVER RACK CHASSIS (ZERO SHADOW ACNE)
        const bodyGeo = new THREE.BoxGeometry(1.12, h, 1.12);
        const bodyMat = navyMat.clone();
        const chassis = new THREE.Mesh(bodyGeo, bodyMat);
        chassis.position.y = 0.22 + h * 0.5;
        chassis.castShadow = true;
        group.add(chassis);

        // Crisp architectural wireframe edge cage cleanly outlining the rack
        const edgeMat = new THREE.LineBasicMaterial({ color: 0x38bdf8, transparent: true, opacity: 0.55 });
        const edgeCage = new THREE.LineSegments(new THREE.EdgesGeometry(new THREE.BoxGeometry(1.20, h + 0.04, 1.20)), edgeMat);
        edgeCage.position.y = 0.22 + h * 0.5;
        group.add(edgeCage);

        // Instanced blade LED bars (1 draw call per tower)
        const bladeCount = Math.max(4, Math.floor(h / 0.48));
        const accentMat = new THREE.MeshBasicMaterial({ color: 0x38bdf8, transparent: true, opacity: 0.92 });
        const bladeGeo = new THREE.BoxGeometry(1.16, 0.05, 1.16);
        const bladeInstMat = new THREE.MeshBasicMaterial({ color: 0xffffff, transparent: true, opacity: 0.92 });
        const bladeInst = new THREE.InstancedMesh(bladeGeo, bladeInstMat, bladeCount);
        const bladeInitCol = new THREE.Color(0x38bdf8);
        for (let b = 0; b < bladeCount; b++) bladeInst.setColorAt(b, bladeInitCol);
        if (bladeInst.instanceColor) bladeInst.instanceColor.needsUpdate = true;
        const bDummy = new THREE.Object3D();
        for (let b = 0; b < bladeCount; b++) {
          bDummy.position.set(0, 0.44 + b * ((h - 0.42) / bladeCount), 0);
          bDummy.updateMatrix();
          bladeInst.setMatrixAt(b, bDummy.matrix);
        }
        bladeInst.instanceMatrix.needsUpdate = true;
        group.add(bladeInst);

        // Top optical transceiver cap
        const crown = new THREE.Mesh(new THREE.BoxGeometry(0.68, 0.16, 0.68), slateSteelMat);
        crown.position.y = 0.22 + h + 0.08;
        group.add(crown);

        const hitBox = new THREE.Mesh(
          new THREE.BoxGeometry(1.6, h + 0.6, 1.6),
          new THREE.MeshBasicMaterial({ visible: false })
        );
        hitBox.position.y = 0.22 + h * 0.5;
        hitBox.userData = { nodeKey: key };
        group.add(hitBox);
        raycastTargets.push(hitBox);

        nodeObjects[key] = {
          group,
          bodyMat,
          beaconMat: baseGlowMat,
          bladeInst,
          bladeCount,
          accentMat,
          edgeMat,

        };
      }

      scene.add(group);
    }

    Object.keys(NETWORK_NODES).forEach((k) => buildServerRackTower(k, NETWORK_NODES[k]));


    /* --- ORGANIZED DATA-CENTER DEVICE LAYER (RIGHT HALF & BACK OF FLOOR) --- */
    const deviceGroup = new THREE.Group();
    scene.add(deviceGroup);

    const devLightMat = new THREE.MeshBasicMaterial({ color: 0x1d4ed8, transparent: true, opacity: 0.85 });
    const devCyanMat = new THREE.MeshBasicMaterial({ color: 0x38bdf8, transparent: true, opacity: 0.9 });
    const upsMat = new THREE.MeshStandardMaterial({ color: 0xe2e8f0, roughness: 0.55, metalness: 0.10 });
    const coolingMat = new THREE.MeshStandardMaterial({ color: 0xcbd5e1, roughness: 0.50, metalness: 0.15 });
    const trayMat = new THREE.MeshBasicMaterial({ color: 0xcbd5e1, transparent: true, opacity: 0.68 });
    const devEdgeMat = new THREE.LineBasicMaterial({ color: 0x94a3b8, transparent: true, opacity: 0.34 });
    const firewallEdgeMat = new THREE.LineBasicMaterial({ color: 0xdc2626, transparent: true, opacity: 0.22 });

    const devDummy = new THREE.Object3D();
    const staticEdgePositions = [];
    const firewallEdgePositions = [];

    function appendBoxEdges(targetArr, geo, posX, posY, posZ) {
      const eGeo = new THREE.EdgesGeometry(geo);
      const posAttr = eGeo.attributes.position;
      for (let i = 0; i < posAttr.count; i++) {
        targetArr.push(
          posAttr.getX(i) + posX,
          posAttr.getY(i) + posY,
          posAttr.getZ(i) + posZ
        );
      }
      eGeo.dispose();
    }

    // 1. Rack Cabinets (18 devices in 2 organized rows on right side, 3-unit walkway)
    const rackCoords = [
      [11.5, -6.0], [11.5, -4.0], [11.5, -2.0], [11.5, 0.0], [11.5, 2.0], [11.5, 4.0], [11.5, 6.0], [11.5, 8.0],
      [14.5, -6.0], [14.5, -4.0], [14.5, -2.0], [14.5, 0.0], [14.5, 2.0], [14.5, 4.0], [14.5, 6.0], [14.5, 8.0],
      [8.5, -10.0], [10.5, -10.0]
    ];
    const dcRackGeo = new THREE.BoxGeometry(0.95, 2.1, 0.95);
    const dcRackInst = new THREE.InstancedMesh(dcRackGeo, navyMat, rackCoords.length);
    const dcRackStripGeo = new THREE.BoxGeometry(0.98, 0.045, 0.98);
    const dcRackStripInst = new THREE.InstancedMesh(dcRackStripGeo, devLightMat, rackCoords.length * 3);
    rackCoords.forEach(([rx, rz], i) => {
      devDummy.position.set(rx, 1.05, rz);
      devDummy.scale.set(1, 1, 1);
      devDummy.updateMatrix();
      dcRackInst.setMatrixAt(i, devDummy.matrix);
      appendBoxEdges(staticEdgePositions, dcRackGeo, rx, 1.05, rz);
      for (let s = 0; s < 3; s++) {
        devDummy.position.set(rx, 0.45 + s * 0.62, rz);
        devDummy.updateMatrix();
        dcRackStripInst.setMatrixAt(i * 3 + s, devDummy.matrix);
      }
    });
    dcRackInst.instanceMatrix.needsUpdate = true;
    dcRackStripInst.instanceMatrix.needsUpdate = true;
    dcRackInst.matrixAutoUpdate = false;
    dcRackStripInst.matrixAutoUpdate = false;
    deviceGroup.add(dcRackInst, dcRackStripInst);

    // 2. Core Switches (8 devices: short, wide, flat in slate #334155 with cyan port lights)
    const switchCoords = [
      [9.6, -1.0], [9.6, 1.5], [9.6, 7.5], [13.0, -8.2],
      [13.0, 9.8], [6.0, -11.5], [13.0, 0.0], [13.0, 4.0]
    ];
    const swGeo = new THREE.BoxGeometry(1.8, 0.25, 0.9);
    const swInst = new THREE.InstancedMesh(swGeo, slateSteelMat, switchCoords.length);
    const swPortGeo = new THREE.BoxGeometry(0.08, 0.05, 0.05);
    const swPortInst = new THREE.InstancedMesh(swPortGeo, devCyanMat, switchCoords.length * 6);
    switchCoords.forEach(([sx, sz], i) => {
      devDummy.position.set(sx, 0.125, sz);
      devDummy.updateMatrix();
      swInst.setMatrixAt(i, devDummy.matrix);
      appendBoxEdges(staticEdgePositions, swGeo, sx, 0.125, sz);
      for (let p = 0; p < 6; p++) {
        devDummy.position.set(sx - 0.65 + p * 0.26, 0.16, sz + 0.46);
        devDummy.updateMatrix();
        swPortInst.setMatrixAt(i * 6 + p, devDummy.matrix);
      }
    });
    swInst.instanceMatrix.needsUpdate = true;
    swPortInst.instanceMatrix.needsUpdate = true;
    swInst.matrixAutoUpdate = false;
    swPortInst.matrixAutoUpdate = false;
    deviceGroup.add(swInst, swPortInst);

    // 3. Firewalls (6 devices toward right perimeter with faint red-tinted edge)
    const fwCoords = [
      [17.2, -4.0], [17.2, -2.0], [17.2, 0.0], [17.2, 2.0], [17.2, 4.0], [17.2, 6.0]
    ];
    const fwGeo = new THREE.BoxGeometry(1.0, 1.45, 0.9);
    const fwInst = new THREE.InstancedMesh(fwGeo, navyMat, fwCoords.length);
    fwCoords.forEach(([fx, fz], i) => {
      devDummy.position.set(fx, 0.725, fz);
      devDummy.updateMatrix();
      fwInst.setMatrixAt(i, devDummy.matrix);
      appendBoxEdges(firewallEdgePositions, fwGeo, fx, 0.725, fz);
    });
    fwInst.instanceMatrix.needsUpdate = true;
    fwInst.matrixAutoUpdate = false;
    deviceGroup.add(fwInst);

    // 4. Routers (6 devices: flat boxes + small antenna cylinder + blue edge light)
    const routerCoords = [
      [10.0, 10.2], [12.0, 10.2], [14.0, 10.2], [16.0, 10.2], [17.2, -6.5], [17.2, 8.2]
    ];
    const rtrGeo = new THREE.BoxGeometry(1.1, 0.28, 0.8);
    const rtrInst = new THREE.InstancedMesh(rtrGeo, rackShellMat, routerCoords.length);
    const rtrAntGeo = new THREE.CylinderGeometry(0.025, 0.025, 0.42, 8);
    const rtrAntInst = new THREE.InstancedMesh(rtrAntGeo, slateSteelMat, routerCoords.length);
    const rtrLightGeo = new THREE.BoxGeometry(1.12, 0.04, 0.05);
    const rtrLightInst = new THREE.InstancedMesh(rtrLightGeo, devLightMat, routerCoords.length);
    routerCoords.forEach(([rx, rz], i) => {
      devDummy.position.set(rx, 0.14, rz);
      devDummy.updateMatrix();
      rtrInst.setMatrixAt(i, devDummy.matrix);
      appendBoxEdges(staticEdgePositions, rtrGeo, rx, 0.14, rz);

      devDummy.position.set(rx + 0.36, 0.49, rz - 0.22);
      devDummy.updateMatrix();
      rtrAntInst.setMatrixAt(i, devDummy.matrix);

      devDummy.position.set(rx, 0.18, rz + 0.41);
      devDummy.updateMatrix();
      rtrLightInst.setMatrixAt(i, devDummy.matrix);
    });
    rtrInst.instanceMatrix.needsUpdate = true;
    rtrAntInst.instanceMatrix.needsUpdate = true;
    rtrLightInst.instanceMatrix.needsUpdate = true;
    rtrInst.matrixAutoUpdate = false;
    rtrAntInst.matrixAutoUpdate = false;
    rtrLightInst.matrixAutoUpdate = false;
    deviceGroup.add(rtrInst, rtrAntInst, rtrLightInst);

    // 5. UPS & Battery Cabinets (6 devices at back row)
    const upsCoords = [
      [7.5, -13.0], [9.8, -13.0], [12.1, -13.0], [14.4, -13.0], [16.7, -13.0], [-9.2, -11.5]
    ];
    const upsGeo = new THREE.BoxGeometry(1.5, 0.85, 0.95);
    const upsInst = new THREE.InstancedMesh(upsGeo, upsMat, upsCoords.length);
    upsCoords.forEach(([ux, uz], i) => {
      devDummy.position.set(ux, 0.425, uz);
      devDummy.updateMatrix();
      upsInst.setMatrixAt(i, devDummy.matrix);
      appendBoxEdges(staticEdgePositions, upsGeo, ux, 0.425, uz);
    });
    upsInst.instanceMatrix.needsUpdate = true;
    upsInst.matrixAutoUpdate = false;
    deviceGroup.add(upsInst);

    // 6. Cooling Units (4 low units along far-right edge)
    const coolCoords = [
      [19.2, -5.0], [19.2, -1.0], [19.2, 3.0], [19.2, 7.0]
    ];
    const coolGeo = new THREE.BoxGeometry(1.2, 1.15, 1.2);
    const coolInst = new THREE.InstancedMesh(coolGeo, coolingMat, coolCoords.length);
    coolCoords.forEach(([cx, cz], i) => {
      devDummy.position.set(cx, 0.575, cz);
      devDummy.updateMatrix();
      coolInst.setMatrixAt(i, devDummy.matrix);
      appendBoxEdges(staticEdgePositions, coolGeo, cx, 0.575, cz);
    });
    coolInst.instanceMatrix.needsUpdate = true;
    coolInst.matrixAutoUpdate = false;
    deviceGroup.add(coolInst);

    // 7. Overhead Cable Trays connecting rack rows
    const trayZGeo = new THREE.BoxGeometry(0.45, 0.08, 15.0);
    const trayZInst = new THREE.InstancedMesh(trayZGeo, trayMat, 2);
    [11.5, 14.5].forEach((tx, i) => {
      devDummy.position.set(tx, 2.38, 1.0);
      devDummy.updateMatrix();
      trayZInst.setMatrixAt(i, devDummy.matrix);
    });
    trayZInst.instanceMatrix.needsUpdate = true;
    trayZInst.matrixAutoUpdate = false;
    deviceGroup.add(trayZInst);

    const trayXGeo = new THREE.BoxGeometry(4.2, 0.08, 0.45);
    const trayXInst = new THREE.InstancedMesh(trayXGeo, trayMat, 2);
    [-2.0, 4.0].forEach((tz, i) => {
      devDummy.position.set(13.0, 2.38, tz);
      devDummy.updateMatrix();
      trayXInst.setMatrixAt(i, devDummy.matrix);
    });
    trayXInst.instanceMatrix.needsUpdate = true;
    trayXInst.matrixAutoUpdate = false;
    deviceGroup.add(trayXInst);

    // Single merged LineSegments for all static device outlines + 1 for firewall edges
    const staticEdgesGeo = new THREE.BufferGeometry();
    staticEdgesGeo.setAttribute('position', new THREE.Float32BufferAttribute(staticEdgePositions, 3));
    deviceGroup.add(new THREE.LineSegments(staticEdgesGeo, devEdgeMat));

    const fwEdgesGeo = new THREE.BufferGeometry();
    fwEdgesGeo.setAttribute('position', new THREE.Float32BufferAttribute(firewallEdgePositions, 3));
    deviceGroup.add(new THREE.LineSegments(fwEdgesGeo, firewallEdgeMat));

    /* --- CUSTOM GLSL FIBER-OPTIC PATHWAYS & ELEVATED NETWORK BRIDGES --- */
    const sharedUniforms = {
      uTime: { value: 0 },
      uThreatMix: { value: 0 },
      uSpeedBoost: { value: 1.0 }
    };

    const ROUTES = [
      { from: 'wan',  to: 'tap',   arcY: 1.65, radius: 0.055 }, // 0: Perimeter ingress into Optical TAP
      { from: 'wan',  to: 'app',   arcY: 1.15, radius: 0.052 }, // 1: SYN Flood vector
      { from: 'wan',  to: 'hpc',   arcY: 2.35, radius: 0.052 }, // 2: Port Scan vector
      { from: 'wan',  to: 'auth',  arcY: 1.85, radius: 0.052 }, // 3: SSH Brute-Force vector
      { from: 'tap',  to: 'core',  arcY: 1.95, radius: 0.062 }, // 4: Out-of-band 64B header mirror bus
      { from: 'core', to: 'hpc',   arcY: 1.50, radius: 0.048 }, // 5
      { from: 'core', to: 'auth',  arcY: 1.50, radius: 0.048 }, // 6
      { from: 'hpc',  to: 'vault', arcY: 1.15, radius: 0.048 }, // 7: Normal baseline replication
      { from: 'core', to: 'soc',   arcY: 1.65, radius: 0.052 }, // 8: Alert telemetry dispatch
      { from: 'app',  to: 'vault', arcY: 0.95, radius: 0.044 }  // 9
    ];

    const conduits = ROUTES.map((rt) => {
      const pA = new THREE.Vector3(NETWORK_NODES[rt.from].pos[0], 0.9, NETWORK_NODES[rt.from].pos[2]);
      const pB = new THREE.Vector3(NETWORK_NODES[rt.to].pos[0], 0.9, NETWORK_NODES[rt.to].pos[2]);
      const mid = new THREE.Vector3().addVectors(pA, pB).multiplyScalar(0.5);
      mid.y = rt.arcY;
      const curve = new THREE.CatmullRomCurve3([pA, mid, pB]);

      // Architectural translucent outer conduit sleeve
      const sleeveGeo = new THREE.TubeGeometry(curve, 48, rt.radius * 1.55, 8, false);
      const sleeveMat = new THREE.MeshBasicMaterial({
        color: 0xcbd5e1,
        transparent: true,
        opacity: 0.24,
        wireframe: false
      });
      scene.add(new THREE.Mesh(sleeveGeo, sleeveMat));

      // Inner GLSL animated fiber signal rail
      const railGeo = new THREE.TubeGeometry(curve, 48, rt.radius * 0.85, 8, false);
      const railMat = new THREE.ShaderMaterial({
        transparent: true,
        uniforms: {
          uTime: sharedUniforms.uTime,
          uThreatMix: sharedUniforms.uThreatMix,
          uSpeedBoost: sharedUniforms.uSpeedBoost,
          uIsThreat: { value: 0.0 },
          uHighlight: { value: 0.0 },
          uBaseColor: { value: new THREE.Color(0x94a3b8) },
          uPacketColor: { value: new THREE.Color(0x1d4ed8) },
          uCyanColor: { value: new THREE.Color(0x38bdf8) },
          uThreatColor: { value: new THREE.Color(0xdc2626) }
        },
        vertexShader: `
          varying vec2 vUv;
          void main() {
            vUv = uv;
            gl_Position = projectionMatrix * modelViewMatrix * vec4(position, 1.0);
          }
        `,
        fragmentShader: `
          uniform float uTime;
          uniform float uThreatMix;
          uniform float uSpeedBoost;
          uniform float uIsThreat;
          uniform float uHighlight;
          uniform vec3 uBaseColor;
          uniform vec3 uPacketColor;
          uniform vec3 uCyanColor;
          uniform vec3 uThreatColor;
          varying vec2 vUv;

          void main() {
            float speed = (uIsThreat > 0.5 && uThreatMix > 0.25) ? 1.65 : 0.62;
            float flow = fract(vUv.x * 4.0 - uTime * speed * uSpeedBoost);
            float pulse = smoothstep(0.66, 0.94, flow) * (1.0 - smoothstep(0.94, 1.0, flow));

            vec3 healthyCol = mix(uPacketColor, uCyanColor, 0.45);
            vec3 activeCol = mix(healthyCol, uThreatColor, uIsThreat * uThreatMix);
            vec3 wireCol = mix(uBaseColor, activeCol, 0.32 + 0.48 * uHighlight + 0.45 * uIsThreat * uThreatMix);
            vec3 finalCol = mix(wireCol, activeCol, pulse);
            float alpha = 0.42 + 0.28 * uHighlight + 0.58 * pulse;

            gl_FragColor = vec4(finalCol, alpha);
          }
        `
      });
      const mesh = new THREE.Mesh(railGeo, railMat);
      scene.add(mesh);

      const spacedPoints = curve.getSpacedPoints(128);
      return { mesh, curve, spacedPoints, nodes: [rt.from, rt.to] };
    });

    /* --- 140 INSTANCED DIRECTIONAL DATA PACKET CAPSULES + TRAILS --- */
    const PACKETS_PER_ROUTE = 14;
    const totalPackets = conduits.length * PACKETS_PER_ROUTE;
    const pktGeo = new THREE.BoxGeometry(0.08, 0.08, 0.24);
    const pktMat = new THREE.MeshBasicMaterial({ color: 0xffffff });
    const pktMesh = new THREE.InstancedMesh(pktGeo, pktMat, totalPackets);
    pktMesh.instanceMatrix.setUsage(THREE.DynamicDrawUsage);

    const trailGeo = new THREE.BoxGeometry(0.045, 0.045, 0.26);
    const trailMat = new THREE.MeshBasicMaterial({ color: 0xffffff, transparent: true, opacity: 0.35 });
    const trailMesh = new THREE.InstancedMesh(trailGeo, trailMat, totalPackets);
    trailMesh.instanceMatrix.setUsage(THREE.DynamicDrawUsage);

    const pktData = [];
    for (let r = 0; r < conduits.length; r++) {
      for (let p = 0; p < PACKETS_PER_ROUTE; p++) {
        pktData.push({
          routeIdx: r,
          t: p / PACKETS_PER_ROUTE,
          speed: 0.16 + (p % 3) * 0.035
        });
      }
    }
    scene.add(pktMesh);
    scene.add(trailMesh);

    const cHealthyBlue = new THREE.Color(0x1d4ed8);
    const cHealthyCyan = new THREE.Color(0x38bdf8);
    const cThreatRed = new THREE.Color(0xdc2626);
    const tempPktObj = new THREE.Object3D();
    const tempPos = new THREE.Vector3();
    const tempLook = new THREE.Vector3();

    /* --- NIDS VOLUMETRIC MONITORING SCANNER PLANE (SCENE 04–05) --- */
    const scanGeo = new THREE.PlaneGeometry(18, 6.2);
    const scanMat = new THREE.ShaderMaterial({
      transparent: true,
      depthWrite: false,
      side: THREE.DoubleSide,
      uniforms: {
        uActive: { value: 0.0 },
        uColorCyan: { value: new THREE.Color(0x38bdf8) },
        uColorAlert: { value: new THREE.Color(0xdc2626) }
      },
      vertexShader: `
        varying vec2 vUv;
        void main() {
          vUv = uv;
          gl_Position = projectionMatrix * modelViewMatrix * vec4(position, 1.0);
        }
      `,
      fragmentShader: `
        uniform float uActive;
        uniform vec3 uColorCyan;
        uniform vec3 uColorAlert;
        varying vec2 vUv;
        void main() {
          float edgeX = smoothstep(0.0, 0.12, vUv.x) * smoothstep(1.0, 0.88, vUv.x);
          float edgeY = smoothstep(0.0, 0.15, vUv.y) * smoothstep(1.0, 0.85, vUv.y);
          float grid = step(0.95, fract(vUv.x * 28.0)) + step(0.94, fract(vUv.y * 10.0));
          float beam = exp(-pow((vUv.x - 0.5) * 6.0, 2.0));
          vec3 col = mix(uColorCyan, uColorAlert, beam * 0.55);
          float alpha = uActive * edgeX * edgeY * (0.07 + 0.16 * clamp(grid, 0.0, 1.0) + 0.12 * beam);
          gl_FragColor = vec4(col, alpha);
        }
      `
    });
    const scanPlane = new THREE.Mesh(scanGeo, scanMat);
    scanPlane.position.set(0, 2.8, 2.5);
    scene.add(scanPlane);

    /* --- SHARED RED ISOLATION DOME (CREATED ONCE, HIDDEN BY DEFAULT) --- */
    const isoDomeGroup = new THREE.Group();
    isoDomeGroup.visible = false;
    scene.add(isoDomeGroup);

    const isoUnitSphereGeo = new THREE.SphereGeometry(1, 40, 20, 0, Math.PI * 2, 0, Math.PI / 2);
    const isoShellMat = new THREE.MeshBasicMaterial({
      color: 0xdc2626,
      transparent: true,
      opacity: 0.0,
      side: THREE.DoubleSide,
      depthWrite: false
    });
    const isoShellMesh = new THREE.Mesh(isoUnitSphereGeo, isoShellMat);

    const isoWireMat = new THREE.MeshBasicMaterial({
      color: 0xdc2626,
      wireframe: true,
      transparent: true,
      opacity: 0.0
    });
    const isoWireMesh = new THREE.Mesh(isoUnitSphereGeo, isoWireMat);

    const isoBaseGeo = new THREE.RingGeometry(0.95, 1.02, 64);
    const isoBaseMat = new THREE.MeshBasicMaterial({
      color: 0xdc2626,
      side: THREE.DoubleSide,
      transparent: true,
      opacity: 0.0
    });
    const isoBaseRing = new THREE.Mesh(isoBaseGeo, isoBaseMat);
    isoBaseRing.rotation.x = -Math.PI / 2;
    isoBaseRing.position.y = 0.025;

    const isoScanMat = new THREE.MeshBasicMaterial({
      color: 0xdc2626,
      side: THREE.DoubleSide,
      transparent: true,
      opacity: 0.0
    });
    const isoScanRing = new THREE.Mesh(new THREE.TorusGeometry(1.0, 0.022, 10, 64), isoScanMat);
    isoScanRing.rotation.x = Math.PI / 2;
    isoScanRing.position.y = 0.2;

    isoDomeGroup.add(isoShellMesh, isoWireMesh, isoBaseRing, isoScanRing);
    let isoCurrentOpacity = 0.0;
    let isoActiveRadius = 4.0;

    /* --- MOVING 3D NETWORK-OPERATIONS STRIP (z = -11.5, SOLID & OPAQUE) --- */
    const mlGroup = new THREE.Group();
    mlGroup.position.set(1.6, 0.0, -11.5);
    scene.add(mlGroup);

    const OPS_MOD_COUNT = 7;
    const opsModGeo = new THREE.BoxGeometry(0.62, 1.1, 0.62);
    const opsModInst = new THREE.InstancedMesh(opsModGeo, navyMat, OPS_MOD_COUNT);
    const opsLedGeo = new THREE.BoxGeometry(0.42, 0.06, 0.65);
    const opsLedMat = new THREE.MeshBasicMaterial({ color: 0xffffff });
    const opsLedInst = new THREE.InstancedMesh(opsLedGeo, opsLedMat, OPS_MOD_COUNT);

    const opsDummy = new THREE.Object3D();
    const opsEdgeVerts = [];
    const opsModBoxEdges = new THREE.EdgesGeometry(opsModGeo);
    const opsModPosAttr = opsModBoxEdges.attributes.position;
    const opsCurves = [];

    for (let m = 0; m < OPS_MOD_COUNT; m++) {
      const mx = (m - (OPS_MOD_COUNT - 1) * 0.5) * 1.15;
      opsDummy.position.set(mx, 0.55, 0);
      opsDummy.scale.set(1, 1, 1);
      opsDummy.updateMatrix();
      opsModInst.setMatrixAt(m, opsDummy.matrix);

      opsDummy.position.set(mx, 0.92, 0);
      opsDummy.updateMatrix();
      opsLedInst.setMatrixAt(m, opsDummy.matrix);
      opsLedInst.setColorAt(m, cHealthyBlue);

      for (let v = 0; v < opsModPosAttr.count; v++) {
        opsEdgeVerts.push(
          opsModPosAttr.getX(v) + mx,
          opsModPosAttr.getY(v) + 0.55,
          opsModPosAttr.getZ(v)
        );
      }

      if (m < OPS_MOD_COUNT - 1) {
        const nextMx = (m + 1 - (OPS_MOD_COUNT - 1) * 0.5) * 1.15;
        const cCurve = new THREE.CatmullRomCurve3([
          new THREE.Vector3(mx, 1.15, 0),
          new THREE.Vector3((mx + nextMx) * 0.5, 1.55, 0),
          new THREE.Vector3(nextMx, 1.15, 0)
        ]);
        const cPts = cCurve.getSpacedPoints(32);
        opsCurves.push(cPts);
        const lineGeo = new THREE.BufferGeometry().setFromPoints(cPts);
        mlGroup.add(new THREE.Line(lineGeo, new THREE.LineBasicMaterial({ color: 0x38bdf8 })));
      }
    }
    opsModBoxEdges.dispose();
    opsModInst.instanceMatrix.needsUpdate = true;
    opsLedInst.instanceMatrix.needsUpdate = true;
    if (opsLedInst.instanceColor) opsLedInst.instanceColor.needsUpdate = true;

    const opsEdgeGeo = new THREE.BufferGeometry();
    opsEdgeGeo.setAttribute('position', new THREE.Float32BufferAttribute(opsEdgeVerts, 3));
    mlGroup.add(new THREE.LineSegments(opsEdgeGeo, new THREE.LineBasicMaterial({ color: 0x38bdf8 })));
    mlGroup.add(opsModInst, opsLedInst);

    const OPS_PKT_COUNT = opsCurves.length * 3;
    const opsPktGeo = new THREE.BoxGeometry(0.08, 0.08, 0.22);
    const opsPktMat = new THREE.MeshBasicMaterial({ color: 0x38bdf8 });
    const opsPktInst = new THREE.InstancedMesh(opsPktGeo, opsPktMat, OPS_PKT_COUNT);
    opsPktInst.instanceMatrix.setUsage(THREE.DynamicDrawUsage);
    const opsPktData = [];
    for (let cIdx = 0; cIdx < opsCurves.length; cIdx++) {
      for (let p = 0; p < 3; p++) {
        opsPktData.push({ curveIdx: cIdx, t: p / 3, speed: 0.32 });
      }
    }
    mlGroup.add(opsPktInst);

    const opsScanGeo = new THREE.BoxGeometry(0.08, 1.4, 1.2);
    const opsScanMat = new THREE.MeshBasicMaterial({ color: 0x38bdf8, transparent: true, opacity: 0.35 });
    const opsScanBar = new THREE.Mesh(opsScanGeo, opsScanMat);
    opsScanBar.position.set(0, 0.7, 0);
    mlGroup.add(opsScanBar);

    // Soft outward cyan scan sweep ring on the floor around Core-NIDS-Engine
    const floorSweepGeo = new THREE.RingGeometry(0.92, 1.0, 64);
    const floorSweepMat = new THREE.MeshBasicMaterial({
      color: 0x38bdf8,
      side: THREE.DoubleSide,
      transparent: true,
      opacity: 0.0
    });
    const floorSweepRing = new THREE.Mesh(floorSweepGeo, floorSweepMat);
    floorSweepRing.rotation.x = -Math.PI / 2;
    floorSweepRing.position.set(1.6, 0.03, 0.0);
    scene.add(floorSweepRing);

    /* --- ENTRY SHIELD INTRO (PLAYS ONCE PER SESSION) --- */
    const entryIntro = createEntryShieldIntro(scene, camera, nodeObjects);

    /* --- RAYCASTING FOR HOVER & CLICK ON ANY SERVER RACK OR CORE --- */
    const raycaster = new THREE.Raycaster();
    const pointer = new THREE.Vector2();

    let pointerClientX = 0;
    let pointerClientY = 0;
    let pointerNeedsPick = false;

    function handlePointer(clientX, clientY, isClick) {
      if (state.loginActive || state.introActive || state.activeScene === 6) return;
      pointer.x = (clientX / window.innerWidth) * 2 - 1;
      pointer.y = -(clientY / window.innerHeight) * 2 + 1;
      raycaster.setFromCamera(pointer, camera);
      const hits = raycaster.intersectObjects(raycastTargets, false);

      if (hits.length > 0) {
        const key = hits[0].object.userData.nodeKey;
        state.hoveredNode = key;
        document.body.style.cursor = 'pointer';
        hoverTag.textContent = `${NETWORK_NODES[key].id} (${NETWORK_NODES[key].cidr})`;
        hoverTag.style.left = `${clientX}px`;
        hoverTag.style.top = `${clientY}px`;
        hoverTag.classList.add('visible');

        if (isClick) {
          openTelemetryCard(key, clientX, clientY);
        }
      } else {
        state.hoveredNode = null;
        document.body.style.cursor = 'default';
        hoverTag.classList.remove('visible');
      }
    }

    window.addEventListener('pointermove', (e) => {
      state.mouseX = (e.clientX / window.innerWidth - 0.5) * 2;
      state.mouseY = (e.clientY / window.innerHeight - 0.5) * 2;
      pointerClientX = e.clientX;
      pointerClientY = e.clientY;
      pointerNeedsPick = true;
    }, { passive: true });

    stageEl.addEventListener('click', (e) => {
      handlePointer(e.clientX, e.clientY, true);
    });

    function updateRendererViewport() {
      const w = window.innerWidth || document.documentElement.clientWidth;
      const h = window.innerHeight || document.documentElement.clientHeight;
      if (!w || !h) return;
      const lowPower = navigator.hardwareConcurrency && navigator.hardwareConcurrency <= 4;
      const targetDpr = lowPower ? 1 : Math.min(window.devicePixelRatio || 1, 1.5);
      camera.aspect = w / Math.max(1, h);
      camera.updateProjectionMatrix();
      renderer.setPixelRatio(targetDpr);
      renderer.setSize(w, h, false);
      renderer.domElement.style.width = '100%';
      renderer.domElement.style.height = '100%';
    }

    let resizeRaf1 = null;
    let resizeRaf2 = null;
    function scheduleViewportUpdate() {
      if (resizeRaf1) cancelAnimationFrame(resizeRaf1);
      if (resizeRaf2) cancelAnimationFrame(resizeRaf2);
      resizeRaf1 = requestAnimationFrame(() => {
        updateRendererViewport();
        resizeRaf2 = requestAnimationFrame(updateRendererViewport);
      });
    }

    window.addEventListener('resize', scheduleViewportUpdate, { passive: true });
    document.addEventListener('fullscreenchange', scheduleViewportUpdate);
    if (window.visualViewport) {
      window.visualViewport.addEventListener('resize', scheduleViewportUpdate, { passive: true });
    }
    if ('ResizeObserver' in window) {
      const stageResizeObs = new ResizeObserver(scheduleViewportUpdate);
      stageResizeObs.observe(stageEl);
    }

    /* --- 60FPS CINEMATIC RENDER LOOP (PAUSED WHEN HIDDEN OR OFF-SCREEN) --- */
    let isTabVisible = !document.hidden;

    const depthEl = document.getElementById('hud-depth');
    let lastDepthLabel = '';

    const targetPos = new THREE.Vector3();
    const targetLook = new THREE.Vector3();
    const loginTargetPos = new THREE.Vector3(1.6, 2.55, 4.4);
    const loginTargetLook = new THREE.Vector3(1.6, 2.55, -8.0);
    const towerScaleVec = new THREE.Vector3(1, 1, 1);
    const trailObj = new THREE.Object3D();
    const tempBladeColor = new THREE.Color();
    const routeThreatCache = new Array(conduits.length).fill(null);

    for (let i = 0; i < pktData.length; i++) {
      const rIdx = pktData[i].routeIdx;
      const col = rIdx % 2 === 0 ? cHealthyCyan : cHealthyBlue;
      pktMesh.setColorAt(i, col);
      trailMesh.setColorAt(i, col);
    }
    if (pktMesh.instanceColor) pktMesh.instanceColor.needsUpdate = true;
    if (trailMesh.instanceColor) trailMesh.instanceColor.needsUpdate = true;

    function syncLoopState() {
      if (isTabVisible) {
        if (!state.rafId) {
          prevTime = performance.now();
          state.rafId = requestAnimationFrame(animate);
        }
      } else if (state.rafId) {
        cancelAnimationFrame(state.rafId);
        state.rafId = null;
      }
    }

    document.addEventListener('visibilitychange', () => {
      isTabVisible = !document.hidden;
      syncLoopState();
    });

    let prevTime = performance.now();
    function animate(now) {
      if (!isTabVisible) {
        state.rafId = null;
        return;
      }
      state.rafId = requestAnimationFrame(animate);

      const dt = Math.max(0, Math.min((now - prevTime) / 1000, 0.05));
      prevTime = now;

      updateScrollProgress();

      if (pointerNeedsPick) {
        pointerNeedsPick = false;
        handlePointer(pointerClientX, pointerClientY, false);
      }

      if (!prefersReducedMotion) {
        sharedUniforms.uTime.value += dt;
      }

      if (entryIntro && state.introActive) {
        entryIntro.update(dt);
      }

      state.loginBoost += ((state.loginActive ? 2.9 : 1.0) - state.loginBoost) * 0.09;
      sharedUniforms.uSpeedBoost.value = state.loginBoost;

      if (state.loginActive) {
        targetPos.copy(loginTargetPos);
        targetLook.copy(loginTargetLook);
      } else {
        const t = Math.max(0, Math.min(1, state.scrollT));
        cameraSpline.getPointAt(t, targetPos);
        lookAtSpline.getPointAt(t, targetLook);
        if (!prefersReducedMotion && !state.introActive) {
          targetPos.x += state.mouseX * 0.55 + Math.sin(now * 0.00035) * 0.25;
          targetPos.y += -state.mouseY * 0.32 + Math.cos(now * 0.0004) * 0.14;
        }
      }

      const damp = state.loginActive ? 0.095 : (prefersReducedMotion ? 0.25 : 0.065);
      camera.position.lerp(targetPos, damp);
      state.lookAt.x += (targetLook.x - state.lookAt.x) * damp;
      state.lookAt.y += (targetLook.y - state.lookAt.y) * damp;
      state.lookAt.z += (targetLook.z - state.lookAt.z) * damp;
      camera.lookAt(state.lookAt.x, state.lookAt.y, state.lookAt.z);

      if (depthEl) {
        const zStr = camera.position.z.toFixed(1);
        const nextLabel = `DEPTH Z${camera.position.z >= 0 ? '+' : ''}${zStr}`;
        if (nextLabel !== lastDepthLabel) {
          lastDepthLabel = nextLabel;
          depthEl.textContent = nextLabel;
        }
      }

      const coreObj = nodeObjects.core;
      if (coreObj && !prefersReducedMotion) {
        coreObj.coreCrystal.rotation.y += dt * 0.55;
        coreObj.coreCrystal.rotation.x = Math.sin(now * 0.0012) * 0.18;
        coreObj.gimbals[0].rotation.z += dt * 0.26;
        coreObj.gimbals[1].rotation.x += dt * 0.22;
        coreObj.gimbals[2].rotation.y -= dt * 0.32;
      }

      const inSc4 = state.activeScene === 3;
      const nonCoreKeys = ['wan', 'tap', 'app', 'auth', 'hpc', 'vault', 'soc'];
      const coreNodePos = NETWORK_NODES.core.pos;
      let activeTargetKey = null;
      if (inSc4) {
        if (state.attackActive && state.attackTarget) {
          activeTargetKey = state.attackTarget;
        } else {
          let nearestKey = 'wan';
          let bestCamDist = Infinity;
          for (let ci = 0; ci < nonCoreKeys.length; ci++) {
            const cKey = nonCoreKeys[ci];
            const cPos = NETWORK_NODES[cKey].pos;
            const dx = camera.position.x - cPos[0];
            const dy = camera.position.y;
            const dz = camera.position.z - cPos[2];
            const d2 = dx * dx + dy * dy + dz * dz;
            if (d2 < bestCamDist) {
              bestCamDist = d2;
              nearestKey = cKey;
            }
          }
          const nearPos = NETWORK_NODES[nearestKey].pos;
          const mirX = 2 * coreNodePos[0] - nearPos[0];
          const mirZ = 2 * coreNodePos[2] - nearPos[2];
          let bestOppDist = Infinity;
          for (let ci = 0; ci < nonCoreKeys.length; ci++) {
            const cKey = nonCoreKeys[ci];
            const cPos = NETWORK_NODES[cKey].pos;
            const dx = mirX - cPos[0];
            const dz = mirZ - cPos[2];
            const d2 = dx * dx + dz * dz;
            if (d2 < bestOppDist) {
              bestOppDist = d2;
              activeTargetKey = cKey;
            }
          }
        }
      }
      const isIsolation = Boolean(inSc4 && activeTargetKey);
      const threatTarget = isIsolation ? 1.0 : 0.0;
      const fadeAlpha = 0.06;
      sharedUniforms.uThreatMix.value += (threatTarget - sharedUniforms.uThreatMix.value) * fadeAlpha;

      // Update shared red dome position, radius, and 0.06 opacity lerp
      if (isIsolation && activeTargetKey) {
        const tInfo = NETWORK_NODES[activeTargetKey];
        const tw = 1.12;
        const th = tInfo.height;
        const targetRadius = Math.sqrt((tw * 0.5) * (tw * 0.5) + (tw * 0.5) * (tw * 0.5) + (th + 0.5) * (th + 0.5)) + 0.6;
        if (!isoDomeGroup.visible) {
          isoDomeGroup.position.set(tInfo.pos[0], 0, tInfo.pos[2]);
          isoActiveRadius = targetRadius;
        } else {
          isoDomeGroup.position.x += (tInfo.pos[0] - isoDomeGroup.position.x) * 0.12;
          isoDomeGroup.position.z += (tInfo.pos[2] - isoDomeGroup.position.z) * 0.12;
          isoActiveRadius += (targetRadius - isoActiveRadius) * 0.12;
        }
        isoShellMesh.scale.set(isoActiveRadius, isoActiveRadius, isoActiveRadius);
        isoWireMesh.scale.set(isoActiveRadius + 0.015, isoActiveRadius + 0.015, isoActiveRadius + 0.015);
        isoBaseRing.scale.set(isoActiveRadius, isoActiveRadius, 1);
      }

      const targetShellOp = isIsolation ? 0.12 : 0.0;
      isoCurrentOpacity += (targetShellOp - isoCurrentOpacity) * 0.06;
      if (isoCurrentOpacity < 0.01 && !isIsolation) {
        isoDomeGroup.visible = false;
      } else {
        isoDomeGroup.visible = true;
        isoShellMat.opacity = isoCurrentOpacity;
        isoWireMat.opacity = isoCurrentOpacity * (0.28 / 0.12);
        isoBaseMat.opacity = isoCurrentOpacity * (0.50 / 0.12);
        isoScanMat.opacity = isoCurrentOpacity * (0.65 / 0.12);
        if (!prefersReducedMotion) {
          const scanCycle = ((now * 0.001) % 2.0) / 2.0;
          const sy = 0.1 + scanCycle * (isoActiveRadius * 0.9);
          const sr = Math.sqrt(Math.max(0.04, isoActiveRadius * isoActiveRadius - sy * sy));
          isoScanRing.position.y = sy;
          isoScanRing.scale.set(sr, sr, 1);
        }
      }

      if (isIsolation && !prefersReducedMotion) {
        firewallEdgeMat.opacity = 0.24 + 0.18 * (0.5 + 0.5 * Math.sin(now * 0.004));
        scanMat.uniforms.uActive.value += (1.0 - scanMat.uniforms.uActive.value) * 0.08;
        scanPlane.position.z = Math.sin(now * 0.0014) * 7.5 + 1.5;
      } else {
        firewallEdgeMat.opacity += (0.22 - firewallEdgeMat.opacity) * 0.1;
        scanMat.uniforms.uActive.value += (0.0 - scanMat.uniforms.uActive.value) * 0.1;
      }

      if (!prefersReducedMotion) {
        const sweepCycle = (sharedUniforms.uTime.value % 6.0) / 6.0;
        const sweepR = 1.0 + sweepCycle * 19.0;
        floorSweepRing.scale.set(sweepR, sweepR, 1);
        floorSweepMat.opacity = Math.sin(sweepCycle * Math.PI) * 0.36;
      } else {
        floorSweepMat.opacity = 0.0;
      }

      const activeScen = ATTACK_SCENARIOS[state.activeScenario];
      const introConduitBoost = entryIntro && state.introActive ? entryIntro.getConduitBoost() : 0.0;
      const introPktMult = entryIntro && state.introActive ? entryIntro.getPacketSpeedMult() : 1.0;

      for (let idx = 0; idx < conduits.length; idx++) {
        const c = conduits[idx];
        const activeConduitIdx = activeTargetKey === 'tap' ? 0 : (activeTargetKey === 'app' ? 1 : (activeTargetKey === 'hpc' ? 2 : (activeTargetKey === 'auth' ? 3 : (activeTargetKey === 'vault' ? 7 : (activeTargetKey === 'soc' ? 8 : -1)))));
        const isThreatPath = isIsolation && idx === activeConduitIdx;
        c.mesh.material.uniforms.uIsThreat.value = isThreatPath ? 1.0 : 0.0;
        const focusNode = isIsolation ? 'soc' : (state.hoveredNode || state.selectedNode);
        const active = focusNode && c.nodes.includes(focusNode) && !isThreatPath;
        const targetHighlight = Math.min(1.0, (active ? 1.0 : 0.0) + introConduitBoost);
        c.mesh.material.uniforms.uHighlight.value += (targetHighlight - c.mesh.material.uniforms.uHighlight.value) * 0.12;
      }

      let colorDirty = false;
      for (let r = 0; r < conduits.length; r++) {
        const activeConduitIdx2 = activeTargetKey === 'tap' ? 0 : (activeTargetKey === 'app' ? 1 : (activeTargetKey === 'hpc' ? 2 : (activeTargetKey === 'auth' ? 3 : (activeTargetKey === 'vault' ? 7 : (activeTargetKey === 'soc' ? 8 : -1)))));
        const isThreatNow = isIsolation && r === activeConduitIdx2;
        if (routeThreatCache[r] !== isThreatNow) {
          routeThreatCache[r] = isThreatNow;
          colorDirty = true;
          const col = isThreatNow ? cThreatRed : (r % 2 === 0 ? cHealthyCyan : cHealthyBlue);
          const baseIdx = r * PACKETS_PER_ROUTE;
          for (let p = 0; p < PACKETS_PER_ROUTE; p++) {
            pktMesh.setColorAt(baseIdx + p, col);
            trailMesh.setColorAt(baseIdx + p, col);
          }
        }
      }
      if (colorDirty) {
        if (pktMesh.instanceColor) pktMesh.instanceColor.needsUpdate = true;
        if (trailMesh.instanceColor) trailMesh.instanceColor.needsUpdate = true;
      }

      const targetTowerObj = isIsolation && activeTargetKey ? nodeObjects[activeTargetKey] : null;
      const targetTowerPos = targetTowerObj ? targetTowerObj.group.position : null;
      const targetDomeR2 = isoActiveRadius * isoActiveRadius;

      for (let i = 0; i < pktData.length; i++) {
        const pd = pktData[i];
        const pts = conduits[pd.routeIdx].spacedPoints;
        const maxIdx = pts.length - 1;
        const isThreatRoute = routeThreatCache[pd.routeIdx];
        let mult = (isThreatRoute ? 1.85 : 1.0) * introPktMult;

        const curIdx = Math.max(0, Math.min(maxIdx - 1, Math.floor(pd.t * maxIdx)));
        tempPos.copy(pts[curIdx]);
        if (isThreatRoute && targetTowerPos) {
          const dx = tempPos.x - targetTowerPos.x;
          const dz = tempPos.z - targetTowerPos.z;
          if (dx * dx + tempPos.y * tempPos.y + dz * dz < targetDomeR2) {
            mult = 0.42 * introPktMult;
          }
        }

        if (!prefersReducedMotion) {
          pd.t = ((pd.t + dt * pd.speed * mult * state.loginBoost) % 1 + 1) % 1;
        }
        const u = pd.t;
        const ptIdx = Math.max(0, Math.min(maxIdx - 1, Math.floor(u * maxIdx)));
        const trailIdx = Math.max(0, ptIdx - 2);

        tempPos.copy(pts[ptIdx]);
        tempLook.copy(pts[ptIdx + 1]);
        tempPktObj.position.copy(tempPos);
        tempPktObj.lookAt(tempLook);
        const edgeSmooth = Math.min(1, u / 0.08) * Math.min(1, (1 - u) / 0.08);
        const sLen = (isThreatRoute ? 1.45 : 1.0) * (0.45 + 0.55 * edgeSmooth);
        const sRad = 0.5 + 0.5 * edgeSmooth;
        tempPktObj.scale.set(sRad, sRad, sLen);
        tempPktObj.updateMatrix();
        pktMesh.setMatrixAt(i, tempPktObj.matrix);

        trailObj.position.copy(pts[trailIdx]);
        trailObj.lookAt(tempPos);
        trailObj.scale.set(sRad * 0.85, sRad * 0.85, sLen * 0.9);
        trailObj.updateMatrix();
        trailMesh.setMatrixAt(i, trailObj.matrix);
      }
      pktMesh.instanceMatrix.needsUpdate = true;
      trailMesh.instanceMatrix.needsUpdate = true;

      const towerKeyList = Object.keys(nodeObjects);
      for (let k = 0; k < towerKeyList.length; k++) {
        const key = towerKeyList[k];
        const obj = nodeObjects[key];
        const isFocus = state.hoveredNode === key || state.selectedNode === key;
        const introPulse = entryIntro && state.introActive ? entryIntro.getTowerPulse(key) : 0.0;
        const s = (isFocus ? 1.09 : 1.0) + introPulse * 0.14;
        towerScaleVec.set(s, s, s);
        obj.group.scale.lerp(towerScaleVec, 0.12);

        const isTarget = isIsolation && key === activeTargetKey;
        if (key === 'core') {
          obj.accentMat.color.setHex(0x1d4ed8);
        } else {
          if (obj.bladeInst && obj.bladeCount && !prefersReducedMotion) {
            const seqPhase = (sharedUniforms.uTime.value * 2.4 + k * 0.5) % obj.bladeCount;
            for (let b = 0; b < obj.bladeCount; b++) {
              const dist = Math.abs(b - seqPhase);
              const boost = Math.max(0, 1 - dist);
              if (isTarget) {
                obj.bladeInst.setColorAt(b, cThreatRed);
              } else {
                tempBladeColor.copy(cHealthyCyan).lerp(cHealthyBlue, 0.35 * (1 - boost));
                obj.bladeInst.setColorAt(b, tempBladeColor);
              }
            }
            if (obj.bladeInst.instanceColor) obj.bladeInst.instanceColor.needsUpdate = true;
          }
          obj.accentMat.color.setHex(isTarget ? 0xdc2626 : 0x38bdf8);
          if (obj.edgeMat) obj.edgeMat.color.setHex(isTarget ? 0xdc2626 : (isFocus ? 0x1d4ed8 : 0x38bdf8));
          obj.beaconMat.color.setHex(isTarget ? 0xdc2626 : 0x1d4ed8);
        }
      }

      // Animate moving 3D network-operations strip (LEDs, packets, 6s scan bar)
      if (!prefersReducedMotion) {
        const opsPhase = (sharedUniforms.uTime.value * 1.8) % OPS_MOD_COUNT;
        for (let m = 0; m < OPS_MOD_COUNT; m++) {
          const dist = Math.abs(m - opsPhase);
          const pulse = Math.max(0, 1 - dist * 0.8);
          tempBladeColor.copy(cHealthyBlue).lerp(cHealthyCyan, pulse);
          opsLedInst.setColorAt(m, tempBladeColor);
        }
        if (opsLedInst.instanceColor) opsLedInst.instanceColor.needsUpdate = true;

        for (let i = 0; i < opsPktData.length; i++) {
          const op = opsPktData[i];
          op.t = (op.t + dt * op.speed) % 1;
          const pts = opsCurves[op.curveIdx];
          const pIdx = Math.max(0, Math.min(pts.length - 2, Math.floor(op.t * (pts.length - 1))));
          tempPos.copy(pts[pIdx]);
          tempLook.copy(pts[pIdx + 1]);
          opsDummy.position.copy(tempPos);
          opsDummy.lookAt(tempLook);
          opsDummy.scale.set(1, 1, 1);
          opsDummy.updateMatrix();
          opsPktInst.setMatrixAt(i, opsDummy.matrix);
        }
        opsPktInst.instanceMatrix.needsUpdate = true;

        const opsScanP = (sharedUniforms.uTime.value % 6.0) / 6.0;
        opsScanBar.position.x = -3.8 + opsScanP * 7.6;
        opsScanMat.opacity = Math.sin(opsScanP * Math.PI) * 0.35;
      }

      renderer.render(scene, camera);
    }

    state.rafId = requestAnimationFrame(animate);
    window.addEventListener('pagehide', () => {
      if (state.rafId) cancelAnimationFrame(state.rafId);
      if (endActiveIntro) endActiveIntro();
      renderer.dispose();
    }, { once: true });
  }

  /* ========================================================================
     4. 3D-ISOMETRIC 2D CANVAS FALLBACK RENDERER (NO-WEBGL SAFE)
     ======================================================================== */
  function initCanvas2DFallback() {
    const canvas = document.createElement('canvas');
    const ctx = canvas.getContext('2d');
    if (!ctx) return;
    stageEl.appendChild(canvas);

    function resize() {
      canvas.width = window.innerWidth;
      canvas.height = window.innerHeight;
    }
    window.addEventListener('resize', resize);
    resize();

    let phase = 0;
    let zoom = 1;

    function projectIso(x, y, z) {
      const cx = canvas.width * 0.64;
      const cy = canvas.height * 0.52;
      const scale = Math.min(canvas.width, canvas.height) * 0.036 * zoom;
      const px = cx + (x - z * 0.55) * scale + state.mouseX * 14;
      const py = cy + ((x + z) * 0.28 - y * 0.85) * scale + state.mouseY * 10;
      return { x: px, y: py };
    }

    function drawTower(x, z, h, color, labelKey) {
      const b = projectIso(x, 0, z);
      const t = projectIso(x, h, z);
      const w = 16 * zoom;
      ctx.fillStyle = color;
      ctx.fillRect(t.x - w * 0.5, t.y, w, Math.max(10, b.y - t.y));
      ctx.strokeStyle = '#38bdf8';
      ctx.lineWidth = 1.2;
      ctx.strokeRect(t.x - w * 0.5, t.y, w, Math.max(10, b.y - t.y));
      return { x: t.x, y: t.y, key: labelKey };
    }

    let pts2D = [];
    canvas.addEventListener('click', (e) => {
      if (state.loginActive) return;
      for (const p of pts2D) {
        if (Math.hypot(e.clientX - p.x, e.clientY - p.y) <= 22) {
          openTelemetryCard(p.key, e.clientX, e.clientY);
          break;
        }
      }
    });

    function draw2D() {
      requestAnimationFrame(draw2D);
      if (!prefersReducedMotion) phase += state.loginActive ? 0.025 : 0.008;
      zoom += ((state.loginActive ? 1.65 : 1.0) - zoom) * 0.08;

      ctx.clearRect(0, 0, canvas.width, canvas.height);

      // Isometric ground grid
      ctx.strokeStyle = 'rgba(203, 213, 225, 0.45)';
      ctx.lineWidth = 1;
      for (let g = -12; g <= 12; g += 3) {
        const a = projectIso(g, 0, -12);
        const b = projectIso(g, 0, 12);
        ctx.beginPath(); ctx.moveTo(a.x, a.y); ctx.lineTo(b.x, b.y); ctx.stroke();
        const c = projectIso(-12, 0, g);
        const d = projectIso(12, 0, g);
        ctx.beginPath(); ctx.moveTo(c.x, c.y); ctx.lineTo(d.x, d.y); ctx.stroke();
      }

      const scen = ATTACK_SCENARIOS[state.activeScenario];
      const links = [
        ['wan', 'tap'], ['wan', 'app'], ['wan', 'hpc'], ['wan', 'auth'],
        ['tap', 'core'], ['core', 'hpc'], ['core', 'auth'], ['hpc', 'vault'], ['core', 'soc']
      ];

      links.forEach(([a, b], idx) => {
        const pA = projectIso(NETWORK_NODES[a].pos[0], 1.2, NETWORK_NODES[a].pos[2]);
        const pB = projectIso(NETWORK_NODES[b].pos[0], 1.2, NETWORK_NODES[b].pos[2]);
        const isThreat = (state.activeScene === 3 || state.activeScene === 4) && idx === scen.conduitIndex;
        ctx.beginPath();
        ctx.moveTo(pA.x, pA.y);
        ctx.lineTo(pB.x, pB.y);
        ctx.strokeStyle = isThreat ? '#dc2626' : '#94a3b8';
        ctx.lineWidth = isThreat ? 2.5 : 1.4;
        ctx.stroke();

        const t = (phase + idx * 0.17) % 1;
        ctx.beginPath();
        ctx.arc(pA.x + (pB.x - pA.x) * t, pA.y + (pB.y - pA.y) * t, 4, 0, Math.PI * 2);
        ctx.fillStyle = isThreat ? '#dc2626' : '#38bdf8';
        ctx.fill();
      });

      pts2D = Object.keys(NETWORK_NODES).map((k) => {
        const n = NETWORK_NODES[k];
        const isTarget = (state.activeScene === 3 || state.activeScene === 4) && k === scen.targetNode;
        const col = k === 'core' ? '#0f2540' : (isTarget ? '#dc2626' : '#1d4ed8');
        return drawTower(n.pos[0], n.pos[2], n.height, col, k);
      });
    }
    requestAnimationFrame(draw2D);
  }

  /* ========================================================================
     5. SCROLL SYNCHRONIZATION, MOBILE DRAWER & 7-WAYPOINT RAIL
     ======================================================================== */
  const sceneBands = Array.from(document.querySelectorAll('.scene-band'));
  const railBtns = Array.from(document.querySelectorAll('.waypoint-rail button'));
  const hudZone = document.getElementById('hud-zone');
  const hudState = document.getElementById('hud-state');
  const hudPulse = document.getElementById('hud-pulse');

  function updateScrollProgress() {
    const docHeight = document.documentElement.scrollHeight - window.innerHeight;
    state.scrollT = docHeight > 0 ? Math.max(0, Math.min(1, window.scrollY / docHeight)) : 0;
  }

  updateScrollProgress();

  function setActiveScene(idx) {
    state.activeScene = idx;
    if (idx !== 3 && state.attackActive) {
      clearAttackScenario();
    }

    const meta = SCENE_META[idx] || SCENE_META[0];
    if (hudZone) hudZone.textContent = meta.zone;
    if (hudState) hudState.textContent = meta.status;
    if (hudPulse) hudPulse.className = 'hud-pulse' + (meta.pulse ? ` ${meta.pulse}` : '');

    document.body.classList.toggle('scene-hero', idx === 0);
    document.body.classList.toggle('scene-platform', idx === 6);
    railBtns.forEach((b, i) => b.setAttribute('aria-current', i === idx ? 'true' : 'false'));
  }

  const sceneObserver = new IntersectionObserver(
    (entries) => {
      entries.forEach((entry) => {
        if (entry.isIntersecting) {
          entry.target.classList.add('is-inview');
          setActiveScene(Number(entry.target.dataset.scene));
        }
      });
    },
    { threshold: 0.35 }
  );
  sceneBands.forEach((b) => sceneObserver.observe(b));
  if (sceneBands[0]) sceneBands[0].classList.add('is-inview');
  document.body.classList.add('scene-hero');

  railBtns.forEach((btn) => {
    btn.addEventListener('click', () => {
      const target = document.getElementById(btn.dataset.target);
      if (target) target.scrollIntoView({ behavior: prefersReducedMotion ? 'auto' : 'smooth' });
    });
  });

  const mobileMenuBtn = document.getElementById('mobile-menu-btn');
  const mobileDrawer = document.getElementById('mobile-drawer');
  if (mobileMenuBtn && mobileDrawer) {
    mobileMenuBtn.addEventListener('click', () => {
      const isOpen = mobileDrawer.classList.toggle('open');
      mobileMenuBtn.setAttribute('aria-expanded', isOpen ? 'true' : 'false');
    });
  }

  /* ========================================================================
     6. NODE TELEMETRY INSPECTOR, SCENARIO SIMULATOR & SHAP SYNC
     ======================================================================== */
  const popover = document.getElementById('telemetry-popover');
  const nodeChips = Array.from(document.querySelectorAll('.node-chip'));

  function openTelemetryCard(key, clientX, clientY) {
    const info = NETWORK_NODES[key];
    if (!info || !popover) return;
    state.selectedNode = key;
    nodeChips.forEach((c) => c.classList.toggle('active', c.dataset.node === key));

    document.getElementById('insp-node-name').textContent = info.id;
    document.getElementById('insp-node-cidr').textContent = info.cidr;
    document.getElementById('insp-node-proto').textContent = info.proto;
    const stEl = document.getElementById('insp-node-status');
    stEl.textContent = info.status;
    stEl.style.color = info.statusColor;
    document.getElementById('insp-node-role').textContent = info.role;

    const left = Math.min(Math.max(20, (clientX || window.innerWidth * 0.56) - 160), window.innerWidth - 356);
    const top = Math.min(Math.max(88, (clientY || window.innerHeight * 0.36) - 60), window.innerHeight - 270);
    popover.style.left = `${left}px`;
    popover.style.top = `${top}px`;
    popover.classList.add('visible');
    popover.setAttribute('aria-hidden', 'false');
  }

  function closeTelemetryCard() {
    if (!popover) return;
    popover.classList.remove('visible');
    popover.setAttribute('aria-hidden', 'true');
  }

  const closePopoverBtn = document.getElementById('popover-close-btn');
  if (closePopoverBtn) closePopoverBtn.addEventListener('click', closeTelemetryCard);

  nodeChips.forEach((chip) => {
    chip.addEventListener('click', (e) => {
      const r = e.currentTarget.getBoundingClientRect();
      openTelemetryCard(chip.dataset.node, r.right + 160, r.top - 30);
    });
  });

  function renderBarList(containerId, items) {
    const el = document.getElementById(containerId);
    if (!el) return;
    el.innerHTML = items
      .map(
        (b) => `
        <div>
          <div class="shap-head">
            <span class="mono">${b.label}</span>
            <span class="mono">${b.val}</span>
          </div>
          <div class="shap-bar-bg">
            <div class="shap-bar-fill ${b.cls || ''}" style="width: ${b.pct}%;"></div>
          </div>
        </div>`
      )
      .join('');
  }

  function updateMlDetailPanel() {
    const scen = ATTACK_SCENARIOS[state.activeScenario];
    const stageConfigs = [
      {
        badge: 'Capture · Header sanitization',
        title: 'Header sanitization',
        desc: '64-byte header capture with payloads removed.',
        bars: scen.shapDrivers
      },
      {
        badge: 'Features // Flow feature extraction',
        title: 'Flow feature extraction',
        desc: 'Builds flow features and balances the classes for training.',
        bars: scen.shapDrivers
      },
      {
        badge: 'Detection // Model ensemble',
        title: 'Model ensemble',
        desc: 'Random Forest and XGBoost, with LSTM and Transformer models for deep detection.',
        bars: scen.ensembleScores
      },
      {
        badge: 'Explanation // SHAP attribution',
        title: 'SHAP attribution',
        desc: 'Shows which features drove each verdict.',
        bars: scen.shapDrivers
      }
    ];

    const activeCfg = stageConfigs[state.activeMlStage];
    document.getElementById('ml-stage-badge').textContent = activeCfg.badge;
    document.getElementById('ml-stage-title').textContent = activeCfg.title;
    document.getElementById('ml-stage-desc').textContent = activeCfg.desc;
    renderBarList('ml-stage-bars', activeCfg.bars);
  }

  const scenarioBtns = Array.from(document.querySelectorAll('.scenario-btn'));
  const clearScenBtn = document.getElementById('clear-scenario-btn');

  function clearAttackScenario() {
    state.attackActive = false;
    state.attackTarget = null;
    scenarioBtns.forEach((b) => b.classList.remove('active'));
    const vBadge = document.getElementById('sim-vector-badge');
    vBadge.textContent = 'Select a scenario above';
    vBadge.className = 'badge badge-blue';
    document.getElementById('sim-conduit-label').textContent = 'None';
    const tMetric = document.getElementById('sim-telemetry-metric');
    tMetric.textContent = 'No active isolation';
    tMetric.style.color = 'var(--ink-secondary)';
  }

  if (clearScenBtn) {
    clearScenBtn.addEventListener('click', clearAttackScenario);
  }

  scenarioBtns.forEach((btn) => {
    btn.addEventListener('click', () => {
      const key = btn.dataset.scenario;
      const scen = ATTACK_SCENARIOS[key];
      const wasActive = state.attackActive && state.attackTarget === scen.targetNode;
      if (wasActive) {
        clearAttackScenario();
        return;
      }

      state.activeScenario = key;
      state.attackActive = true;
      state.attackTarget = scen.targetNode;
      scenarioBtns.forEach((b) => b.classList.toggle('active', b === btn));

      const vBadge = document.getElementById('sim-vector-badge');
      vBadge.textContent = scen.badge;
      vBadge.className = 'badge badge-critical';
      document.getElementById('sim-conduit-label').textContent = NETWORK_NODES[scen.targetNode].id;
      const tMetric = document.getElementById('sim-telemetry-metric');
      tMetric.textContent = scen.metric;
      tMetric.style.color = 'var(--status-alert)';
      updateMlDetailPanel();
    });
  });

  const mlCards = Array.from(document.querySelectorAll('.ml-card'));
  mlCards.forEach((card) => {
    card.addEventListener('click', () => {
      const idx = Number(card.dataset.mlstage);
      state.activeMlStage = idx;
      mlCards.forEach((c, i) => {
        const active = i === idx;
        c.classList.toggle('active', active);
        c.setAttribute('aria-selected', active ? 'true' : 'false');
      });
      updateMlDetailPanel();
    });
  });

  updateMlDetailPanel();

  const catBtns = Array.from(document.querySelectorAll('.cat-btn'));
  const dashRows = Array.from(document.querySelectorAll('#dash-alert-tbody tr'));

  let selectedFlowId = 'ALT-9408';

  function selectDashboardFlow(flowId) {
    const info = FLOW_DRAWER_DATA[flowId];
    if (!info) return;
    selectedFlowId = flowId;
    dashRows.forEach((r) => r.classList.toggle('selected', r.dataset.flow === flowId));
    document.getElementById('drawer-flow-title').textContent = info.header;
    const badgeEl = document.getElementById('drawer-class-badge');
    badgeEl.textContent = info.badge;
    badgeEl.className = `badge ${info.badgeCls} badge-class-pill`;

    const setField = (id, val) => {
      const el = document.getElementById(id);
      if (el) {
        el.textContent = val;
        el.title = val;
      }
    };
    setField('drawer-src', info.src);
    setField('drawer-dst', info.dst);
    setField('drawer-proto', info.proto);
    setField('drawer-verdict', info.verdict);
    setField('drawer-conf', info.conf);
    setField('drawer-prio', info.prio);
    setField('drawer-status', info.status);
    renderBarList('drawer-shap-bars', info.bars);
  }

  dashRows.forEach((row) => {
    row.addEventListener('click', () => selectDashboardFlow(row.dataset.flow));
  });

  document.querySelectorAll('.drawer-action-btn').forEach((btn) => {
    btn.addEventListener('click', () => {
      const info = FLOW_DRAWER_DATA[selectedFlowId];
      if (!info) return;
      info.status = btn.dataset.action;
      if (btn.dataset.action === 'Benign') {
        info.verdict = 'Normal';
        info.badge = 'Normal';
        info.badgeCls = 'badge-solid-safe';
      }
      selectDashboardFlow(selectedFlowId);
    });
  });

  catBtns.forEach((btn) => {
    btn.addEventListener('click', () => {
      const cat = btn.dataset.cat;
      catBtns.forEach((b) => b.classList.toggle('active', b === btn));
      dashRows.forEach((row) => {
        row.style.display = cat === 'All' || row.dataset.cat === cat ? '' : 'none';
      });
    });
  });

  selectDashboardFlow('ALT-9408');

  /* ========================================================================
     7. 750MS SPATIAL PORTAL LOGIN TRANSITION & REAL NIDS AUTH
     ======================================================================== */
  const loginOverlay = document.getElementById('login-portal-overlay');
  const loginCard = document.getElementById('login-portal-card');
  const operatorInput = document.getElementById('portal-operator-id');
  const mfaToggle = document.getElementById('mfa-hardware-toggle');
  const mfaBox = document.getElementById('mfa-token-box');
  const authStatus = document.getElementById('portal-auth-status');
  let lastTriggerEl = null;

  if (mfaToggle && mfaBox) {
    mfaToggle.addEventListener('change', () => {
      mfaBox.classList.toggle('visible', mfaToggle.checked);
      if (mfaToggle.checked) {
        document.getElementById('portal-mfa-code').focus();
      }
    });
  }

  function openLoginPortal(triggerEl) {
    if (state.introActive && endActiveIntro) {
      endActiveIntro();
    }
    lastTriggerEl = triggerEl || document.activeElement;
    state.savedScrollY = window.scrollY;
    closeTelemetryCard();
    if (hoverTag) hoverTag.classList.remove('visible');
    if (mobileDrawer) mobileDrawer.classList.remove('open');
    state.loginActive = true;

    document.body.classList.add('login-active');
    if (loginOverlay) loginOverlay.setAttribute('aria-hidden', 'false');

    setTimeout(() => {
      if (operatorInput) operatorInput.focus();
    }, prefersReducedMotion ? 10 : 480);
  }

  if (window.location.hash === '#signin') {
    setTimeout(() => openLoginPortal(), 120);
  }
  window.addEventListener('hashchange', () => {
    if (window.location.hash === '#signin' && !state.loginActive) {
      openLoginPortal();
    }
  });

  function closeLoginPortal() {
    state.loginActive = false;
    document.body.classList.remove('login-active');
    if (loginOverlay) loginOverlay.setAttribute('aria-hidden', 'true');
    if (authStatus) authStatus.classList.remove('visible', 'error');

    window.scrollTo({ top: state.savedScrollY, behavior: 'auto' });
    updateScrollProgress();

    if (lastTriggerEl && typeof lastTriggerEl.focus === 'function') {
      lastTriggerEl.focus();
    }
  }

  const isAlreadyLoggedIn = !!(window.NidsAuth && window.NidsAuth.isLoggedIn());

  ['nav-signin-btn', 'mobile-signin-btn'].forEach((id) => {
    const el = document.getElementById(id);
    if (!el) return;
    if (isAlreadyLoggedIn) {
      if (id === 'nav-signin-btn') {
        const span = el.querySelector('span');
        if (span) span.textContent = 'Go to Dashboard';
      } else {
        el.textContent = 'Go to Dashboard';
      }
      el.addEventListener('click', () => {
        window.location.href = window.NidsAuth.homeUrl();
      });
    } else {
      el.addEventListener('click', () => openLoginPortal(el));
    }
  });

  const returnBtn = document.getElementById('return-network-btn');
  if (returnBtn) returnBtn.addEventListener('click', closeLoginPortal);

  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape') {
      if (state.loginActive) closeLoginPortal();
      else closeTelemetryCard();
      return;
    }
    if (e.key === 'Tab' && state.loginActive && loginCard) {
      const focusables = Array.from(loginCard.querySelectorAll('a[href], button, input, [tabindex]:not([tabindex="-1"])')).filter(
        (el) => el.offsetParent !== null
      );
      const first = focusables[0];
      const last = focusables[focusables.length - 1];
      if (e.shiftKey && document.activeElement === first) {
        e.preventDefault();
        last.focus();
      } else if (!e.shiftKey && document.activeElement === last) {
        e.preventDefault();
        first.focus();
      }
    }
  });

  const portalSubmitBtn = document.querySelector('#portal-login-form button[type="submit"]');
  const portalForm = document.getElementById('portal-login-form');

  if (portalForm) {
    portalForm.addEventListener('submit', async (e) => {
      e.preventDefault();
      const opVal = operatorInput.value.trim();
      const passVal = document.getElementById('portal-passphrase').value;
      const mfaVal = document.getElementById('portal-mfa-code').value.trim();

      authStatus.classList.remove('error');
      if (!opVal || !passVal) {
        authStatus.textContent = 'Please enter both your Email / Operator ID and Password.';
        authStatus.classList.add('visible', 'error');
        operatorInput.focus();
        return;
      }
      if (mfaToggle && mfaToggle.checked && !/^\d{6}$/.test(mfaVal)) {
        authStatus.textContent = 'Please enter a valid 6-digit MFA authenticator code.';
        authStatus.classList.add('visible', 'error');
        document.getElementById('portal-mfa-code').focus();
        return;
      }

      if (!window.NidsApi || !window.NidsAuth) {
        window.location.href = 'pages/login.html';
        return;
      }

      if (portalSubmitBtn) portalSubmitBtn.disabled = true;
      authStatus.textContent = 'Verifying operator credentials...';
      authStatus.classList.add('visible');

      const res = await window.NidsApi.login(opVal, passVal);

      if (!res || !res.ok) {
        if (portalSubmitBtn) portalSubmitBtn.disabled = false;
        authStatus.textContent = (res && res.error) || 'Incorrect email or password.';
        authStatus.classList.add('visible', 'error');
        return;
      }

      const otpToken = res.data && (res.data.otpSessionToken || res.data.tempToken);
      if (otpToken || (res.data && res.data.otpRequired)) {
        const emailAddr = res.data.email || (res.data.user && res.data.user.email) || opVal;
        window.NidsAuth.setPendingOtp(otpToken, emailAddr, res.data.setup || null);
        if (mfaToggle && mfaToggle.checked && /^\d{6}$/.test(mfaVal)) {
          authStatus.textContent = 'Verifying 6-digit authenticator token...';
          const otpRes = await window.NidsApi.verifyOtp(otpToken, mfaVal);
          if (!otpRes || !otpRes.ok || !otpRes.data || !otpRes.data.token) {
            if (portalSubmitBtn) portalSubmitBtn.disabled = false;
            authStatus.textContent = (otpRes && otpRes.error) || 'Invalid 6-digit verification code.';
            authStatus.classList.add('visible', 'error');
            return;
          }
          window.NidsAuth.setSession(otpRes.data.token, otpRes.data.user, otpRes.data.expiresAt);
          authStatus.textContent = `Session verified for ${otpRes.data.user.name}. Entering Core-NIDS console...`;
          window.location.href = 'pages/overview.html';
          return;
        }
        authStatus.textContent = 'Credentials accepted. Redirecting to 2-factor authenticator verification...';
        window.location.href = 'pages/otp.html';
        return;
      }

      if (!res.data || !res.data.token) {
        if (portalSubmitBtn) portalSubmitBtn.disabled = false;
        authStatus.textContent = 'OTP verification is required before entering the console.';
        authStatus.classList.add('visible', 'error');
        return;
      }

      window.NidsAuth.setSession(res.data.token, res.data.user, res.data.expiresAt);
      window.location.href = 'pages/overview.html';
    });
  }


  /* Walkthrough request form validation (preview only) */
  const wtForm = document.getElementById('walkthrough-form');
  if (wtForm) {
    const wtName = document.getElementById('wt-name');
    const wtEmail = document.getElementById('wt-email');
    const wtNameErr = document.getElementById('wt-name-error');
    const wtEmailErr = document.getElementById('wt-email-error');
    const wtConfirm = document.getElementById('wt-confirm');

    wtForm.addEventListener('submit', (e) => {
      e.preventDefault();
      let valid = true;
      const nameVal = wtName.value.trim();
      const emailVal = wtEmail.value.trim();
      const emailOk = /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(emailVal);

      wtNameErr.classList.toggle('visible', !nameVal);
      wtName.classList.toggle('invalid', !nameVal);
      if (!nameVal) valid = false;

      wtEmailErr.classList.toggle('visible', !emailOk);
      wtEmail.classList.toggle('invalid', !emailOk);
      if (!emailOk) valid = false;

      wtConfirm.classList.remove('visible');
      if (!valid) {
        if (!nameVal) wtName.focus();
        else wtEmail.focus();
        return;
      }

      // Preview only: in production, POST form payload to /api/walkthrough
      wtConfirm.textContent = 'Thank you. We have received your request and will contact you soon.';
      wtConfirm.classList.add('visible');
      wtForm.reset();
    });
  }

  /* ========================================================================
     8. ENTRY SHIELD INTRO
     ======================================================================== */
  function createEntryShieldIntro(scene, camera, nodeObjects) {
    if (prefersReducedMotion) return null;

    let alreadySeen = false;
    try {
      alreadySeen = window.sessionStorage.getItem('nids-intro-seen') === '1';
    } catch (err) {
      alreadySeen = false;
    }
    if (alreadySeen) return null;

    state.introActive = true;

    const easeOutQuart = (t) => 1 - Math.pow(1 - t, 4);
    const easeInOutCubic = (t) => (t < 0.5 ? 4 * t * t * t : 1 - Math.pow(-2 * t + 2, 3) / 2);

    const viewDir = new THREE.Vector3(1.2, 1.5, 0.8).sub(camera.position).normalize();
    const shieldStartPos = camera.position.clone().addScaledVector(viewDir, 8.5);
    const corePos = new THREE.Vector3(1.6, 2.52, 0.0);

    const shieldGroup = new THREE.Group();
    shieldGroup.position.copy(shieldStartPos);

    const shieldGeo = new THREE.OctahedronGeometry(0.42, 0);
    const shieldMat = new THREE.MeshStandardMaterial({
      color: 0x1d4ed8,
      emissive: 0x1d4ed8,
      emissiveIntensity: 0.32,
      roughness: 0.25,
      metalness: 0.28,
      transparent: true,
      opacity: 0.92
    });
    const shieldCore = new THREE.Mesh(shieldGeo, shieldMat);
    shieldGroup.add(shieldCore);

    const ringGeo = new THREE.TorusGeometry(0.68, 0.022, 12, 64);
    const ringMat = new THREE.MeshBasicMaterial({
      color: 0x38bdf8,
      transparent: true,
      opacity: 0.82
    });
    const shieldRing = new THREE.Mesh(ringGeo, ringMat);
    shieldGroup.add(shieldRing);

    const outerRingGeo = new THREE.TorusGeometry(0.84, 0.014, 10, 64);
    const outerRingMat = new THREE.MeshBasicMaterial({
      color: 0x1d4ed8,
      transparent: true,
      opacity: 0.42
    });
    const outerRing = new THREE.Mesh(outerRingGeo, outerRingMat);
    outerRing.rotation.x = Math.PI / 3;
    shieldGroup.add(outerRing);

    scene.add(shieldGroup);

    // Larger blue protective dome: cobalt-to-cyan shell (10-14% fill) + finer wireframe + faint bright base outline
    const domeGroup = new THREE.Group();
    domeGroup.position.set(1.6, 0, 0);
    domeGroup.scale.setScalar(0.01);
    domeGroup.visible = false;

    const domeShellGeo = new THREE.SphereGeometry(1, 36, 20, 0, Math.PI * 2, 0, Math.PI * 0.5);
    const domeShellMat = new THREE.ShaderMaterial({
      transparent: true,
      depthWrite: false,
      side: THREE.DoubleSide,
      uniforms: {
        uOpacity: { value: 0.0 },
        uBaseColor: { value: new THREE.Color(0x1d4ed8) },
        uTopColor: { value: new THREE.Color(0x38bdf8) }
      },
      vertexShader: `
        varying vec2 vUv;
        void main() {
          vUv = uv;
          gl_Position = projectionMatrix * modelViewMatrix * vec4(position, 1.0);
        }
      `,
      fragmentShader: `
        uniform float uOpacity;
        uniform vec3 uBaseColor;
        uniform vec3 uTopColor;
        varying vec2 vUv;
        void main() {
          vec3 col = mix(uBaseColor, uTopColor, smoothstep(0.0, 1.0, vUv.y));
          gl_FragColor = vec4(col, uOpacity);
        }
      `
    });
    const domeShellMesh = new THREE.Mesh(domeShellGeo, domeShellMat);

    const domeWireGeo = new THREE.SphereGeometry(1.003, 40, 24, 0, Math.PI * 2, 0, Math.PI * 0.5);
    const domeWireMat = new THREE.MeshBasicMaterial({
      color: 0x38bdf8,
      wireframe: true,
      transparent: true,
      opacity: 0.0
    });
    const domeWireMesh = new THREE.Mesh(domeWireGeo, domeWireMat);

    const domeBaseGeo = new THREE.RingGeometry(0.992, 1.008, 72);
    const domeBaseMat = new THREE.MeshBasicMaterial({
      color: 0x38bdf8,
      side: THREE.DoubleSide,
      transparent: true,
      opacity: 0.0
    });
    const domeBaseMesh = new THREE.Mesh(domeBaseGeo, domeBaseMat);
    domeBaseMesh.rotation.x = -Math.PI / 2;
    domeBaseMesh.position.y = 0.005;

    domeGroup.add(domeShellMesh);
    domeGroup.add(domeWireMesh);
    domeGroup.add(domeBaseMesh);
    scene.add(domeGroup);

    const DOME_MAX_RADIUS = 23.5;
    const towerKeys = Object.keys(nodeObjects);
    let elapsed = 0;
    let cleanedUp = false;

    const overlay = document.createElement('div');
    overlay.className = 'intro-skip-overlay';
    overlay.setAttribute('aria-label', 'Skip intro animation');

    const skipHint = document.createElement('div');
    skipHint.className = 'intro-skip-hint';
    skipHint.innerHTML = '<span class="hero-interact-dot" aria-hidden="true"></span><span>Click to skip</span>';
    overlay.appendChild(skipHint);
    document.body.appendChild(overlay);

    function cleanup() {
      if (cleanedUp) return;
      cleanedUp = true;
      state.introActive = false;
      endActiveIntro = null;
      if (stageEl && stageEl.firstElementChild) stageEl.firstElementChild.style.opacity = '1';

      try {
        window.sessionStorage.setItem('nids-intro-seen', '1');
      } catch (err) {
        // Ignore storage errors
      }

      overlay.removeEventListener('click', onSkip);
      overlay.removeEventListener('touchstart', onSkip);
      window.removeEventListener('keydown', onSkip);
      if (overlay.parentNode) overlay.parentNode.removeChild(overlay);

      scene.remove(shieldGroup);
      scene.remove(domeGroup);
      shieldGeo.dispose();
      shieldMat.dispose();
      ringGeo.dispose();
      ringMat.dispose();
      outerRingGeo.dispose();
      outerRingMat.dispose();
      domeShellGeo.dispose();
      domeShellMat.dispose();
      domeWireGeo.dispose();
      domeWireMat.dispose();
      domeBaseGeo.dispose();
      domeBaseMat.dispose();
    }

    function onSkip() {
      cleanup();
    }

    overlay.addEventListener('click', onSkip);
    overlay.addEventListener('touchstart', onSkip, { passive: true });
    window.addEventListener('keydown', onSkip);
    endActiveIntro = cleanup;

    return {
      update(dt) {
        if (cleanedUp) return;
        elapsed += dt;

        if (elapsed < 0.8) {
          const appearT = easeOutQuart(Math.min(1, elapsed / 0.35));
          const pulse = 1 + Math.sin(elapsed * 7.0) * 0.06;
          shieldGroup.position.copy(shieldStartPos);
          shieldGroup.scale.setScalar(appearT * pulse);
          shieldCore.rotation.y += dt * 1.4;
          shieldRing.rotation.x += dt * 0.9;
          outerRing.rotation.y -= dt * 0.7;
        } else if (elapsed < 2.2) {
          const p = (elapsed - 0.8) / 1.4;
          const e = easeOutQuart(p);

          shieldGroup.position.lerpVectors(shieldStartPos, corePos, e);
          shieldGroup.scale.setScalar(Math.max(0.001, 1 - e));
          shieldMat.opacity = 0.92 * (1 - e);
          ringMat.opacity = 0.82 * (1 - e);
          outerRingMat.opacity = 0.42 * (1 - e);
          shieldCore.rotation.y += dt * 2.0;

          domeGroup.visible = true;
          domeGroup.scale.setScalar(0.5 + (DOME_MAX_RADIUS - 0.5) * e);
          domeShellMat.uniforms.uOpacity.value = 0.125 * e;
          domeWireMat.opacity = 0.28 * e;
          domeBaseMat.opacity = 0.55 * e;
          domeGroup.rotation.y += dt * 0.08;
        } else if (elapsed < 3.4) {
          shieldGroup.visible = false;
          domeGroup.visible = true;
          domeGroup.scale.setScalar(DOME_MAX_RADIUS);
          domeShellMat.uniforms.uOpacity.value = 0.125;
          domeWireMat.opacity = 0.28;
          domeBaseMat.opacity = 0.55;
          domeGroup.rotation.y += dt * 0.1;
        } else if (elapsed < 4.4) {
          const p = (elapsed - 3.4) / 1.0;
          const e = easeInOutCubic(p);
          domeShellMat.uniforms.uOpacity.value = 0.125 * (1 - e);
          domeWireMat.opacity = 0.28 * (1 - e);
          domeBaseMat.opacity = 0.55 * (1 - e);
          domeGroup.rotation.y += dt * 0.1;
        } else {
          cleanup();
        }
      },
      getTowerPulse(key) {
        if (elapsed < 2.2 || elapsed >= 3.4) return 0.0;
        const idx = towerKeys.indexOf(key);
        if (idx === -1) return 0.0;
        const holdP = (elapsed - 2.2) / 1.2;
        const center = (idx + 0.5) / towerKeys.length;
        const dist = Math.abs(holdP - center);
        return Math.max(0, 1 - dist * 5.5);
      },
      getConduitBoost() {
        if (elapsed < 2.2 || elapsed >= 3.4) return 0.0;
        const holdP = (elapsed - 2.2) / 1.2;
        return 0.55 * Math.sin(holdP * Math.PI);
      },
      getPacketSpeedMult() {
        if (elapsed < 2.2 || elapsed >= 3.4) return 1.0;
        const holdP = (elapsed - 2.2) / 1.2;
        return 1.0 + 0.5 * Math.sin(holdP * Math.PI);
      }
    };
  }

  bootSpatialWorld();
})();
