/**
 * Openix Air Purifier Card — zero-dependency ES module for Home Assistant.
 *
 * Hardware-authentic animated Winix C545 illustration + low-latency local control:
 *   - Sculpted Winix C545 silhouette (white or charcoal finish) with signature
 *     halftone dot-matrix front intake grille and recessed rubber feet
 *   - Live glowing top-console Air Quality Indicator LED bar (Blue / Amber / Red),
 *     dynamic clean-air exhaust streams scaled by fan speed, and PlasmaWave shimmer
 *   - Instant optimistic UI feedback (~111 ms live local mTLS A210 reconciliation)
 *   - Responsive @container layout (320px iPhone to 1920px+ multi-column dashboards)
 *   - Auto-discovers sibling entities on the same Openix device + visual card editor
 */

const CARD_VERSION = "0.1.5";

const AQI_META = {
  good: {
    label: "Good",
    color: "#22b8ff",
    glow: "rgba(34, 184, 255, 0.42)",
    soft: "rgba(34, 184, 255, 0.14)",
  },
  fair: {
    label: "Fair",
    color: "#f59e0b",
    glow: "rgba(245, 158, 11, 0.42)",
    soft: "rgba(245, 158, 11, 0.15)",
  },
  poor: {
    label: "Poor",
    color: "#ef4444",
    glow: "rgba(239, 68, 68, 0.44)",
    soft: "rgba(239, 68, 68, 0.15)",
  },
  unknown: {
    label: "Reading…",
    color: "#94a3b8",
    glow: "rgba(148, 163, 184, 0.22)",
    soft: "rgba(148, 163, 184, 0.12)",
  },
};

const SPEED_META = {
  off: { label: "Off", flowDur: 0, flowOpacity: 0, pct: 0 },
  sleep: { label: "Sleep", flowDur: 5.4, flowOpacity: 0.34, pct: 10 },
  low: { label: "Low", flowDur: 3.3, flowOpacity: 0.56, pct: 25 },
  medium: { label: "Med", flowDur: 2.1, flowOpacity: 0.74, pct: 50 },
  high: { label: "High", flowDur: 1.35, flowOpacity: 0.88, pct: 75 },
  turbo: { label: "Turbo", flowDur: 0.82, flowOpacity: 1.0, pct: 100 },
};

const CONTROLS = [
  { id: "auto", label: "Auto", kind: "preset", value: "auto" },
  { id: "sleep", label: "Sleep", kind: "preset", value: "sleep" },
  { id: "low", label: "Low", kind: "speed", pct: 25 },
  { id: "medium", label: "Med", kind: "speed", pct: 50 },
  { id: "high", label: "High", kind: "speed", pct: 75 },
  { id: "turbo", label: "Turbo", kind: "speed", pct: 100 },
];

function escapeHtml(val) {
  return String(val ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function buildHalftoneDots() {
  // Authentic Winix C545 perforated front matrix: 19 cols x 21 rows
  // Full dots across the lower intake fading organically upward & at outer edges.
  const cols = 19;
  const rows = 21;
  const x0 = 56;
  const x1 = 164;
  const y0 = 104;
  const y1 = 228;
  const dx = (x1 - x0) / (cols - 1);
  const dy = (y1 - y0) / (rows - 1);
  const parts = [];

  for (let r = 0; r < rows; r++) {
    for (let c = 0; c < cols; c++) {
      const colDist = Math.abs((c - (cols - 1) / 2) / ((cols - 1) / 2));
      let radius = 1.65;
      let opacity = 0.88;

      if (r < 5) {
        // Organic upward dispersion matching the real C545 faceplate
        const hash = ((r * 37 + c * 19 + r * c * 7 + 3) % 13) / 13;
        const threshold = 0.16 + (4 - r) * 0.18 + colDist * 0.22;
        if (hash < threshold) continue;
        radius = 0.72 + r * 0.19;
        opacity = 0.42 + r * 0.1;
      } else {
        if (colDist > 0.9) {
          radius = 0.95;
          opacity = 0.56;
        } else if (colDist > 0.76) {
          radius = 1.32;
          opacity = 0.76;
        }
      }

      const cx = (x0 + c * dx).toFixed(1);
      const cy = (y0 + r * dy).toFixed(1);
      parts.push(
        `<circle cx="${cx}" cy="${cy}" r="${radius.toFixed(2)}" opacity="${opacity.toFixed(2)}" />`
      );
    }
  }
  return parts.join("");
}

const HALFTONE_DOTS_SVG = buildHalftoneDots();

class OpenixCard extends HTMLElement {
  constructor() {
    super();
    this.attachShadow({ mode: "open" });
    this._config = {};
    this._hass = null;
    this._pending = null;
    this._pendingTimer = null;
    this._dialogOpen = false;
    this._rendered = false;
    this._lastSig = "";
  }

  static getConfigElement() {
    return document.createElement("openix-card-editor");
  }

  static getStubConfig(hass) {
    const fan = Object.keys(hass?.states || {}).find((id) => {
      if (!id.startsWith("fan.")) return false;
      const attrs = hass.states[id]?.attributes || {};
      return "plasmawave" in attrs || "air_quality" in attrs || id.includes("winix") || id.includes("c545");
    });
    return {
      entity: fan || "fan.winix_c545",
      finish: "white",
    };
  }

  setConfig(config) {
    if (!config || !config.entity) {
      throw new Error("Please select an Openix purifier fan entity.");
    }
    this._config = {
      finish: "white",
      show_filter: true,
      ...config,
    };
    this._lastSig = "";
    this._render();
  }

  set hass(hass) {
    this._hass = hass;
    this._reconcilePending();
    this._render();
  }

  getCardSize() {
    return 5;
  }

  getGridOptions() {
    return {
      columns: 6,
      rows: 5,
      min_columns: 4,
      min_rows: 4,
    };
  }

  disconnectedCallback() {
    if (this._pendingTimer) {
      clearTimeout(this._pendingTimer);
      this._pendingTimer = null;
    }
  }

  _discoverSiblings(fanEntityId) {
    const out = { fan: fanEntityId };
    if (!this._hass || !fanEntityId) return out;
    const entities = this._hass.entities || {};
    const fanEntry = entities[fanEntityId];
    const deviceId = fanEntry?.device_id;
    out.swVersion = deviceId ? this._hass?.devices?.[deviceId]?.sw_version || null : null;

    if (deviceId) {
      for (const [eid, meta] of Object.entries(entities)) {
        if (meta?.device_id !== deviceId) continue;
        const key = meta.translation_key || "";
        if (eid.startsWith("switch.") && (key === "plasmawave" || eid.includes("plasma"))) {
          out.plasmawave = eid;
        } else if (eid.startsWith("sensor.")) {
          if (key === "air_quality" || eid.endsWith("_air_quality")) out.airQuality = eid;
          else if (key === "air_quality_raw" || eid.endsWith("_air_quality_sensor")) out.airRaw = eid;
          else if (key === "ambient_light" || eid.endsWith("_ambient_light")) out.ambientLight = eid;
          else if (key === "filter_life" || eid.endsWith("_filter_life")) out.filterLife = eid;
          else if (key === "filter_hours" || eid.endsWith("_filter_hours")) out.filterHours = eid;
          else if (key === "wifi_firmware" || eid.endsWith("_wi_fi_firmware")) out.wifiFw = eid;
          else if (key === "mcu_firmware" || eid.endsWith("_mcu_firmware")) out.mcuFw = eid;
        } else if (eid.startsWith("binary_sensor.")) {
          if (key === "connected" || eid.endsWith("_connected")) out.connected = eid;
          else if (key === "filter_replacement" || eid.endsWith("_filter_replacement")) out.filterAlert = eid;
        }
      }
    }
    return out;
  }

  _readModel() {
    const fanId = this._config.entity;
    const siblings = this._discoverSiblings(fanId);
    const states = this._hass?.states || {};
    const fanSt = states[fanId];

    // Preview fallback if card is in picker before entity exists
    if (!fanSt) {
      return {
        demo: !this._hass,
        missing: Boolean(this._hass),
        siblings,
        name: this._config.name || "Winix C545",
        connected: false,
        unavailable: Boolean(this._hass),
        syncing: false,
        isOn: !this._hass,
        mode: "auto",
        fanSpeed: this._hass ? "off" : "low",
        preset: "auto",
        plasmawave: !this._hass,
        aqi: this._hass ? "unknown" : "good",
        airRaw: this._hass ? null : 18,
        ambientLight: this._hass ? null : 240,
        filterLife: this._hass ? null : 82,
        filterHours: this._hass ? null : 1164,
        filterAlert: false,
        wifiFw: null,
        mcuFw: null,
        latencyMs: null,
      };
    }

    const attrs = fanSt.attributes || {};
    const connectedSt = siblings.connected ? states[siblings.connected] : null;
    const connected = connectedSt
      ? connectedSt.state === "on"
      : fanSt.state !== "unavailable";
    const unavailable = fanSt.state === "unavailable" || !connected;
    const syncing = !unavailable && fanSt.state === "unknown";

    let isOn = fanSt.state === "on";
    let mode = attrs.operating_mode || (attrs.preset_mode === "auto" ? "auto" : "manual");
    let preset = attrs.preset_mode || (isOn ? mode : null);
    let fanSpeed = attrs.fan_speed || "off";
    if (!isOn) {
      fanSpeed = "off";
    } else if (!attrs.fan_speed) {
      const pct = Number(attrs.percentage ?? 0);
      if (preset === "sleep") fanSpeed = "sleep";
      else if (pct >= 88) fanSpeed = "turbo";
      else if (pct >= 63) fanSpeed = "high";
      else if (pct >= 38) fanSpeed = "medium";
      else if (pct > 0) fanSpeed = "low";
    }

    const plasmaSt = siblings.plasmawave ? states[siblings.plasmawave] : null;
    let plasmawave = plasmaSt
      ? plasmaSt.state === "on"
      : Boolean(attrs.plasmawave);

    const aqiSt = siblings.airQuality ? states[siblings.airQuality] : null;
    const aqiRawVal = aqiSt && aqiSt.state !== "unavailable" && aqiSt.state !== "unknown"
      ? aqiSt.state
      : attrs.air_quality;
    const aqi = AQI_META[aqiRawVal] ? aqiRawVal : "unknown";

    const numVal = (eid) => {
      if (!eid) return null;
      const st = states[eid];
      if (!st || st.state === "unavailable" || st.state === "unknown") return null;
      const n = Number(st.state);
      return Number.isFinite(n) ? n : null;
    };

    const strVal = (eid) => {
      if (!eid) return null;
      const st = states[eid];
      if (!st || st.state === "unavailable" || st.state === "unknown") return null;
      return st.state;
    };

    const filterLife = numVal(siblings.filterLife) ?? (attrs.filter_life_percent ?? null);
    const filterHours = numVal(siblings.filterHours);
    const filterAlertSt = siblings.filterAlert ? states[siblings.filterAlert] : null;
    const filterAlert = filterAlertSt ? filterAlertSt.state === "on" : filterLife !== null && filterLife <= 0;

    // Apply optimistic pending state so taps feel instant (~0 ms visual feedback)
    if (this._pending && !unavailable) {
      const p = this._pending;
      if (p.type === "power") {
        isOn = p.value;
        if (!isOn) fanSpeed = "off";
      } else if (p.type === "preset") {
        isOn = true;
        preset = p.value;
        if (p.value === "sleep") {
          fanSpeed = "sleep";
          mode = "manual";
          plasmawave = false;
        } else if (p.value === "auto") {
          mode = "auto";
          if (fanSpeed === "sleep" || fanSpeed === "off") {
            fanSpeed = "low";
          }
        }
      } else if (p.type === "speed") {
        isOn = true;
        preset = "manual";
        mode = "manual";
        fanSpeed = p.value;
      } else if (p.type === "plasmawave") {
        plasmawave = p.value;
      }
    }

    return {
      demo: false,
      missing: false,
      siblings,
      name: this._config.name || attrs.friendly_name || "Winix C545",
      connected,
      unavailable,
      syncing,
      isOn,
      mode,
      fanSpeed,
      preset,
      plasmawave,
      aqi,
      airRaw: numVal(siblings.airRaw),
      ambientLight: numVal(siblings.ambientLight),
      filterLife,
      filterHours,
      filterAlert,
      wifiFw: strVal(siblings.wifiFw),
      mcuFw: strVal(siblings.mcuFw),
      swVersion: siblings.swVersion || null,
      latencyMs: attrs.last_command_latency_ms ?? null,
    };
  }

  _reconcilePending() {
    if (!this._pending || !this._hass) return;
    const fanSt = this._hass.states?.[this._config.entity];
    if (!fanSt) return;
    const attrs = fanSt.attributes || {};
    const p = this._pending;
    let matched = false;
    if (p.type === "power") {
      matched = (fanSt.state === "on") === p.value;
    } else if (p.type === "preset") {
      matched = fanSt.state === "on" && attrs.preset_mode === p.value;
    } else if (p.type === "speed") {
      matched =
        fanSt.state === "on" &&
        attrs.operating_mode === "manual" &&
        attrs.fan_speed === p.value;
    } else if (p.type === "plasmawave") {
      const sw = this._discoverSiblings(this._config.entity).plasmawave;
      const actual = sw ? this._hass.states?.[sw]?.state === "on" : Boolean(attrs.plasmawave);
      matched = actual === p.value;
    }
    if (matched) {
      this._clearPending();
    }
  }

  _setPending(pending) {
    this._clearPending();
    this._pending = pending;
    this._pendingTimer = setTimeout(() => {
      this._pending = null;
      this._pendingTimer = null;
      this._lastSig = "";
      this._render();
    }, 4500);
    this._lastSig = "";
    this._render();
  }

  _clearPending() {
    this._pending = null;
    if (this._pendingTimer) {
      clearTimeout(this._pendingTimer);
      this._pendingTimer = null;
    }
  }

  _callService(domain, service, data) {
    if (!this._hass) return;
    const res = this._hass.callService(domain, service, data);
    if (res && typeof res.catch === "function") {
      res.catch(() => {
        this._clearPending();
        this._lastSig = "";
        this._render();
      });
    }
  }

  _onPowerClick(model) {
    if (model.unavailable || model.missing) return;
    const target = !model.isOn;
    this._setPending({ type: "power", value: target });
    this._callService("fan", target ? "turn_on" : "turn_off", {
      entity_id: this._config.entity,
    });
  }

  _onControlClick(ctrl, model) {
    if (model.unavailable || model.missing) return;
    if (ctrl.kind === "preset") {
      this._setPending({ type: "preset", value: ctrl.value });
      this._callService("fan", "set_preset_mode", {
        entity_id: this._config.entity,
        preset_mode: ctrl.value,
      });
    } else {
      this._setPending({ type: "speed", value: ctrl.id });
      this._callService("fan", "set_percentage", {
        entity_id: this._config.entity,
        percentage: ctrl.pct,
      });
    }
  }

  _onPlasmaClick(model) {
    if (model.unavailable || model.missing || !model.isOn) return;
    const target = !model.plasmawave;
    const swId = model.siblings.plasmawave;
    if (!swId) return;
    this._setPending({ type: "plasmawave", value: target });
    this._callService("switch", target ? "turn_on" : "turn_off", {
      entity_id: swId,
    });
  }

  _activeControlId(model) {
    if (!model.isOn) return "";
    if (model.fanSpeed === "sleep" || model.preset === "sleep") return "sleep";
    if (model.preset === "auto" || model.mode === "auto") return "auto";
    return model.fanSpeed;
  }

  _statusSubtitle(model) {
    if (model.missing) return "Entity not found";
    if (model.unavailable) return "Offline";
    if (model.syncing) return "Connected · Syncing…";
    if (!model.isOn) return "Standby";
    const aqi = AQI_META[model.aqi]?.label || "Reading";
    if (model.fanSpeed === "sleep") return `Sleep · Quiet`;
    const speedLabel = SPEED_META[model.fanSpeed]?.label || "";
    const modeLabel = model.mode === "auto"
      ? (speedLabel ? `Auto (${speedLabel})` : "Auto")
      : (speedLabel || "Manual");
    return `${aqi} air · ${modeLabel}`;
  }

  _buildSvg(model) {
    const isCharcoal = this._config.finish === "charcoal";
    const active = model.isOn && !model.unavailable;
    const isSleep = active && model.fanSpeed === "sleep";
    const aqiMeta = AQI_META[model.aqi] || AQI_META.unknown;
    const speedMeta = SPEED_META[model.fanSpeed] || SPEED_META.off;

    const ledColor = !active
      ? (isCharcoal ? "#334155" : "#cbd5e1")
      : isSleep
      ? "#60a5fa"
      : aqiMeta.color;
    const ledOpacity = !active ? 0.45 : isSleep ? 0.55 : 1;
    const auraColor = !active
      ? "transparent"
      : isSleep
      ? "rgba(96, 165, 250, 0.16)"
      : aqiMeta.glow;

    const bodyGrad = isCharcoal
      ? ["#38414e", "#2b333e", "#1e242d"]
      : ["#f7f8fa", "#eceff4", "#dfe4ec"];
    const hoodGrad = isCharcoal ? ["#465161", "#333c48"] : ["#ffffff", "#f1f4f8"];
    const rimStroke = isCharcoal ? "rgba(255,255,255,0.10)" : "rgba(15,23,42,0.09)";
    const dotFill = isCharcoal ? "#0d1117" : "#1c2430";
    const markFill = isCharcoal ? "rgba(226,232,240,0.42)" : "rgba(30,41,59,0.52)";
    const footFill = isCharcoal ? "#1a2028" : "#c6cdd7";
    const flowStroke = isSleep ? "#93c5fd" : aqiMeta.color;

    const showFlow = active && speedMeta.flowDur > 0;
    const showPlasma = active && model.plasmawave && !isSleep;
    const uid = this._uid || (this._uid = "ox" + Math.random().toString(36).slice(2, 7));

    return `
      <svg class="purifier-svg ${active ? "is-on" : "is-off"} ${isSleep ? "is-sleep" : ""}"
           viewBox="0 0 220 262" role="img"
           aria-label="${escapeHtml(model.name)} ${escapeHtml(this._statusSubtitle(model))}"
           style="--flow-dur:${speedMeta.flowDur || 3}s;--flow-op:${speedMeta.flowOpacity};">
        <defs>
          <linearGradient id="${uid}-body" x1="0" y1="0" x2="1" y2="1">
            <stop offset="0%" stop-color="${bodyGrad[0]}" />
            <stop offset="55%" stop-color="${bodyGrad[1]}" />
            <stop offset="100%" stop-color="${bodyGrad[2]}" />
          </linearGradient>
          <linearGradient id="${uid}-hood" x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stop-color="${hoodGrad[0]}" />
            <stop offset="100%" stop-color="${hoodGrad[1]}" />
          </linearGradient>
          <radialGradient id="${uid}-aura" cx="50%" cy="28%" r="48%">
            <stop offset="0%" stop-color="${auraColor}" />
            <stop offset="100%" stop-color="transparent" />
          </radialGradient>
          <filter id="${uid}-glow" x="-40%" y="-60%" width="180%" height="220%">
            <feGaussianBlur stdDeviation="4.5" result="blur" />
            <feMerge>
              <feMergeNode in="blur" />
              <feMergeNode in="SourceGraphic" />
            </feMerge>
          </filter>
        </defs>

        <!-- Atmospheric AQI Aura -->
        <ellipse class="aqi-aura" cx="110" cy="76" rx="88" ry="54" fill="url(#${uid}-aura)" />

        <!-- Live Clean-Air Exhaust Streams -->
        ${showFlow ? `
        <g class="airflow-group" fill="none" stroke="${flowStroke}" stroke-linecap="round">
          <path class="air-stream s1" d="M 76 54 C 71 38, 82 26, 75 10" stroke-width="2.1" />
          <path class="air-stream s2" d="M 99 52 C 105 34, 94 22, 100 5" stroke-width="2.5" />
          <path class="air-stream s3" d="M 122 52 C 117 35, 128 23, 121 6" stroke-width="2.4" />
          <path class="air-stream s4" d="M 144 54 C 149 39, 138 27, 145 11" stroke-width="2.0" />
        </g>` : ""}

        <!-- Live PlasmaWave Ion Shimmer -->
        ${showPlasma ? `
        <g class="plasma-group" fill="#7dd3fc">
          <circle class="ion i1" cx="84" cy="42" r="1.8" />
          <circle class="ion i2" cx="107" cy="36" r="2.2" />
          <circle class="ion i3" cx="131" cy="40" r="1.7" />
          <circle class="ion i4" cx="116" cy="24" r="1.5" />
          <circle class="ion i5" cx="94" cy="26" r="1.4" />
        </g>` : ""}

        <!-- Studio Floor Contact Shadow -->
        <ellipse cx="110" cy="247" rx="70" ry="7.5" fill="rgba(0,0,0,0.20)" />

        <!-- Recessed Cylindrical Rubber Feet -->
        <rect x="61" y="236" width="13" height="9" rx="3" fill="${footFill}" />
        <rect x="146" y="236" width="13" height="9" rx="3" fill="${footFill}" />

        <!-- Sculpted C545 Tower Chassis -->
        <rect x="44" y="54" width="132" height="186" rx="18" fill="url(#${uid}-body)" stroke="${rimStroke}" stroke-width="1.2" />

        <!-- Arched Top Control Deck -->
        <path d="M 45.5 72 Q 45.5 54.5 63 54.5 L 157 54.5 Q 174.5 54.5 174.5 72 L 174.5 76 L 45.5 76 Z"
              fill="url(#${uid}-hood)" />
        <line x1="47" y1="74" x2="173" y2="74" stroke="${rimStroke}" stroke-width="1" />

        <!-- Subtle Rear Exhaust Slot Hint on Top Deck -->
        <rect x="62" y="58.5" width="46" height="3" rx="1.5" fill="${isCharcoal ? "rgba(0,0,0,0.35)" : "rgba(15,23,42,0.08)"}" />

        <!-- Top-Right Capacitive Console & Glowing AQI LED Bar -->
        <g class="console-top">
          <!-- Glowing Air Quality Light Bar -->
          <rect x="128" y="61" width="24" height="3.8" rx="1.9"
                fill="${ledColor}" opacity="${ledOpacity}"
                ${active ? `filter="url(#${uid}-glow)"` : ""} />
          <!-- Tiny Status Indicator Micro-Dots (Mode / Speed / PlasmaWave / Wi-Fi) -->
          <circle cx="116" cy="67.5" r="1.2" fill="${active ? "#94a3b8" : "rgba(148,163,184,0.3)"}" />
          <circle cx="124" cy="67.5" r="1.2" fill="${active && model.mode === "auto" ? ledColor : "rgba(148,163,184,0.3)"}" />
          <circle cx="132" cy="67.5" r="1.2" fill="${active && model.plasmawave ? "#38bdf8" : "rgba(148,163,184,0.3)"}" />
          <circle cx="140" cy="67.5" r="1.2" fill="${model.connected ? "#38bdf8" : "rgba(148,163,184,0.3)"}" />
          <!-- Ambient Light Sensor Pinhole -->
          <rect x="157" y="65.5" width="3.5" height="2.2" rx="1" fill="${isCharcoal ? "#0f172a" : "#334155"}" opacity="0.7" />
        </g>

        <!-- Minimalist Centered Wordmark -->
        <text x="110" y="92" text-anchor="middle"
              font-family="system-ui, -apple-system, sans-serif"
              font-size="8.2" font-weight="700" letter-spacing="1.8"
              fill="${markFill}">WINIX</text>

        <!-- Signature Perforated Halftone Front Intake Matrix -->
        <g class="intake-matrix" fill="${dotFill}">
          ${HALFTONE_DOTS_SVG}
        </g>

        <!-- Subtle Side Edge Highlights for 3D Depth -->
        <line x1="46.5" y1="74" x2="46.5" y2="224" stroke="rgba(255,255,255,0.36)" stroke-width="1" />
      </svg>
    `;
  }

  _render() {
    if (!this.shadowRoot) return;
    const model = this._readModel();
    const activeCtrl = this._activeControlId(model);
    const sig = JSON.stringify([
      this._config.finish,
      this._config.name,
      this._config.show_filter,
      model.unavailable,
      model.syncing,
      model.missing,
      model.connected,
      model.isOn,
      model.mode,
      model.fanSpeed,
      model.preset,
      model.plasmawave,
      model.aqi,
      model.airRaw,
      model.ambientLight,
      model.filterLife,
      model.filterHours,
      model.filterAlert,
      model.wifiFw,
      model.mcuFw,
      model.swVersion,
      model.latencyMs,
      this._pending,
      this._dialogOpen,
    ]);
    if (this._rendered && sig === this._lastSig) return;
    this._lastSig = sig;
    this._rendered = true;

    const aqiMeta = AQI_META[model.aqi] || AQI_META.unknown;
    const active = model.isOn && !model.unavailable;
    const accent = !active ? "var(--secondary-text-color)" : aqiMeta.color;
    const filterPct = model.filterLife !== null ? Math.max(0, Math.min(100, Math.round(model.filterLife))) : null;
    const filterTone = model.filterAlert || (filterPct !== null && filterPct <= 5)
      ? "#ef4444"
      : filterPct !== null && filterPct <= 18
      ? "#f59e0b"
      : "#22c55e";

    this.shadowRoot.innerHTML = `
      <style>
        :host {
          display: block;
          container-type: inline-size;
          --ox-accent: ${accent};
          --ox-aqi-soft: ${active ? aqiMeta.soft : "rgba(148,163,184,0.10)"};
          --ox-surface: var(--ha-card-background, var(--card-background-color, #1c1f26));
          --ox-text: var(--primary-text-color, #eef2f6);
          --ox-muted: var(--secondary-text-color, #94a3b8);
          --ox-border: var(--divider-color, rgba(148,163,184,0.18));
          --ox-chip-bg: rgba(148, 163, 184, 0.10);
          --ox-chip-hover: rgba(148, 163, 184, 0.18);
          --ox-radius: var(--ha-card-border-radius, 18px);
        }
        * { box-sizing: border-box; }
        ha-card {
          position: relative;
          overflow: hidden;
          padding: 16px;
          border-radius: var(--ox-radius);
          color: var(--ox-text);
          transition: border-color 220ms ease;
        }
        .header {
          display: flex;
          align-items: center;
          justify-content: space-between;
          gap: 10px;
          margin-bottom: 10px;
        }
        .title-block { min-width: 0; }
        .title {
          font-size: 16px;
          font-weight: 650;
          letter-spacing: -0.01em;
          line-height: 1.25;
          white-space: nowrap;
          overflow: hidden;
          text-overflow: ellipsis;
        }
        .subtitle {
          display: inline-flex;
          align-items: center;
          gap: 6px;
          font-size: 13px;
          color: var(--ox-muted);
          margin-top: 2px;
        }
        .status-dot {
          width: 8px;
          height: 8px;
          border-radius: 50%;
          background: ${model.unavailable ? "#64748b" : active ? aqiMeta.color : "#94a3b8"};
          box-shadow: ${active ? `0 0 8px ${aqiMeta.glow}` : "none"};
          flex-shrink: 0;
        }
        .header-actions {
          display: flex;
          align-items: center;
          gap: 8px;
          flex-shrink: 0;
        }
        .icon-btn {
          appearance: none;
          border: 1px solid var(--ox-border);
          background: var(--ox-chip-bg);
          color: var(--ox-text);
          width: 44px;
          height: 44px;
          border-radius: 13px;
          display: inline-flex;
          align-items: center;
          justify-content: center;
          cursor: pointer;
          transition: transform 120ms ease, background 160ms ease, border-color 160ms ease, color 160ms ease;
          padding: 0;
        }
        .icon-btn:hover:not(:disabled) { background: var(--ox-chip-hover); }
        .icon-btn:active:not(:disabled) { transform: scale(0.95); }
        .icon-btn:focus-visible { outline: 2px solid var(--ox-accent); outline-offset: 2px; }
        .icon-btn:disabled { opacity: 0.42; cursor: not-allowed; }
        .power-btn.is-on {
          background: var(--ox-aqi-soft);
          border-color: var(--ox-accent);
          color: var(--ox-accent);
        }
        .power-btn.is-pending, .ctrl-btn.is-pending, .plasma-pill.is-pending {
          animation: ox-pulse 750ms ease-in-out infinite;
        }

        /* Adaptive Hero Stage */
        .hero {
          display: grid;
          grid-template-columns: 1fr;
          align-items: center;
          gap: 12px;
          margin: 4px 0 14px;
        }
        @container (min-width: 390px) {
          .hero {
            grid-template-columns: minmax(136px, 0.92fr) 1.08fr;
            gap: 16px;
          }
        }
        .stage {
          display: flex;
          align-items: center;
          justify-content: center;
          position: relative;
        }
        .stage-trigger {
          appearance: none;
          border: none;
          background: transparent;
          padding: 0;
          cursor: pointer;
          width: 100%;
          max-width: 174px;
          display: block;
          transition: transform 180ms ease;
        }
        .stage-trigger:hover { transform: translateY(-2px); }
        .stage-trigger:active { transform: scale(0.98); }
        .stage-trigger:focus-visible { outline: 2px solid var(--ox-accent); border-radius: 14px; }
        .purifier-svg {
          width: 100%;
          height: auto;
          display: block;
          overflow: visible;
        }
        .purifier-svg.is-off { opacity: 0.84; }

        /* Airflow & PlasmaWave Animations */
        .air-stream {
          stroke-dasharray: 14 28;
          stroke-dashoffset: 0;
          opacity: var(--flow-op, 0.7);
          animation: ox-airflow var(--flow-dur, 2.2s) linear infinite;
        }
        .air-stream.s2 { animation-delay: -0.45s; }
        .air-stream.s3 { animation-delay: -0.95s; }
        .air-stream.s4 { animation-delay: -1.35s; }

        .ion {
          opacity: 0;
          animation: ox-ion 2.6s ease-in-out infinite;
        }
        .ion.i2 { animation-delay: -0.6s; }
        .ion.i3 { animation-delay: -1.2s; }
        .ion.i4 { animation-delay: -1.7s; }
        .ion.i5 { animation-delay: -2.1s; }

        @keyframes ox-airflow {
          0% { stroke-dashoffset: 42; opacity: 0.15; }
          45% { opacity: var(--flow-op, 0.8); }
          100% { stroke-dashoffset: 0; opacity: 0.15; }
        }
        @keyframes ox-ion {
          0% { transform: translateY(8px) scale(0.7); opacity: 0; }
          35% { opacity: 0.9; }
          100% { transform: translateY(-14px) scale(1.1); opacity: 0; }
        }
        @keyframes ox-pulse {
          0%, 100% { opacity: 1; }
          50% { opacity: 0.55; }
        }
        @media (prefers-reduced-motion: reduce) {
          .air-stream, .ion, .is-pending { animation: none !important; }
          .air-stream { stroke-dasharray: none; opacity: 0.35; }
        }

        /* Right-side Live Telemetry & Quick Toggles */
        .metrics {
          display: flex;
          flex-direction: column;
          gap: 10px;
          min-width: 0;
        }
        .aqi-card {
          display: flex;
          align-items: center;
          justify-content: space-between;
          gap: 10px;
          padding: 11px 13px;
          border-radius: 14px;
          background: var(--ox-aqi-soft);
          border: 1px solid ${active ? aqiMeta.glow : "var(--ox-border)"};
        }
        .aqi-label {
          font-size: 11px;
          font-weight: 600;
          text-transform: uppercase;
          letter-spacing: 0.06em;
          color: var(--ox-muted);
        }
        .aqi-value {
          font-size: 20px;
          font-weight: 700;
          letter-spacing: -0.02em;
          color: ${active ? aqiMeta.color : "var(--ox-text)"};
          line-height: 1.2;
        }
        .aqi-pill {
          font-size: 12px;
          font-weight: 600;
          color: var(--ox-muted);
          font-variant-numeric: tabular-nums;
          text-align: right;
        }

        .plasma-pill {
          appearance: none;
          width: 100%;
          min-height: 44px;
          padding: 8px 13px;
          border-radius: 13px;
          border: 1px solid var(--ox-border);
          background: var(--ox-chip-bg);
          color: var(--ox-text);
          display: flex;
          align-items: center;
          justify-content: space-between;
          gap: 8px;
          cursor: pointer;
          font: inherit;
          font-size: 13px;
          font-weight: 600;
          transition: background 150ms ease, border-color 150ms ease;
        }
        .plasma-pill:hover:not(:disabled) { background: var(--ox-chip-hover); }
        .plasma-pill:disabled { opacity: 0.45; cursor: not-allowed; }
        .plasma-pill.is-on {
          border-color: rgba(56, 189, 248, 0.55);
          background: rgba(56, 189, 248, 0.13);
        }
        .plasma-left { display: inline-flex; align-items: center; gap: 8px; }
        .plasma-state {
          font-size: 12px;
          font-weight: 650;
          color: ${active && model.plasmawave ? "#38bdf8" : "var(--ox-muted)"};
        }

        .filter-box {
          padding: 10px 13px;
          border-radius: 13px;
          background: var(--ox-chip-bg);
          border: 1px solid var(--ox-border);
        }
        .filter-head {
          display: flex;
          justify-content: space-between;
          align-items: baseline;
          font-size: 12px;
          margin-bottom: 7px;
        }
        .filter-title { color: var(--ox-muted); font-weight: 600; }
        .filter-val { font-weight: 700; font-variant-numeric: tabular-nums; }
        .filter-track {
          height: 6px;
          border-radius: 999px;
          background: rgba(148, 163, 184, 0.22);
          overflow: hidden;
        }
        .filter-fill {
          height: 100%;
          border-radius: 999px;
          background: ${filterTone};
          transition: width 320ms ease;
        }

        /* One-tap Mode & Speed Dock */
        .dock {
          display: grid;
          grid-template-columns: repeat(3, minmax(0, 1fr));
          gap: 7px;
        }
        @container (min-width: 440px) {
          .dock {
            grid-template-columns: repeat(6, minmax(0, 1fr));
          }
        }
        .ctrl-btn {
          appearance: none;
          min-height: 44px;
          padding: 8px 6px;
          border-radius: 12px;
          border: 1px solid var(--ox-border);
          background: var(--ox-chip-bg);
          color: var(--ox-text);
          font: inherit;
          font-size: 13px;
          font-weight: 600;
          cursor: pointer;
          transition: transform 110ms ease, background 150ms ease, border-color 150ms ease, color 150ms ease;
          white-space: nowrap;
        }
        .ctrl-btn:hover:not(:disabled) { background: var(--ox-chip-hover); }
        .ctrl-btn:active:not(:disabled) { transform: scale(0.96); }
        .ctrl-btn:focus-visible { outline: 2px solid var(--ox-accent); outline-offset: 2px; }
        .ctrl-btn:disabled { opacity: 0.42; cursor: not-allowed; }
        .ctrl-btn.is-active {
          background: var(--ox-aqi-soft);
          border-color: var(--ox-accent);
          color: var(--ox-accent);
          box-shadow: 0 0 0 1px color-mix(in srgb, var(--ox-accent) 28%, transparent);
        }

        /* Details Sheet / Modal */
        .sheet-backdrop {
          position: fixed;
          inset: 0;
          z-index: 999;
          background: rgba(6, 10, 16, 0.62);
          backdrop-filter: blur(6px);
          display: flex;
          align-items: center;
          justify-content: center;
          padding: 16px;
        }
        .sheet {
          width: 100%;
          max-width: 420px;
          max-height: 86vh;
          overflow-y: auto;
          background: var(--ox-surface);
          color: var(--ox-text);
          border: 1px solid var(--ox-border);
          border-radius: 20px;
          padding: 18px;
          box-shadow: 0 24px 48px rgba(0, 0, 0, 0.42);
        }
        @media (max-width: 680px) {
          .sheet-backdrop { align-items: flex-end; padding: 0; }
          .sheet {
            max-width: 100%;
            border-radius: 20px 20px 0 0;
            padding-bottom: max(20px, env(safe-area-inset-bottom));
          }
        }
        .sheet-head {
          display: flex;
          align-items: center;
          justify-content: space-between;
          margin-bottom: 14px;
        }
        .sheet-title { font-size: 16px; font-weight: 700; }
        .kv-list { display: flex; flex-direction: column; gap: 8px; }
        .kv-row {
          display: flex;
          justify-content: space-between;
          align-items: center;
          padding: 10px 12px;
          border-radius: 12px;
          background: var(--ox-chip-bg);
          font-size: 13px;
        }
        .kv-k { color: var(--ox-muted); }
        .kv-v { font-weight: 650; font-variant-numeric: tabular-nums; }
      </style>

      <ha-card>
        <div class="header">
          <div class="title-block">
            <div class="title">${escapeHtml(model.name)}</div>
            <div class="subtitle">
              <span class="status-dot"></span>
              <span>${escapeHtml(this._statusSubtitle(model))}</span>
            </div>
          </div>
          <div class="header-actions">
            <button class="icon-btn" id="info-btn" title="Purifier diagnostics" aria-label="Purifier diagnostics">
              <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                <line x1="4" y1="21" x2="4" y2="14"/><line x1="4" y1="10" x2="4" y2="3"/>
                <line x1="12" y1="21" x2="12" y2="12"/><line x1="12" y1="8" x2="12" y2="3"/>
                <line x1="20" y1="21" x2="20" y2="16"/><line x1="20" y1="12" x2="20" y2="3"/>
                <line x1="1" y1="14" x2="7" y2="14"/><line x1="9" y1="8" x2="15" y2="8"/><line x1="17" y1="16" x2="23" y2="16"/>
              </svg>
            </button>
            <button class="icon-btn power-btn ${active ? "is-on" : ""} ${this._pending?.type === "power" ? "is-pending" : ""}"
                    id="power-btn"
                    ${model.unavailable || model.missing ? "disabled" : ""}
                    title="${active ? "Turn off" : "Turn on"}"
                    aria-label="${active ? "Turn purifier off" : "Turn purifier on"}"
                    aria-pressed="${active}">
              <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round">
                <path d="M18.36 6.64a9 9 0 1 1-12.73 0"/><line x1="12" y1="2" x2="12" y2="12"/>
              </svg>
            </button>
          </div>
        </div>

        <div class="hero">
          <div class="stage">
            <button class="stage-trigger" id="stage-btn" title="Tap for diagnostics" aria-label="Open purifier diagnostics">
              ${this._buildSvg(model)}
            </button>
          </div>

          <div class="metrics">
            <div class="aqi-card">
              <div>
                <div class="aqi-label">Air Quality</div>
                <div class="aqi-value">${escapeHtml(active ? aqiMeta.label : (model.unavailable ? "Offline" : "Standby"))}</div>
              </div>
              <div class="aqi-pill">
                ${model.airRaw !== null ? `Sensor ${model.airRaw}` : ""}
              </div>
            </div>

            <button class="plasma-pill ${active && model.plasmawave ? "is-on" : ""} ${this._pending?.type === "plasmawave" ? "is-pending" : ""}"
                    id="plasma-btn"
                    ${!active || !model.siblings.plasmawave ? "disabled" : ""}
                    aria-pressed="${Boolean(active && model.plasmawave)}">
              <span class="plasma-left">
                <svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                  <path d="M12 3l1.9 5.8L20 11l-6.1 2.2L12 19l-1.9-5.8L4 11l6.1-2.2L12 3z"/>
                </svg>
                <span>PlasmaWave</span>
              </span>
              <span class="plasma-state">${active && model.plasmawave ? "On" : "Off"}</span>
            </button>

            ${this._config.show_filter !== false && filterPct !== null ? `
            <div class="filter-box">
              <div class="filter-head">
                <span class="filter-title">${model.filterAlert ? "Replace HEPA Filter" : "HEPA Filter Life"}</span>
                <span class="filter-val">${filterPct}%</span>
              </div>
              <div class="filter-track">
                <div class="filter-fill" style="width:${filterPct}%"></div>
              </div>
            </div>` : ""}
          </div>
        </div>

        <div class="dock" role="group" aria-label="Mode and fan speed">
          ${CONTROLS.map((c) => {
            const isAct = activeCtrl === c.id;
            const isPend =
              (c.kind === "preset" && this._pending?.type === "preset" && this._pending?.value === c.value) ||
              (c.kind === "speed" && this._pending?.type === "speed" && this._pending?.value === c.id);
            return `<button class="ctrl-btn ${isAct ? "is-active" : ""} ${isPend ? "is-pending" : ""}"
                            data-ctrl="${c.id}"
                            ${model.unavailable || model.missing ? "disabled" : ""}
                            aria-pressed="${isAct}">${c.label}</button>`;
          }).join("")}
        </div>
      </ha-card>

      ${this._dialogOpen ? `
      <div class="sheet-backdrop" id="sheet-backdrop" role="dialog" aria-modal="true" aria-label="Purifier diagnostics">
        <div class="sheet" id="sheet-panel">
          <div class="sheet-head">
            <div class="sheet-title">${escapeHtml(model.name)} · Diagnostics</div>
            <button class="icon-btn" id="sheet-close" aria-label="Close">
              <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>
            </button>
          </div>
          <div class="kv-list">
            <div class="kv-row"><span class="kv-k">Local mTLS Connection</span><span class="kv-v">${model.connected ? "Connected" : "Disconnected"}</span></div>
            <div class="kv-row"><span class="kv-k">Air Quality</span><span class="kv-v">${escapeHtml(aqiMeta.label)}${model.airRaw !== null ? ` (raw ${model.airRaw})` : ""}</span></div>
            <div class="kv-row"><span class="kv-k">Ambient Light Sensor</span><span class="kv-v">${model.ambientLight !== null ? model.ambientLight : "—"}</span></div>
            <div class="kv-row"><span class="kv-k">HEPA Filter Life</span><span class="kv-v">${filterPct !== null ? `${filterPct}%` : "—"}${model.filterHours !== null ? ` (${model.filterHours.toLocaleString()} h)` : ""}</span></div>
            <div class="kv-row"><span class="kv-k">Last Command Latency</span><span class="kv-v">${model.latencyMs !== null ? `${model.latencyMs} ms` : "—"}</span></div>
            <div class="kv-row"><span class="kv-k">Firmware</span><span class="kv-v">${model.wifiFw || model.mcuFw ? `Wi-Fi ${escapeHtml(model.wifiFw || "—")} · MCU ${escapeHtml(model.mcuFw || "—")}` : model.swVersion ? escapeHtml(model.swVersion) : "—"}</span></div>
          </div>
        </div>
      </div>` : ""}
    `;

    // Bind events cleanly
    this.shadowRoot.getElementById("power-btn")?.addEventListener("click", () => this._onPowerClick(model));
    this.shadowRoot.getElementById("plasma-btn")?.addEventListener("click", () => this._onPlasmaClick(model));
    const openSheet = () => {
      this._dialogOpen = true;
      this._lastSig = "";
      this._render();
    };
    this.shadowRoot.getElementById("info-btn")?.addEventListener("click", openSheet);
    this.shadowRoot.getElementById("stage-btn")?.addEventListener("click", openSheet);

    for (const btn of this.shadowRoot.querySelectorAll(".ctrl-btn")) {
      btn.addEventListener("click", () => {
        const ctrl = CONTROLS.find((c) => c.id === btn.dataset.ctrl);
        if (ctrl) this._onControlClick(ctrl, model);
      });
    }

    if (this._dialogOpen) {
      const closeSheet = () => {
        this._dialogOpen = false;
        this._lastSig = "";
        this._render();
      };
      this.shadowRoot.getElementById("sheet-close")?.addEventListener("click", closeSheet);
      this.shadowRoot.getElementById("sheet-backdrop")?.addEventListener("click", (e) => {
        if (e.target.id === "sheet-backdrop") closeSheet();
      });
    }
  }
}

class OpenixCardEditor extends HTMLElement {
  constructor() {
    super();
    this.attachShadow({ mode: "open" });
    this._config = {};
    this._hass = null;
    this._built = false;
    this._fansKey = "";
  }

  setConfig(config) {
    this._config = { finish: "white", show_filter: true, ...config };
    this._ensureDom();
    this._syncValues();
  }

  set hass(hass) {
    this._hass = hass;
    this._ensureDom();
    this._syncEntityOptions();
  }

  _emit(patch) {
    this._config = { ...this._config, ...patch };
    this.dispatchEvent(
      new CustomEvent("config-changed", {
        detail: { config: this._config },
        bubbles: true,
        composed: true,
      })
    );
  }

  _ensureDom() {
    if (this._built || !this.shadowRoot) return;
    this._built = true;
    this.shadowRoot.innerHTML = `
      <style>
        .form { display: flex; flex-direction: column; gap: 12px; padding: 8px 0; font-family: inherit; }
        label { display: flex; flex-direction: column; gap: 5px; font-size: 13px; font-weight: 600; color: var(--primary-text-color); }
        select, input[type="text"] {
          padding: 9px 10px; border-radius: 10px; border: 1px solid var(--divider-color, #475569);
          background: var(--card-background-color, #1e293b); color: var(--primary-text-color, #fff); font: inherit;
        }
        .check { flex-direction: row; align-items: center; gap: 8px; font-weight: 500; }
      </style>
      <div class="form">
        <label>Purifier Entity
          <select id="ed-entity"></select>
        </label>
        <label>Card Title (optional)
          <input id="ed-name" type="text" placeholder="Auto from device name" />
        </label>
        <label>Chassis Finish
          <select id="ed-finish">
            <option value="white">White (Winix C545)</option>
            <option value="charcoal">Charcoal</option>
          </select>
        </label>
        <label class="check">
          <input id="ed-filter" type="checkbox" />
          Show HEPA filter life bar
        </label>
      </div>
    `;

    this.shadowRoot.getElementById("ed-entity")?.addEventListener("change", (e) => {
      this._emit({ entity: e.target.value });
    });
    this.shadowRoot.getElementById("ed-name")?.addEventListener("change", (e) => {
      const val = e.target.value.trim();
      this._emit({ name: val || undefined });
    });
    this.shadowRoot.getElementById("ed-finish")?.addEventListener("change", (e) => {
      this._emit({ finish: e.target.value });
    });
    this.shadowRoot.getElementById("ed-filter")?.addEventListener("change", (e) => {
      this._emit({ show_filter: e.target.checked });
    });
  }

  _syncEntityOptions() {
    const sel = this.shadowRoot?.getElementById("ed-entity");
    if (!sel) return;
    const fans = Object.keys(this._hass?.states || {})
      .filter((id) => id.startsWith("fan."))
      .sort();
    const key = fans.join("|") + "::" + (this._config.entity || "");
    if (key === this._fansKey) return;
    this._fansKey = key;

    sel.textContent = "";
    for (const id of fans) {
      const opt = document.createElement("option");
      opt.value = id;
      const fn = this._hass?.states?.[id]?.attributes?.friendly_name || id;
      opt.textContent = `${fn} (${id})`;
      sel.appendChild(opt);
    }
    if (this._config.entity && !fans.includes(this._config.entity)) {
      const opt = document.createElement("option");
      opt.value = this._config.entity;
      opt.textContent = this._config.entity;
      sel.appendChild(opt);
    }
    sel.value = this._config.entity || "";
  }

  _syncValues() {
    this._syncEntityOptions();
    const nameEl = this.shadowRoot?.getElementById("ed-name");
    if (nameEl && this.shadowRoot.activeElement !== nameEl) {
      nameEl.value = this._config.name || "";
    }
    const finEl = this.shadowRoot?.getElementById("ed-finish");
    if (finEl) finEl.value = this._config.finish === "charcoal" ? "charcoal" : "white";
    const filtEl = this.shadowRoot?.getElementById("ed-filter");
    if (filtEl) filtEl.checked = this._config.show_filter !== false;
  }
}

if (!customElements.get("openix-card")) {
  customElements.define("openix-card", OpenixCard);
}
if (!customElements.get("openix-card-editor")) {
  customElements.define("openix-card-editor", OpenixCardEditor);
}

window.customCards = window.customCards || [];
if (!window.customCards.some((c) => c.type === "openix-card")) {
  window.customCards.push({
    type: "openix-card",
    name: "Openix Air Purifier",
    description: "Animated local Winix C545 air purifier card with live AQI LED, airflow & low-latency controls.",
    preview: true,
  });
}

console.info(`%c OPENIX-CARD %c v${CARD_VERSION} `, "background:#0ea5e9;color:#08121b;font-weight:700", "background:#1e293b;color:#e2e8f0");
