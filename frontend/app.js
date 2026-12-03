/**
 * Intelligent Industrial IoT Threat Detection & 4-Component Condition Monitor
 * Frontend Interactive Dashboard Controller (Light Theme)
 * Hardware: Flame (D1/GPIO 5) + SW-420 Vibration (D2/GPIO 4) + ACS712 Current (A0) + Active Buzzer (D5/GPIO 14) + RGB LED (D6/D7/D0)
 */

lucide.createIcons();

// ======================== GLOBAL APPLICATION STATE ========================
const state = {
  mode: 'simulation', // 'simulation' | 'live'
  activeScenario: 'normal',

  sensors: {
    flameDetected: false,
    flameStatus: 'Clear',
    vibrationDetected: false,
    vibrationPulses: 0,
    vibrationLevel: 0.0,
    current: 0.30,
    voltage: 5.00,
    currentStatus: 'Normal',
    healthScore: 98,
    rulHours: 1450,
    severityZone: 'Zone A (Normal)',
    probFlame: 2.0,
    probVibration: 2.0,
    probOvercurrent: 1.5,
    actionRecommendation: 'All 4 hardware channels operating normally'
  },

  buzzer: {
    active: false,
    muted: false,
    mode: 'AUTO', // 'AUTO' | 'MANUAL_ON' | 'MUTED' | 'TEST'
    reason: 'Standby'
  },

  thresholds: {
    vibWarn: 15,
    vibCrit: 40,
    currentWarn: 2.5,
    currentCrit: 3.5
  },

  cyber: {
    packetRate: 42,
    threatLevel: 'SECURE',
    classifiedClass: 'Normal (Baseline Flow)',
    confidence: 99.4,
    probDDoS: 0.2,
    probSQLi: 0.1,
    probMITM: 0.3,
    probScan: 0.0,
    quarantined: false
  },

  network: {
    rssi: 0,
    ip: 'Not Connected',
    esp8266Connected: false,
    seq: 0
  },

  history: {
    maxPoints: 20,
    labels: [],
    vibLevels: [],
    vibPulses: [],
    currents: [],
    voltages: [],
    flameFlags: [],
    flameBinary: [],
    packetRates: []
  },

  alerts: [],
  sessionReadings: []
};

// Seed initial history buffers
const initNow = new Date();
for (let i = 19; i >= 0; i--) {
  const t = new Date(initNow.getTime() - i * 1000);
  state.history.labels.push(t.toTimeString().split(' ')[0]);
  state.history.vibLevels.push(0);
  state.history.vibPulses.push(0);
  state.history.currents.push(0.30);
  state.history.voltages.push(5.00);
  state.history.flameFlags.push(0);
  state.history.flameBinary.push(0);
  state.history.packetRates.push(40);
}

state.alerts = [
  {
    id: 1,
    time: new Date(Date.now() - 60000).toTimeString().split(' ')[0],
    domain: 'CYBER',
    event: 'Edge-IIoTset Baseline Synced',
    severity: 'INFO',
    details: 'Traffic anomaly classifier online and monitoring telemetry payloads.'
  },
  {
    id: 2,
    time: new Date(Date.now() - 25000).toTimeString().split(' ')[0],
    domain: 'SENSOR',
    event: '4-Channel Hardware Initialized',
    severity: 'INFO',
    details: 'Flame DO (D1/GPIO 5), SW-420 Vib (D2/GPIO 4), ACS712 (A0), Buzzer (D5/GPIO 14), RGB LED (D6/D7/D0) ready.'
  }
];

// ======================== CHART.JS SETUP (LIGHT THEME) ========================
const chartCommonOptions = {
  responsive: true,
  maintainAspectRatio: false,
  animation: { duration: 250 },
  plugins: {
    legend: { display: false },
    tooltip: {
      backgroundColor: 'rgba(255, 255, 255, 0.96)',
      titleColor: '#0f172a',
      bodyColor: '#475569',
      borderColor: '#cbd5e1',
      borderWidth: 1,
      padding: 9,
      cornerRadius: 8
    }
  },
  scales: {
    x: {
      grid: { color: 'rgba(15, 23, 42, 0.06)' },
      ticks: { color: '#64748b', font: { family: "'JetBrains Mono', monospace", size: 9 }, maxTicksLimit: 7 }
    },
    y: {
      grid: { color: 'rgba(15, 23, 42, 0.06)' },
      ticks: { color: '#64748b', font: { family: "'JetBrains Mono', monospace", size: 9 } }
    }
  }
};

// 1. Combined 4-Sensor Telemetry Chart
const telemetryChart = new Chart(document.getElementById('telemetryChart').getContext('2d'), {
  type: 'line',
  data: {
    labels: [...state.history.labels],
    datasets: [
      {
        label: 'Vibration (%)',
        data: [...state.history.vibLevels],
        borderColor: '#4f46e5',
        backgroundColor: 'rgba(79, 70, 229, 0.08)',
        borderWidth: 2,
        tension: 0.35,
        fill: true,
        pointRadius: 0
      },
      {
        label: 'Current x10 (A)',
        data: state.history.currents.map(c => c * 10),
        borderColor: '#059669',
        backgroundColor: 'transparent',
        borderWidth: 2,
        tension: 0.35,
        fill: false,
        pointRadius: 0
      },
      {
        label: 'Flame Alert (0/100)',
        data: [...state.history.flameFlags],
        borderColor: '#e11d48',
        backgroundColor: 'rgba(225, 29, 72, 0.1)',
        borderWidth: 2,
        stepped: true,
        fill: true,
        pointRadius: 0
      }
    ]
  },
  options: {
    ...chartCommonOptions,
    scales: {
      ...chartCommonOptions.scales,
      y: { ...chartCommonOptions.scales.y, min: 0, suggestedMax: 100 }
    }
  }
});

// 2. Individual Graph: Flame Sensor (D1 / GPIO 5)
const flameChart = new Chart(document.getElementById('flameChart').getContext('2d'), {
  type: 'line',
  data: {
    labels: [...state.history.labels],
    datasets: [{
      label: 'Flame State (0=Clear, 1=Fire)',
      data: [...state.history.flameBinary],
      borderColor: '#e11d48',
      backgroundColor: 'rgba(225, 29, 72, 0.14)',
      borderWidth: 2,
      stepped: true,
      fill: true,
      pointRadius: 2,
      pointBackgroundColor: '#e11d48'
    }]
  },
  options: {
    ...chartCommonOptions,
    scales: {
      ...chartCommonOptions.scales,
      y: {
        ...chartCommonOptions.scales.y,
        min: 0,
        max: 1.2,
        ticks: {
          ...chartCommonOptions.scales.y.ticks,
          stepSize: 1,
          callback: v => (v === 1 ? 'FIRE (1)' : v === 0 ? 'CLEAR (0)' : '')
        }
      }
    }
  }
});

// 3. Individual Graph: SW-420 Vibration Impulse Rate
const vibChart = new Chart(document.getElementById('vibChart').getContext('2d'), {
  type: 'bar',
  data: {
    labels: [...state.history.labels],
    datasets: [{
      label: 'SW-420 Pulses/sec',
      data: [...state.history.vibPulses],
      backgroundColor: '#4f46e5',
      borderRadius: 4
    }]
  },
  options: {
    ...chartCommonOptions,
    scales: {
      ...chartCommonOptions.scales,
      y: { ...chartCommonOptions.scales.y, min: 0, suggestedMax: 50 }
    }
  }
});

// 3b. Individual Graph: SW-420 Vibration Intensity (%)
const vibDetailChart = new Chart(document.getElementById('vibDetailChart').getContext('2d'), {
  type: 'line',
  data: {
    labels: [...state.history.labels],
    datasets: [{
      label: 'Vibration Intensity (%)',
      data: [...state.history.vibLevels],
      borderColor: '#4f46e5',
      backgroundColor: 'rgba(79, 70, 229, 0.12)',
      borderWidth: 2,
      tension: 0.3,
      fill: true,
      pointRadius: 0
    }]
  },
  options: {
    ...chartCommonOptions,
    scales: {
      ...chartCommonOptions.scales,
      y: { ...chartCommonOptions.scales.y, min: 0, suggestedMax: 100 }
    }
  }
});

// 4. Individual Graph: ACS712 Load Current (Amperes)
const currentChart = new Chart(document.getElementById('currentChart').getContext('2d'), {
  type: 'line',
  data: {
    labels: [...state.history.labels],
    datasets: [{
      label: 'Load Current (A)',
      data: [...state.history.currents],
      borderColor: '#d97706',
      backgroundColor: 'rgba(245, 158, 11, 0.14)',
      borderWidth: 2,
      tension: 0.3,
      fill: true,
      pointRadius: 0
    }]
  },
  options: {
    ...chartCommonOptions,
    scales: {
      ...chartCommonOptions.scales,
      y: { ...chartCommonOptions.scales.y, min: 0, suggestedMax: 5 }
    }
  }
});

// 4b. Individual Graph: System Bus Voltage (4.8-12.1V)
const voltageChart = new Chart(document.getElementById('voltageChart').getContext('2d'), {
  type: 'line',
  data: {
    labels: [...state.history.labels],
    datasets: [{
      label: 'Bus Voltage (V)',
      data: [...state.history.voltages],
      borderColor: '#0284c7',
      backgroundColor: 'rgba(2, 132, 199, 0.12)',
      borderWidth: 2,
      tension: 0.3,
      fill: true,
      pointRadius: 0
    }]
  },
  options: {
    ...chartCommonOptions,
    scales: {
      ...chartCommonOptions.scales,
      y: { ...chartCommonOptions.scales.y, min: 4.0, max: 13.0 }
    }
  }
});

// 5. Individual Graph: Network Flow Rate (Packets/sec)
const networkChart = new Chart(document.getElementById('networkChart').getContext('2d'), {
  type: 'line',
  data: {
    labels: [...state.history.labels],
    datasets: [{
      label: 'Packets/sec',
      data: [...state.history.packetRates],
      borderColor: '#9333ea',
      backgroundColor: 'rgba(147, 51, 234, 0.12)',
      borderWidth: 2,
      tension: 0.25,
      fill: true,
      pointRadius: 0
    }]
  },
  options: {
    ...chartCommonOptions,
    scales: {
      ...chartCommonOptions.scales,
      y: { ...chartCommonOptions.scales.y, min: 0, suggestedMax: 100 }
    }
  }
});

// ======================== CHART PUSH HELPER ========================
function pushHistorySample(vibLevel, vibPulses, current, flameDetected, packetRate, voltage = 11.82) {
  const timeStr = new Date().toTimeString().split(' ')[0];
  const h = state.history;

  h.labels.shift(); h.labels.push(timeStr);
  h.vibLevels.shift(); h.vibLevels.push(vibLevel);
  h.vibPulses.shift(); h.vibPulses.push(vibPulses);
  h.currents.shift(); h.currents.push(current);
  h.voltages.shift(); h.voltages.push(voltage);
  h.flameFlags.shift(); h.flameFlags.push(flameDetected ? 100 : 0);
  h.flameBinary.shift(); h.flameBinary.push(flameDetected ? 1 : 0);
  h.packetRates.shift(); h.packetRates.push(packetRate);

  telemetryChart.data.labels = h.labels;
  telemetryChart.data.datasets[0].data = h.vibLevels;
  telemetryChart.data.datasets[1].data = h.currents.map(c => c * 10);
  telemetryChart.data.datasets[2].data = h.flameFlags;
  telemetryChart.update('none');

  flameChart.data.labels = h.labels;
  flameChart.data.datasets[0].data = h.flameBinary;
  flameChart.update('none');

  vibChart.data.labels = h.labels;
  vibChart.data.datasets[0].data = h.vibPulses;
  vibChart.data.datasets[0].backgroundColor = h.vibPulses.map(p =>
    p >= state.thresholds.vibCrit ? '#e11d48' : (p >= state.thresholds.vibWarn ? '#d97706' : '#4f46e5')
  );
  vibChart.update('none');

  vibDetailChart.data.labels = h.labels;
  vibDetailChart.data.datasets[0].data = h.vibLevels;
  vibDetailChart.update('none');

  currentChart.data.labels = h.labels;
  currentChart.data.datasets[0].data = h.currents;
  const latestCurr = h.currents[h.currents.length - 1] || 0;
  currentChart.data.datasets[0].borderColor = latestCurr >= state.thresholds.currentCrit
    ? '#e11d48'
    : (latestCurr >= state.thresholds.currentWarn ? '#d97706' : '#059669');
  currentChart.data.datasets[0].backgroundColor = latestCurr >= state.thresholds.currentCrit
    ? 'rgba(225, 29, 72, 0.14)'
    : (latestCurr >= state.thresholds.currentWarn ? 'rgba(217, 119, 6, 0.14)' : 'rgba(5, 150, 105, 0.12)');
  currentChart.update('none');

  voltageChart.data.labels = h.labels;
  voltageChart.data.datasets[0].data = h.voltages;
  voltageChart.update('none');

  networkChart.data.labels = h.labels;
  networkChart.data.datasets[0].data = h.packetRates;
  networkChart.update('none');
}

// ======================== UI RENDER LOGIC (LIGHT THEME) ========================
function updateDashboardUI() {
  const s = state.sensors;
  const b = state.buzzer;
  const c = state.cyber;
  const th = state.thresholds;

  // 1. Health Score
  const healthEl = document.getElementById('metric-health');
  healthEl.textContent = `${Math.round(s.healthScore)}%`;
  const healthBar = document.getElementById('metric-health-bar');
  const healthBadge = document.getElementById('metric-health-badge');
  healthBar.style.width = `${Math.max(0, Math.min(100, s.healthScore))}%`;

  if (s.healthScore >= 80) {
    healthEl.className = 'text-2xl lg:text-3xl font-extrabold text-emerald-600 font-mono';
    healthBadge.className = 'text-[10px] font-semibold px-1.5 py-0.5 rounded bg-emerald-50 text-emerald-700 border border-emerald-200';
    healthBadge.textContent = 'OPTIMAL';
    healthBar.className = 'bg-emerald-500 h-full transition-all duration-500';
  } else if (s.healthScore >= 50) {
    healthEl.className = 'text-2xl lg:text-3xl font-extrabold text-amber-600 font-mono';
    healthBadge.className = 'text-[10px] font-semibold px-1.5 py-0.5 rounded bg-amber-50 text-amber-700 border border-amber-200';
    healthBadge.textContent = 'WARNING';
    healthBar.className = 'bg-amber-500 h-full transition-all duration-500';
  } else {
    healthEl.className = 'text-2xl lg:text-3xl font-extrabold text-rose-600 font-mono';
    healthBadge.className = 'text-[10px] font-semibold px-1.5 py-0.5 rounded bg-rose-50 text-rose-700 border border-rose-200';
    healthBadge.textContent = 'CRITICAL';
    healthBar.className = 'bg-rose-500 h-full transition-all duration-500';
  }

  // 2. Digital Flame Sensor (D1 / GPIO 5)
  const flameValEl = document.getElementById('metric-flame-val');
  const flameStateEl = document.getElementById('metric-flame-state');
  const flameIcon = document.getElementById('metric-flame-icon');
  const flameCard = document.getElementById('flame-kpi-card');
  const flameChartBadge = document.getElementById('flame-chart-badge');

  if (s.flameDetected) {
    flameValEl.textContent = 'FIRE!';
    flameValEl.className = 'text-2xl lg:text-3xl font-extrabold text-rose-600 font-mono animate-pulse';
    flameStateEl.textContent = 'FLAME DETECTED!';
    flameStateEl.className = 'text-rose-600 font-bold';
    flameIcon.className = 'w-4 h-4 text-rose-600';
    flameCard.classList.add('critical-glow');
    if (flameChartBadge) {
      flameChartBadge.textContent = 'FIRE (1)';
      flameChartBadge.className = 'text-[10px] font-mono font-semibold px-2 py-0.5 rounded bg-rose-50 text-rose-700 border border-rose-200';
    }
  } else {
    flameValEl.textContent = 'CLEAR';
    flameValEl.className = 'text-2xl lg:text-3xl font-extrabold text-emerald-600 font-mono';
    flameStateEl.textContent = s.flameStatus === 'Waiting...' ? 'Waiting...' : 'No Flame';
    flameStateEl.className = 'text-emerald-600 font-semibold';
    flameIcon.className = 'w-4 h-4 text-emerald-600';
    flameCard.classList.remove('critical-glow');
    if (flameChartBadge) {
      flameChartBadge.textContent = 'CLEAR (0)';
      flameChartBadge.className = 'text-[10px] font-mono font-semibold px-2 py-0.5 rounded bg-emerald-50 text-emerald-700 border border-emerald-200';
    }
  }
  document.getElementById('metric-flame-zone').textContent = s.severityZone;

  // 3. SW-420 Vibration (D2 / GPIO 4)
  document.getElementById('metric-vib-pulses').textContent = s.vibrationPulses;
  document.getElementById('metric-vib-limit').textContent = `Crit: ${th.vibCrit} pps`;
  const vibStateEl = document.getElementById('metric-vib-state');
  if (s.vibrationPulses >= th.vibCrit) {
    vibStateEl.textContent = 'SHOCK ALERT!';
    vibStateEl.className = 'text-rose-600 font-bold';
  } else if (s.vibrationDetected || s.vibrationPulses >= th.vibWarn) {
    vibStateEl.textContent = 'VIBRATING';
    vibStateEl.className = 'text-amber-600 font-semibold';
  } else {
    vibStateEl.textContent = 'IDLE';
    vibStateEl.className = 'text-emerald-600 font-semibold';
  }
  document.getElementById('vib-level-pct').textContent = `${s.vibrationLevel.toFixed(1)}%`;
  document.getElementById('metric-rul').textContent = `${s.rulHours.toLocaleString()} hrs`;

  // 4. ACS712 Current (A0) & Bus Voltage (11-12V)
  document.getElementById('metric-current').textContent = s.current.toFixed(2);
  document.getElementById('metric-current-limit').textContent = `Crit: ${th.currentCrit}A`;
  const voltageVal = typeof s.voltage === 'number' ? s.voltage : 5.0;
  const metricVoltEl = document.getElementById('metric-voltage');
  if (metricVoltEl) metricVoltEl.textContent = `${voltageVal.toFixed(1)}V`;
  const chartVoltEl = document.getElementById('current-chart-voltage');
  if (chartVoltEl) chartVoltEl.textContent = `${voltageVal.toFixed(2)} V`;
  const voltChartBadge = document.getElementById('voltage-chart-val');
  if (voltChartBadge) voltChartBadge.textContent = `${voltageVal.toFixed(2)} V`;
  const currChartVal = document.getElementById('current-chart-val');
  if (currChartVal) currChartVal.textContent = `${s.current.toFixed(2)} A`;

  const currStateEl = document.getElementById('metric-current-state');
  if (s.current >= th.currentCrit) {
    currStateEl.textContent = 'OVERCURRENT!';
    currStateEl.className = 'text-rose-600 font-bold';
    if (currChartVal) currChartVal.className = 'text-[10px] font-mono font-semibold px-2 py-0.5 rounded bg-rose-50 text-rose-700 border border-rose-200';
  } else if (s.current >= th.currentWarn) {
    currStateEl.textContent = 'Elevated';
    currStateEl.className = 'text-amber-600 font-semibold';
    if (currChartVal) currChartVal.className = 'text-[10px] font-mono font-semibold px-2 py-0.5 rounded bg-amber-50 text-amber-700 border border-amber-200';
  } else {
    currStateEl.textContent = s.currentStatus === 'Offline' ? 'Offline' : 'Normal';
    currStateEl.className = s.currentStatus === 'Offline' ? 'text-slate-500 font-semibold' : 'text-emerald-600 font-semibold';
    if (currChartVal) currChartVal.className = 'text-[10px] font-mono font-semibold px-2 py-0.5 rounded bg-emerald-50 text-emerald-700 border border-emerald-200';
  }

  // 5. Active Buzzer KPI & Controls
  const buzzerStatusEl = document.getElementById('metric-buzzer-status');
  const buzzerIcon = document.getElementById('metric-buzzer-icon');
  const buzzerCard = document.getElementById('buzzer-kpi-card');
  const buzzerReasonEl = document.getElementById('metric-buzzer-reason');

  buzzerReasonEl.textContent = `Reason: ${b.reason}`;
  document.getElementById('buzzer-mode-badge').textContent = `MODE: ${b.mode}`;
  document.getElementById('buzzer-mute-text').textContent = b.muted ? 'Unmute Buzzer' : 'Mute Buzzer';
  document.getElementById('header-mute-label').textContent = b.muted ? 'UNMUTE' : 'MUTE BUZZER';
  document.getElementById('buzzer-force-text').textContent = b.mode === 'MANUAL_ON' ? 'Force OFF' : 'Force ON';

  if (b.muted) {
    buzzerStatusEl.textContent = 'MUTED';
    buzzerStatusEl.className = 'text-xl lg:text-2xl font-extrabold text-amber-600 font-mono';
    buzzerIcon.className = 'w-4 h-4 text-amber-600';
    buzzerCard.classList.remove('critical-glow');
  } else if (b.active) {
    buzzerStatusEl.textContent = 'SOUNDING';
    buzzerStatusEl.className = 'text-xl lg:text-2xl font-extrabold text-rose-600 font-mono animate-pulse';
    buzzerIcon.className = 'w-4 h-4 text-rose-600';
    buzzerCard.classList.add('critical-glow');
  } else {
    buzzerStatusEl.textContent = 'STANDBY';
    buzzerStatusEl.className = 'text-xl lg:text-2xl font-extrabold text-emerald-600 font-mono';
    buzzerIcon.className = 'w-4 h-4 text-emerald-600';
    buzzerCard.classList.remove('critical-glow');
  }

  // 6. Fault Risk Matrix
  document.getElementById('prob-flame').textContent = `${s.probFlame.toFixed(1)}%`;
  document.getElementById('bar-flame').style.width = `${s.probFlame}%`;
  document.getElementById('prob-vib').textContent = `${s.probVibration.toFixed(1)}%`;
  document.getElementById('bar-vib').style.width = `${s.probVibration}%`;
  document.getElementById('prob-current').textContent = `${s.probOvercurrent.toFixed(1)}%`;
  document.getElementById('bar-current').style.width = `${s.probOvercurrent}%`;
  document.getElementById('pdm-action-recommendation').textContent = s.actionRecommendation;

  const diagBadge = document.getElementById('diagnostic-ml-badge');
  if (s.probFlame >= 60 || s.probVibration >= 60 || s.probOvercurrent >= 60) {
    diagBadge.className = 'text-[10px] font-semibold px-2 py-0.5 rounded bg-rose-50 text-rose-700 border border-rose-200';
    diagBadge.textContent = 'ALARM';
  } else if (s.probVibration >= 30 || s.probOvercurrent >= 30) {
    diagBadge.className = 'text-[10px] font-semibold px-2 py-0.5 rounded bg-amber-50 text-amber-700 border border-amber-200';
    diagBadge.textContent = 'WARNING';
  } else {
    diagBadge.className = 'text-[10px] font-semibold px-2 py-0.5 rounded bg-emerald-50 text-emerald-700 border border-emerald-200';
    diagBadge.textContent = 'HEALTHY';
  }

  // 7. Cyber Threat Center
  const threatLevelEl = document.getElementById('metric-threat-level');
  const threatIcon = document.getElementById('metric-threat-icon');
  const threatBadge = document.getElementById('threat-badge');
  const classifiedAttackName = document.getElementById('classified-attack-name');

  threatLevelEl.textContent = c.threatLevel;
  document.getElementById('metric-threat-detail').textContent = c.classifiedClass;
  classifiedAttackName.textContent = c.classifiedClass;
  document.getElementById('threat-confidence').textContent = `${c.confidence.toFixed(1)}%`;
  document.getElementById('packet-rate-val').textContent = `${c.packetRate.toLocaleString()} pps`;

  if (c.threatLevel === 'CRITICAL THREAT') {
    threatLevelEl.className = 'text-xl lg:text-2xl font-extrabold text-rose-600 font-mono animate-pulse';
    threatIcon.className = 'w-4 h-4 text-rose-600';
    threatBadge.className = 'px-2 py-0.5 rounded text-[11px] font-semibold bg-rose-50 text-rose-700 border border-rose-200';
    threatBadge.textContent = 'ATTACK DETECTED';
    classifiedAttackName.className = 'text-rose-600 font-bold';
  } else if (c.threatLevel === 'WARNING') {
    threatLevelEl.className = 'text-xl lg:text-2xl font-extrabold text-amber-600 font-mono';
    threatIcon.className = 'w-4 h-4 text-amber-600';
    threatBadge.className = 'px-2 py-0.5 rounded text-[11px] font-semibold bg-amber-50 text-amber-700 border border-amber-200';
    threatBadge.textContent = 'SUSPICIOUS';
    classifiedAttackName.className = 'text-amber-600 font-semibold';
  } else {
    threatLevelEl.className = 'text-xl lg:text-2xl font-extrabold text-emerald-600 font-mono';
    threatIcon.className = 'w-4 h-4 text-emerald-600';
    threatBadge.className = 'px-2 py-0.5 rounded text-[11px] font-semibold bg-emerald-50 text-emerald-700 border border-emerald-200';
    threatBadge.textContent = 'NORMAL_TRAFFIC';
    classifiedAttackName.className = 'text-emerald-600';
  }

  document.getElementById('prob-ddos').textContent = `${c.probDDoS.toFixed(1)}%`;
  document.getElementById('bar-ddos').style.width = `${c.probDDoS}%`;
  document.getElementById('prob-sqli').textContent = `${c.probSQLi.toFixed(1)}%`;
  document.getElementById('bar-sqli').style.width = `${c.probSQLi}%`;
  document.getElementById('prob-mitm').textContent = `${c.probMITM.toFixed(1)}%`;
  document.getElementById('bar-mitm').style.width = `${c.probMITM}%`;
  document.getElementById('prob-scan').textContent = `${c.probScan.toFixed(1)}%`;
  document.getElementById('bar-scan').style.width = `${c.probScan}%`;

  // 8. ESP8266 Network Card & Local IP Web Link (Top Header + Bottom Footer + Card)
  document.getElementById('esp-ip').textContent = state.network.ip || 'Not Connected';
  document.getElementById('esp-rssi').textContent = `${state.network.rssi || 0} dBm`;
  const espBadge = document.getElementById('esp-link-badge');
  const espLink = document.getElementById('esp-local-web-link');
  const headerIpPill = document.getElementById('header-esp-ip-pill');
  const footerIpEl = document.getElementById('footer-esp-ip');

  const hasValidEspIp =
    state.network.esp8266Connected &&
    state.network.ip &&
    state.network.ip !== '0.0.0.0' &&
    state.network.ip !== 'Not Connected' &&
    !state.network.ip.endsWith('.x');

  if (state.mode === 'live') {
    if (hasValidEspIp) {
      const espUrl = `http://${state.network.ip}/`;
      espBadge.textContent = 'ESP8266: LIVE';
      espBadge.className = 'text-emerald-700 font-mono font-semibold';
      espLink.href = espUrl;
      espLink.classList.remove('hidden');

      headerIpPill.href = espUrl;
      headerIpPill.textContent = `ESP8266 IP: ${state.network.ip} ↗`;
      headerIpPill.classList.remove('hidden');

      footerIpEl.innerHTML = `ESP8266 Local IP: <a href="${espUrl}" target="_blank" class="text-sky-600 font-semibold hover:underline">${state.network.ip} ↗</a>`;
    } else {
      espBadge.textContent = 'ESP8266: Waiting';
      espBadge.className = 'text-amber-700 font-mono font-medium';
      espLink.classList.add('hidden');
      headerIpPill.classList.add('hidden');
      footerIpEl.textContent = 'ESP8266 Local IP: Waiting for ESP8266...';
    }
  } else {
    espBadge.textContent = 'ESP8266: Sim';
    espBadge.className = 'text-slate-600 font-mono';
    espLink.classList.add('hidden');
    headerIpPill.classList.add('hidden');
    footerIpEl.textContent = 'ESP8266 Local IP: Simulation Dataset Mode';
  }

  // 9. Critical Banner
  const banner = document.getElementById('critical-alert-banner');
  if (c.threatLevel === 'CRITICAL THREAT' || s.healthScore < 50 || b.active) {
    banner.classList.remove('hidden');
    if (c.threatLevel === 'CRITICAL THREAT') {
      document.getElementById('banner-alert-title').textContent = `CRITICAL CYBER THREAT: ${c.classifiedClass.toUpperCase()}`;
      document.getElementById('banner-alert-desc').textContent = `Edge-IIoTset detected anomalous traffic (${c.packetRate.toLocaleString()} pps).`;
    } else {
      document.getElementById('banner-alert-title').textContent = `ACTIVE BUZZER ALARM: ${b.reason.toUpperCase()}`;
      document.getElementById('banner-alert-desc').textContent = `Flame: ${s.flameDetected ? 'FIRE!' : 'CLEAR'} · Vib: ${s.vibrationPulses} pps · Current: ${s.current.toFixed(2)}A`;
    }
  } else {
    banner.classList.add('hidden');
  }

  checkAndShowSensorPopups();
  renderAlertTable();
}

// ======================== BOTTOM-RIGHT POPUP TOASTS (LIGHT THEME) ========================
const toastState = {
  lastActive: { fire: false, vibration: false, current: false },
  lastShownAt: { fire: 0, vibration: 0, current: 0 }
};

function showCornerPopup(key, title, message, level = 'critical') {
  const container = document.getElementById('toast-container');
  if (!container) return;

  const styles = level === 'critical'
    ? 'bg-white/95 border-rose-300 text-rose-950 shadow-rose-500/10'
    : level === 'warning'
      ? 'bg-white/95 border-amber-300 text-amber-950 shadow-amber-500/10'
      : 'bg-white/95 border-indigo-300 text-indigo-950 shadow-indigo-500/10';

  const badgeStyles = level === 'critical'
    ? 'bg-rose-50 text-rose-700 border-rose-200'
    : level === 'warning'
      ? 'bg-amber-50 text-amber-700 border-amber-200'
      : 'bg-indigo-50 text-indigo-700 border-indigo-200';

  const toast = document.createElement('div');
  toast.className = `pointer-events-auto rounded-xl border p-3.5 shadow-lg backdrop-blur-md transition-all duration-300 ${styles}`;
  toast.innerHTML = `
    <div class="flex items-start justify-between gap-2">
      <div class="flex-1 min-w-0">
        <div class="flex items-center gap-2 mb-1">
          <span class="text-[10px] font-bold uppercase px-1.5 py-0.5 rounded border ${badgeStyles}">${level}</span>
          <span class="text-xs font-bold tracking-wide truncate">${title}</span>
        </div>
        <p class="text-[11px] text-slate-600 leading-snug">${message}</p>
      </div>
      <button class="text-xs text-slate-400 hover:text-slate-700 px-1.5 py-0.5 rounded bg-slate-100 hover:bg-slate-200" aria-label="Close">✕</button>
    </div>
  `;

  toast.querySelector('button').addEventListener('click', () => toast.remove());
  container.appendChild(toast);

  // Keep at most 4 visible popups
  while (container.children.length > 4) {
    container.firstElementChild.remove();
  }

  setTimeout(() => {
    toast.classList.add('opacity-0', 'translate-y-2');
    setTimeout(() => toast.remove(), 250);
  }, 6000);
}

function checkAndShowSensorPopups() {
  const s = state.sensors;
  const th = state.thresholds;
  const now = Date.now();
  const COOLDOWN_MS = 8000;

  const isLiveWaiting = state.mode === 'live' && !state.network.esp8266Connected;
  if (isLiveWaiting) return;

  // 1. Fire Detected
  const fireActive = Boolean(s.flameDetected);
  if (fireActive && (!toastState.lastActive.fire || now - toastState.lastShownAt.fire >= COOLDOWN_MS)) {
    toastState.lastShownAt.fire = now;
    showCornerPopup('fire', 'FIRE DETECTED!', 'Digital Flame Sensor (D1 / GPIO 5) triggered. Active buzzer alarm sounding.', 'critical');
  }
  toastState.lastActive.fire = fireActive;

  // 2. Vibration Detected
  const vibCrit = s.vibrationPulses >= th.vibCrit;
  const vibActive = Boolean(s.vibrationDetected) || s.vibrationPulses >= th.vibWarn;
  if (vibActive && (!toastState.lastActive.vibration || now - toastState.lastShownAt.vibration >= COOLDOWN_MS)) {
    toastState.lastShownAt.vibration = now;
    if (vibCrit) {
      showCornerPopup('vibration', 'VIBRATION OVER LIMIT!', `SW-420 detected ${s.vibrationPulses} pps (critical limit: ${th.vibCrit} pps).`, 'critical');
    } else {
      showCornerPopup('vibration', 'VIBRATION DETECTED', `SW-420 vibration sensor triggered (${s.vibrationPulses} pps).`, 'info');
    }
  }
  toastState.lastActive.vibration = vibActive;

  // 3. Current Over Limit
  const currCrit = s.current >= th.currentCrit;
  const currActive = s.current >= th.currentWarn;
  if (currActive && (!toastState.lastActive.current || now - toastState.lastShownAt.current >= COOLDOWN_MS)) {
    toastState.lastShownAt.current = now;
    if (currCrit) {
      showCornerPopup('current', 'CURRENT OVER LIMIT!', `ACS712 load current at ${s.current.toFixed(2)} A (critical limit: ${th.currentCrit} A).`, 'critical');
    } else {
      showCornerPopup('current', 'CURRENT OVER WARNING LIMIT', `ACS712 load current at ${s.current.toFixed(2)} A (warn limit: ${th.currentWarn} A).`, 'warning');
    }
  }
  toastState.lastActive.current = currActive;
}

function renderAlertTable() {
  const tbody = document.getElementById('alert-table-body');
  tbody.innerHTML = '';

  state.alerts.slice(0, 8).forEach(alert => {
    const tr = document.createElement('tr');
    tr.className = 'hover:bg-slate-50 transition';

    const domainBadge = alert.domain === 'CYBER'
      ? '<span class="px-1.5 py-0.5 rounded bg-purple-50 text-purple-700 border border-purple-200 font-semibold text-[10px]">CYBER</span>'
      : '<span class="px-1.5 py-0.5 rounded bg-sky-50 text-sky-700 border border-sky-200 font-semibold text-[10px]">SENSOR</span>';

    const sevBadge = alert.severity === 'CRITICAL'
      ? '<span class="text-rose-600 font-bold">CRITICAL</span>'
      : alert.severity === 'WARNING'
        ? '<span class="text-amber-600 font-semibold">WARNING</span>'
        : '<span class="text-emerald-600 font-semibold">INFO</span>';

    tr.innerHTML = `
      <td class="py-2.5 px-4 text-slate-500 text-[11px]">${alert.time}</td>
      <td class="py-2.5 px-4">${domainBadge}</td>
      <td class="py-2.5 px-4 font-semibold text-slate-900">${alert.event}</td>
      <td class="py-2.5 px-4">${sevBadge}</td>
      <td class="py-2.5 px-4 text-slate-600 font-sans text-xs">${alert.details}</td>
      <td class="py-2.5 px-4 text-right">
        <button onclick="ackAlert(${alert.id})" class="text-[10px] font-medium px-2 py-0.5 bg-white hover:bg-slate-100 text-slate-700 rounded border border-slate-300 transition">Ack</button>
      </td>
    `;
    tbody.appendChild(tr);
  });
}

window.ackAlert = function(id) {
  state.alerts = state.alerts.filter(a => a.id !== id);
  renderAlertTable();
};

function addAlert(domain, event, severity, details) {
  state.alerts.unshift({
    id: Date.now() + Math.random(),
    time: new Date().toTimeString().split(' ')[0],
    domain,
    event,
    severity,
    details
  });
  if (state.alerts.length > 25) state.alerts.pop();
  renderAlertTable();
}

// ======================== SIMULATION ENGINE ========================
function evaluateLocalSimHealth() {
  const s = state.sensors;
  const th = state.thresholds;
  let penalty = 0;

  if (s.flameDetected) {
    penalty += 65;
    s.flameStatus = 'FIRE ALERT';
    s.probFlame = 99.0;
  } else {
    s.flameStatus = 'Clear';
    s.probFlame = 2.0;
  }

  if (s.vibrationPulses >= th.vibCrit) penalty += 38;
  else if (s.vibrationPulses >= th.vibWarn) penalty += 18;

  if (s.current >= th.currentCrit) penalty += 38;
  else if (s.current >= th.currentWarn) penalty += 18;

  s.vibrationLevel = Math.min(100, (s.vibrationPulses / Math.max(1, th.vibCrit)) * 100);
  s.healthScore = Math.max(5, 100 - penalty);
  s.rulHours = Math.round(Math.max(10, Math.pow(s.healthScore / 100, 1.6) * 1500));
  s.probVibration = Math.min(100, Math.max(2, (s.vibrationPulses / Math.max(1, th.vibCrit)) * 92));
  s.probOvercurrent = Math.min(100, Math.max(1.5, Math.pow(s.current / Math.max(0.5, th.currentCrit), 1.8) * 85));

  if (s.flameDetected || s.vibrationPulses >= th.vibCrit || s.current >= th.currentCrit || s.healthScore < 45) s.severityZone = 'Zone D (Critical)';
  else if (s.vibrationPulses >= th.vibWarn || s.current >= th.currentWarn || s.healthScore < 70) s.severityZone = 'Zone C (Warning)';
  else if (s.healthScore < 90) s.severityZone = 'Zone B (Elevated)';
  else s.severityZone = 'Zone A (Normal)';

  const b = state.buzzer;
  if (b.mode !== 'MANUAL_ON' && b.mode !== 'TEST') {
    if (s.flameDetected) {
      b.active = !b.muted;
      b.reason = 'CRITICAL: Flame Detected!';
    } else if (s.vibrationPulses >= th.vibCrit) {
      b.active = !b.muted;
      b.reason = `High Vibration (${s.vibrationPulses} pps)`;
    } else if (s.current >= th.currentCrit) {
      b.active = !b.muted;
      b.reason = `Overcurrent Surge (${s.current.toFixed(2)}A)`;
    } else if (s.vibrationPulses >= th.vibWarn || s.current >= th.currentWarn) {
      b.active = !b.muted;
      b.reason = 'Sensor Threshold Warning';
    } else {
      b.active = false;
      b.reason = 'Standby';
    }
  }
}

function applyScenario(scenarioName) {
  state.activeScenario = scenarioName;
  document.querySelectorAll('.scenario-btn').forEach(btn => {
    btn.classList.toggle('ring-2', btn.getAttribute('data-scenario') === scenarioName);
    btn.classList.toggle('ring-sky-500', btn.getAttribute('data-scenario') === scenarioName);
  });

  state.buzzer.muted = false;
  state.buzzer.mode = 'AUTO';

  switch (scenarioName) {
    case 'normal':
      state.sensors.flameDetected = false;
      state.sensors.vibrationPulses = 0;
      state.sensors.vibrationDetected = false;
      state.sensors.current = 0.30;
      state.sensors.voltage = 5.00;
      state.sensors.actionRecommendation = 'All 4 hardware channels operating normally';
      state.cyber = { packetRate: 42, threatLevel: 'SECURE', classifiedClass: 'Normal (Baseline Flow)', confidence: 99.4, probDDoS: 0.2, probSQLi: 0.1, probMITM: 0.3, probScan: 0.0, quarantined: false };
      addAlert('SENSOR', 'Baseline Restored', 'INFO', 'Flame clear, SW-420 idle, ACS712 normal (0.30A / 5.0V), and buzzer on standby.');
      break;
    case 'flame-alert':
      state.sensors.flameDetected = true;
      state.sensors.actionRecommendation = 'CRITICAL: Flame detected on D1 (GPIO 5)! Disconnect power & activate suppression';
      addAlert('SENSOR', 'Flame Detected (D1 / GPIO 5)', 'CRITICAL', 'Digital flame sensor DO pulled LOW. Active buzzer sounding.');
      break;
    case 'vibration-spike':
      state.sensors.flameDetected = false;
      state.sensors.vibrationPulses = 48;
      state.sensors.vibrationDetected = true;
      state.sensors.current = 1.28;
      state.sensors.voltage = 11.85;
      state.sensors.actionRecommendation = 'CRITICAL: Severe SW-420 vibration shock! Inspect mounts & bearings';
      addAlert('SENSOR', 'SW-420 Vibration Shock', 'CRITICAL', 'Vibration impulse rate surged to 48 pps; load current increased to 1.28A (11.85V). Active buzzer sounding.');
      break;
    case 'current-surge':
      state.sensors.flameDetected = false;
      state.sensors.current = 4.15;
      state.sensors.actionRecommendation = 'CRITICAL: Overcurrent surge on ACS712! Check for short circuit or overload';
      addAlert('SENSOR', 'ACS712 Overcurrent Surge', 'CRITICAL', 'Load current spiked to 4.15A (exceeds 3.5A threshold). Buzzer activated.');
      break;
    case 'ddos-flood':
      state.cyber = { packetRate: 84500, threatLevel: 'CRITICAL THREAT', classifiedClass: 'Edge-IIoTset: DDoS_UDP_Flood', confidence: 99.8, probDDoS: 98.9, probSQLi: 0.1, probMITM: 0.2, probScan: 0.8, quarantined: false };
      addAlert('CYBER', 'DDoS Volumetric Flood', 'CRITICAL', 'Edge-IIoTset detected 84,500 pps attack traffic.');
      break;
    case 'mitm-injection':
      state.cyber = { packetRate: 210, threatLevel: 'CRITICAL THREAT', classifiedClass: 'Edge-IIoTset: MITM_ARP_Spoofing', confidence: 97.4, probDDoS: 0.4, probSQLi: 2.1, probMITM: 96.2, probScan: 1.3, quarantined: false };
      addAlert('CYBER', 'MITM ARP Spoofing', 'CRITICAL', 'Suspicious ARP spoofing detected between ESP8266 and backend gateway.');
      break;
  }

  evaluateLocalSimHealth();
  updateDashboardUI();
}

// Predetermined motor & Edge-IIoTset fluctuation dataset for Simulation mode
const SIM_DATASET_TRACE = {
  normal: [
    { vibPulses: 1, current: 0.42, packetRate: 38 },
    { vibPulses: 2, current: 0.46, packetRate: 41 },
    { vibPulses: 3, current: 0.51, packetRate: 44 },
    { vibPulses: 1, current: 0.49, packetRate: 40 },
    { vibPulses: 2, current: 0.55, packetRate: 47 },
    { vibPulses: 4, current: 0.62, packetRate: 52 },
    { vibPulses: 2, current: 0.58, packetRate: 46 },
    { vibPulses: 1, current: 0.47, packetRate: 39 },
    { vibPulses: 0, current: 0.44, packetRate: 42 },
    { vibPulses: 2, current: 0.53, packetRate: 45 },
    { vibPulses: 5, current: 0.68, packetRate: 55 },
    { vibPulses: 3, current: 0.64, packetRate: 49 },
    { vibPulses: 2, current: 0.50, packetRate: 43 },
    { vibPulses: 1, current: 0.45, packetRate: 37 },
    { vibPulses: 2, current: 0.48, packetRate: 41 },
    { vibPulses: 3, current: 0.57, packetRate: 48 }
  ],
  vibrationSpike: [44, 48, 52, 46, 55, 49, 43, 51, 47, 53],
  currentSurge: [3.65, 3.88, 4.12, 4.35, 4.20, 3.95, 4.18, 4.42, 4.10, 3.82]
};
let simTraceIndex = 0;

function simulateTick() {
  if (state.mode !== 'simulation') return;
  const s = state.sensors;

  if (state.activeScenario === 'normal') {
    const sample = SIM_DATASET_TRACE.normal[simTraceIndex % SIM_DATASET_TRACE.normal.length];
    s.flameDetected = false;
    s.vibrationPulses = 0;
    s.vibrationDetected = false;
    s.current = Number((0.20 + Math.random() * 0.10).toFixed(2));
    s.voltage = Number((4.80 + Math.random() * 0.20).toFixed(2));
    state.cyber.packetRate = sample.packetRate;
  } else if (state.activeScenario === 'vibration-spike') {
    const pulses = SIM_DATASET_TRACE.vibrationSpike[simTraceIndex % SIM_DATASET_TRACE.vibrationSpike.length];
    s.vibrationPulses = pulses;
    s.vibrationDetected = true;
    s.current = Number((1.20 + Math.random() * 0.25).toFixed(2));
    s.voltage = Number((11.80 + Math.random() * 0.30).toFixed(2));
  } else if (state.activeScenario === 'current-surge') {
    s.current = 4.15;
    s.voltage = 11.85;
  }
  simTraceIndex++;

  evaluateLocalSimHealth();
  recordSessionReading('SIMULATOR');
  pushHistorySample(
    s.vibrationLevel,
    s.vibrationPulses,
    s.current,
    s.flameDetected,
    state.cyber.packetRate,
    s.voltage
  );
  updateDashboardUI();
}
setInterval(simulateTick, 1000);

// ======================== BACKEND CONTROL DISPATCH ========================
async function sendControlToBackend(command, thresholds = null) {
  if (state.mode !== 'live') return;
  const host = window.location.host || 'localhost:8080';
  const proto = window.location.protocol.startsWith('http') ? window.location.protocol : 'http:';
  try {
    await fetch(`${proto}//${host}/api/control`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ command, thresholds })
    });
  } catch (e) {
    console.warn('Control POST failed:', e);
  }
}

function handleMuteToggle() {
  state.buzzer.muted = !state.buzzer.muted;
  if (state.buzzer.muted) {
    state.buzzer.active = false;
    state.buzzer.mode = 'MUTED';
    sendControlToBackend('BUZZER_MUTE');
    addAlert('SENSOR', 'Buzzer Muted', 'WARNING', 'Operator silenced active buzzer alarm.');
  } else {
    state.buzzer.mode = 'AUTO';
    sendControlToBackend('BUZZER_UNMUTE');
    addAlert('SENSOR', 'Buzzer Unmuted', 'INFO', 'Automatic buzzer monitoring resumed.');
  }
  updateDashboardUI();
}

// ======================== EVENT LISTENERS ========================
document.querySelectorAll('.scenario-btn').forEach(btn => {
  btn.addEventListener('click', () => applyScenario(btn.getAttribute('data-scenario')));
});

document.getElementById('buzzer-test-btn').addEventListener('click', () => {
  state.buzzer.muted = false;
  state.buzzer.active = true;
  state.buzzer.mode = 'TEST';
  state.buzzer.reason = 'Manual Buzzer Test';
  sendControlToBackend('BUZZER_TEST');
  addAlert('SENSOR', 'Buzzer Test Triggered', 'INFO', 'Dispatched 1.5s test beep to ESP8266 D5 (GPIO 14).');
  updateDashboardUI();
  setTimeout(() => {
    if (state.mode === 'simulation' && state.buzzer.mode === 'TEST') {
      state.buzzer.mode = 'AUTO';
      evaluateLocalSimHealth();
      updateDashboardUI();
    }
  }, 1600);
});

document.getElementById('buzzer-force-btn').addEventListener('click', () => {
  if (state.buzzer.mode === 'MANUAL_ON') {
    state.buzzer.mode = 'AUTO';
    state.buzzer.active = false;
    sendControlToBackend('BUZZER_OFF');
    addAlert('SENSOR', 'Buzzer Manual Override Cleared', 'INFO', 'Returned buzzer to automatic sensor mode.');
  } else {
    state.buzzer.muted = false;
    state.buzzer.mode = 'MANUAL_ON';
    state.buzzer.active = true;
    state.buzzer.reason = 'Manual Operator Override';
    sendControlToBackend('BUZZER_ON');
    addAlert('SENSOR', 'Buzzer Forced ON', 'WARNING', 'Operator manually energized buzzer alarm.');
  }
  updateDashboardUI();
});

document.getElementById('buzzer-mute-btn').addEventListener('click', handleMuteToggle);
document.getElementById('header-mute-btn').addEventListener('click', handleMuteToggle);
document.getElementById('banner-mute-btn').addEventListener('click', () => {
  if (!state.buzzer.muted) handleMuteToggle();
});

function resetAlarmState() {
  state.buzzer.muted = false;
  state.buzzer.active = false;
  state.buzzer.mode = 'AUTO';
  state.buzzer.reason = 'Standby';
  sendControlToBackend('RESET_ALARM');
  if (state.mode === 'simulation') applyScenario('normal');
  else updateDashboardUI();
}
document.getElementById('buzzer-reset-btn').addEventListener('click', resetAlarmState);
document.getElementById('banner-reset-btn').addEventListener('click', resetAlarmState);

document.getElementById('apply-thresholds-btn').addEventListener('click', () => {
  state.thresholds.vibCrit = parseInt(document.getElementById('th-vib-crit').value, 10) || 40;
  state.thresholds.currentWarn = parseFloat(document.getElementById('th-curr-warn').value) || 2.5;
  state.thresholds.currentCrit = parseFloat(document.getElementById('th-curr-crit').value) || 3.5;
  sendControlToBackend('UPDATE_THRESHOLDS', state.thresholds);
  addAlert('SENSOR', 'Thresholds Updated', 'INFO', `Vib Crit >= ${state.thresholds.vibCrit} pps, Current Warn >= ${state.thresholds.currentWarn}A, Crit >= ${state.thresholds.currentCrit}A`);
  updateDashboardUI();
});

document.getElementById('quarantine-btn').addEventListener('click', () => {
  state.cyber = { packetRate: 42, threatLevel: 'SECURE', classifiedClass: 'Normal (Baseline Flow)', confidence: 99.4, probDDoS: 0.1, probSQLi: 0.1, probMITM: 0.1, probScan: 0.0, quarantined: true };
  sendControlToBackend('QUARANTINE_IP');
  addAlert('CYBER', 'SDN IP Quarantine Enforced', 'INFO', 'Malicious source traffic blocked and baseline restored.');
  updateDashboardUI();
});

document.getElementById('mqtt-sanitize-btn').addEventListener('click', () => {
  sendControlToBackend('SANITIZE_MQTT');
  addAlert('CYBER', 'Telemetry Link Sanitized', 'INFO', 'Authentication tokens & payload schema re-verified.');
  updateDashboardUI();
});

document.getElementById('clear-alerts-btn').addEventListener('click', () => {
  state.alerts = [];
  renderAlertTable();
});

document.getElementById('banner-dismiss-btn').addEventListener('click', () => {
  document.getElementById('critical-alert-banner').classList.add('hidden');
});

// ======================== IN-MEMORY SESSION LOG & EXCEL EXPORT ========================
function recordSessionReading(nodeId = 'NODE_ESP8266_01') {
  const s = state.sensors;
  const b = state.buzzer;
  const c = state.cyber;
  const now = new Date();
  const timestamp = now.toISOString().replace('T', ' ').slice(0, 19);

  state.sessionReadings.push({
    'Timestamp': timestamp,
    'Mode': state.mode === 'live' ? 'Live Backend' : 'Simulation',
    'Node ID': nodeId,
    'Flame Detected': s.flameDetected ? 'FIRE' : 'CLEAR',
    'Vibration Detected': s.vibrationDetected ? 'YES' : 'NO',
    'Vibration (pps)': s.vibrationPulses,
    'Vibration Level (%)': Number(s.vibrationLevel.toFixed(1)),
    'Current (A)': Number(s.current.toFixed(2)),
    'Voltage (V)': Number((typeof s.voltage === 'number' ? s.voltage : 5.0).toFixed(2)),
    'Health Score (%)': Number(s.healthScore.toFixed(1)),
    'Severity Zone': s.severityZone,
    'Buzzer State': b.muted ? 'MUTED' : (b.active ? 'SOUNDING' : 'STANDBY'),
    'Alarm Reason': b.reason || 'Standby',
    'Cyber Threat': c.threatLevel,
    'Packet Rate (pps)': c.packetRate
  });

  const countEl = document.getElementById('session-count');
  if (countEl) countEl.textContent = state.sessionReadings.length;
}

function exportSessionToExcel() {
  if (state.sessionReadings.length === 0) {
    showCornerPopup('export', 'No Session Data', 'No sensor readings have been recorded in this session yet.', 'warning');
    return;
  }

  const stamp = new Date().toISOString().replace(/[:T]/g, '-').slice(0, 19);
  if (typeof XLSX !== 'undefined') {
    const ws = XLSX.utils.json_to_sheet(state.sessionReadings);
    const headers = Object.keys(state.sessionReadings[0]);
    ws['!cols'] = headers.map(h => ({ wch: Math.max(h.length + 2, 16) }));
    const wb = XLSX.utils.book_new();
    XLSX.utils.book_append_sheet(wb, ws, 'Session Readings');
    XLSX.writeFile(wb, `IIoT_Session_Readings_${stamp}.xlsx`);
    addAlert('SENSOR', 'Excel Exported', 'INFO', `Exported ${state.sessionReadings.length} session readings to Excel (.xlsx).`);
    return;
  }

  // Fallback to UTF-8 BOM CSV if SheetJS CDN is unavailable
  const headers = Object.keys(state.sessionReadings[0]);
  const csvRows = [
    headers.join(','),
    ...state.sessionReadings.map(row =>
      headers.map(h => `"${String(row[h] ?? '').replace(/"/g, '""')}"`).join(',')
    )
  ];
  const blob = new Blob(['\uFEFF' + csvRows.join('\r\n')], { type: 'text/csv;charset=utf-8;' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `IIoT_Session_Readings_${stamp}.csv`;
  a.click();
  URL.revokeObjectURL(url);
  addAlert('SENSOR', 'Excel CSV Exported', 'INFO', `Exported ${state.sessionReadings.length} session readings to CSV.`);
}

document.getElementById('export-excel-btn').addEventListener('click', exportSessionToExcel);

// ======================== MODE TOGGLE & WEBSOCKET ========================
const simBtn = document.getElementById('mode-sim-btn');
const liveBtn = document.getElementById('mode-live-btn');
const connStatus = document.getElementById('conn-status');
const connIndicator = document.getElementById('conn-indicator');
let socket = null;

simBtn.addEventListener('click', () => {
  state.mode = 'simulation';
  if (socket) { socket.close(); socket = null; }
  simBtn.className = 'px-2.5 py-1 rounded-md font-semibold bg-sky-600 text-white shadow-sm transition';
  liveBtn.className = 'px-2.5 py-1 rounded-md font-semibold text-slate-600 hover:text-slate-900 transition';
  connStatus.textContent = 'Simulator Active';
  connStatus.className = 'font-semibold text-emerald-700';
  connIndicator.className = 'w-2.5 h-2.5 rounded-full bg-emerald-500 animate-pulse';
  document.getElementById('sim-scenario-bar').classList.remove('hidden');
  updateDashboardUI();
});

liveBtn.addEventListener('click', () => {
  state.mode = 'live';
  liveBtn.className = 'px-2.5 py-1 rounded-md font-semibold bg-indigo-600 text-white shadow-sm transition';
  simBtn.className = 'px-2.5 py-1 rounded-md font-semibold text-slate-600 hover:text-slate-900 transition';
  connStatus.textContent = 'Connecting Backend...';
  connStatus.className = 'font-semibold text-amber-700';
  connIndicator.className = 'w-2.5 h-2.5 rounded-full bg-amber-500 animate-pulse';
  document.getElementById('sim-scenario-bar').classList.add('hidden');
  connectToBackendWebSocket();
});

function connectToBackendWebSocket() {
  const host = window.location.host || 'localhost:8080';
  const wsProto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
  const wsUrl = `${wsProto}//${host}/ws`;

  try {
    if (socket) socket.close();
    socket = new WebSocket(wsUrl);

    socket.onopen = () => {
      connStatus.textContent = 'Backend Live (WS)';
      connStatus.className = 'font-semibold text-sky-700';
      connIndicator.className = 'w-2.5 h-2.5 rounded-full bg-sky-500 animate-pulse';
      addAlert('CYBER', 'WebSocket Link Established', 'INFO', `Streaming live from ${wsUrl}`);
    };

    socket.onmessage = (event) => {
      try {
        const payload = JSON.parse(event.data);
        if (payload.sensors) Object.assign(state.sensors, payload.sensors);
        if (payload.buzzer) Object.assign(state.buzzer, payload.buzzer);
        if (payload.thresholds) Object.assign(state.thresholds, payload.thresholds);
        if (payload.cyber) Object.assign(state.cyber, payload.cyber);
        if (payload.network) Object.assign(state.network, payload.network);

        // In Live Backend mode, only plot real ESP8266 hardware readings
        if (payload.source === 'esp8266_live') {
          recordSessionReading(payload.node_id || 'NODE_ESP8266_01');
          pushHistorySample(
            state.sensors.vibrationLevel,
            state.sensors.vibrationPulses,
            state.sensors.current,
            state.sensors.flameDetected,
            state.cyber.packetRate,
            state.sensors.voltage
          );
        }
        updateDashboardUI();
      } catch (e) {
        console.error('Error parsing backend payload:', e);
      }
    };

    socket.onerror = () => {
      connStatus.textContent = 'Backend Offline';
      connStatus.className = 'font-semibold text-rose-700';
      connIndicator.className = 'w-2.5 h-2.5 rounded-full bg-rose-500';
    };

    socket.onclose = () => {
      if (state.mode === 'live') {
        connStatus.textContent = 'Backend Offline';
        connStatus.className = 'font-semibold text-rose-700';
        connIndicator.className = 'w-2.5 h-2.5 rounded-full bg-rose-500';
      }
    };
  } catch (err) {
    console.warn('WebSocket error:', err);
  }
}

if (window.location.protocol.startsWith('http')) {
  liveBtn.click();
} else {
  applyScenario('normal');
  updateDashboardUI();
}
