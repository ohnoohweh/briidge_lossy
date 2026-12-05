function fmtNumber(value, digits = 1) {
  if (value == null || Number.isNaN(value)) return 'n/a';
  return Number(value).toFixed(digits);
}

function fmtPercentFraction(value, digits = 1) {
  if (value == null || Number.isNaN(value)) return 'n/a';
  return (Number(value) * 100.0).toFixed(digits);
}

function fmtInteger(value) {
  if (value == null || Number.isNaN(value)) return 'n/a';
  return String(value);
}
function fmtChan(value) {
  if (value == null || Number.isNaN(value)) return '-';
  return String(value);
}
function fmtConnectionId(value) {
  if (value == null || value === '' || Number.isNaN(value)) return '-';
  return String(value);
}

function fmtPeerCompositeId(transport, id) {
  const t = String(transport || '').trim();
  const ident = fmtConnectionId(id);
  if (!t) return ident;
  if (!ident || ident === '-') return t;
  return `${t}:${ident}`;
}

function fmtText(value) {
  if (value == null || value === '') return 'n/a';
  if (Array.isArray(value)) {
    return value.length ? value.map((item) => fmtText(item)).join(', ') : 'n/a';
  }
  if (typeof value === 'object') {
    const host = typeof value.host === 'string' ? value.host.trim() : '';
    const bind = typeof value.bind === 'string' ? value.bind.trim() : '';
    const ifname = typeof value.ifname === 'string' ? value.ifname.trim() : '';
    const port = value.port == null || value.port === '' ? '' : String(value.port).trim();
    if (host || bind) {
      return fmtHostPort(host || bind, port);
    }
    if (ifname) {
      return port ? `${ifname}:${port}` : ifname;
    }
    try {
      return JSON.stringify(value);
    } catch (error) {
      return 'n/a';
    }
  }
  return String(value);
}

function fmtHostPort(host, port) {
  const hostText = String(host || '').trim();
  const portText = port == null ? '' : String(port).trim();
  if (!hostText) return portText || 'n/a';
  if (!portText) return hostText;
  const bracketedHost = hostText.includes(':') && !hostText.startsWith('[') ? `[${hostText}]` : hostText;
  return `${bracketedHost}:${portText}`;
}

function fmtBool(value) {
  if (value == null) return 'n/a';
  return value ? 'yes' : 'no';
}

function fmtUnixTs(value) {
  if (value == null || Number.isNaN(value)) return 'n/a';
  return String(value);
}

function fmtDateTime(value) {
  if (value == null || Number.isNaN(value)) return 'n/a';
  const date = new Date(Number(value) * 1000);
  if (Number.isNaN(date.getTime())) return 'n/a';
  return date.toLocaleString([], {
    year: 'numeric',
    month: '2-digit',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
  });
}

function fmtUptimeFromUnixTs(value) {
  if (value == null || Number.isNaN(value)) return 'n/a';
  return fmtUptime(Math.max(0, Math.floor(Date.now() / 1000 - Number(value))));
}

function fmtBytes(value) {
  if (value == null || Number.isNaN(value)) return 'n/a';
  const bytes = Math.max(0, Number(value));
  const KB = 1024;
  const MB = KB * 1024;
  const GB = MB * 1024;

  if (bytes < KB) return `${Math.floor(bytes)} B`;
  if (bytes < MB) return `${(bytes / KB).toFixed(1)} kB`;
  if (bytes < GB) return `${(bytes / MB).toFixed(1)} MB`;
  return `${(bytes / GB).toFixed(1)} GB`;
}

function fmtMemoryBytes(value) {
  if (value == null || Number.isNaN(value)) return 'Unavailable';
  const bytes = Math.max(0, Number(value));
  const KiB = 1024;
  const MiB = KiB * 1024;
  const GiB = MiB * 1024;

  if (bytes < KiB) return `${Math.floor(bytes)} B`;
  if (bytes < MiB) return `${(bytes / KiB).toFixed(1)} KiB`;
  if (bytes < GiB) return `${(bytes / MiB).toFixed(1)} MiB`;
  return `${(bytes / GiB).toFixed(1)} GiB`;
}

function fmtBytesPerSecond(value) {
  if (value == null || Number.isNaN(value)) return 'n/a';
  return `${fmtBytes(value)}/s`;
}

function fmtThrottleRateLimit(throttle) {
  if (!throttle) return 'n/a';
  const budgetBytes = Math.max(0, Number(throttle.budget_bytes ?? 0));
  const throttleWindowNs = 100000000;
  const bytesPerSecond = budgetBytes * (1000000000 / throttleWindowNs);
  return fmtBytesPerSecond(bytesPerSecond);
}

function fmtUptime(sec) {
  if (sec == null || Number.isNaN(sec)) return 'n/a';
  const numeric = Number(sec);
  const negative = numeric < 0;
  const s = Math.max(0, Math.floor(Math.abs(numeric)));
  const h = Math.floor(s / 3600);
  const m = Math.floor((s % 3600) / 60);
  const r = s % 60;
  const formatted = h > 0 ? `${h}h ${m}m ${r}s` : m > 0 ? `${m}m ${r}s` : `${r}s`;
  return negative ? `-${formatted}` : formatted;
}

function fmtRouteList(routes) {
  if (!Array.isArray(routes) || routes.length === 0) return 'none';
  return routes.join(', ');
}

function fmtAgeSeconds(sec) {
  if (sec == null || Number.isNaN(sec)) return 'n/a';
  return fmtUptime(sec);
}

function fmtTunVerificationValue(check) {
  const valueMs = Number(check?.value_ms);
  if (Number.isFinite(valueMs) && valueMs >= 0) {
    return `${valueMs.toFixed(valueMs >= 10 ? 0 : 1)} ms`;
  }
  return 'n/a';
}

function fmtTunVerificationDetail(check) {
  const valueMs = Number(check?.value_ms);
  if (Number.isFinite(valueMs) && valueMs >= 0) {
    return String(check?.detail || check?.state || 'verified');
  }
  const lastSuccessAge = Number(check?.last_success_ago_s);
  if (Number.isFinite(lastSuccessAge) && lastSuccessAge >= 0) {
    return `last success ${fmtAgeSeconds(lastSuccessAge)} ago`;
  }
  return String(check?.detail || check?.state || 'n/a');
}

const APP_BASE_TITLE = 'ObstacleBridge';

const authState = {
  required: false,
  authenticated: false,
  appStarted: false,
  username: '',
};

const restartState = {
  active: false,
  reloadAtMs: 0,
  intervalId: null,
  pollTimeoutId: null,
  phase: 'idle',
};

const liveState = {
  socket: null,
  reconnectTimerId: null,
  connected: false,
  pollingStarted: false,
  pollingStops: [],
  tunRoutingRefreshStop: null,
};

const uiState = {
  statusDoc: null,
  securityAdvisorShownOnce: false,
  initialTabApplied: false,
  setupAssistantAutoOpened: false,
  runtimeDependencies: null,
  proxyRateState: {},
  onboarding: {
    initialized: false,
    mode: 'connect',
    setupStep: 1,
    tokenStep: 1,
    manualStep: 'guided-role',
    manualRole: 'server',
    manualProtocol: 'ws',
    tokenAutoGenerated: false,
    adminExposure: 'local',
    setupGateOpen: false,
    manualGateOpen: false,
    tokenGateOpen: false,
    profiles: [],
    blueprints: [],
    tokenTunRoutingDraft: {},
    ownServersDraft: [],
    remoteServersDraft: [],
    invitePreview: null,
    suggestedUpdates: {},
  },
};

function getExistingOnboardingAdminUsername() {
  return String(configState.config?.admin_web_username || authState.username || '').trim();
}

function shouldReuseExistingOnboardingAdminCredentials() {
  return Boolean(authState.required && authState.authenticated && getExistingOnboardingAdminUsername());
}

function getOnboardingAdminCredentialState() {
  const username = String(document.getElementById('onboardingAdminUser')?.value || '').trim();
  const password = String(document.getElementById('onboardingAdminPass')?.value || '');
  return {
    reuseExisting: shouldReuseExistingOnboardingAdminCredentials(),
    existingUsername: getExistingOnboardingAdminUsername(),
    username,
    password,
    hasTypedCreds: Boolean(username && password),
    hasAnyTypedCredPart: Boolean(username || password),
  };
}

function syncOnboardingAdminCredentialUi() {
  const reuseExisting = shouldReuseExistingOnboardingAdminCredentials();
  const note = document.getElementById('onboardingAdminCredentialNote');
  const authGrid = document.getElementById('onboardingAdminAuthGrid');
  if (note) {
    note.textContent = reuseExisting
      ? `Admin Web credentials for '${getExistingOnboardingAdminUsername()}' are already active for this session and will be kept.`
      : 'Please define credentials for accessing the WebAdmin page.';
  }
  if (authGrid) {
    authGrid.classList.toggle('hidden', reuseExisting);
  }
}

const MANUAL_SETUP_WS_PAYLOAD_MODES = ['binary', 'base64', 'json-base64', 'semi-text-shape'];

function getManualSetupRole() {
  const value = String(document.getElementById('manualSetupRole')?.value || uiState.onboarding.manualRole || 'server').trim().toLowerCase();
  return value === 'client' ? 'client' : 'server';
}

function getManualSetupProtocol() {
  const value = String(document.getElementById('manualSetupProtocol')?.value || uiState.onboarding.manualProtocol || 'ws').trim().toLowerCase();
  if (['ws', 'myudp', 'tcp', 'quic'].includes(value)) return value;
  return 'ws';
}

function manualSetupSequence() {
  return ['guided-role', 'guided-protocol', 'guided-params', 'guided-specifics', 'review'];
}

function manualSetupNeedsSpecificsStep() {
  return getManualSetupProtocol() === 'ws';
}

function manualSetupDefaultValues(role, protocol) {
  const defaults = {
    ws: {
      server: { bind: '::', ownPort: 443, peerPort: 443, peerHost: 'bridge.example.com', path: '/', tls: false, payloadMode: 'binary' },
      client: { bind: '::', ownPort: 0, peerPort: 443, peerHost: 'bridge.example.com', path: '/', tls: true, payloadMode: 'binary' },
    },
    myudp: {
      server: { bind: '::', ownPort: 4433, peerPort: 4433, peerHost: 'bridge.example.com' },
      client: { bind: '::', ownPort: 0, peerPort: 4433, peerHost: 'bridge.example.com' },
    },
    tcp: {
      server: { bind: '::', ownPort: 8081, peerPort: 8081, peerHost: 'bridge.example.com' },
      client: { bind: '::', ownPort: 0, peerPort: 8081, peerHost: 'bridge.example.com' },
    },
    quic: {
      server: { bind: '::', ownPort: 443, peerPort: 443, peerHost: 'bridge.example.com' },
      client: { bind: '::', ownPort: 0, peerPort: 443, peerHost: 'bridge.example.com' },
    },
  };
  return defaults[protocol]?.[role] || defaults.ws.server;
}

function manualSetupOwnPortDisplayValue(role, ownPort) {
  if (role === 'client' && Number(ownPort) === 0) {
    return '(dynamic)';
  }
  return String(ownPort ?? '');
}

function applyManualSetupDefaults(force = false) {
  const role = getManualSetupRole();
  const protocol = getManualSetupProtocol();
  const defaults = manualSetupDefaultValues(role, protocol);
  const bindInput = document.getElementById('manualSetupBind');
  const ownPortInput = document.getElementById('manualSetupOwnPort');
  const peerHostInput = document.getElementById('manualSetupPeerHost');
  const peerPortInput = document.getElementById('manualSetupPeerPort');
  const instanceNameInput = document.getElementById('manualSetupInstanceName');
  const wsPayloadModeInput = document.getElementById('manualSetupWsPayloadMode');
  if (bindInput instanceof HTMLInputElement && (force || !bindInput.value.trim())) bindInput.value = String(defaults.bind || '::');
  if (ownPortInput instanceof HTMLInputElement && (force || !ownPortInput.value.trim())) {
    ownPortInput.value = manualSetupOwnPortDisplayValue(role, defaults.ownPort ?? 0);
  }
  if (peerHostInput instanceof HTMLInputElement && (force || !peerHostInput.value.trim())) peerHostInput.value = String(defaults.peerHost || 'bridge.example.com');
  if (peerPortInput instanceof HTMLInputElement && (force || !peerPortInput.value.trim())) peerPortInput.value = String(defaults.peerPort ?? 0);
  if (instanceNameInput instanceof HTMLInputElement && (force || !instanceNameInput.value.trim())) {
    instanceNameInput.value = String(configState.config?.admin_web_name || `${role === 'server' ? 'Peer Server' : 'Peer Client'} ${protocol.toUpperCase()}`);
  }
  if (wsPayloadModeInput instanceof HTMLSelectElement && (force || !wsPayloadModeInput.value)) wsPayloadModeInput.value = String(defaults.payloadMode || 'binary');
}

function syncManualSetupFormUi({ applyDefaults = false } = {}) {
  const role = getManualSetupRole();
  const protocol = getManualSetupProtocol();
  const peerHostField = document.getElementById('manualSetupPeerHostField');
  const peerPortField = document.getElementById('manualSetupPeerPortField');
  const bindLabel = document.getElementById('manualSetupBindLabel');
  const peerHostLabel = document.getElementById('manualSetupPeerHostLabel');
  const peerPortLabel = document.getElementById('manualSetupPeerPortLabel');
  const paramsNote = document.getElementById('manualSetupParamsNote');
  const specificsNote = document.getElementById('manualSetupSpecificsNote');
  const wsSpecifics = document.getElementById('manualSetupWsSpecifics');
  if (bindLabel) {
    bindLabel.textContent = role === 'server' ? 'Listener bind / interface' : 'Local bind / interface';
  }
  if (peerHostLabel) {
    peerHostLabel.textContent = role === 'server' ? 'Default peer hint' : 'Peer FQDN or IP';
  }
  if (peerPortLabel) {
    peerPortLabel.textContent = role === 'server' ? 'Default peer port hint' : 'Peer port';
  }
  if (peerHostField) {
    peerHostField.classList.toggle('hidden', role === 'server');
  }
  if (peerPortField) {
    peerPortField.classList.toggle('hidden', role === 'server');
  }
  if (paramsNote) {
    paramsNote.textContent = role === 'server'
      ? 'Set the listener bind and port for the selected protocol. Peer host and port are not required for a server/listener template.'
      : 'Set the local bind and outbound peer FQDN or IP plus the remote port for the selected protocol.';
  }
  if (wsSpecifics) {
    wsSpecifics.classList.toggle('hidden', protocol !== 'ws');
  }
  if (specificsNote) {
    specificsNote.textContent = protocol === 'ws'
      ? 'Choose the WebSocket payload encoding. Path and TLS setup stay in Configuration because they usually require additional static content or certificate work.'
      : 'No extra required fields for this protocol template. You can refine advanced settings later in Configuration.';
  }
  if (applyDefaults) {
    applyManualSetupDefaults(true);
  }
}

function sanitizeManualSetupPreview(value) {
  const clone = JSON.parse(JSON.stringify(value || {}));
  if (Object.prototype.hasOwnProperty.call(clone, 'secure_link_psk')) {
    clone.secure_link_psk = clone.secure_link_psk ? '***hidden***' : '';
  }
  if (Object.prototype.hasOwnProperty.call(clone, 'admin_web_password')) {
    clone.admin_web_password = clone.admin_web_password ? '***hidden***' : '';
  }
  return clone;
}

function applySetupAssistantAdminAccess(updates) {
  const next = { ...(updates || {}) };
  const exposure = String(document.getElementById('onboardingAdminExposure')?.value || 'local').toLowerCase();
  const credState = getOnboardingAdminCredentialState();
  next.admin_web = true;
  next.admin_web_bind = resolveOnboardingAdminBind(exposure);
  let adminCredentialsSource = 'wizard_disables_auth';
  if (credState.hasAnyTypedCredPart && !credState.hasTypedCreds) {
    throw new Error('Set both admin username and password, or leave both empty.');
  }
  if (credState.hasTypedCreds) {
    adminCredentialsSource = 'wizard_input_only';
    next.admin_web_auth_disable = false;
    next.admin_web_username = credState.username;
    next.admin_web_password = credState.password;
  } else if (credState.reuseExisting) {
    adminCredentialsSource = 'existing_startup_credentials';
    next.admin_web_auth_disable = false;
    next.admin_web_username = credState.existingUsername;
  } else {
    next.admin_web_auth_disable = true;
    next.admin_web_username = '';
    next.admin_web_password = '';
  }
  return { updates: next, adminCredentialsSource };
}

function parseManualSetupPort(rawValue, fieldLabel, { allowZero = false } = {}) {
  const text = String(rawValue || '').trim();
  const normalized = text.toLowerCase();
  if (allowZero && (text === '' || normalized === '(dynamic)' || normalized === 'dynamic')) {
    return 0;
  }
  if (!text) {
    throw new Error(`${fieldLabel} is required.`);
  }
  const value = Number(text);
  if (!Number.isInteger(value) || value < 0 || value > 65535 || (!allowZero && value === 0)) {
    throw new Error(`${fieldLabel} must be a valid port number${allowZero ? ' from 0 to 65535' : ' from 1 to 65535'}.`);
  }
  return value;
}

function parseConfigSampleText(rawValue) {
  const raw = String(rawValue || '').trim();
  if (!raw) {
    throw new Error('Paste a README JSON sample first.');
  }
  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch (error) {
    throw new Error(`Manual JSON parse failed: ${error}`);
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error('Manual import expects a JSON object with runtime config keys at the top level.');
  }
  if (parsed.config && typeof parsed.config === 'object' && !Array.isArray(parsed.config)) {
    return parsed.config;
  }
  if (parsed.updates && typeof parsed.updates === 'object' && !Array.isArray(parsed.updates)) {
    return parsed.updates;
  }
  return parsed;
}

function buildManualSetupGuidedUpdates() {
  const role = getManualSetupRole();
  const protocol = getManualSetupProtocol();
  const prefix = protocol === 'myudp' ? 'udp' : protocol;
  const bind = String(document.getElementById('manualSetupBind')?.value || '').trim() || String(manualSetupDefaultValues(role, protocol).bind || '::');
  const ownPort = parseManualSetupPort(document.getElementById('manualSetupOwnPort')?.value, 'Own port', { allowZero: role === 'client' });
  const instanceName = String(document.getElementById('manualSetupInstanceName')?.value || '').trim();
  const updates = {
    overlay_transport: protocol,
    admin_web_name: instanceName || String(configState.config?.admin_web_name || `${role === 'server' ? 'Peer Server' : 'Peer Client'} ${protocol.toUpperCase()}`),
  };
  updates[`${prefix}_bind`] = bind;
  updates[`${prefix}_own_port`] = ownPort;
  if (role === 'client') {
    const peerHost = String(document.getElementById('manualSetupPeerHost')?.value || '').trim();
    if (!peerHost) {
      throw new Error('Peer FQDN or IP is required for a client setup.');
    }
    updates[`${prefix}_peer`] = peerHost;
    updates[`${prefix}_peer_port`] = parseManualSetupPort(document.getElementById('manualSetupPeerPort')?.value, 'Peer port');
  } else {
    updates[`${prefix}_peer`] = '';
    updates[`${prefix}_peer_port`] = 0;
  }
  if (protocol === 'ws') {
    const wsPayloadMode = String(document.getElementById('manualSetupWsPayloadMode')?.value || 'binary').trim().toLowerCase();
    if (!MANUAL_SETUP_WS_PAYLOAD_MODES.includes(wsPayloadMode)) {
      throw new Error('WS payload mode is invalid.');
    }
    updates.ws_payload_mode = wsPayloadMode;
  }
  return { role, protocol, updates };
}

function buildManualSetupPlan() {
  const guided = buildManualSetupGuidedUpdates();
  const admin = applySetupAssistantAdminAccess(guided.updates);
  return {
    flow: 'guided',
    source: 'guided_builder',
    role: guided.role,
    protocol: guided.protocol,
    updates: admin.updates,
    adminCredentialsSource: admin.adminCredentialsSource,
  };
}

function renderManualSetupReview() {
  const node = document.getElementById('manualSetupReview');
  if (!node) return false;
  try {
    const plan = buildManualSetupPlan();
    node.textContent = JSON.stringify(
      {
        flow: plan.flow,
        source: plan.source,
        role: plan.role || null,
        protocol: plan.protocol || null,
        admin_credentials_source: plan.adminCredentialsSource,
        updates: sanitizeManualSetupPreview(plan.updates),
      },
      null,
      2,
    );
    setOnboardingMessage('');
    return true;
  } catch (error) {
    node.textContent = '';
    setOnboardingMessage(String(error));
    return false;
  }
}

function setManualSetupStep(stepKey) {
  const sequence = manualSetupSequence();
  const normalized = sequence.includes(stepKey) ? stepKey : sequence[0];
  uiState.onboarding.manualStep = normalized;
  const stepIds = {
    'guided-role': 'manualSetupStepGuidedRole',
    'guided-protocol': 'manualSetupStepGuidedProtocol',
    'guided-params': 'manualSetupStepGuidedParams',
    'guided-specifics': 'manualSetupStepGuidedSpecifics',
    review: 'manualSetupStepReview',
  };
  Object.entries(stepIds).forEach(([key, id]) => {
    document.getElementById(id)?.classList.toggle('hidden', key !== normalized);
  });
  if (normalized === 'review') {
    renderManualSetupReview();
  }
  updateManualSetupNav();
}

function updateManualSetupNav() {
  const backBtn = document.getElementById('manualSetupBackBtn');
  const nextBtn = document.getElementById('manualSetupNextBtn');
  const sequence = manualSetupSequence();
  const index = Math.max(0, sequence.indexOf(uiState.onboarding.manualStep || sequence[0]));
  if (backBtn instanceof HTMLButtonElement) {
    backBtn.disabled = index === 0;
  }
  if (nextBtn instanceof HTMLButtonElement) {
    nextBtn.textContent = index >= sequence.length - 1 ? 'Apply' : 'Next';
  }
}

function openManualSetupGate() {
  const gate = document.getElementById('manualSetupGate');
  if (!gate) return;
  document.getElementById('setupAssistantGate')?.classList.add('hidden');
  gate.classList.remove('hidden');
  syncConfigLockBodyClass();
  uiState.onboarding.setupGateOpen = false;
  uiState.onboarding.manualGateOpen = true;
  uiState.onboarding.manualRole = 'server';
  uiState.onboarding.manualProtocol = 'ws';
  const roleSelect = document.getElementById('manualSetupRole');
  const protocolSelect = document.getElementById('manualSetupProtocol');
  if (roleSelect instanceof HTMLSelectElement) roleSelect.value = 'server';
  if (protocolSelect instanceof HTMLSelectElement) protocolSelect.value = 'ws';
  setOnboardingMessage('');
  renderOnboardingDependencyWarnings();
  setManualSetupStep('guided-role');
  applyManualSetupDefaults(true);
  syncManualSetupFormUi({ applyDefaults: false });
}

function closeManualSetupGate() {
  const gate = document.getElementById('manualSetupGate');
  if (!gate) return;
  gate.classList.add('hidden');
  uiState.onboarding.manualGateOpen = false;
  uiState.onboarding.manualStep = 'guided-role';
  syncConfigLockBodyClass();
}

async function applyManualSetup() {
  try {
    const plan = buildManualSetupPlan();
    const ok = await saveConfigUpdates(
      plan.updates,
      `Applied ${Object.keys(plan.updates).length} manual configuration value(s).`,
      { restartAfterSave: true, skipLoadAfterSave: true },
    );
    if (!ok) {
      const detail = String(document.getElementById('configMessage')?.textContent || '').trim();
      setOnboardingMessage(`Manual setup did not persist configuration. ${detail || 'Please retry and confirm password if prompted.'}`);
      return;
    }
    setOnboardingMessage('Manual configuration persisted and restart requested.', true);
    closeManualSetupGate();
  } catch (error) {
    setOnboardingMessage(`Manual setup apply failed: ${error}`);
  }
}

function isApiEnabled() {
  return !authState.required || authState.authenticated;
}

function setAuthMessage(message, isOk = false) {
  const el = document.getElementById('authMessage');
  if (!el) return;
  el.textContent = message || '';
  el.classList.toggle('ok', Boolean(message) && isOk);
}

function setConfigGateMessage(message, isOk = false) {
  const el = document.getElementById('configGateMessage');
  if (!el) return;
  el.textContent = message || '';
  el.classList.toggle('ok', Boolean(message) && isOk);
}

const configGateState = {
  resolver: null,
  onSubmit: null,
};

function anyOverlayOpen() {
  return Boolean(
    !document.getElementById('configGate')?.classList.contains('hidden')
    || !document.getElementById('securityAdvisorGate')?.classList.contains('hidden')
    || !document.getElementById('setupAssistantGate')?.classList.contains('hidden')
    || !document.getElementById('manualSetupGate')?.classList.contains('hidden')
    || !document.getElementById('tokenGeneratorGate')?.classList.contains('hidden')
  );
}

function syncConfigLockBodyClass() {
  document.body.classList.toggle('config-locked', anyOverlayOpen());
}

function openConfigGate(message, options = {}) {
  const gate = document.getElementById('configGate');
  const title = document.getElementById('configGateTitle');
  const copy = document.getElementById('configGateCopy');
  const passwordInput = document.getElementById('configGatePassword');
  const messageNode = document.getElementById('configGateMessage');
  const confirmBtn = document.getElementById('configGateConfirmBtn');
  const cancelBtn = document.getElementById('configGateCancelBtn');
  const secretOutput = document.getElementById('configGateSecretOutput');
  if (!gate || !copy || !passwordInput || !messageNode) {
    return Promise.resolve(null);
  }
  if (title) title.textContent = String(options.title || 'Re-enter Password');
  copy.textContent = message || 'Enter the current admin password to confirm the configuration changes.';
  if (confirmBtn) confirmBtn.textContent = String(options.confirmLabel || 'Confirm Save');
  if (cancelBtn) cancelBtn.textContent = String(options.cancelLabel || 'Cancel');
  if (secretOutput) {
    secretOutput.textContent = '';
    secretOutput.title = '';
    secretOutput.classList.add('hidden');
  }
  messageNode.textContent = '';
  passwordInput.value = '';
  passwordInput.disabled = false;
  passwordInput.closest('.auth-field')?.classList.remove('hidden');
  confirmBtn?.classList.remove('hidden');
  gate.classList.remove('hidden');
  syncConfigLockBodyClass();
  window.setTimeout(() => passwordInput.focus(), 0);
  return new Promise((resolve) => {
    configGateState.resolver = resolve;
    configGateState.onSubmit = typeof options.onSubmit === 'function' ? options.onSubmit : null;
  });
}

function closeConfigGate(result = null) {
  const gate = document.getElementById('configGate');
  const title = document.getElementById('configGateTitle');
  const passwordInput = document.getElementById('configGatePassword');
  const confirmBtn = document.getElementById('configGateConfirmBtn');
  const cancelBtn = document.getElementById('configGateCancelBtn');
  const secretOutput = document.getElementById('configGateSecretOutput');
  if (gate) gate.classList.add('hidden');
  syncConfigLockBodyClass();
  if (title) title.textContent = 'Re-enter Password';
  if (passwordInput) {
    passwordInput.value = '';
    passwordInput.disabled = false;
    passwordInput.closest('.auth-field')?.classList.remove('hidden');
  }
  if (confirmBtn) confirmBtn.textContent = 'Confirm Save';
  confirmBtn?.classList.remove('hidden');
  if (cancelBtn) cancelBtn.textContent = 'Cancel';
  if (secretOutput) {
    secretOutput.textContent = '';
    secretOutput.title = '';
    secretOutput.classList.add('hidden');
  }
  const resolver = configGateState.resolver;
  configGateState.resolver = null;
  configGateState.onSubmit = null;
  if (resolver) resolver(result);
}

function openConfigNoticeGate(titleText, messageText, options = {}) {
  const gate = document.getElementById('configGate');
  const title = document.getElementById('configGateTitle');
  const copy = document.getElementById('configGateCopy');
  const passwordInput = document.getElementById('configGatePassword');
  const messageNode = document.getElementById('configGateMessage');
  const confirmBtn = document.getElementById('configGateConfirmBtn');
  const cancelBtn = document.getElementById('configGateCancelBtn');
  const secretOutput = document.getElementById('configGateSecretOutput');
  if (!gate || !copy) {
    window.alert(messageText || titleText || 'Action unavailable.');
    return Promise.resolve(null);
  }
  if (title) title.textContent = String(titleText || 'Action Unavailable');
  copy.textContent = String(messageText || '');
  if (passwordInput) {
    passwordInput.value = '';
    passwordInput.disabled = true;
    passwordInput.closest('.auth-field')?.classList.add('hidden');
  }
  if (messageNode) {
    messageNode.textContent = String(options.detail || '');
    messageNode.classList.toggle('ok', false);
  }
  confirmBtn?.classList.add('hidden');
  if (cancelBtn) cancelBtn.textContent = String(options.closeLabel || 'Close');
  if (secretOutput) {
    secretOutput.textContent = '';
    secretOutput.title = '';
    secretOutput.classList.add('hidden');
  }
  gate.classList.remove('hidden');
  syncConfigLockBodyClass();
  window.setTimeout(() => cancelBtn?.focus(), 0);
  return new Promise((resolve) => {
    configGateState.resolver = resolve;
    configGateState.onSubmit = null;
  });
}

function showConfigGateSecret(secret) {
  const title = document.getElementById('configGateTitle');
  const copy = document.getElementById('configGateCopy');
  const passwordInput = document.getElementById('configGatePassword');
  const confirmBtn = document.getElementById('configGateConfirmBtn');
  const cancelBtn = document.getElementById('configGateCancelBtn');
  const secretOutput = document.getElementById('configGateSecretOutput');
  if (passwordInput) {
    passwordInput.value = '';
    passwordInput.disabled = true;
    passwordInput.closest('.auth-field')?.classList.add('hidden');
  }
  confirmBtn?.classList.add('hidden');
  if (cancelBtn) cancelBtn.textContent = 'Close';
  if (secretOutput) {
    const value = secret || '(empty)';
    secretOutput.textContent = value;
    secretOutput.title = value;
    secretOutput.classList.remove('hidden');
  }
}

function browserLoginHashHint() {
  return 'Browser login hashing is unavailable. Use a modern browser with JavaScript enabled.';
}

function updateAuthUi() {
  const locked = authState.required && !authState.authenticated;
  document.body.classList.toggle('auth-locked', locked);
  document.getElementById('authGate')?.classList.toggle('hidden', !locked);
  document.getElementById('logoutBtn')?.classList.toggle('hidden', !authState.required || !authState.authenticated);
}

function updateRestartUi(remainingSec) {
  const active = restartState.active;
  document.body.classList.toggle('restart-locked', active);
  document.getElementById('restartGate')?.classList.toggle('hidden', !active);
  const restartBtn = document.getElementById('restartBtn');
  if (restartBtn) restartBtn.disabled = active;
  const countdown = document.getElementById('restartCountdown');
  if (countdown) {
    countdown.textContent = restartState.phase === 'probing'
      ? 'recovering...'
      : `${Math.max(0, remainingSec)}s`;
  }
}

function clearRestartTimers() {
  if (restartState.intervalId) {
    window.clearInterval(restartState.intervalId);
    restartState.intervalId = null;
  }
  if (restartState.pollTimeoutId) {
    window.clearTimeout(restartState.pollTimeoutId);
    restartState.pollTimeoutId = null;
  }
}

function finishRestartGate() {
  clearRestartTimers();
  restartState.active = false;
  restartState.reloadAtMs = 0;
  restartState.phase = 'idle';
  updateRestartUi(0);
}

function scheduleRestartProbe(maxProbeSeconds = 180) {
  restartState.phase = 'probing';
  updateRestartUi(0);
  const startedAtMs = Date.now();

  const probe = async () => {
    try {
      const response = await fetch('/api/meta', {
        credentials: 'same-origin',
        cache: 'no-store',
      });
      if (response.ok) {
        window.location.reload();
        return;
      }
    } catch (e) {
      // Keep probing until WebAdmin becomes reachable again.
    }
    if ((Date.now() - startedAtMs) >= (maxProbeSeconds * 1000)) {
      finishRestartGate();
      window.location.reload();
      return;
    }
    restartState.pollTimeoutId = window.setTimeout(probe, 1000);
  };

  restartState.pollTimeoutId = window.setTimeout(probe, 250);
}

function startRestartCountdown(durationSec = 40, options = {}) {
  const embedded = Boolean(options.embedded);
  clearRestartTimers();
  restartState.active = true;
  restartState.reloadAtMs = Date.now() + (durationSec * 1000);
  restartState.phase = 'countdown';

  const tick = () => {
    const remainingMs = restartState.reloadAtMs - Date.now();
    const remainingSec = Math.ceil(remainingMs / 1000);
    updateRestartUi(remainingSec);
    if (remainingMs <= 0) {
      if (restartState.intervalId) {
        window.clearInterval(restartState.intervalId);
        restartState.intervalId = null;
      }
      if (embedded) {
        scheduleRestartProbe();
      } else {
        // The launcher keeps /api/status available with negative uptime.
        finishRestartGate();
      }
    }
  };

  tick();
  restartState.intervalId = window.setInterval(tick, 200);
}

function handleAuthRequired(message = 'Authentication required.') {
  if (!authState.required) return;
  authState.authenticated = false;
  updateAuthUi();
  setAuthMessage(message);
}

async function apiFetch(url, options = {}) {
  const { authRequest = false, timeoutMs = 4000, signal: externalSignal, ...fetchOptions } = options;
  const controller = externalSignal ? null : new AbortController();
  const signal = externalSignal || controller?.signal;
  let timeoutId = null;
  if (controller && Number.isFinite(timeoutMs) && timeoutMs > 0) {
    timeoutId = window.setTimeout(() => {
      try {
        controller.abort(new DOMException('Request timed out', 'AbortError'));
      } catch (_error) {
        controller.abort();
      }
    }, timeoutMs);
  }
  let response;
  try {
    response = await fetch(url, {
      credentials: 'same-origin',
      signal,
      ...fetchOptions,
    });
  } finally {
    if (timeoutId) {
      window.clearTimeout(timeoutId);
    }
  }
  if (response.status === 401 && !authRequest) {
    handleAuthRequired('Session expired. Please sign in again.');
    throw new Error('HTTP 401');
  }
  return response;
}

function sha256RoTR(value, bits) {
  return (value >>> bits) | (value << (32 - bits));
}

function sha256ToHex(words) {
  return words.map((word) => (word >>> 0).toString(16).padStart(8, '0')).join('');
}

function sha256HexFallback(text) {
  const bytes = new TextEncoder().encode(text);
  const length = bytes.length;
  const totalWords = ((((length + 9) + 63) >> 6) << 4);
  const words = new Uint32Array(totalWords);

  for (let i = 0; i < length; i += 1) {
    words[i >> 2] |= bytes[i] << (24 - ((i & 3) << 3));
  }
  words[length >> 2] |= 0x80 << (24 - ((length & 3) << 3));

  const bitLength = length * 8;
  words[totalWords - 2] = Math.floor(bitLength / 0x100000000);
  words[totalWords - 1] = bitLength >>> 0;

  let h0 = 0x6a09e667;
  let h1 = 0xbb67ae85;
  let h2 = 0x3c6ef372;
  let h3 = 0xa54ff53a;
  let h4 = 0x510e527f;
  let h5 = 0x9b05688c;
  let h6 = 0x1f83d9ab;
  let h7 = 0x5be0cd19;

  const w = new Uint32Array(64);
  for (let offset = 0; offset < totalWords; offset += 16) {
    for (let i = 0; i < 16; i += 1) {
      w[i] = words[offset + i] >>> 0;
    }
    for (let i = 16; i < 64; i += 1) {
      const s0 = sha256RoTR(w[i - 15], 7) ^ sha256RoTR(w[i - 15], 18) ^ (w[i - 15] >>> 3);
      const s1 = sha256RoTR(w[i - 2], 17) ^ sha256RoTR(w[i - 2], 19) ^ (w[i - 2] >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }

    let a = h0;
    let b = h1;
    let c = h2;
    let d = h3;
    let e = h4;
    let f = h5;
    let g = h6;
    let h = h7;

    for (let i = 0; i < 64; i += 1) {
      const s1 = sha256RoTR(e, 6) ^ sha256RoTR(e, 11) ^ sha256RoTR(e, 25);
      const ch = (e & f) ^ (~e & g);
      const temp1 = (h + s1 + ch + SHA256_K[i] + w[i]) >>> 0;
      const s0 = sha256RoTR(a, 2) ^ sha256RoTR(a, 13) ^ sha256RoTR(a, 22);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (s0 + maj) >>> 0;

      h = g;
      g = f;
      f = e;
      e = (d + temp1) >>> 0;
      d = c;
      c = b;
      b = a;
      a = (temp1 + temp2) >>> 0;
    }

    h0 = (h0 + a) >>> 0;
    h1 = (h1 + b) >>> 0;
    h2 = (h2 + c) >>> 0;
    h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0;
    h5 = (h5 + f) >>> 0;
    h6 = (h6 + g) >>> 0;
    h7 = (h7 + h) >>> 0;
  }

  return sha256ToHex([h0, h1, h2, h3, h4, h5, h6, h7]);
}

const SHA256_K = [
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5,
  0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
  0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc,
  0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
  0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
  0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3,
  0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5,
  0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
  0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

async function sha256Hex(text) {
  if (window.isSecureContext && window.crypto?.subtle) {
    const digest = await window.crypto.subtle.digest('SHA-256', new TextEncoder().encode(text));
    return Array.from(new Uint8Array(digest)).map((b) => b.toString(16).padStart(2, '0')).join('');
  }
  return sha256HexFallback(text);
}

function base64ToBytes(text) {
  const bin = window.atob(String(text || ''));
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i += 1) {
    bytes[i] = bin.charCodeAt(i);
  }
  return bytes;
}

function adminSecretRevealCapabilityError() {
  if (window.crypto?.subtle) return '';
  if (!window.isSecureContext) {
    return 'This browser only allows the local PSK decrypt step in a secure context. Remote plain HTTP can let an active network attacker replace the WebAdmin JavaScript before you enter the password.';
  }
  return 'Secret reveal requires browser Web Crypto, but this browser does not expose crypto.subtle.';
}

function adminSecretRevealCapabilityHint() {
  return 'Recommended: expose the admin endpoint through your own-server configuration/server role so the browser reaches WebAdmin through the protected overlay path. Alternatives are HTTPS, localhost access, a VPN/TUN route, or an SSH tunnel such as ssh -L 18090:127.0.0.1:18090 user@remote-host followed by http://localhost:18090.';
}

async function decryptAdminSecretEnvelope(envelope, password) {
  const capabilityError = adminSecretRevealCapabilityError();
  if (capabilityError) {
    throw new Error(capabilityError);
  }
  const salt = base64ToBytes(envelope?.salt);
  const nonce = base64ToBytes(envelope?.nonce);
  const aad = base64ToBytes(envelope?.aad);
  const ciphertext = base64ToBytes(envelope?.ciphertext);
  const iterations = Number(envelope?.iterations || 0);
  if (!salt.length || !nonce.length || !ciphertext.length || !iterations) {
    throw new Error('Encrypted secret envelope is incomplete.');
  }
  const passwordKey = await window.crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(String(password || '')),
    'PBKDF2',
    false,
    ['deriveKey']
  );
  const key = await window.crypto.subtle.deriveKey(
    { name: 'PBKDF2', hash: 'SHA-256', salt, iterations },
    passwordKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['decrypt']
  );
  const plaintext = await window.crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: nonce, additionalData: aad },
    key,
    ciphertext
  );
  return new TextDecoder().decode(plaintext);
}

async function fetchAuthState() {
  const r = await apiFetch('/api/auth/state', { cache: 'no-store', authRequest: true });
  if (!r.ok) throw new Error('HTTP ' + r.status);
  return r.json();
}

async function refreshAuthState() {
  const state = await fetchAuthState();
  authState.required = Boolean(state.auth_required);
  authState.authenticated = !authState.required || Boolean(state.authenticated);
  updateAuthUi();
  if (!authState.required || authState.authenticated) {
    setAuthMessage('');
  }
}

function setText(id, value) {
  const el = document.getElementById(id);
  if (el) el.textContent = value;
}

function setTunHelperUserStatus(identity) {
  const el = document.getElementById('tunHelperUser');
  if (!el) return;
  const info = identity && typeof identity === 'object' ? identity : {};
  const user = String(info.user || '').trim();
  const uid = info.uid == null || Number.isNaN(Number(info.uid)) ? null : Number(info.uid);
  const label = user || (uid != null ? `uid:${uid}` : 'n/a');
  el.textContent = label;
  el.classList.remove('helper-user-root', 'helper-user-nonroot', 'helper-user-unknown');
  if (uid === 0 || user.toLowerCase() === 'root') {
    el.classList.add('helper-user-root');
  } else if (label !== 'n/a') {
    el.classList.add('helper-user-nonroot');
  } else {
    el.classList.add('helper-user-unknown');
  }
}

function applyAdminInstanceName(name) {
  const trimmed = String(name || '').trim();
  const fullTitle = trimmed ? `${APP_BASE_TITLE} ${trimmed}` : APP_BASE_TITLE;
  document.title = fullTitle;
  setText('appHeadline', fullTitle);
}

function setProgress(id, value, maxScale = 256.0) {
  const el = document.getElementById(id);
  if (!el) return;
  const pct = Math.max(0, Math.min(100, (Number(value || 0) / maxScale) * 100));
  el.style.width = pct.toFixed(1) + '%';
}

function setPercentWidth(id, pct) {
  const el = document.getElementById(id);
  if (!el) return;
  el.style.width = `${Math.max(0, Math.min(100, Number(pct || 0))).toFixed(1)}%`;
}

function fmtEndpoint(ep) {
  if (!ep) return 'n/a';
  if (Array.isArray(ep) && ep.length >= 2) return fmtHostPort(ep[0], ep[1]);
  if (typeof ep === 'object' && ep.ifname != null) {
    const mtu = ep.mtu != null ? ` mtu ${ep.mtu}` : '';
    return `${ep.ifname}${mtu}`;
  }
  if (typeof ep === 'object' && ep.host != null && ep.port != null) return fmtHostPort(ep.host, ep.port);
  return String(ep);
}

function fmtDestination(dest) {
  if (!dest) return 'n/a';
  if (dest.host != null && dest.port != null) return fmtHostPort(dest.host, dest.port);
  return fmtEndpoint(dest);
}

function roleClass(role) {
  const r = String(role || 'unknown').toLowerCase();
  if (r === 'server') return 'role-pill role-server';
  if (r === 'client') return 'role-pill role-client';
  return 'role-pill role-unknown';
}

function fmtThrottleSummary(throttle) {
  if (!throttle || throttle.applicable === false) {
    return 'n/a';
  }
  if (!throttle.active) {
    return '-';
  }
  return fmtThrottleRateLimit(throttle);
}

function fmtThrottleIndicator(throttle) {
  if (!throttle || throttle.applicable === false) return 'n/a';
  return throttle.active ? 'active' : 'inactive';
}

function fmtTunFlowSummary(stats) {
  const rxMsgs = fmtInteger(stats?.rx_msgs ?? 0);
  const txMsgs = fmtInteger(stats?.tx_msgs ?? 0);
  const rxBytes = fmtBytes(stats?.rx_bytes ?? 0);
  const txBytes = fmtBytes(stats?.tx_bytes ?? 0);
  return `in ${rxMsgs} / ${rxBytes} · out ${txMsgs} / ${txBytes}`;
}

function fmtDropDiagnostics(shared) {
  const dropCounters = shared?.drop_counters || {};
  const total = fmtInteger(dropCounters.total ?? 0);
  const byReason = dropCounters.by_reason && typeof dropCounters.by_reason === 'object'
    ? Object.entries(dropCounters.by_reason)
    : [];
  const reasons = byReason.length
    ? byReason
      .sort((a, b) => String(a[0]).localeCompare(String(b[0])))
      .map(([reason, count]) => `${reason} ${fmtInteger(count)}`)
      .join(' · ')
    : 'none';
  const recentDrops = Array.isArray(shared?.recent_drops) ? shared.recent_drops : [];
  const latest = recentDrops.length ? recentDrops[recentDrops.length - 1] : null;
  const latestText = latest
    ? `last ${latest.reason || 'drop'} ${latest.direction || 'unknown'}${latest.destination_ip ? ` -> ${latest.destination_ip}` : ''}`
    : 'last none';
  return `total ${total} · ${reasons}\n${latestText}`;
}

function fmtDropReasonStats(summary) {
  const byReason = summary?.shared_drop_by_reason;
  if (!byReason || typeof byReason !== 'object') {
    return 'none';
  }
  const rows = Object.entries(byReason)
    .filter(([, count]) => Number(count || 0) > 0)
    .sort((a, b) => {
      const countDiff = Number(b[1] || 0) - Number(a[1] || 0);
      if (countDiff) return countDiff;
      return String(a[0]).localeCompare(String(b[0]));
    })
    .map(([reason, count]) => `${reason} ${fmtInteger(count)}`);
  return rows.length ? rows.join('\n') : 'none';
}

function fmtLocalReplyStageCounters(summary) {
  const defaults = [
    'local_reply_skip_overlay_inactive',
    'local_reply_drop_oversize',
    'local_reply_drop_throttled',
    'local_reply_drop_shared_route',
    'local_reply_virtual_probe_delivery',
    'local_reply_drop_no_channel',
    'local_reply_drop_missing_service_spec',
    'local_reply_bound_new_channel',
    'local_reply_before_overlay_send',
  ];
  const counts = summary?.local_reply_stage_counts;
  return defaults
    .map((key) => `${key} ${fmtInteger(counts && typeof counts === 'object' ? (counts[key] ?? 0) : 0)}`)
    .join('\n');
}

function fmtIcmpStageCounters(summary) {
  const defaults = [
    'from_local_tun_read',
    'overlay_tx_before_send_app',
    'overlay_rx_after_unpack',
    'from_peer_before_local_write',
    'to_local_tun_written',
    'local_reply_skip_overlay_inactive',
    'local_reply_drop_oversize',
    'local_reply_drop_throttled',
    'local_reply_drop_shared_route',
    'local_reply_virtual_probe_delivery',
    'local_reply_drop_no_channel',
    'local_reply_drop_missing_service_spec',
    'local_reply_bound_new_channel',
    'local_reply_before_overlay_send',
  ];
  const counts = summary?.icmp_stage_counts;
  return defaults
    .map((key) => `${key} ${fmtInteger(counts && typeof counts === 'object' ? (counts[key] ?? 0) : 0)}`)
    .join('\n');
}

function fmtProbeBoundaryCounters(summary) {
  const defaults = [
    'probe_attempt_started',
    'probe_waiter_registered',
    'probe_injected_local_virtual',
    'probe_injected_kernel',
    'probe_injected_channelmux',
    'probe_send_completed',
    'probe_reply_matched',
    'probe_timeout',
    'probe_exception',
    'helper_read_packet',
    'helper_read_probe_packet',
    'helper_write_packet',
    'helper_write_probe_packet',
    'helper_write_error',
  ];
  const counts = summary?.probe_boundary_counts;
  return defaults
    .map((key) => `${key} ${fmtInteger(counts && typeof counts === 'object' ? (counts[key] ?? 0) : 0)}`)
    .join('\n');
}

function renderConnectionTable(tbodyId, rows, protocolLabel = 'Connection') {
  const tbody = document.getElementById(tbodyId);
  if (!tbody) return;

  if (!rows || rows.length === 0) {
    tbody.innerHTML = `<tr class="empty-row"><td colspan="16">No ${escapeHtml(protocolLabel)} connections</td></tr>`;
    return;
  }

  tbody.innerHTML = rows.map((row) => {
    const isPhysicalInterface = Boolean(row.physical_interface);
    const rxBytes = row.stats?.rx_bytes ?? 0;
    const txBytes = row.stats?.tx_bytes ?? 0;
    const rxMsgs = row.stats?.rx_msgs ?? 0;
    const txMsgs = row.stats?.tx_msgs ?? 0;
    const state = String(row.state || 'connected').toLowerCase();
    const isListening = state === 'listening';
    return `
      <tr>
        <td class="mono">${escapeHtml(fmtConnectionId(row.peer_id))}</td>
        <td class="mono">${escapeHtml(fmtChan(row.chan_id))}</td>
        <td class="mono">${escapeHtml(fmtInteger(row.svc_id))}</td>
        <td class="mono">${escapeHtml(fmtText(row.service_name || ''))}</td>
        <td><span class="${isListening ? 'role-pill role-unknown' : 'role-pill role-client'}">${escapeHtml(state)}</span></td>
        <td><span class="${roleClass(row.role)}">${escapeHtml(row.role || 'unknown')}</span></td>
        <td class="mono">${escapeHtml(isListening ? 'n/a' : fmtEndpoint(row.source))}</td>
        <td class="mono">${escapeHtml(fmtInteger(row.local_port))}</td>
        <td class="mono">${escapeHtml(fmtDestination(row.remote_destination))}</td>
        <td class="mono">${escapeHtml(fmtBytes(rxBytes))}</td>
        <td class="mono">${escapeHtml(fmtBytes(txBytes))}</td>
        <td class="mono">${escapeHtml(fmtAgeSeconds(row.rx_idle_seconds ?? row.stats?.rx_idle_seconds))}</td>
        <td class="mono">${escapeHtml(fmtAgeSeconds(row.tx_idle_seconds ?? row.stats?.tx_idle_seconds))}</td>
        <td class="mono">${escapeHtml(fmtInteger(rxMsgs))}</td>
        <td class="mono">${escapeHtml(fmtInteger(txMsgs))}</td>
        <td class="mono">${escapeHtml(fmtThrottleSummary(row.throttle))}</td>
      </tr>
    `;
  }).join('');
}

function renderTunConnectionTable(tbodyId, rows) {
  const tbody = document.getElementById(tbodyId);
  if (!tbody) return;

  if (!rows || rows.length === 0) {
    tbody.innerHTML = '<tr class="empty-row"><td colspan="15">No TUN connections</td></tr>';
    return;
  }

  tbody.innerHTML = rows.map((row) => {
    const isPhysicalInterface = Boolean(row.physical_interface);
    const rxBytes = row.stats?.rx_bytes ?? 0;
    const txBytes = row.stats?.tx_bytes ?? 0;
    const rxMsgs = row.stats?.rx_msgs ?? 0;
    const txMsgs = row.stats?.tx_msgs ?? 0;
    const state = String(row.state || 'connected').toLowerCase();
    const isListening = state === 'listening';
    const local = row.local || {};
    const remote = row.remote_destination || {};
    const chanText = isPhysicalInterface ? 'per-peer below' : (Array.isArray(row.channel_aliases) && row.channel_aliases.length > 1
      ? row.channel_aliases.map((v) => fmtChan(v)).join(', ')
      : fmtChan(row.chan_id));
    return `
      <tr>
        <td class="mono">${escapeHtml(isPhysicalInterface ? 'physical' : fmtConnectionId(row.peer_id))}</td>
        <td class="mono">${escapeHtml(chanText)}</td>
        <td class="mono">${escapeHtml(fmtInteger(row.svc_id))}</td>
        <td class="mono">${escapeHtml(fmtText(row.service_name || ''))}</td>
        <td><span class="${isListening ? 'role-pill role-unknown' : 'role-pill role-client'}">${escapeHtml(state)}</span></td>
        <td><span class="${roleClass(row.role)}">${escapeHtml(row.role || 'unknown')}</span></td>
        <td class="mono">${escapeHtml(fmtText(local.ifname))}</td>
        <td class="mono">${escapeHtml(fmtInteger(local.mtu))}</td>
        <td class="mono">${escapeHtml(fmtEndpoint(remote))}</td>
        <td class="mono">${escapeHtml(fmtBytes(rxBytes))}</td>
        <td class="mono">${escapeHtml(fmtBytes(txBytes))}</td>
        <td class="mono">${escapeHtml(fmtInteger(rxMsgs))}</td>
        <td class="mono">${escapeHtml(fmtInteger(txMsgs))}</td>
      </tr>
    `;
  }).join('');
}

function summarizeSharedTunOwnership(shared) {
  if (!shared || typeof shared !== 'object') return 'no';
  return `yes · ${fmtInteger(shared.peer_count ?? 0)} peers · ${fmtInteger(shared.address_count ?? 0)} addresses`;
}

function renderTunRoutingConnectionTable(tbodyId, rows) {
  const tbody = document.getElementById(tbodyId);
  if (!tbody) return;

  if (!rows || rows.length === 0) {
    tbody.innerHTML = '<tr class="empty-row"><td colspan="14">No TUN interfaces</td></tr>';
    return;
  }

  tbody.innerHTML = rows.map((row) => {
    const isPhysicalInterface = Boolean(row.physical_interface);
    const rxBytes = row.stats?.rx_bytes ?? 0;
    const txBytes = row.stats?.tx_bytes ?? 0;
    const rxMsgs = row.stats?.rx_msgs ?? 0;
    const txMsgs = row.stats?.tx_msgs ?? 0;
    const state = String(row.state || 'connected').toLowerCase();
    const isListening = state === 'listening';
    const local = row.local || {};
    const remote = row.remote_destination || {};
    const chanText = isPhysicalInterface ? 'per-peer below' : (Array.isArray(row.channel_aliases) && row.channel_aliases.length > 1
      ? row.channel_aliases.map((v) => fmtChan(v)).join(', ')
      : fmtChan(row.chan_id));
    return `
      <tr>
        <td class="mono">${escapeHtml(isPhysicalInterface ? 'physical' : fmtConnectionId(row.peer_id))}</td>
        <td class="mono">${escapeHtml(chanText)}</td>
        <td class="mono">${escapeHtml(fmtInteger(row.svc_id))}</td>
        <td class="mono">${escapeHtml(fmtText(row.service_name || ''))}</td>
        <td><span class="${isListening ? 'role-pill role-unknown' : 'role-pill role-client'}">${escapeHtml(state)}</span></td>
        <td><span class="${roleClass(row.role)}">${escapeHtml(row.role || 'unknown')}</span></td>
        <td class="mono">${escapeHtml(fmtText(local.ifname))}</td>
        <td class="mono">${escapeHtml(fmtInteger(local.mtu))}</td>
        <td class="mono">${escapeHtml(fmtEndpoint(remote))}</td>
        <td class="mono">${escapeHtml(summarizeSharedTunOwnership(row.shared_tun_ownership))}</td>
        <td class="mono">${escapeHtml(fmtBytes(rxBytes))}</td>
        <td class="mono">${escapeHtml(fmtBytes(txBytes))}</td>
        <td class="mono">${escapeHtml(fmtInteger(rxMsgs))}</td>
        <td class="mono">${escapeHtml(fmtInteger(txMsgs))}</td>
        <td class="mono">${escapeHtml(fmtThrottleIndicator(row.throttle))}</td>
      </tr>
    `;
  }).join('');
}

function summarizeTunRuntimeHealth(rows) {
  const issues = (rows || [])
    .map((row) => row?.runtime_health || {})
    .filter((health) => health && typeof health === 'object' && String(health.code || '').trim());
  if (!issues.length) return '';
  const first = issues[0];
  const summary = String(first.summary || 'TUN runtime issue detected').trim();
  const detail = String(first.detail || '').trim();
  const suffix = issues.length > 1 ? ` ${issues.length} interfaces currently report a runtime health issue.` : '';
  return detail ? `${summary} ${detail}${suffix}`.trim() : `${summary}${suffix}`.trim();
}

function renderTunRoutingSharedTable(tbodyId, rows) {
  const tbody = document.getElementById(tbodyId);
  if (!tbody) return;

  if (!rows || rows.length === 0) {
    tbody.innerHTML = '<tr class="empty-row"><td colspan="11">No shared TUN routing state</td></tr>';
    return;
  }

  const renderedRows = rows.flatMap((row) => {
    const shared = row.shared_tun_ownership || {};
    const bindingsByPeerRef = new Map();
    for (const binding of Array.isArray(shared.active_peer_bindings) ? shared.active_peer_bindings : []) {
      if (!binding || binding.local_virtual) continue;
      const peerRef = String(binding.peer_ref || '').trim();
      if (peerRef) bindingsByPeerRef.set(peerRef, binding);
    }
    const configuredPeers = Array.isArray(shared.peers) ? shared.peers : [];
    const peerRows = configuredPeers.map((peer) => ({ peer, binding: bindingsByPeerRef.get(String(peer.peer_ref || '').trim()) }));
    const unboundRows = (Array.isArray(shared.unbound_overlay_connections) ? shared.unbound_overlay_connections : [])
      .map((connection) => ({ peer: { peer_ref: 'unassigned active overlay', ipv4: [], ipv6: [] }, connection }));
    const displayRows = [...peerRows, ...unboundRows];
    if (!displayRows.length) displayRows.push({ peer: { peer_ref: 'no configured peers', ipv4: [], ipv6: [] } });
    return displayRows.map(({ peer, binding, connection }) => {
      const configuredAddresses = [
        ...(Array.isArray(peer.ipv4) ? peer.ipv4 : []),
        ...(Array.isArray(peer.ipv6) ? peer.ipv6 : []),
      ];
      const learnedAddresses = binding ? [
        ...(Array.isArray(binding.learned_ipv4) ? binding.learned_ipv4 : []),
        ...(Array.isArray(binding.learned_ipv6) ? binding.learned_ipv6 : []),
      ] : [];
      const isBound = Boolean(binding);
      const connectionText = isBound
        ? `${binding.transport || 'overlay'}:${binding.connection_id || fmtInteger(binding.peer_id)}`
        : connection
          ? `${connection.transport || 'overlay'}:${connection.connection_id || '?'}`
          : '—';
      const channelText = isBound
        ? `preferred ${fmtChan(binding.preferred_chan_id)} · bound ${(binding.bound_chan_ids || []).map(fmtChan).join(', ') || '—'}`
        : connection
          ? 'TUN channel not open'
          : 'awaiting TUN OPEN';
      const rxText = isBound ? `${fmtBytes(binding.rx_bytes ?? 0)} · ${fmtInteger(binding.rx_packets ?? 0)} pkt` : '—';
      const txText = isBound ? `${fmtBytes(binding.tx_bytes ?? 0)} · ${fmtInteger(binding.tx_packets ?? 0)} pkt` : '—';
      return `
      <tr>
        <td class="mono">${escapeHtml(fmtInteger(row.svc_id))}</td>
        <td class="mono">${escapeHtml(fmtText(row.service_name || ''))}</td>
        <td class="mono">${escapeHtml(fmtText(row.local?.ifname))}</td>
        <td class="mono">${escapeHtml(fmtText(peer.peer_ref || 'n/a'))}</td>
        <td class="mono">${escapeHtml(configuredAddresses.join(', ') || '—')}</td>
        <td><span class="${isBound ? 'role-pill role-client' : 'role-pill role-unknown'}">${isBound ? 'bound' : 'not bound'}</span><div class="muted mono">${escapeHtml(channelText)}</div></td>
        <td class="mono">${escapeHtml(connectionText)}</td>
        <td class="mono">${escapeHtml(rxText)}</td>
        <td class="mono">${escapeHtml(txText)}</td>
        <td class="mono">${escapeHtml(learnedAddresses.join(', ') || '—')}</td>
      </tr>
    `;
    }).join('');
  });
  tbody.innerHTML = renderedRows.join('');
}

function fmtTunRoutingRouteList(routes) {
  if (!Array.isArray(routes) || routes.length === 0) return 'n/a';
  return routes
    .map((route) => String(route || '').trim())
    .filter((route) => route.length > 0)
    .join('\n') || 'n/a';
}

function fmtOwnPublicEndpoint(ip, port) {
  const host = String(ip || '').trim();
  const numericPort = Number(port);
  if (!host) return 'n/a';
  if (!Number.isInteger(numericPort) || numericPort < 1 || numericPort > 65535) return host;
  return host.includes(':') ? `[${host}]:${numericPort}` : `${host}:${numericPort}`;
}

function detailPillClass(value) {
  const normalized = String(value || '').toLowerCase();
  if (normalized === 'connected') return 'role-pill role-server';
  if (normalized === 'disconnected') return 'role-pill role-disconnected';
  if (normalized === 'active') return 'role-pill role-client';
  if (normalized === 'inactive') return 'role-pill role-server';
  if (
    normalized.includes('auth')
    || normalized.includes('connect')
    || normalized === 'yes'
    || normalized === 'true'
  ) return 'role-pill role-server';
  if (
    normalized.includes('rekey')
    || normalized.includes('wait')
    || normalized.includes('handshak')
    || normalized.includes('progress')
  ) return 'role-pill role-client';
  if (
    normalized.includes('fail')
    || normalized.includes('reject')
    || normalized.includes('error')
    || normalized === 'no'
    || normalized === 'false'
  ) return 'role-pill role-unknown';
  return 'role-pill role-unknown';
}

function renderMetric(label, value, { pill = false, compact = false, neutral = false, className = '' } = {}) {
  const renderedValue = pill
    ? `<span class="${neutral ? 'role-pill role-unknown' : detailPillClass(value)}">${escapeHtml(fmtText(value))}</span>`
    : `<span class="peer-detail-value mono">${escapeHtml(fmtText(value))}</span>`;
  return `
    <div class="peer-detail-metric${compact ? ' peer-detail-metric-compact' : ''}${className ? ` ${className}` : ''}">
      <span class="peer-detail-label">${escapeHtml(label)}</span>
      ${renderedValue}
    </div>
  `;
}

function renderMetricLine(metrics) {
  const extraClass = metrics.some((metric) => String(metric).includes('secure-link-rekey-btn'))
    ? ' peer-security-control-line'
    : '';
  return `
    <div class="peer-detail-line${extraClass}">
      ${metrics.join('')}
    </div>
  `;
}

function renderMetricStack(lines) {
  return `
    <div class="peer-detail-stack">
      ${lines.map((line) => renderMetricLine(line)).join('')}
    </div>
  `;
}

function proxyConfigSnapshot() {
  const root = configState.config || {};
  const cfg = root.proxy_provider && typeof root.proxy_provider === 'object' ? root.proxy_provider : {};
  const auth = cfg.auth && typeof cfg.auth === 'object'
    ? cfg.auth
    : (root.proxy_provider_auth && typeof root.proxy_provider_auth === 'object' ? root.proxy_provider_auth : {});
  const protocols = Array.isArray(cfg.protocols)
    ? cfg.protocols
    : (Array.isArray(root.proxy_provider_protocols) ? root.proxy_provider_protocols : []);
  return {
    enabled: Boolean(cfg.enabled ?? root.proxy_provider_enabled),
    worker: String(cfg.worker ?? root.proxy_provider_worker ?? 'off').trim() || 'off',
    bind: cfg.bind ?? root.proxy_provider_bind ?? '127.0.0.1',
    http_port: cfg.http_port ?? root.proxy_provider_http_port ?? 13881,
    socks5_port: cfg.socks5_port ?? root.proxy_provider_socks5_port ?? 13882,
    protocols,
    auth,
  };
}

function syncProxyTabVisibility() {
  const enabled = proxyConfigSnapshot().enabled;
  const proxyPanel = document.getElementById('tab-proxy');
  const proxyNav = document.querySelector('.nav-tab[data-tab="proxy"]');
  if (proxyPanel) proxyPanel.classList.toggle('hidden', !enabled);
  if (proxyNav) proxyNav.classList.toggle('hidden', !enabled);
  if (!enabled && isTabActive('proxy')) setActiveTab('status');
}

function telemetryConfigRoles() {
  const root = configState.config || {};
  const client = root.telemetry_client && typeof root.telemetry_client === 'object' ? root.telemetry_client : root;
  const collector = root.telemetry_server && typeof root.telemetry_server === 'object' ? root.telemetry_server : root;
  return {
    clientEnabled: Boolean(client.telemetry_enabled ?? root.telemetry_enabled),
    collectorEnabled: Boolean(collector.telemetry_collector_enabled ?? root.telemetry_collector_enabled),
  };
}

function telemetryConfigEnabled() {
  const roles = telemetryConfigRoles();
  return roles.clientEnabled || roles.collectorEnabled;
}

function syncTelemetryTabVisibility() {
  const roles = telemetryConfigRoles();
  const enabled = roles.clientEnabled || roles.collectorEnabled;
  const telemetryPanel = document.getElementById('tab-telemetry');
  const telemetryNav = document.querySelector('.nav-tab[data-tab="telemetry"]');
  const clientSection = document.getElementById('telemetryClientSection');
  const collectorSection = document.getElementById('telemetryCollectorSection');
  if (telemetryPanel) telemetryPanel.classList.toggle('hidden', !enabled);
  if (telemetryNav) telemetryNav.classList.toggle('hidden', !enabled);
  if (clientSection) clientSection.classList.toggle('hidden', !roles.clientEnabled);
  if (collectorSection) collectorSection.classList.toggle('hidden', !roles.collectorEnabled);
  if (!enabled && isTabActive('telemetry')) setActiveTab('status');
}

function tunRoutingAPIAvailable(payload) {
  const api = payload?.api;
  return api?.name === 'tun-routing' && api?.version === 1 && api?.available === true;
}

function syncTunRoutingTabVisibility(payload) {
  const enabled = tunRoutingAPIAvailable(payload);
  const panel = document.getElementById('tab-tun-routing');
  const nav = document.querySelector('.nav-tab[data-tab="tun-routing"]');
  if (panel) panel.classList.toggle('hidden', !enabled);
  if (nav) nav.classList.toggle('hidden', !enabled);
  if (!enabled && isTabActive('tun-routing')) setActiveTab('status');
}

function secureLinkCertificateModeEnabled() {
  const mode = String(configState.config?.secure_link_mode || '').trim().toLowerCase();
  return mode === 'cert' || mode === 'certificate';
}

function syncSecureLinkTabVisibility() {
  const enabled = secureLinkCertificateModeEnabled();
  const panel = document.getElementById('tab-secure-link');
  const nav = document.querySelector('.nav-tab[data-tab="secure-link"]');
  if (panel) panel.classList.toggle('hidden', !enabled);
  if (nav) nav.classList.toggle('hidden', !enabled);
  if (!enabled && isTabActive('secure-link')) setActiveTab('status');
}

function proxyListenerRows(statusDoc) {
  const provider = statusDoc?.proxy_provider || {};
  const listeners = provider.listeners && typeof provider.listeners === 'object' ? provider.listeners : {};
  return Object.keys(listeners).sort().map((name) => ({
    name,
    snapshot: listeners[name] || {},
  }));
}

function proxyListenerRate(listenerName, snapshot) {
  const now = Date.now() / 1000;
  const rx = Number(snapshot?.rx_bytes || 0);
  const tx = Number(snapshot?.tx_bytes || 0);
  const previous = uiState.proxyRateState[listenerName];
  let rxRate = 0;
  let txRate = 0;
  if (previous && now > previous.ts) {
    const elapsed = Math.max(0.001, now - previous.ts);
    rxRate = Math.max(0, (rx - previous.rx) / elapsed);
    txRate = Math.max(0, (tx - previous.tx) / elapsed);
  }
  uiState.proxyRateState[listenerName] = { ts: now, rx, tx };
  return { rxRate, txRate };
}

function proxyProtocolSocket(cfg, protocol, port) {
  const protocols = Array.isArray(cfg?.protocols) ? cfg.protocols : [];
  return protocols.includes(protocol) ? fmtInteger(port) : 'disabled';
}

function renderProxyListeners(rows) {
  const grid = document.getElementById('proxyListenersGrid') || document.getElementById('proxyListenersBody');
  if (!grid) return { active: 0, accepted: 0, completed: 0, failed: 0, rx: 0, tx: 0, rxRate: 0, txRate: 0, lastError: '' };
  if (!rows.length) {
    grid.innerHTML = '<div class="empty-state card"><p>No proxy listeners</p></div>';
    return { active: 0, accepted: 0, completed: 0, failed: 0, rx: 0, tx: 0, rxRate: 0, txRate: 0, lastError: '' };
  }
  const totals = { active: 0, accepted: 0, completed: 0, failed: 0, rx: 0, tx: 0, rxRate: 0, txRate: 0, lastError: '' };
  grid.innerHTML = rows.map(({ name, snapshot }) => {
    const rates = proxyListenerRate(name, snapshot);
    const active = Number(snapshot.active_connections || 0);
    const accepted = Number(snapshot.accepted_connections || 0);
    const completed = Number(snapshot.completed_connections || 0);
    const failed = Number(snapshot.failed_connections || 0);
    const rx = Number(snapshot.rx_bytes || 0);
    const tx = Number(snapshot.tx_bytes || 0);
    const lastError = String(snapshot.last_error || '').trim();
    totals.active += active;
    totals.accepted += accepted;
    totals.completed += completed;
    totals.failed += failed;
    totals.rx += rx;
    totals.tx += tx;
    totals.rxRate += rates.rxRate;
    totals.txRate += rates.txRate;
    if (lastError) totals.lastError = lastError;
    return `
      <article class="proxy-listener-card card">
        <div class="proxy-listener-head">
          <div>
            <span class="proxy-listener-label">Listener</span>
            <strong class="mono">${escapeHtml(name)}</strong>
          </div>
          <span class="proxy-listener-endpoint mono">${escapeHtml(fmtEndpoint({ host: snapshot.bind_host, port: snapshot.port }))}</span>
        </div>
        <div class="kv-list">
          <div class="kv-row"><span>Protocols</span><strong>${escapeHtml([
              snapshot.http_enabled ? 'HTTP' : '',
              snapshot.socks5_enabled ? 'SOCKS5' : '',
            ].filter(Boolean).join(' + ') || 'disabled')}</strong></div>
          <div class="kv-row"><span>Auth</span><strong>${escapeHtml(fmtBool(snapshot.auth_required))}</strong></div>
          <div class="kv-row"><span>Active</span><strong class="mono">${escapeHtml(fmtInteger(active))}</strong></div>
          <div class="kv-row"><span>Accepted</span><strong class="mono">${escapeHtml(fmtInteger(accepted))}</strong></div>
          <div class="kv-row"><span>Completed</span><strong class="mono">${escapeHtml(fmtInteger(completed))}</strong></div>
          <div class="kv-row"><span>Failed</span><strong class="mono">${escapeHtml(fmtInteger(failed))}</strong></div>
          <div class="kv-row"><span>Traffic RX</span><strong class="mono">${escapeHtml(`${fmtBytes(rx)} · ${fmtBytesPerSecond(rates.rxRate)}`)}</strong></div>
          <div class="kv-row"><span>Traffic TX</span><strong class="mono">${escapeHtml(`${fmtBytes(tx)} · ${fmtBytesPerSecond(rates.txRate)}`)}</strong></div>
          <div class="kv-row"><span>Last Error</span><strong class="mono">${escapeHtml(lastError || 'n/a')}</strong></div>
        </div>
      </article>
    `;
  }).join('');
  return totals;
}

function applyProxyDoc() {
  const cfg = proxyConfigSnapshot();
  const statusDoc = uiState.statusDoc || {};
  const provider = statusDoc.proxy_provider || {};
  const rows = proxyListenerRows(statusDoc);
  const totals = renderProxyListeners(rows);
  const authMode = String(cfg.auth?.mode || 'none').trim() || 'none';
  const authUser = String(cfg.auth?.username || '').trim();
  const worker = provider.worker && typeof provider.worker === 'object' ? provider.worker : null;
  const capabilities = worker?.capabilities && typeof worker.capabilities === 'object'
    ? Object.entries(worker.capabilities).filter(([, enabled]) => Boolean(enabled)).map(([name]) => name).join(', ')
    : '';
  const usesChild = Boolean(worker);
  setText('proxyConfigured', cfg.enabled ? 'enabled' : 'disabled');
  setText('proxyRuntime', provider.enabled || rows.length ? 'active' : 'inactive');
  setText('proxyBind', fmtText(cfg.bind));
  setText('proxyHttpSocket', proxyProtocolSocket(cfg, 'http-connect', cfg.http_port));
  setText('proxySocks5Socket', proxyProtocolSocket(cfg, 'socks5-connect', cfg.socks5_port));
  setText('proxyAuth', authMode === 'none' ? 'none' : `${authMode}${authUser ? `:${authUser}` : ''}`);
  setText('proxyActiveConnections', fmtInteger(totals.active));
  setText('proxyAcceptedConnections', fmtInteger(totals.accepted));
  setText('proxyFailedConnections', fmtInteger(totals.failed));
  setText('proxyRxRate', fmtBytesPerSecond(totals.rxRate));
  setText('proxyTxRate', fmtBytesPerSecond(totals.txRate));
  setText('proxyLastError', totals.lastError || 'n/a');
  setText('proxyWorkerMode', cfg.worker);
  setText('proxyWorkerProcess', worker?.process_model === 'supervised_child' ? 'separate process (supervised)' : 'in-process');
  setText('proxyWorkerDetached', usesChild ? (worker?.detached ? 'yes' : 'no (supervised)') : 'n/a');
  setText('proxyWorkerImplementation', worker?.implementation || (cfg.worker === 'off' ? 'in-process' : 'starting'));
  setText('proxyWorkerState', worker?.state || (cfg.worker === 'off' ? 'in-process' : 'unavailable'));
  setText('proxyWorkerServerStarted', usesChild ? fmtBool(worker?.server_started) : fmtBool(provider.enabled || rows.length));
  setText('proxyWorkerControlSocket', worker?.control_socket || 'n/a');
  setText('proxyWorkerControlConnected', usesChild ? fmtBool(worker?.control_connected) : 'n/a');
  setText('proxyWorkerPid', worker?.pid == null ? 'n/a' : fmtInteger(worker.pid));
  setText('proxyWorkerGeneration', fmtInteger(worker?.generation ?? 0));
  setText('proxyWorkerRestarts', fmtInteger(worker?.restarts ?? 0));
  setText('proxyWorkerFailedStarts', fmtInteger(worker?.failed_starts ?? 0));
  setText('proxyWorkerCapabilities', capabilities || 'n/a');
}

function applyTelemetryDoc(statusDoc) {
  const telemetry = statusDoc?.telemetry || {};
  const client = telemetry.client || telemetry;
  const collector = telemetry.collector || {};
  const clientSpool = client.spool || {};
  const clientUploader = client.uploader || {};
  const clientEndpoint = client.endpoint_host
    ? `${client.endpoint_scheme || 'https'}://${client.endpoint_host}`
    : 'n/a';
  const pendingEvents = clientSpool.pending_events ?? client.emitter?.pending_events;
  setText('telemetryClientConfigured', fmtBool(client.configured ?? client.enabled));
  setText('telemetryClientRuntime', fmtText(client.runtime_state || client.worker_state));
  setText('telemetryClientIdentity', fmtBool(client.identity_available));
  setText('telemetryClientEndpoint', clientEndpoint);
  setText('telemetryClientPending', `${fmtInteger(pendingEvents)} / ${fmtBytes(clientSpool.pending_bytes)}`);
  setText('telemetryClientAccepted', fmtInteger(clientUploader.accepted_batches ?? 0));
  setText('telemetryClientRejected', fmtInteger(clientUploader.rejected_batches ?? 0));
  setText('telemetryClientLastSuccess', fmtDateTime(clientUploader.last_success_unix_ts));
  setText('telemetryClientBackoff', fmtAgeSeconds(clientUploader.backoff_remaining_sec));
  setText('telemetryClientError', fmtText(clientUploader.last_error || client.last_error));

  const collectorSpool = collector.spool || {};
  setText('telemetryCollectorRuntime', fmtText(collector.runtime_state));
  setText('telemetryCollectorAccepted', fmtInteger(collector.accepted_batches));
  setText('telemetryCollectorRejected', fmtInteger(collector.rejected_batches));
  setText('telemetryCollectorPending', `${fmtInteger(collectorSpool.pending_events)} / ${fmtBytes(collectorSpool.pending_bytes)}`);
  setText('telemetryCollectorLastAccepted', fmtDateTime(collector.last_accepted_unix_ts));
  setText('telemetryCollectorError', fmtText(collector.ingest_last_error || collector.last_error));
}

function renderPeerRateMetric(label, bytesPerSec, percent, kind) {
  return `
    <div class="peer-detail-metric peer-rate-metric">
      <span class="peer-detail-label">${escapeHtml(label)}</span>
      <span class="peer-detail-value mono">${escapeHtml(fmtBytesPerSecond(bytesPerSec))}</span>
      <div class="peer-rate-track">
        <div class="peer-rate-fill peer-rate-fill-${escapeHtml(kind)}" style="width: ${percent.toFixed(1)}%"></div>
      </div>
    </div>
  `;
}

function peerRateMetrics(rxBytesPerSec, txBytesPerSec) {
  const rx = Math.max(0, Number(rxBytesPerSec || 0));
  const tx = Math.max(0, Number(txBytesPerSec || 0));
  const scale = Math.max(rx, tx, 1);
  const rxPct = Math.max(0, Math.min(100, (rx / scale) * 100));
  const txPct = Math.max(0, Math.min(100, (tx / scale) * 100));
  return [
    renderPeerRateMetric('RX Bytes/s', rx, rxPct, 'rx'),
    renderPeerRateMetric('TX Bytes/s', tx, txPct, 'tx'),
  ];
}

function renderPeerDetailRow(rowLabel, metrics, extraClass = '') {
  return `
    <tr class="peer-detail-row ${extraClass}">
      <td class="peer-detail-kind">${escapeHtml(rowLabel)}</td>
      <td>
        <div class="peer-detail-grid">
          ${metrics.join('')}
        </div>
      </td>
    </tr>
  `;
}

async function loadMeta() {
  try {
    const r = await apiFetch('/api/meta', { cache: 'no-store' });
    const j = await r.json();
    applyMetaDoc(j);
  } catch (e) {
    const meta = document.getElementById('meta');
    if (meta) meta.textContent = 'meta load failed: ' + e;
  }
}

async function restart() {
  try {
    if (restartState.active) return;
    const r = await apiFetch('/api/restart', { method: 'POST' });
    const j = await r.json();
    if (!r.ok || !j.ok) {
      throw new Error(j.error || `HTTP ${r.status}`);
    }
    let delaySec = Math.max(0, Number(j.restart_delay_sec || 0));
    if (delaySec === 0 && j.restart_embedded) {
      delaySec = 20;
    }
    if (delaySec > 0) {
      startRestartCountdown(delaySec, { embedded: Boolean(j.restart_embedded) });
    }
  } catch (e) {
    window.alert(`Restart failed: ${e}`);
  }
}

function fmtBuildBadge(build) {
  if (!build || !build.available) return 'build unknown';
  const commit = String(build.commit || 'unknown');
  const buildTimestampUTC = String(build.build_timestamp_utc || '').trim();
  const tracked = Number(build.tracked_changes || 0);
  const untracked = Number(build.untracked_changes || 0);
  if ((commit === 'unknown' || !commit) && buildTimestampUTC) {
    return `build ${buildTimestampUTC}`;
  }
  if (build.tainted) {
    return `commit ${commit} tainted (${tracked} tracked, ${untracked} untracked)`;
  }
  return `commit ${commit} clean`;
}

async function reconnectOverlay() {
  const reconnectBtn = document.getElementById('reconnectBtn');
  try {
    if (restartState.active) return;
    if (reconnectBtn) reconnectBtn.disabled = true;
    const r = await apiFetch('/api/reconnect', { method: 'POST' });
    const j = await r.json();
    if (!r.ok || !j.ok) {
      throw new Error(j.error || j.reason || `HTTP ${r.status}`);
    }
  } catch (e) {
    window.alert(`Reconnect failed: ${e}`);
  } finally {
    if (reconnectBtn && !restartState.active) reconnectBtn.disabled = false;
  }
}

async function reconnectPeer(peerId, triggerButton = null) {
  const normalizedPeerId = String(peerId || '').trim();
  if (!normalizedPeerId) {
    window.alert('Reconnect failed: missing peer id');
    return;
  }
  const buttons = Array.from(document.querySelectorAll('.peer-reconnect-btn'));
  try {
    buttons.forEach((button) => {
      button.disabled = true;
    });
    const r = await apiFetch('/api/reconnect', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ peer_id: normalizedPeerId }),
    });
    const j = await r.json();
    if (!r.ok || !j.ok) {
      throw new Error(j.error || j.reason || `HTTP ${r.status}`);
    }
  } catch (e) {
    window.alert(`Reconnect failed: ${e}`);
  } finally {
    buttons.forEach((button) => {
      button.disabled = false;
    });
    if (triggerButton instanceof HTMLElement) {
      triggerButton.blur();
    }
  }
}

async function repairTunHelperState() {
  const btn = document.getElementById('tunHelperRepairBtn');
  try {
    if (btn) btn.disabled = true;
    const r = await apiFetch('/api/tun-helper/repair', { method: 'POST' });
    const j = await r.json();
    if (!r.ok || !j.ok) {
      throw new Error(String(j.error || j.reason || ('HTTP ' + r.status)));
    }
    await loadTunRouting();
    const verification = j.verification || {};
    const remainingCount = Array.isArray(verification.remaining) ? verification.remaining.length : 0;
    const skippedCount = Array.isArray(verification.skipped) ? verification.skipped.length : 0;
    const verificationSummary = String(
      verification.summary ||
      (verification.stale_state_remaining
        ? 'Post-repair verification could not confirm that all helper-owned host state was cleared.'
        : 'Post-repair verification did not find remaining helper-owned host state.')
    );
    window.alert(
      `TUN helper repair completed. Repaired steps: ${String((j.repaired || []).join(', ') || 'none')}. `
      + `${verificationSummary} Remaining findings: ${remainingCount}. Unverified checks: ${skippedCount}.`
    );
  } catch (e) {
    window.alert(`TUN helper repair failed: ${e}`);
  } finally {
    if (btn) btn.disabled = false;
  }
}

async function toggleTunRoutingEnabled() {
  const btn = document.getElementById('tunRoutingToggleBtn');
  const currentLabel = String(document.getElementById('tunRoutingEnabledState')?.textContent || '').trim().toLowerCase();
  const nextEnabled = currentLabel !== 'yes';
  try {
    if (btn) btn.disabled = true;
    const r = await apiFetch('/api/tun-routing/control', {
      method: 'POST',
      body: JSON.stringify({ enabled: nextEnabled }),
    });
    const j = await r.json();
    if (!r.ok || !j.ok) {
      throw new Error(String(j.error || j.reason || ('HTTP ' + r.status)));
    }
    await loadTunRouting();
  } catch (e) {
    window.alert(`TUN toggle failed: ${e}`);
  } finally {
    if (btn) btn.disabled = false;
  }
}

async function requestSecureLinkRekey(peerId) {
  const normalizedPeerId = String(peerId || '').trim();
  if (!normalizedPeerId) {
    window.alert('Rekey request failed: missing peer id');
    return;
  }
  const buttons = Array.from(document.querySelectorAll('.secure-link-rekey-btn'));
  try {
    buttons.forEach((button) => {
      button.disabled = true;
    });
    const r = await apiFetch('/api/secure-link/rekey', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ peer_id: normalizedPeerId }),
    });
    const j = await r.json();
    if (!r.ok || !j.ok) {
      throw new Error(j.error || `HTTP ${r.status}`);
    }
  } catch (e) {
    window.alert(`Rekey request failed: ${e}`);
  } finally {
    buttons.forEach((button) => {
      button.disabled = false;
    });
  }
}

async function requestSecureLinkReload(scope) {
  const normalizedScope = String(scope || '').trim();
  if (!normalizedScope) {
    window.alert('Secure-link reload failed: missing scope');
    return;
  }
  const buttons = [
    document.getElementById('secureLinkReloadRevocationBtn'),
    document.getElementById('secureLinkReloadIdentityBtn'),
    document.getElementById('secureLinkReloadAllBtn'),
  ].filter(Boolean);
  try {
    buttons.forEach((button) => {
      button.disabled = true;
    });
    const r = await apiFetch('/api/secure-link/reload', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ scope: normalizedScope }),
    });
    const j = await r.json();
    if (!r.ok || !j.ok) {
      throw new Error(j.error || j.reason || `HTTP ${r.status}`);
    }
  } catch (e) {
    window.alert(`Secure-link reload failed: ${e}`);
  } finally {
    buttons.forEach((button) => {
      button.disabled = false;
    });
  }
}

async function exitProgram() {
  const confirmed = window.confirm('Exit the program now?');
  if (!confirmed) return;
  const r = await apiFetch('/api/shutdown', { method: 'POST' });
  const j = await r.json();
  alert(JSON.stringify(j));
}

function sleep(ms) {
  return new Promise((resolve) => window.setTimeout(resolve, ms));
}

function startPolling(task, intervalMs) {
  let stopped = false;

  async function tick() {
    while (!stopped) {
      if (!isApiEnabled()) {
        await sleep(intervalMs);
        continue;
      }
      const startedAt = Date.now();
      try {
        await task();
      } catch (e) {
        console.error('poll task failed', e);
      }
      const elapsedMs = Date.now() - startedAt;
      const waitMs = Math.max(0, intervalMs - elapsedMs);
      await sleep(waitMs);
    }
  }

  tick();
  return () => {
    stopped = true;
  };
}

function isTabActive(tabName) {
  const panel = document.getElementById(`tab-${tabName}`);
  return Boolean(panel && panel.classList.contains('active'));
}

function renderRuntimeMetrics(status) {
  const metrics = status?.runtime_metrics || {};
  const renderMeter = (id, values, ceiling) => {
    const el = document.getElementById(id); if (!el) return;
    const container = el.closest('.runtime-meter');
    if (container) container.hidden = !values;
    const overall = Number(values?.overall); const recent = Number(values?.last_2_seconds);
    if (!Number.isFinite(overall) && !Number.isFinite(recent)) { el.style.setProperty('--overall', '0%'); el.style.setProperty('--recent', '0%'); return; }
    const limit = Number(ceiling);
    const percentage = (value) => limit > 0 ? Math.min(100, (value / limit) * 100) : (value > 0 ? 100 : 0);
    const outer = percentage(overall); const inner = percentage(recent);
    el.style.setProperty('--overall', `${outer}%`); el.style.setProperty('--recent', `${inner}%`);
  };
  renderMeter('cpuMeter', metrics.cpu_cores_max, 1); renderMeter('sliceMeter', metrics.work_slice_ms_max, 100);
  const memory = metrics.memory_bytes;
  const footprintMeter = memory?.measurement_kind === 'physical_footprint' && memory?.warning_limit != null;
  renderMeter('memoryMeter', !footprintMeter ? null : {
    overall: memory.overall_peak,
    last_2_seconds: memory.current,
  }, memory?.warning_limit);
  const summary = document.getElementById('runtimeAnalysisSummary'); const rows = document.getElementById('runtimeAnalysisRows');
  if (!summary || !rows) return;
  const cpu = metrics.cpu_cores_max || {}; const slice = metrics.work_slice_ms_max || {};
  const memoryLabel = memory?.measurement_kind === 'physical_footprint' ? 'iOS physical footprint' : `Memory — ${String(memory?.measurement_kind || 'unavailable').replaceAll('_', ' ')}`;
  const memoryRows = memory ? [
    [`${memoryLabel} — current`, fmtMemoryBytes(memory.current)],
    [`${memoryLabel} — peak since start`, fmtMemoryBytes(memory.overall_peak)],
    [`${memoryLabel} — peak — last 2 s`, fmtMemoryBytes(memory.last_2_seconds_peak)],
    [memory?.measurement_kind === 'physical_footprint' ? 'Observed termination-risk threshold' : 'Memory warning limit', memory.warning_limit == null ? 'Disabled' : `${fmtMemoryBytes(memory.warning_limit)} · ${memory.warning_active ? 'Risk threshold reached' : 'Below threshold'}`],
  ] : [];
  const fifos = status?.runtime_fifos || {};
  const fifoRows = Object.entries(fifos).map(([name, level]) => {
    const queued = fmtInteger(level?.queued_messages ?? 0);
    const maximum = fmtInteger(level?.max_queued_messages_since_start ?? 0);
    return [`FIFO — ${name.replaceAll('_', ' ')}`, `${queued} queued · high-water ${maximum}`];
  });
  const categoryRows = (Array.isArray(metrics.categories) ? metrics.categories : [])
    .filter((item) => Number(item?.count || 0) > 0)
    .map((item) => {
      const name = String(item.category || 'unknown').replaceAll('_', ' ');
      const count = fmtInteger(item.count);
      const total = Number(item.total_ms || 0).toFixed(1);
      const maximum = Number(item.max_ms || 0).toFixed(1);
      return [`Activity — ${name}`, `${count} callbacks · ${total} ms total · ${maximum} ms max`];
    });
  const cpuContributor = (item) => item?.category ? ` · ${item.category} ${(Number(item.observed_cores) * 100).toFixed(1)}% occupancy` : '';
  summary.textContent = footprintMeter
    ? 'The Footprint meter uses iOS physical footprint: dark is lifetime peak, bright is current, and 50 MiB is the observed termination-risk threshold.'
    : 'Peak values since start and over the trailing two seconds.';
  rows.innerHTML = [
    ['Longest uninterrupted — since start', slice.overall == null ? '—' : `${Number(slice.overall).toFixed(1)} ms · ${metrics.longest_uninterrupted_category || 'unknown source'}`],
    ['Longest uninterrupted — last 2 s', slice.last_2_seconds == null ? '—' : `${Number(slice.last_2_seconds).toFixed(1)} ms · ${metrics.longest_uninterrupted_last_2_seconds_category || 'unknown source'}`],
    ['Max CPU load — since start', cpu.overall == null ? '—' : `${(Number(cpu.overall) * 100).toFixed(1)}% of one core${cpuContributor(cpu.overall_contributor)}`],
    ['Max CPU load — last 2 s', cpu.last_2_seconds == null ? '—' : `${(Number(cpu.last_2_seconds) * 100).toFixed(1)}% of one core${cpuContributor(cpu.last_2_seconds_contributor)}`],
    ...memoryRows,
    ...categoryRows,
    ...fifoRows
  ].map(([label, value]) => `<div class="kv-row"><span>${label}</span><strong>${value}</strong></div>`).join('');
}

function setActiveTab(tabName) {
  const tabs = document.querySelectorAll('.nav-tab');
  const panels = document.querySelectorAll('.tab-panel');
  tabs.forEach((tab) => tab.classList.toggle('active', tab.dataset.tab === tabName));
  panels.forEach((panel) => panel.classList.toggle('active', panel.id === `tab-${tabName}`));
  updateLiveSubscriptions();
  updateTunRoutingRefreshLoop();
}

function updateTunRoutingRefreshLoop() {
  if (liveState.tunRoutingRefreshStop) {
    try {
      liveState.tunRoutingRefreshStop();
    } catch (e) {
      console.error('tun routing refresh stop failed', e);
    }
    liveState.tunRoutingRefreshStop = null;
  }
  if (!authState.appStarted || !isApiEnabled() || !isTabActive('tun-routing')) return;
  liveState.tunRoutingRefreshStop = startPolling(async () => {
    if (!isTabActive('tun-routing')) return;
    await loadTunRouting();
  }, 1000);
}

function advisorSeverityClass(value) {
  const normalized = String(value || 'informational').toLowerCase();
  if (normalized === 'critical') return 'severity-critical';
  if (normalized === 'warning') return 'severity-warning';
  if (normalized === 'recommended') return 'severity-recommended';
  return 'severity-informational';
}

function renderSecurityAdvisorMarkup(statusDoc, findingsElementId, summaryElementId) {
  const summary = document.getElementById(summaryElementId);
  const findingsRoot = document.getElementById(findingsElementId);
  const advisor = statusDoc?.security_advisor || {};
  if (!summary || !findingsRoot) return;
  summary.textContent = String(advisor.summary || 'Current security posture and recommended next steps.');
  const findings = Array.isArray(advisor.findings) ? advisor.findings : [];
  if (findings.length === 0) {
    findingsRoot.innerHTML = '<div class="advisor-item severity-informational"><div class="advisor-item-top"><h3>No immediate findings</h3><span class="advisor-severity severity-informational">ok</span></div><p>No startup security recommendations are active in this first implementation slice.</p></div>';
    return;
  }
  findingsRoot.innerHTML = findings.map((item) => {
    const severity = advisorSeverityClass(item.severity);
    const title = escapeHtml(fmtText(item.title));
    const message = escapeHtml(fmtText(item.message));
    const actionLabel = String(item.action_label || '').trim();
    const actionTarget = String(item.action_target || '').trim();
    return `
      <article class="advisor-item ${severity}">
        <div class="advisor-item-top">
          <h3>${title}</h3>
          <span class="advisor-severity ${severity}">${escapeHtml(fmtText(item.severity))}</span>
        </div>
        <p>${message}</p>
        ${actionLabel && actionTarget ? `<button class="btn btn-secondary" type="button" data-open-tab="${escapeHtml(actionTarget)}">${escapeHtml(actionLabel)}</button>` : ''}
      </article>
    `;
  }).join('');
}

function openSecurityAdvisorGate() {
  const gate = document.getElementById('securityAdvisorGate');
  if (!gate) return;
  gate.classList.remove('hidden');
  syncConfigLockBodyClass();
}

function closeSecurityAdvisorGate() {
  const gate = document.getElementById('securityAdvisorGate');
  if (!gate) return;
  gate.classList.add('hidden');
  syncConfigLockBodyClass();
}

function maybeOpenSecurityAdvisor(statusDoc) {
  if (uiState.securityAdvisorShownOnce) return;
  if (uiState.onboarding.setupGateOpen) return;
  const advisor = statusDoc?.security_advisor || {};
  const adminUi = statusDoc?.admin_ui || {};
  if (Boolean(adminUi.first_start_detected)) return;
  const findings = Array.isArray(advisor.findings) ? advisor.findings : [];
  if (!advisor.enabled || !adminUi.security_advisor_startup_enabled || findings.length === 0) return;
  uiState.securityAdvisorShownOnce = true;
  renderSecurityAdvisorMarkup(statusDoc, 'securityAdvisorGateFindings', 'securityAdvisorGateSummary');
  openSecurityAdvisorGate();
}

function renderHomeTab(statusDoc) {
  const summary = document.getElementById('homeSummary');
  const button = document.getElementById('openSecurityAdvisorBtn');
  const openStatusCheckbox = document.getElementById('homeOpenStatusOnStartup');
  const adminUi = statusDoc?.admin_ui || {};
  const homeEnabled = Boolean(adminUi.home_tab_enabled);
  const homePanel = document.getElementById('tab-home');
  const homeNav = document.querySelector('.nav-tab[data-tab="home"]');
  if (homePanel) homePanel.classList.toggle('hidden', !homeEnabled);
  if (homeNav) homeNav.classList.toggle('hidden', !homeEnabled);
  if (openStatusCheckbox) {
    openStatusCheckbox.checked = String(adminUi.first_tab || 'home').toLowerCase() === 'status';
  }
  if (!summary || !button) return;
  const advisor = statusDoc?.security_advisor || {};
  const findings = Array.isArray(advisor.findings) ? advisor.findings : [];
  if (!advisor.enabled) {
    summary.textContent = 'Security Advisor is disabled. Setup and troubleshooting helpers can live here as they grow.';
    button.disabled = true;
    return;
  }
  if (findings.length === 0) {
    summary.textContent = 'No immediate Security Advisor findings are active right now. You can reopen the advisor to confirm the current posture any time.';
  } else {
    summary.textContent = String(advisor.summary || 'You can reopen the Security Advisor any time from this Home tab.');
  }
  button.disabled = false;
  const firstStart = Boolean(adminUi.first_start_detected);
  const onboardingSummary = document.getElementById('onboardingSummary');
  if (onboardingSummary) {
    onboardingSummary.textContent = firstStart
      ? 'First start detected. Launch setup assistant for invite-based onboarding.'
      : 'Launch setup assistant or token generator from the actions below.';
  }
  if (firstStart && !uiState.setupAssistantAutoOpened && !uiState.onboarding.setupGateOpen) {
    uiState.setupAssistantAutoOpened = true;
    openSetupAssistantGate();
  }
  void ensureOnboardingInitialized();
}

function runtimeDependencyWarningText() {
  const deps = uiState.runtimeDependencies;
  const missing = Array.isArray(deps?.missing) ? deps.missing : [];
  if (missing.length === 0) return '';
  const hint = String(deps?.install_hint || 'python3 -m pip install -e .');
  return `Missing Python packages: ${missing.join(', ')}. Configuration saving and some transports can fail until dependencies are installed. Restart from a terminal with python3 -m obstacle_bridge to accept the installation prompt, or run: ${hint}`;
}

function renderOnboardingDependencyWarnings() {
  const text = runtimeDependencyWarningText();
  ['setupAssistantDependencyWarning', 'manualSetupDependencyWarning', 'tokenGeneratorDependencyWarning'].forEach((id) => {
    const node = document.getElementById(id);
    if (!node) return;
    node.textContent = text;
    node.classList.toggle('hidden', !text);
  });
}

function setOnboardingMessage(message, isOk = false) {
  ['onboardingMessage', 'setupAssistantMessage', 'manualSetupMessage', 'tokenGeneratorMessage'].forEach((id) => {
    const node = document.getElementById(id);
    if (!node) return;
    node.textContent = message || '';
    node.classList.toggle('ok', Boolean(message) && isOk);
  });
}

function setOnboardingMode(mode) {
  const normalized = String(mode || '').toLowerCase();
  uiState.onboarding.mode = normalized;
  if (normalized === 'advanced') {
    setActiveTab('configuration');
    loadConfig();
  }
}

function setSetupAssistantStep(step) {
  const normalized = Math.max(1, Math.min(5, Number(step) || 1));
  uiState.onboarding.setupStep = normalized;
  document.getElementById('setupAssistantStep1')?.classList.toggle('hidden', normalized !== 1);
  document.getElementById('setupAssistantStep2')?.classList.toggle('hidden', normalized !== 2);
  document.getElementById('setupAssistantStep3')?.classList.toggle('hidden', normalized !== 3);
  document.getElementById('setupAssistantStep4')?.classList.toggle('hidden', normalized !== 4);
  document.getElementById('setupAssistantStep5')?.classList.toggle('hidden', normalized !== 5);
  updateSetupAssistantNav();
}

function updateSetupAssistantNav() {
  const backBtn = document.getElementById('setupAssistantBackBtn');
  const manualBtn = document.getElementById('setupAssistantManualBtn');
  const nextBtn = document.getElementById('setupAssistantNextBtn');
  const step = Number(uiState.onboarding.setupStep || 1);
  if (backBtn instanceof HTMLButtonElement) {
    backBtn.disabled = step <= 1;
  }
  if (manualBtn instanceof HTMLButtonElement) {
    manualBtn.classList.toggle('hidden', step !== 4);
  }
  if (nextBtn instanceof HTMLButtonElement) {
    nextBtn.textContent = step >= 5 ? 'Finalize' : 'Next';
  }
}

function setTokenGeneratorStep(step) {
  const normalized = Math.max(1, Math.min(6, Number(step) || 1));
  uiState.onboarding.tokenStep = normalized;
  if (normalized < 6) {
    uiState.onboarding.tokenAutoGenerated = false;
  }
  document.getElementById('tokenGeneratorStep1')?.classList.toggle('hidden', normalized !== 1);
  document.getElementById('tokenGeneratorStep2')?.classList.toggle('hidden', normalized !== 2);
  document.getElementById('tokenGeneratorStep3')?.classList.toggle('hidden', normalized !== 3);
  document.getElementById('tokenGeneratorStep4')?.classList.toggle('hidden', normalized !== 4);
  document.getElementById('tokenGeneratorStep5')?.classList.toggle('hidden', normalized !== 5);
  document.getElementById('tokenGeneratorStep6')?.classList.toggle('hidden', normalized !== 6);
  if (normalized === 3) {
    populateTokenTunRoutingForm(uiState.onboarding.tokenTunRoutingDraft || tokenTunRoutingDraftFromConfig());
  }
  if (normalized === 6) {
    renderTokenGeneratorReview();
    if (!uiState.onboarding.tokenAutoGenerated) {
      uiState.onboarding.tokenAutoGenerated = true;
      void generateOnboardingInvite();
    }
  }
  updateTokenGeneratorNav();
}

function updateTokenGeneratorNav() {
  const footer = document.querySelector('#tokenGeneratorGate .wizard-footer');
  const backBtn = document.getElementById('tokenGeneratorBackBtn');
  const nextBtn = document.getElementById('tokenGeneratorNextBtn');
  const step = Number(uiState.onboarding.tokenStep || 1);
  if (footer) {
    footer.classList.remove('hidden');
  }
  if (backBtn instanceof HTMLButtonElement) {
    backBtn.disabled = step <= 1;
  }
  if (nextBtn instanceof HTMLButtonElement) {
    nextBtn.textContent = 'Next';
    nextBtn.classList.toggle('hidden', step >= 6);
  }
}

function renderTokenGeneratorReview() {
  const node = document.getElementById('tokenGeneratorReview');
  if (!node) return;
  const selectedId = String(document.getElementById('onboardingConnectionSelect')?.value || '').trim();
  const selected = (uiState.onboarding.profiles || []).find((item) => String(item?.id || '') === selectedId) || null;
  const tokenAdminName = String(document.getElementById('onboardingTokenAdminName')?.value || '').trim();
  let ownServices = [];
  let remoteServices = [];
  try {
    ownServices = readOnboardingSpecsFromDom('own');
    remoteServices = readOnboardingSpecsFromDom('remote');
  } catch (_error) {
    ownServices = sanitizeServiceSpecs(uiState.onboarding.ownServersDraft || []);
    remoteServices = sanitizeServiceSpecs(uiState.onboarding.remoteServersDraft || []);
  }
  node.textContent = JSON.stringify(
    {
      connection_profile: selected || '(not selected)',
      admin_web_name: tokenAdminName || '(default)',
      TUN_routing: uiState.onboarding.tokenTunRoutingDraft || {},
      own_servers: ownServices,
      remote_servers: remoteServices,
      secure_link_psk_included_encrypted: true,
    },
    null,
    2,
  );
}

function getTokenGeneratorAdminName() {
  return String(document.getElementById('onboardingTokenAdminName')?.value || '').trim();
}

function splitTunRoutingListInput(value) {
  return String(value || '')
    .split(/\r?\n|,/)
    .map((item) => item.trim())
    .filter(Boolean);
}

function joinTunRoutingListInput(value) {
  if (Array.isArray(value)) return value.join('\n');
  if (value == null) return '';
  return String(value);
}

function tokenTunRoutingDraftFromConfig() {
  return {
    tunnel_address: String(configState.config?.tunnel_address || ''),
    tunnel_prefix: configState.config?.tunnel_prefix ?? '',
    tunnel_gateway: String(configState.config?.tunnel_gateway || ''),
    tunnel_address6: String(configState.config?.tunnel_address6 || ''),
    tunnel_prefix6: configState.config?.tunnel_prefix6 ?? '',
    tunnel_gateway6: String(configState.config?.tunnel_gateway6 || ''),
    mtu: configState.config?.mtu ?? '',
    dns_servers: Array.isArray(configState.config?.dns_servers) ? configState.config.dns_servers : [],
    included_routes: Array.isArray(configState.config?.included_routes) ? configState.config.included_routes : [],
    excluded_routes: Array.isArray(configState.config?.excluded_routes) ? configState.config.excluded_routes : [],
    included_routes6: Array.isArray(configState.config?.included_routes6) ? configState.config.included_routes6 : [],
    excluded_routes6: Array.isArray(configState.config?.excluded_routes6) ? configState.config.excluded_routes6 : [],
    log_TUN_routing: String(configState.config?.log_TUN_routing || ''),
  };
}

function populateTokenTunRoutingForm(draft = {}) {
  const fields = {
    tokenTunAddress: draft.tunnel_address,
    tokenTunPrefix: draft.tunnel_prefix,
    tokenTunGateway: draft.tunnel_gateway,
    tokenTunAddress6: draft.tunnel_address6,
    tokenTunPrefix6: draft.tunnel_prefix6,
    tokenTunGateway6: draft.tunnel_gateway6,
    tokenTunMtu: draft.mtu,
    tokenTunDnsServers: joinTunRoutingListInput(draft.dns_servers),
    tokenTunIncludedRoutes: joinTunRoutingListInput(draft.included_routes),
    tokenTunExcludedRoutes: joinTunRoutingListInput(draft.excluded_routes),
    tokenTunIncludedRoutes6: joinTunRoutingListInput(draft.included_routes6),
    tokenTunExcludedRoutes6: joinTunRoutingListInput(draft.excluded_routes6),
    tokenTunLogLevel: draft.log_TUN_routing,
  };
  Object.entries(fields).forEach(([id, value]) => {
    const node = document.getElementById(id);
    if (node instanceof HTMLInputElement || node instanceof HTMLTextAreaElement) {
      node.value = value == null ? '' : String(value);
    }
  });
}

function readTokenTunRoutingForm() {
  const readValue = (id) => String(document.getElementById(id)?.value || '').trim();
  const readNumber = (id) => {
    const text = readValue(id);
    if (!text) return null;
    const value = Number(text);
    if (!Number.isInteger(value) || value < 0) {
      throw new Error(`Invalid numeric TUN routing value in ${id}.`);
    }
    return value;
  };
  const routing = {
    tunnel_address: readValue('tokenTunAddress'),
    tunnel_prefix: readNumber('tokenTunPrefix'),
    tunnel_gateway: readValue('tokenTunGateway'),
    tunnel_address6: readValue('tokenTunAddress6'),
    tunnel_prefix6: readNumber('tokenTunPrefix6'),
    tunnel_gateway6: readValue('tokenTunGateway6'),
    mtu: readNumber('tokenTunMtu'),
    dns_servers: splitTunRoutingListInput(readValue('tokenTunDnsServers')),
    included_routes: splitTunRoutingListInput(readValue('tokenTunIncludedRoutes')),
    excluded_routes: splitTunRoutingListInput(readValue('tokenTunExcludedRoutes')),
    included_routes6: splitTunRoutingListInput(readValue('tokenTunIncludedRoutes6')),
    excluded_routes6: splitTunRoutingListInput(readValue('tokenTunExcludedRoutes6')),
    log_TUN_routing: readValue('tokenTunLogLevel'),
  };
  const cleaned = {};
  Object.entries(routing).forEach(([key, value]) => {
    if (Array.isArray(value)) {
      if (value.length) cleaned[key] = value;
      return;
    }
    if (typeof value === 'number') {
      cleaned[key] = value;
      return;
    }
    if (value) cleaned[key] = value;
  });
  return cleaned;
}

function isLikelyLocalAdminBind(value) {
  const text = String(value || '').trim().toLowerCase().replace(/^\[|\]$/g, '');
  return text === '::1' || text === '127.0.0.1' || text === 'localhost' || text === 'ip6-localhost';
}

function resolveOnboardingAdminBind(exposure) {
  const mode = String(exposure || '').toLowerCase();
  if (mode === 'global') return '::';
  const current = String(configState.config?.admin_web_bind || '').trim();
  return current || '127.0.0.1';
}

function deriveSetupAssistantRecommendation() {
  const exposure = String(document.getElementById('onboardingAdminExposure')?.value || 'local').toLowerCase();
  const credState = getOnboardingAdminCredentialState();
  const hasCreds = credState.hasTypedCreds || credState.reuseExisting;
  if (exposure === 'global' && !hasCreds) {
    return {
      severity: 'warning',
      text: 'Warning: Admin Web will be globally reachable (::) and no username/password is set. Set both credentials before finalize for safer operation.',
    };
  }
  if (exposure === 'local' && !hasCreds) {
    return {
      severity: 'recommended',
      text: 'Recommendation: Local-only admin bind (loopback) without credentials is acceptable for lab use. You can still set credentials for defense-in-depth.',
    };
  }
  return {
    severity: 'ok',
    text: `Good: Admin Web exposure is ${exposure === 'global' ? 'global (::)' : 'local (loopback)'} and credentials are set.`,
  };
}

function renderSetupAssistantRecommendation() {
  const node = document.getElementById('setupAssistantRecommendation');
  if (!node) return;
  const rec = deriveSetupAssistantRecommendation();
  node.textContent = rec.text;
  node.classList.toggle('severity-warning', rec.severity === 'warning');
  node.classList.toggle('severity-recommended', rec.severity === 'recommended');
}

function renderSetupAssistantReview() {
  const node = document.getElementById('onboardingReviewConfig');
  if (!node) return;
  const exposure = String(document.getElementById('onboardingAdminExposure')?.value || 'local').toLowerCase();
  const credState = getOnboardingAdminCredentialState();
  const safeUpdates = { ...(uiState.onboarding.suggestedUpdates || {}) };
  safeUpdates.admin_web_bind = resolveOnboardingAdminBind(exposure);
  let adminCredentialsSource = 'wizard_input_only';
  if (credState.hasTypedCreds) {
    safeUpdates.admin_web_auth_disable = false;
    safeUpdates.admin_web_username = credState.username;
    safeUpdates.admin_web_password = '***hidden***';
  } else if (credState.reuseExisting) {
    adminCredentialsSource = 'existing_startup_credentials';
    safeUpdates.admin_web_auth_disable = false;
    safeUpdates.admin_web_username = credState.existingUsername;
    safeUpdates.admin_web_password = '***preserved***';
  } else {
    adminCredentialsSource = 'wizard_disables_auth';
    safeUpdates.admin_web_auth_disable = true;
    safeUpdates.admin_web_username = '';
    safeUpdates.admin_web_password = '';
  }
  if (Object.prototype.hasOwnProperty.call(safeUpdates, 'secure_link_psk')) {
    safeUpdates.secure_link_psk = '***hidden***';
  }
  node.textContent = JSON.stringify(
    {
      connection: uiState.onboarding.invitePreview?.connection || {},
      secure_link_mode: uiState.onboarding.invitePreview?.secure_link_mode || 'off',
      secure_link_psk_present: Boolean(uiState.onboarding.invitePreview?.secure_link_psk_present),
      admin_credentials_source: adminCredentialsSource,
      updates: safeUpdates,
    },
    null,
    2,
  );
}

async function resolveInitialOnboardingAdminExposure() {
  if (!configState.config || Object.keys(configState.config).length === 0) {
    await loadConfig();
  }
  const bind = String(configState.config?.admin_web_bind || '').trim();
  if (bind) {
    return isLikelyLocalAdminBind(bind) ? 'local' : 'global';
  }
  const currentHost = String(window.location.hostname || '').trim();
  return isLikelyLocalAdminBind(currentHost || '127.0.0.1') ? 'local' : 'global';
}

async function openSetupAssistantGate() {
  const gate = document.getElementById('setupAssistantGate');
  if (!gate) return;
  gate.classList.remove('hidden');
  syncConfigLockBodyClass();
  uiState.onboarding.setupGateOpen = true;
  uiState.onboarding.manualGateOpen = false;
  if (!document.getElementById('securityAdvisorGate')?.classList.contains('hidden')) {
    closeSecurityAdvisorGate();
  }
  uiState.onboarding.invitePreview = null;
  uiState.onboarding.suggestedUpdates = {};
  const exposureSelect = document.getElementById('onboardingAdminExposure');
  if (exposureSelect instanceof HTMLSelectElement) {
    exposureSelect.value = await resolveInitialOnboardingAdminExposure();
  }
  const userInput = document.getElementById('onboardingAdminUser');
  const passInput = document.getElementById('onboardingAdminPass');
  if (userInput instanceof HTMLInputElement) userInput.value = '';
  if (passInput instanceof HTMLInputElement) passInput.value = '';
  syncOnboardingAdminCredentialUi();
  const reviewNode = document.getElementById('onboardingReviewConfig');
  if (reviewNode) reviewNode.textContent = '';
  setOnboardingMessage('');
  renderOnboardingDependencyWarnings();
  setOnboardingMode('connect');
  setSetupAssistantStep(1);
  void ensureOnboardingInitialized();
}

function closeSetupAssistantGate() {
  const gate = document.getElementById('setupAssistantGate');
  if (!gate) return;
  gate.classList.add('hidden');
  uiState.onboarding.setupGateOpen = false;
  uiState.onboarding.invitePreview = null;
  uiState.onboarding.suggestedUpdates = {};
  closeManualSetupGate();
  setSetupAssistantStep(1);
  syncConfigLockBodyClass();
}

function openTokenGeneratorGate() {
  const gate = document.getElementById('tokenGeneratorGate');
  if (!gate) return;
  gate.classList.remove('hidden');
  syncConfigLockBodyClass();
  uiState.onboarding.tokenGateOpen = true;
  uiState.onboarding.tokenAutoGenerated = false;
  setOnboardingMessage('');
  renderOnboardingDependencyWarnings();
  const output = document.getElementById('onboardingInviteOutput');
  if (output instanceof HTMLTextAreaElement) output.value = '';
  const tokenNameInput = document.getElementById('onboardingTokenAdminName');
  if (tokenNameInput instanceof HTMLInputElement) {
    tokenNameInput.value = String(configState.config?.admin_web_name || '').trim();
  }
  uiState.onboarding.tokenTunRoutingDraft = tokenTunRoutingDraftFromConfig();
  populateTokenTunRoutingForm(uiState.onboarding.tokenTunRoutingDraft);
  setOnboardingMode('server');
  setTokenGeneratorStep(1);
  void ensureOnboardingInitialized();
}

function closeTokenGeneratorGate() {
  const gate = document.getElementById('tokenGeneratorGate');
  if (!gate) return;
  gate.classList.add('hidden');
  uiState.onboarding.tokenGateOpen = false;
  uiState.onboarding.tokenAutoGenerated = false;
  setTokenGeneratorStep(1);
  syncConfigLockBodyClass();
}

function defaultOnboardingServiceSpec() {
  return {
    listen: { protocol: 'udp', bind: '0.0.0.0', port: 16667 },
    target: { protocol: 'udp', host: '127.0.0.1', port: 16666 },
  };
}

function onboardingListId(kind) {
  return kind === 'own' ? 'onboardingOwnServicesList' : 'onboardingRemoteServicesList';
}

function onboardingDraftKey(kind) {
  return kind === 'own' ? 'ownServersDraft' : 'remoteServersDraft';
}

function readOnboardingSpecsFromDom(kind) {
  const root = document.getElementById(onboardingListId(kind));
  if (!root) return [];
  const itemNodes = Array.from(root.querySelectorAll('[data-service-item]'));
  return itemNodes.map((itemNode, index) => parseServiceSpecItem(itemNode, index));
}

function renderOnboardingServiceList(kind) {
  const root = document.getElementById(onboardingListId(kind));
  if (!root) return;
  const key = onboardingDraftKey(kind);
  const specs = sanitizeServiceSpecs(uiState.onboarding[key]);
  root.innerHTML = specs.map((spec, index) => renderServiceCatalogItemHtml(spec, index)).join('');
  root.querySelectorAll('[data-service-item]').forEach((itemNode) => {
    const rowIndex = Number(itemNode.getAttribute('data-service-item'));
    ['listen', 'target'].forEach((endpointKind) => {
      const protocolInput = itemNode.querySelector(`[data-service-field="${endpointKind}.protocol"]`);
      if (!protocolInput) return;
      setServiceEndpointMode(root, rowIndex, endpointKind, protocolInput.value);
      protocolInput.addEventListener('change', () => {
        setServiceEndpointMode(root, rowIndex, endpointKind, protocolInput.value);
      });
    });
    itemNode.querySelectorAll('.service-editor-input').forEach((input) => {
      input.addEventListener('input', () => setOnboardingMessage(''));
    });
    const removeBtn = itemNode.querySelector('[data-service-remove]');
    removeBtn?.addEventListener('click', () => {
      try {
        const current = readOnboardingSpecsFromDom(kind);
        current.splice(rowIndex, 1);
        uiState.onboarding[key] = current;
        renderOnboardingServiceList(kind);
      } catch (error) {
        setOnboardingMessage(`Service draft has validation errors: ${error}`);
      }
    });
  });
}

function onboardingLoadServicesFromConfig() {
  uiState.onboarding.ownServersDraft = sanitizeServiceSpecs(configState.config?.own_servers || []);
  uiState.onboarding.remoteServersDraft = sanitizeServiceSpecs(configState.config?.remote_servers || []);
  renderOnboardingServiceList('own');
  renderOnboardingServiceList('remote');
  setOnboardingMessage('Loaded service drafts from current configuration.', true);
}

function renderOnboardingConnectionProfiles() {
  const select = document.getElementById('onboardingConnectionSelect');
  if (!select) return;
  const profiles = Array.isArray(uiState.onboarding.profiles) ? uiState.onboarding.profiles : [];
  const options = [];
  if (profiles.length > 1) {
    options.push('<option value="">Select connection profile</option>');
  }
  profiles.forEach((profile) => {
    const id = String(profile.id || '');
    const label = String(profile.label || `${profile.transport || 'unknown'} ${profile.endpoint_host || ''}:${profile.endpoint_port || ''}`);
    options.push(`<option value="${escapeHtml(id)}">${escapeHtml(label)}</option>`);
  });
  select.innerHTML = options.join('');
  if (profiles.length === 1) {
    select.value = String(profiles[0].id || '');
  }
}

function renderOnboardingBlueprints() {
  const select = document.getElementById('onboardingBlueprintSelect');
  if (!select) return;
  const blueprints = Array.isArray(uiState.onboarding.blueprints) ? uiState.onboarding.blueprints : [];
  const options = ['<option value="">Select connected peer blueprint</option>'];
  blueprints.forEach((bp, index) => {
    const peerId = String(bp.peer_id || '');
    const count = Array.isArray(bp.own_servers) ? bp.own_servers.length : 0;
    options.push(`<option value="${index}">Peer ${escapeHtml(peerId)} (${count} service${count === 1 ? '' : 's'})</option>`);
  });
  select.innerHTML = options.join('');
}

async function loadOnboardingResources() {
  const [profilesResp, blueprintsResp] = await Promise.all([
    apiFetch('/api/onboarding/connection-profiles', { cache: 'no-store' }),
    apiFetch('/api/onboarding/blueprints', { cache: 'no-store' }),
  ]);
  const profilesDoc = await profilesResp.json();
  const blueprintsDoc = await blueprintsResp.json();
  if (!profilesResp.ok || !profilesDoc.ok) {
    throw new Error(profilesDoc.error || `HTTP ${profilesResp.status}`);
  }
  if (!blueprintsResp.ok || !blueprintsDoc.ok) {
    throw new Error(blueprintsDoc.error || `HTTP ${blueprintsResp.status}`);
  }
  uiState.onboarding.profiles = Array.isArray(profilesDoc.profiles) ? profilesDoc.profiles : [];
  uiState.onboarding.blueprints = Array.isArray(blueprintsDoc.blueprints) ? blueprintsDoc.blueprints : [];
  renderOnboardingConnectionProfiles();
  renderOnboardingBlueprints();
}

async function ensureOnboardingInitialized() {
  if (uiState.onboarding.initialized) return;
  uiState.onboarding.initialized = true;
  uiState.onboarding.tokenTunRoutingDraft = tokenTunRoutingDraftFromConfig();
  uiState.onboarding.ownServersDraft = sanitizeServiceSpecs(configState.config?.own_servers || []);
  uiState.onboarding.remoteServersDraft = sanitizeServiceSpecs(configState.config?.remote_servers || []);
  renderOnboardingServiceList('own');
  renderOnboardingServiceList('remote');
  setOnboardingMode(uiState.onboarding.mode || 'connect');
  try {
    await loadOnboardingResources();
  } catch (error) {
    setOnboardingMessage(`Onboarding load failed: ${error}`);
  }
}

function applyOnboardingBlueprint() {
  const select = document.getElementById('onboardingBlueprintSelect');
  const raw = String(select?.value || '').trim();
  if (!raw) {
    setOnboardingMessage('Select a connected peer blueprint first.');
    return;
  }
  const idx = Number(raw);
  if (!Number.isInteger(idx) || idx < 0 || idx >= uiState.onboarding.blueprints.length) {
    setOnboardingMessage('Selected blueprint is no longer available.');
    return;
  }
  const bp = uiState.onboarding.blueprints[idx];
  uiState.onboarding.ownServersDraft = sanitizeServiceSpecs(bp?.own_servers || []);
  renderOnboardingServiceList('own');
  setOnboardingMessage(`Applied own_servers blueprint from peer ${bp?.peer_id || 'unknown'}.`, true);
}

async function generateOnboardingInvite() {
  try {
    const ownServers = readOnboardingSpecsFromDom('own');
    const remoteServers = readOnboardingSpecsFromDom('remote');
    const tunRouting = readTokenTunRoutingForm();
    uiState.onboarding.tokenTunRoutingDraft = tunRouting;
    uiState.onboarding.ownServersDraft = ownServers;
    uiState.onboarding.remoteServersDraft = remoteServers;
    const select = document.getElementById('onboardingConnectionSelect');
    const connectionId = String(select?.value || '').trim();
    const tokenAdminName = getTokenGeneratorAdminName();
    if (!tokenAdminName) {
      throw new Error('Enter the name to include in the invite token before generating it.');
    }
    const r = await apiFetch('/api/onboarding/invite/generate', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        connection_id: connectionId,
        own_servers: ownServers,
        remote_servers: remoteServers,
        admin_web_name: tokenAdminName,
        TUN_routing: tunRouting,
      }),
    });
    const j = await r.json();
    if (!r.ok || !j.ok) {
      if (r.status === 409 && Array.isArray(j.profiles)) {
        uiState.onboarding.profiles = j.profiles;
        renderOnboardingConnectionProfiles();
      }
      throw new Error(j.error || `HTTP ${r.status}`);
    }
    const output = document.getElementById('onboardingInviteOutput');
    if (output instanceof HTMLTextAreaElement) {
      output.value = String(j.invite_token || '');
    }
    renderTokenGeneratorReview();
    setOnboardingMessage('Invite token generated from current settings.', true);
  } catch (error) {
    setOnboardingMessage(`Invite generation failed: ${error}`);
  }
}

async function previewOnboardingInvite() {
  const input = document.getElementById('onboardingInviteInput');
  const token = String(input?.value || '').trim();
  if (!token) {
    setOnboardingMessage('Paste an invite token first.');
    return;
  }
  try {
    const r = await apiFetch('/api/onboarding/invite/preview', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ invite_token: token }),
    });
    const j = await r.json();
    if (!r.ok || !j.ok) throw new Error(j.error || `HTTP ${r.status}`);
    uiState.onboarding.invitePreview = j.preview || null;
    uiState.onboarding.suggestedUpdates = j.suggested_updates || {};
    const safeSuggested = { ...(j.suggested_updates || {}) };
    if (Object.prototype.hasOwnProperty.call(safeSuggested, 'secure_link_psk')) {
      safeSuggested.secure_link_psk = '***hidden***';
    }
    const previewNode = document.getElementById('onboardingInvitePreview');
    if (previewNode) {
      previewNode.textContent = JSON.stringify({
        connection: j.preview?.connection || {},
        secure_link_mode: j.preview?.secure_link_mode || 'off',
        secure_link_psk_present: Boolean(j.preview?.secure_link_psk_present),
        suggested_updates: safeSuggested,
      }, null, 2);
    }
    setOnboardingMessage('Invite token parsed. Review and apply when ready.', true);
  } catch (error) {
    setOnboardingMessage(`Invite preview failed: ${error}`);
  }
}

async function setupAssistantNextFromToken() {
  const rawInput = String(document.getElementById('onboardingInviteInput')?.value || '').trim();
  if (!rawInput) {
    setOnboardingMessage('Invite token or config sample is required before moving to review.');
    return;
  }
  if (rawInput.startsWith('{')) {
    try {
      const updates = parseConfigSampleText(rawInput);
      uiState.onboarding.invitePreview = {
        connection: { source: 'config_sample' },
        secure_link_mode: String(updates.secure_link_mode || 'off'),
        secure_link_psk_present: Boolean(updates.secure_link_psk),
      };
      uiState.onboarding.suggestedUpdates = updates;
      setOnboardingMessage('Configuration sample parsed. Review and apply when ready.', true);
    } catch (error) {
      setOnboardingMessage(String(error));
      return;
    }
  } else {
    await previewOnboardingInvite();
  }
  if (!uiState.onboarding.invitePreview) return;
  renderSetupAssistantReview();
  setSetupAssistantStep(5);
}

async function applyOnboardingInvite() {
  try {
    if (!uiState.onboarding.invitePreview) {
      await setupAssistantNextFromToken();
      if (!uiState.onboarding.invitePreview) return;
    }
    const updates = { ...(uiState.onboarding.suggestedUpdates || {}) };
    const exposure = String(document.getElementById('onboardingAdminExposure')?.value || 'local').toLowerCase();
    updates.admin_web_bind = resolveOnboardingAdminBind(exposure);
    const credState = getOnboardingAdminCredentialState();
    if (credState.hasAnyTypedCredPart && !credState.hasTypedCreds) {
      setOnboardingMessage('Set both admin username and password, or leave both empty.');
      return;
    }
    if (credState.hasTypedCreds) {
      updates.admin_web_auth_disable = false;
      updates.admin_web_username = credState.username;
      updates.admin_web_password = credState.password;
    } else if (!credState.reuseExisting) {
      updates.admin_web_auth_disable = true;
      updates.admin_web_username = '';
      updates.admin_web_password = '';
    }
    if (Object.keys(updates).length === 0) {
      setOnboardingMessage('Invite has no applicable settings to apply.');
      return;
    }
    const ok = await saveConfigUpdates(
      updates,
      `Applied ${Object.keys(updates).length} invite-derived setting(s).`,
      { restartAfterSave: true, skipLoadAfterSave: true }
    );
    if (!ok) {
      const detail = String(document.getElementById('configMessage')?.textContent || '').trim();
      setOnboardingMessage(`Finish did not persist configuration. ${detail || 'Please retry and confirm password if prompted.'}`);
      return;
    }

    setOnboardingMessage('Configuration persisted and restart requested.', true);
    closeSetupAssistantGate();
  } catch (error) {
    setOnboardingMessage(`Apply invite failed: ${error}`);
  }
}

async function copyOnboardingInvite() {
  const output = document.getElementById('onboardingInviteOutput');
  const token = String(output?.value || '').trim();
  if (!token) {
    setOnboardingMessage('Generate an invite token first.');
    return;
  }
  try {
    await navigator.clipboard.writeText(token);
    setOnboardingMessage('Invite token copied to clipboard.', true);
  } catch (_error) {
    setOnboardingMessage('Clipboard copy failed. Select and copy the token manually.');
  }
}

function addOnboardingService(kind) {
  try {
    const current = readOnboardingSpecsFromDom(kind);
    current.push(defaultOnboardingServiceSpec());
    uiState.onboarding[onboardingDraftKey(kind)] = current;
    renderOnboardingServiceList(kind);
    setOnboardingMessage('');
  } catch (error) {
    setOnboardingMessage(`Service draft has validation errors: ${error}`);
  }
}

async function loadStatus() {
  try {
    const r = await apiFetch('/api/status', { cache: 'no-store' });
    if (!r.ok) throw new Error('HTTP ' + r.status);
    const j = await r.json();
    applyStatusDoc(j);
  } catch (e) {
    console.error('status load failed', e);
  }
}

function renderPeerTable(rows) {
  const tbody = document.getElementById('peerConnectionsBody');
  if (!tbody) return;
  if (!rows || rows.length === 0) {
    tbody.innerHTML = '<tr class="empty-row"><td colspan="3">No peer sessions</td></tr>';
    return;
  }
  const fmtMyUdpMetric = (row, value) => {
    const transport = String(row.transport || '').toLowerCase();
    if (transport !== 'myudp') return 'n/a';
    return fmtInteger(value);
  };
  const fmtMyUdpPercent = (row, value) => {
    const transport = String(row.transport || '').toLowerCase();
    if (transport !== 'myudp') return 'n/a';
    const confirmedTotal = Number(row.myudp?.confirmed_total || 0);
    if (confirmedTotal <= 0) return 'n/a';
    return `${fmtPercentFraction(Number(value || 0) / confirmedTotal)}%`;
  };
  tbody.innerHTML = rows.map((row) => {
    const transport = String(row.transport || '').toLowerCase();
    const isMyUdp = transport === 'myudp';
    const isListeningPeer = String(row.state || '').toLowerCase() === 'listening';
    const isConnectingPeer = String(row.state || '').toLowerCase() === 'connecting';
    const secureLink = row.secure_link || {};
    const compressLayer = row.compress_layer || {};
    const secureLinkEnabled = Boolean(secureLink.enabled);
    const secureLinkMode = String(secureLink.mode || '').toLowerCase();
    const compressEnabled = Boolean(compressLayer.enabled);
    const compressInputBytes = Number(compressLayer.compress_input_bytes_total || 0);
    const compressOutputBytes = Number(compressLayer.compress_output_bytes_total || 0);
    const compressSavingsRatio = compressInputBytes > 0
      ? Math.max(0, Math.min(1, 1.0 - (compressOutputBytes / compressInputBytes)))
      // Compression is active but has not seen an eligible payload yet.  Report
      // zero savings instead of an unavailable metric so operators can tell
      // this healthy idle state from a disabled or missing layer.
      : (compressEnabled ? 0 : null);
    const compressHasData = (
      Number(compressLayer.compress_attempts_total || 0) > 0
      || Number(compressLayer.compress_applied_total || 0) > 0
      || Number(compressLayer.decompress_ok_total || 0) > 0
      || Number(compressLayer.decompress_fail_total || 0) > 0
    );
    const showCompressionRow = !isListeningPeer && (compressEnabled || compressHasData);
    const isCertMode = secureLinkMode === 'cert';
    const trustFailureReason = String(secureLink.trust_failure_reason || '').trim();
    const trustFailureDetail = String(secureLink.trust_failure_detail || '').trim();
    const showSecurityLifecycle = secureLinkEnabled && !isListeningPeer;
    const showMyUdpProtocolStats = isMyUdp;
    const showMyUdpDetailStats = isMyUdp;
    const stateText = String(row.state || 'unknown').toLowerCase();
    const connectionLine1 = [
      `
      <div class="peer-state-control">
        <div class="peer-detail-metric">
          <span class="peer-detail-label">Transport State</span>
          <span class="${detailPillClass(stateText)}">${escapeHtml(fmtText(stateText))}</span>
        </div>
        ${!isListeningPeer ? `<button class="btn btn-secondary peer-reconnect-btn" type="button" data-peer-id="${escapeHtml(fmtText(row.id))}">Reconnect</button>` : ''}
      </div>
      `,
    ];
    if (isListeningPeer) {
      connectionLine1.push(renderMetric('Transport Listen', row.listen));
    } else {
      connectionLine1.push(renderMetric('Resolved Peer', row.peer));
    }
    const connectionLines = [connectionLine1];
    if (!isListeningPeer && isConnectingPeer) {
      connectionLines.push([
        renderMetric('Last Incoming', fmtAgeSeconds(row.last_incoming_age_seconds), { className: 'peer-transport-quarter' }),
        renderMetric('Own Public IP', fmtOwnPublicEndpoint(row.observed_public_ip, row.observed_public_port), { className: 'peer-transport-half' }),
      ]);
    }
    if (!isListeningPeer && !isConnectingPeer) {
      connectionLines.push([
        renderMetric('Connection Uptime', fmtUptimeFromUnixTs(secureLink.connected_since_unix_ts ?? row.connected_since_unix_ts), { className: 'peer-transport-quarter' }),
        renderMetric('Last Incoming', fmtAgeSeconds(row.last_incoming_age_seconds), { className: 'peer-transport-quarter' }),
        renderMetric('Own Public IP', fmtOwnPublicEndpoint(row.observed_public_ip, row.observed_public_port), { className: 'peer-transport-half' }),
      ]);
    }
    const connectionLayers = Array.isArray(row.connection_layers) ? row.connection_layers : [];
    const layerStatus = (name, fallback = 'disconnected') => {
      const layer = connectionLayers.find((candidate) => String(candidate.layer || '').toLowerCase() === name);
      if (layer && typeof layer.connected === 'boolean') {
        return layer.connected ? 'connected' : 'disconnected';
      }
      return String(layer?.state || fallback).toLowerCase();
    };
    const channelMuxMetrics = !isListeningPeer ? renderMetricStack([[
      renderMetric('RX Bytes', fmtBytes(row.traffic?.rx_bytes ?? 0)),
      ...peerRateMetrics(row.traffic?.rx_bytes_per_sec ?? 0, row.traffic?.tx_bytes_per_sec ?? 0).slice(0, 1),
      renderMetric('TX Bytes', fmtBytes(row.traffic?.tx_bytes ?? 0)),
      ...peerRateMetrics(row.traffic?.rx_bytes_per_sec ?? 0, row.traffic?.tx_bytes_per_sec ?? 0).slice(1),
    ], [
      renderMetric('UDP Open', fmtInteger(row.open_connections?.udp ?? 0)),
      renderMetric('TCP Open', fmtInteger(row.open_connections?.tcp ?? 0)),
      renderMetric('TUN Open', fmtInteger(row.open_connections?.tun ?? 0)),
      renderMetric('Throttle', fmtThrottleIndicator(row.throttle), { pill: true }),
    ], [
      renderMetric('Next Address Attempt', fmtUptime(row.next_address_attempt_in_seconds)),
      renderMetric('Restart In', fmtUptime(row.restart_in_seconds)),
    ]]) : '';
    const connectionMetrics = renderMetricStack(connectionLines);
    const showProtocolRow = !isListeningPeer;
    const protocolBaseLines = !isListeningPeer ? [[
      renderMetric('Protocol Status', row.connected ? 'connected' : 'disconnected', { pill: true }),
      renderMetric('RTT Est (ms)', fmtNumber(row.rtt_est_ms)),
      renderMetric('Transmit Delay Est (ms)', fmtNumber(row.transmit_delay_est_ms)),
    ]] : [];
    const protocolMetrics = showMyUdpProtocolStats
      ? renderMetricStack(protocolBaseLines.concat([
        [
          renderMetric('Decode Errors', fmtInteger(row.decode_errors ?? 0)),
          renderMetric('Buffered Frames', fmtMyUdpMetric(row, row.myudp?.buffered_frames)),
          renderMetric('Inflight', fmtInteger(row.inflight)),
        ],
        [
          renderMetric('myUDP First Pass', fmtMyUdpPercent(row, row.myudp?.first_pass)),
          renderMetric('myUDP Repeated Once', fmtMyUdpPercent(row, row.myudp?.repeated_once)),
          renderMetric('myUDP Repeated Multiple', fmtMyUdpPercent(row, row.myudp?.repeated_multiple)),
        ],
        [
          renderMetric('Frames to SecureLink', fmtMyUdpMetric(row, row.myudp?.frames_to_securelink)),
          renderMetric('Frames from SecureLink', fmtMyUdpMetric(row, row.myudp?.frames_from_securelink)),
        ],
      ]))
      : renderMetricStack(protocolBaseLines.concat([
        [
          renderMetric('Decode Errors', fmtInteger(row.decode_errors ?? 0)),
        ],
      ]));
    const securityLines = [];
    const rekeySupported = secureLink.rekey_supported !== false;
    const allowRekeyAction = rekeySupported && String(row.state || '').toLowerCase() !== 'listening';
    if (showSecurityLifecycle) {
      securityLines.push([
        renderMetric('Reported Status', layerStatus('secure_link'), { pill: true, compact: true, className: 'secure-link-reported-status' }),
        renderMetric('SecureLink Phase', secureLink.state, { pill: true, compact: true, neutral: true }),
        renderMetric('Session ID', fmtInteger(secureLink.session_id), { compact: true }),
        ...(allowRekeyAction ? [
          renderMetric('Rekey in progress', secureLink.rekey_in_progress, { pill: true, compact: true }),
          `<button class="btn btn-secondary secure-link-rekey-btn" type="button" data-peer-id="${escapeHtml(fmtText(row.id))}">Rekey Request</button>`,
        ] : []),
      ]);
      if (isCertMode) {
        securityLines.push([
          renderMetric('peer_subject_id', secureLink.peer_subject_id),
          renderMetric('peer_subject_name', secureLink.peer_subject_name),
          renderMetric('peer_roles', Array.isArray(secureLink.peer_roles) && secureLink.peer_roles.length ? secureLink.peer_roles.join(', ') : 'n/a'),
        ]);
        securityLines.push([
          renderMetric('peer_deployment_id', secureLink.peer_deployment_id),
          renderMetric('peer_serial', secureLink.peer_serial),
          renderMetric('issuer_id', secureLink.issuer_id),
        ]);
        securityLines.push([
          renderMetric('trust_validation_state', secureLink.trust_validation_state, { pill: true }),
          renderMetric('trust_anchor_id', secureLink.trust_anchor_id),
        ]);
        if (trustFailureReason || trustFailureDetail) {
          securityLines.push([
            renderMetric('trust_failure_reason', trustFailureReason || 'n/a', { pill: true }),
            renderMetric('trust_failure_detail', trustFailureDetail || 'n/a'),
          ]);
        }
      }
    }
    const securityMetrics = showSecurityLifecycle ? renderMetricStack(securityLines) : '';
    const lifecycleMetrics = showSecurityLifecycle ? renderMetricStack([
      [
        renderMetric('last_event', secureLink.last_event),
        renderMetric('last_event_unix_ts', fmtDateTime(secureLink.last_event_unix_ts)),
        renderMetric('last_authenticated_unix_ts', fmtDateTime(secureLink.last_authenticated_unix_ts)),
        renderMetric('authenticated_sessions_total', fmtInteger(secureLink.authenticated_sessions_total)),
        renderMetric('rekeys_completed_total', fmtInteger(secureLink.rekeys_completed_total)),
        renderMetric('last_rekey_trigger', rekeySupported ? secureLink.last_rekey_trigger : 'n/a'),
      ],
      [
        renderMetric('frames_from_client_passed_total', fmtInteger(secureLink.frames_from_client_passed_total)),
        renderMetric('frames_from_client_dropped_total', fmtInteger(secureLink.frames_from_client_dropped_total)),
        renderMetric('frames_to_client_passed_total', fmtInteger(secureLink.frames_to_client_passed_total)),
      ],
      ...(isCertMode ? [[
        renderMetric('active_material_generation', fmtInteger(secureLink.active_material_generation)),
        renderMetric('last_material_reload_unix_ts', fmtDateTime(secureLink.last_material_reload_unix_ts)),
        renderMetric('last_material_reload_scope', secureLink.last_material_reload_scope),
        renderMetric('last_material_reload_result', secureLink.last_material_reload_result),
        renderMetric('last_material_reload_detail', secureLink.last_material_reload_detail),
        renderMetric('trust_enforced_unix_ts', fmtDateTime(secureLink.trust_enforced_unix_ts)),
        renderMetric('disconnect_reason', secureLink.disconnect_reason),
        renderMetric('disconnect_detail', secureLink.disconnect_detail),
      ]] : []),
    ]) : '';
    // Keep the identity cell scoped to exactly this peer's rendered detail
    // rows.  Counting both the non-listener shortcut and Protocol previously
    // made it span one row into the next peer, visibly stretching e.g. a
    // ws:0:-1 identity box when it preceded another connection.
    const rowSpan = 1
      + (showProtocolRow ? 1 : 0)
      + (showCompressionRow ? 1 : 0)
      + (showSecurityLifecycle ? 1 : 0)
      + (channelMuxMetrics ? 1 : 0);
    const detailRows = [
      `
      <tr class="peer-detail-row peer-detail-row-start ${rowSpan === 1 ? 'peer-detail-row-end' : ''}">
        <td class="mono peer-id-cell" rowspan="${rowSpan}">${escapeHtml(fmtPeerCompositeId(row.transport, row.id))}</td>
        <td class="peer-detail-kind">Transport</td>
        <td>${connectionMetrics}</td>
      </tr>
      `,
    ];
    if (showProtocolRow) {
      detailRows.push(`
      <tr class="peer-detail-row ${showCompressionRow || showSecurityLifecycle ? '' : 'peer-detail-row-end'}">
        <td class="peer-detail-kind">Protocol</td>
        <td>${protocolMetrics}</td>
      </tr>
      `);
    }
    if (showSecurityLifecycle) {
      detailRows.push(`
      <tr class="peer-detail-row">
        <td class="peer-detail-kind">SecureLink</td>
        <td>
          <div class="peer-detail-stack">
            ${securityMetrics}
            ${lifecycleMetrics}
          </div>
        </td>
      </tr>
      `);
    }
    if (showCompressionRow) {
      const compressionMetrics = renderMetricStack([[
        renderMetric('Reported Status', layerStatus('compression'), { pill: true }),
        renderMetric('saving_ratio', `${fmtPercentFraction(compressSavingsRatio)}%`),
        renderMetric('decompress_fail_total', fmtInteger(compressLayer.decompress_fail_total)),
      ]]);
      detailRows.push(`
      <tr class="peer-detail-row">
        <td class="peer-detail-kind">Compression</td>
        <td>${compressionMetrics}</td>
      </tr>
      `);
    }
    if (channelMuxMetrics) {
      detailRows.push(`
      <tr class="peer-detail-row">
        <td class="peer-detail-kind">ChannelMux</td>
        <td>${channelMuxMetrics}</td>
      </tr>
      `);
    }
    return `
      ${detailRows.join('')}
    `;
  }).join('');
}

async function loadConnections() {
  try {
    const r = await apiFetch('/api/connections', { cache: 'no-store' });
    if (!r.ok) throw new Error('HTTP ' + r.status);
    const j = await r.json();
    applyConnectionsDoc(j);
  } catch (e) {
    console.error('connections load failed', e);
  }
}

async function loadProxy() {
  if (!Object.keys(configState.config || {}).length) {
    await loadConfig();
  }
  await loadStatus();
}

async function loadPeers() {
  try {
    const r = await apiFetch('/api/peers', { cache: 'no-store' });
    if (!r.ok) throw new Error('HTTP ' + r.status);
    const j = await r.json();
    applyPeersDoc(j);
  } catch (e) {
    console.error('peers load failed', e);
  }
}

async function loadTunRouting() {
  try {
    const r = await apiFetch('/api/tun-routing/status', { cache: 'no-store' });
    if (!r.ok) throw new Error('HTTP ' + r.status);
    const j = await r.json();
    syncTunRoutingTabVisibility(j);
    applyTunRoutingDoc(j);
  } catch (e) {
    syncTunRoutingTabVisibility(null);
    console.error('tun routing load failed', e);
  }
}

function applyMetaDoc(j) {
  if (j.runtime_dependencies) {
    uiState.runtimeDependencies = j.runtime_dependencies;
    renderOnboardingDependencyWarnings();
  }
  applyAdminInstanceName(j.admin_web_name);
  setText('uptimeSec', fmtUptime(j.uptime_sec));
  const badge = document.getElementById('buildBadge');
  if (badge) {
    badge.textContent = fmtBuildBadge(j.build || {});
    badge.classList.toggle('build-tainted', Boolean(j.build?.tainted));
  }
  const meta = document.getElementById('meta');
  if (meta) meta.textContent = JSON.stringify(j, null, 2);
}

function applyStatusDoc(j) {
  uiState.statusDoc = j || {};
  renderRuntimeMetrics(uiState.statusDoc);
  if (j?.admin_ui?.runtime_dependencies) {
    uiState.runtimeDependencies = j.admin_ui.runtime_dependencies;
    renderOnboardingDependencyWarnings();
  }
  if (!uiState.initialTabApplied) {
    uiState.initialTabApplied = true;
    const preferredTab = String(j?.admin_ui?.first_tab || 'home').toLowerCase();
    setActiveTab(preferredTab);
  }
  applyAdminInstanceName(j.admin_web_name);
  const badge = document.getElementById('buildBadge');
  if (badge) {
    badge.textContent = fmtBuildBadge(j.build || {});
    badge.classList.toggle('build-tainted', Boolean(j.build?.tainted));
  }
  renderHomeTab(j);
  maybeOpenSecurityAdvisor(j);
  setText('uptimeSec', fmtUptime(j.uptime_sec));
  setText('secureLinkMaterialGeneration', fmtInteger(j.secure_link_material_generation));
  setText('secureLinkLastReloadUnixTs', fmtDateTime(j.secure_link_last_reload_unix_ts));
  setText('secureLinkLastReloadScope', fmtText(j.secure_link_last_reload_scope));
  setText('secureLinkLastReloadResult', fmtText(j.secure_link_last_reload_result));
  setText('secureLinkLastReloadDetail', fmtText(j.secure_link_last_reload_detail));
  setText('secureLinkPeersDroppedTotal', fmtInteger(j.secure_link_peers_dropped_total));
  applyProxyDoc();
  applyTelemetryDoc(j);
}

function applyConnectionsDoc(j) {
  renderConnectionTable('udpConnectionsBody', j.udp || [], 'UDP');
  renderConnectionTable('tcpConnectionsBody', j.tcp || [], 'TCP');
  renderTunConnectionTable('tunConnectionsBody', j.tun || []);
  setText('udpOpen', fmtInteger(j.counts?.udp ?? (j.udp || []).length));
  setText('tcpOpen', fmtInteger(j.counts?.tcp ?? (j.tcp || []).length));
  setText('tunOpen', fmtInteger(j.counts?.tun ?? (j.tun || []).length));
  setText('udpListening', fmtInteger(j.counts?.udp_listening ?? 0));
  setText('tcpListening', fmtInteger(j.counts?.tcp_listening ?? 0));
  setText('tunListening', fmtInteger(j.counts?.tun_listening ?? 0));
}

function applyPeersDoc(j) {
  renderPeerTable(j.peers || []);
}

function applyTunRoutingDoc(j) {
  renderTunRoutingConnectionTable('tunRoutingConnectionsBody', j.tun || []);
  renderTunRoutingSharedTable('tunRoutingSharedBody', j.shared_tun || []);
  setText('tunRoutingOpen', fmtInteger(j.summary?.tun_open ?? 0));
  setText('tunRoutingListening', fmtInteger(j.summary?.tun_listening ?? 0));
  setText('tunRoutingSharedServices', fmtInteger(j.summary?.shared_services ?? 0));
  setText('tunRoutingActiveBindings', fmtInteger(j.summary?.shared_active_peer_bindings ?? 0));
  setText('tunRoutingSharedDrops', fmtInteger(j.summary?.shared_drop_total ?? 0));
  setText('tunRoutingSharedDropReasons', fmtDropReasonStats(j.summary || {}));
  const packetFlowFifo = j.packet_flow_fifo;
  const packetFlowFifoCapacity = packetFlowFifo?.capacity_packets;
  const fmtPacketFlowFifo = (level) => packetFlowFifo
    ? `${fmtInteger(level ?? 0)} / ${fmtInteger(packetFlowFifoCapacity ?? 0)} packets`
    : 'n/a';
  setText('tunRoutingPacketFlowFifoLast2Seconds', fmtPacketFlowFifo(packetFlowFifo?.max_queued_packets_last_2_seconds));
  setText('tunRoutingPacketFlowFifoSinceStart', fmtPacketFlowFifo(packetFlowFifo?.max_queued_packets_since_start));
  const packetFlowCapture = j.packet_flow_capture;
  const captureDirection = (direction) => {
    if (!direction || typeof direction !== 'object') return 'n/a';
    return `${fmtBytes(direction.bytes_written ?? 0)} / ${fmtBytes(direction.max_bytes ?? 0)}`;
  };
  if (!packetFlowCapture) {
    setText('tunRoutingPacketFlowCapture', 'n/a');
    setText('tunRoutingPacketFlowCaptureHealth', 'n/a');
  } else if (!packetFlowCapture.enabled) {
    setText('tunRoutingPacketFlowCapture', 'disabled');
    setText('tunRoutingPacketFlowCaptureHealth', 'n/a');
  } else {
    const incomingCapture = packetFlowCapture.incoming;
    const outgoingCapture = packetFlowCapture.outgoing;
    setText('tunRoutingPacketFlowCapture', `enabled · in ${captureDirection(incomingCapture)} · out ${captureDirection(outgoingCapture)}`);
    const drops = Number(incomingCapture?.dropped_packets ?? 0) + Number(outgoingCapture?.dropped_packets ?? 0);
    const limitReached = Boolean(incomingCapture?.limit_reached || outgoingCapture?.limit_reached);
    setText('tunRoutingPacketFlowCaptureHealth', `${fmtInteger(drops)} drops${limitReached ? ' · limit reached' : ''}`);
  }
  setText('tunRoutingIcmpStageCounters', fmtIcmpStageCounters(j.summary || {}));
  setText('tunRoutingProbeBoundaryCounters', fmtProbeBoundaryCounters(j.summary || {}));
  setText('tunRoutingLocalReplyStageCounters', fmtLocalReplyStageCounters(j.summary || {}));
  setText('tunRoutingIncludedRoutes', fmtTunRoutingRouteList(j.included_routes));
  setText('tunRoutingExcludedRoutes', fmtTunRoutingRouteList(j.excluded_routes));
  setText('tunRoutingIncludedRoutes6', fmtTunRoutingRouteList(j.included_routes6));
  setText('tunRoutingExcludedRoutes6', fmtTunRoutingRouteList(j.excluded_routes6));
  const tunControl = j.tun_control || {};
  const tunEnabled = Boolean(tunControl.enabled);
  const tunToggleSupported = Boolean(tunControl.supported);
  setText('tunRoutingEnabledState', tunEnabled ? 'yes' : 'no');
  setText('tunRoutingStartupState', Boolean(tunControl.startup_enabled) ? 'enabled' : 'suspended');
  const verification = j.verification || {};
  const configVerification = verification.tun_config || {};
  const peerVerification = verification.tun_connectivity || {};
  const globalVerification = verification.tun_global_connectivity || {};
  const globalNameResolution = globalVerification.name_resolution || {};
  setText('tunVerificationConfigSummary', String(configVerification.summary || 'pending'));
  setText('tunVerificationConfigDetail', String(configVerification.detail || 'n/a'));
  setText('tunVerificationPeerSummary', fmtTunVerificationValue(peerVerification));
  setText('tunVerificationPeerDetail', fmtTunVerificationDetail(peerVerification));
  setText('tunVerificationGlobalSummary', fmtTunVerificationValue(globalVerification));
  setText('tunVerificationGlobalDetail', fmtTunVerificationDetail(globalVerification));
  setText('tunVerificationGlobalHost', String(verification.global_connectivity_host || 'n/a'));
  setText('tunVerificationGlobalResolutionSummary', fmtTunNameResolutionSummary(globalNameResolution, globalVerification));
  setText('tunVerificationGlobalResolutionDetail', fmtTunNameResolutionDetail(globalNameResolution, globalVerification));
  const tunRoutingHealthWarning = document.getElementById('tunRoutingHealthWarning');
  if (tunRoutingHealthWarning) {
    const warningText = summarizeTunRuntimeHealth(j.tun || []);
    tunRoutingHealthWarning.textContent = warningText;
    tunRoutingHealthWarning.classList.toggle('hidden', !warningText);
  }
  const helper = j.tun_helper || {};
  const runtime = helper.runtime || {};
  const helperIdentity = helper.process_identity || runtime.process_identity || {};
  setText('tunHelperMode', helper.enabled ? String(helper.mode || 'helper') : 'inline');
  setText('tunHelperLifecyclePhase', String(helper.lifecycle_phase || (helper.enabled ? 'unknown' : 'disabled')));
  setText('tunHelperBackend', String(helper.backend || runtime.backend || 'n/a'));
  setText('tunHelperConnected', helper.connected ? 'yes' : 'no');
  setText('tunHelperServerStarted', helper.server_started ? 'yes' : 'no');
  setText('tunHelperApplyNetwork', helper.apply_network ? 'yes' : 'no');
  setTunHelperUserStatus(helperIdentity);
  setText('tunHelperSocket', String(helper.socket_path || 'n/a'));
  setText('tunHelperIfname', String(runtime.ifname || 'n/a'));
  setText('tunHelperMtu', fmtInteger(runtime.mtu ?? 0));
  setText('tunHelperPacketsFromRuntime', fmtInteger(runtime.packets_from_runtime ?? 0));
  setText('tunHelperPacketsToRuntime', fmtInteger(runtime.packets_to_runtime ?? 0));
  setText('tunHelperLastError', String(helper.last_error || 'n/a'));
  const helperRecovery = helper.recovery || {};
  let helperRecoveryText = 'none';
  if (helperRecovery && helperRecovery.needs_manual_cleanup) {
    helperRecoveryText = String(
      helperRecovery.summary ||
      helperRecovery.repair_hint ||
      'manual cleanup recommended'
    );
  }
  setText('tunHelperRecovery', helperRecoveryText);
  const helperLastRepair = helper.last_repair || {};
  let helperLastRepairText = 'none';
  if (helperLastRepair && helperLastRepair.attempted) {
    const verification = helperLastRepair.verification || {};
    const remainingCount = Array.isArray(verification.remaining) ? verification.remaining.length : 0;
    const skippedCount = Array.isArray(verification.skipped) ? verification.skipped.length : 0;
    helperLastRepairText = String(
      helperLastRepair.summary ||
      (helperLastRepair.stale_state_remaining
        ? 'repair attempted but stale state may still remain'
        : 'repair succeeded')
    );
    if (remainingCount || skippedCount) {
      helperLastRepairText += ` (remaining findings: ${remainingCount}, unverified checks: ${skippedCount})`;
    }
  }
  setText('tunHelperLastRepair', helperLastRepairText);
  const helperRepairBtn = document.getElementById('tunHelperRepairBtn');
  if (helperRepairBtn instanceof HTMLButtonElement) {
    const helperBackend = String(helper.backend || runtime.backend || '').toLowerCase();
    const helperRepairAvailable = Boolean(
      helperRecovery &&
      helperRecovery.needs_manual_cleanup &&
      helperBackend === 'linux-native' &&
      helperRecovery.repair_supported !== false
    );
    helperRepairBtn.classList.toggle('hidden', !helperRepairAvailable);
    helperRepairBtn.disabled = !helperRepairAvailable;
  }
  const tunToggleBtn = document.getElementById('tunRoutingToggleBtn');
  if (tunToggleBtn instanceof HTMLButtonElement) {
    tunToggleBtn.classList.toggle('hidden', !tunToggleSupported);
    tunToggleBtn.disabled = !tunToggleSupported;
    tunToggleBtn.textContent = tunEnabled ? 'Suspend TUN' : 'Enable TUN';
  }
}

function fmtTunNameResolutionSummary(info, verification) {
  const status = String(info?.status || '').trim().toLowerCase();
  if (status === 'successful') return 'successful';
  if (status === 'failed') return 'failed';
  if (status === 'skipped') return 'skipped';
  const resolvedTarget = String(verification?.resolved_target || '').trim();
  if (resolvedTarget) return 'successful';
  return 'n/a';
}

function fmtTunNameResolutionDetail(info, verification) {
  const resolvedIP = String(info?.resolved_ip || verification?.resolved_target || '').trim();
  const detail = String(info?.detail || '').trim();
  if (resolvedIP && detail) return `${resolvedIP} (${detail})`;
  if (resolvedIP) return resolvedIP;
  if (detail) return detail;
  return 'n/a';
}

async function loadConfig() {
  try {
    const r = await apiFetch('/api/config', { cache: 'no-store' });
    if (!r.ok) throw new Error('HTTP ' + r.status);
    const j = await r.json();
    configState = {
      config: j.config || {},
      schema: j.schema || {},
    };
    applyAdminInstanceName(configState.config.admin_web_name);
    renderConfigSections(configState.schema, configState.config);
    syncProxyTabVisibility();
    syncTelemetryTabVisibility();
    syncSecureLinkTabVisibility();
    applyProxyDoc();
    if (uiState.onboarding.initialized) {
      if ((uiState.onboarding.ownServersDraft || []).length === 0) {
        uiState.onboarding.ownServersDraft = sanitizeServiceSpecs(configState.config?.own_servers || []);
        renderOnboardingServiceList('own');
      }
      if ((uiState.onboarding.remoteServersDraft || []).length === 0) {
        uiState.onboarding.remoteServersDraft = sanitizeServiceSpecs(configState.config?.remote_servers || []);
        renderOnboardingServiceList('remote');
      }
    }
    setText('configMessage', '');
  } catch (e) {
    setText('configMessage', 'config load failed: ' + e);
  }
}

async function saveConfigUpdates(updates, successMessage, options = {}) {
  try {
    const opts = (options && typeof options === 'object') ? options : {};
    const challengeResp = await apiFetch('/api/config/challenge', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ updates }),
    });
    const challengeDoc = await challengeResp.json();
    if (!challengeResp.ok || !challengeDoc.ok) {
      throw new Error(challengeDoc.error || `HTTP ${challengeResp.status}`);
    }

    const payload = {
      updates,
      restart_after_save: Boolean(opts.restartAfterSave),
    };
    if (challengeDoc.auth_required) {
      const username = String(configState.config?.admin_web_username || authState.username || '').trim();
      if (!username) {
        throw new Error('admin username is required to confirm configuration changes');
      }
      const password = await openConfigGate(
        `Enter the current admin password to confirm ${Object.keys(updates).length} configuration change(s).`
      );
      if (password == null) {
        setText('configMessage', 'Configuration save canceled.');
        return;
      }
      const proof = await sha256Hex(`${String(challengeDoc.seed || '')}:${username}:${password}:${String(challengeDoc.updates_digest || '')}`);
      payload.challenge_id = String(challengeDoc.challenge_id || '');
      payload.proof = proof;
    }

    const r = await apiFetch('/api/config', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
    const j = await r.json();
    if (!r.ok || !j.ok) {
      throw new Error(j.error || `HTTP ${r.status}`);
    }
    const baseMessage = successMessage || `Saved ${Object.keys(updates).length} configuration value(s).`;
    if (j.restart_requested) {
      const delaySec = Math.max(0, Number(j.restart_delay_sec || 0));
      if (delaySec > 0) startRestartCountdown(delaySec, { embedded: Boolean(j.restart_embedded) });
      setText('configMessage', `${baseMessage} Restart requested.`);
    } else {
      setText('configMessage', baseMessage);
    }
    if (!opts.skipLoadAfterSave) {
      await loadConfig();
    }
    return true;
  } catch (e) {
    setText('configMessage', `Save failed: ${e}`);
    return false;
  }
}

async function revealSecureLinkPsk() {
  const username = String(configState.config?.admin_web_username || authState.username || '').trim();
  if (!username) {
    setText('configMessage', 'secure_link_psk reveal failed: admin username is required.');
    return;
  }
  const capabilityError = adminSecretRevealCapabilityError();
  if (capabilityError) {
    const detail = adminSecretRevealCapabilityHint();
    setText('configMessage', `${capabilityError} ${detail}`);
    await openConfigNoticeGate('Cannot Reveal secure_link_psk', capabilityError, { detail });
    return;
  }
  await openConfigGate(
    'Enter the current admin password again to reveal secure_link_psk locally.',
    {
      title: 'Reveal secure_link_psk',
      confirmLabel: 'Reveal Secret',
      onSubmit: async (password) => {
        try {
          setConfigGateMessage('Checking password and decrypting...', true);
          const challengeResp = await apiFetch('/api/config/secret/secure-link-psk/challenge', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({}),
          });
          const challengeDoc = await challengeResp.json();
          if (!challengeResp.ok || !challengeDoc.ok) {
            throw new Error(challengeDoc.error || `HTTP ${challengeResp.status}`);
          }

          const secretName = String(challengeDoc.secret_name || 'secure_link_psk');
          const proof = await sha256Hex(`${String(challengeDoc.seed || '')}:${username}:${password}:${secretName}`);
          const revealResp = await apiFetch('/api/config/secret/secure-link-psk', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
              challenge_id: String(challengeDoc.challenge_id || ''),
              proof,
            }),
          });
          const revealDoc = await revealResp.json();
          if (!revealResp.ok || !revealDoc.ok) {
            throw new Error(revealDoc.error || `HTTP ${revealResp.status}`);
          }
          const secret = await decryptAdminSecretEnvelope(revealDoc.encrypted || {}, password);
          showConfigGateSecret(secret);
          setConfigGateMessage('secure_link_psk decrypted locally.', true);
          setText('configMessage', 'secure_link_psk decrypted locally.', true);
        } catch (e) {
          setConfigGateMessage(`Reveal failed: ${e}`);
        }
        return false;
      },
    }
  );
}

async function saveConfig() {
  if (!syncAllServiceCatalogEditors()) {
    return;
  }
  const editors = Array.from(document.querySelectorAll('.config-editor[data-config-key]'));
  if (editors.length === 0) return;

  const updates = {};
  for (const input of editors) {
    const key = input.getAttribute('data-config-key');
    const isSecret = input.getAttribute('data-secret') === 'true';
    if (isSecret) {
      const nextValue = input.value || '';
      if (nextValue) {
        updates[key] = nextValue;
      }
      continue;
    }
    const raw = (input.value || '').trim();
    try {
      const parsed = JSON.parse(raw);
      const current = configState.config ? configState.config[key] : undefined;
      if (JSON.stringify(parsed) !== JSON.stringify(current)) {
        updates[key] = parsed;
      }
    } catch (e) {
      setText('configMessage', `Invalid JSON for ${key}: ${e}`);
      return;
    }
  }
  if (Object.keys(updates).length === 0) {
    setText('configMessage', 'No configuration changes to save.');
    return;
  }
  await saveConfigUpdates(updates, `Saved ${Object.keys(updates).length} configuration value(s).`);
}

async function disableSecurityAdvisorStartup() {
  const button = document.getElementById('securityAdvisorGateDisableStartupBtn');
  if (button) button.disabled = true;
  // Close advisor immediately so password/config confirmation can take over.
  closeSecurityAdvisorGate();
  try {
    if (!configState.config || Object.keys(configState.config).length === 0) {
      await loadConfig();
    }
    const ok = await saveConfigUpdates(
      { admin_web_security_advisor_startup_disable: true },
      'Security Advisor startup popup disabled and configuration saved.'
    );
    if (ok) {
      if (uiState.statusDoc?.admin_ui) {
        uiState.statusDoc.admin_ui.security_advisor_startup_enabled = false;
      }
    }
  } finally {
    if (button) button.disabled = false;
  }
}

async function toggleOpenStatusOnStartup(event) {
  const checkbox = event?.target;
  if (!(checkbox instanceof HTMLInputElement)) return;
  checkbox.disabled = true;
  const nextFirstTab = checkbox.checked ? 'status' : 'home';
  try {
    if (!configState.config || Object.keys(configState.config).length === 0) {
      await loadConfig();
    }
    const ok = await saveConfigUpdates(
      { admin_web_first_tab: nextFirstTab },
      `Startup page updated to ${nextFirstTab}.`
    );
    if (ok) {
      if (uiState.statusDoc?.admin_ui) {
        uiState.statusDoc.admin_ui.first_tab = nextFirstTab;
      }
    } else {
      checkbox.checked = !checkbox.checked;
    }
  } finally {
    checkbox.disabled = false;
  }
}

let configState = {
  config: {},
  schema: {},
};

function configValueToEditor(value) {
  return JSON.stringify(value);
}

function escapeHtml(value) {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function configValueToPreview(value) {
  if (value == null) return 'null';
  return configValueToEditor(value);
}

function isStructuredConfigValue(value) {
  return Array.isArray(value) || (value != null && typeof value === 'object');
}

function isLongConfigValue(rawValue) {
  return String(rawValue || '').length > 72 || String(rawValue || '').includes('\\n');
}

const SERVICE_CATALOG_KEY_NAMES = new Set(['own_servers', 'remote_servers', '--own-servers', '--remote-servers']);
const SERVICE_PROTOCOLS = ['udp', 'tcp', 'tun'];

function normalizedConfigLeafKey(key) {
  const raw = String(key || '').trim().toLowerCase();
  const segments = raw.split('.');
  return segments[segments.length - 1] || raw;
}

function isServiceCatalogConfigSetting(key) {
  return SERVICE_CATALOG_KEY_NAMES.has(normalizedConfigLeafKey(key));
}

function sanitizeServiceSpecs(value) {
  if (!Array.isArray(value)) return [];
  return value
    .filter((item) => item && typeof item === 'object' && !Array.isArray(item))
    .map((item) => ({
      name: typeof item.name === 'string' ? item.name : '',
      listen: item.listen && typeof item.listen === 'object' ? item.listen : {},
      target: item.target && typeof item.target === 'object' ? item.target : {},
      lifecycle_hooks: item.lifecycle_hooks && typeof item.lifecycle_hooks === 'object' ? item.lifecycle_hooks : null,
      options: item.options && typeof item.options === 'object' ? item.options : null,
    }));
}

function chooseProtocol(endpoint) {
  const p = String(endpoint?.protocol || '').trim().toLowerCase();
  if (SERVICE_PROTOCOLS.includes(p)) return p;
  return 'udp';
}

function renderProtocolSelectHtml(selectedValue) {
  const normalized = chooseProtocol({ protocol: selectedValue });
  return SERVICE_PROTOCOLS.map((protocol) => {
    const selected = protocol === normalized ? ' selected' : '';
    return `<option value="${protocol}"${selected}>${protocol.toUpperCase()}</option>`;
  }).join('');
}

function renderServiceEndpointEditor(endpointKind, spec, rowIndex) {
  const endpoint = endpointKind === 'listen' ? (spec.listen || {}) : (spec.target || {});
  const protocol = chooseProtocol(endpoint);
  const labelPrefix = endpointKind === 'listen' ? 'Listen' : 'Target';
  const addrLabel = endpointKind === 'listen' ? 'Bind' : 'Host';
  const addressValue = endpointKind === 'listen' ? String(endpoint.bind || '') : String(endpoint.host || '');
  const portValue = endpoint.port == null ? '' : String(endpoint.port);
  const ifnameValue = String(endpoint.ifname || '');
  const mtuValue = endpoint.mtu == null ? '' : String(endpoint.mtu);
  const netClass = protocol === 'tun' ? 'hidden' : '';
  const tunClass = protocol === 'tun' ? '' : 'hidden';
  return `
    <div class="service-endpoint-grid">
      <label class="service-field">
        <span>${labelPrefix} protocol</span>
        <select class="config-editor mono service-editor-input" data-service-field="${endpointKind}.protocol" data-service-row="${rowIndex}">
          ${renderProtocolSelectHtml(protocol)}
        </select>
      </label>
      <label class="service-field ${netClass}" data-service-net="${endpointKind}" data-service-row="${rowIndex}">
        <span>${addrLabel}</span>
        <input class="config-editor mono service-editor-input" data-service-field="${endpointKind}.address" data-service-row="${rowIndex}" value="${escapeHtml(addressValue)}" autocomplete="off" />
      </label>
      <label class="service-field ${netClass}" data-service-net-port="${endpointKind}" data-service-row="${rowIndex}">
        <span>${labelPrefix} port</span>
        <input class="config-editor mono service-editor-input" data-service-field="${endpointKind}.port" data-service-row="${rowIndex}" type="number" min="1" max="65535" value="${escapeHtml(portValue)}" autocomplete="off" />
      </label>
      <label class="service-field ${tunClass}" data-service-tun="${endpointKind}" data-service-row="${rowIndex}">
        <span>${labelPrefix} ifname</span>
        <input class="config-editor mono service-editor-input" data-service-field="${endpointKind}.ifname" data-service-row="${rowIndex}" value="${escapeHtml(ifnameValue)}" autocomplete="off" />
      </label>
      <label class="service-field ${tunClass}" data-service-tun-mtu="${endpointKind}" data-service-row="${rowIndex}">
        <span>${labelPrefix} mtu</span>
        <input class="config-editor mono service-editor-input" data-service-field="${endpointKind}.mtu" data-service-row="${rowIndex}" type="number" min="1" max="65535" value="${escapeHtml(mtuValue)}" autocomplete="off" />
      </label>
    </div>
  `;
}

function renderServiceHooksEditors(spec, rowIndex) {
  const hooksText = spec.lifecycle_hooks ? escapeHtml(JSON.stringify(spec.lifecycle_hooks, null, 2)) : '';
  const optionsText = spec.options ? escapeHtml(JSON.stringify(spec.options, null, 2)) : '';
  return `
    <div class="service-extra-grid">
      <label class="service-field">
        <span>Lifecycle hooks (optional JSON object)</span>
        <textarea class="config-editor config-editor-textarea mono service-editor-input service-extra-textarea" data-service-field="lifecycle_hooks" data-service-row="${rowIndex}" rows="4" autocomplete="off" autocapitalize="off" autocorrect="off" spellcheck="false">${hooksText}</textarea>
      </label>
      <label class="service-field">
        <span>Options (optional JSON object)</span>
        <textarea class="config-editor config-editor-textarea mono service-editor-input service-extra-textarea" data-service-field="options" data-service-row="${rowIndex}" rows="4" autocomplete="off" autocapitalize="off" autocorrect="off" spellcheck="false">${optionsText}</textarea>
      </label>
    </div>
  `;
}

function renderServiceCatalogItemHtml(spec, rowIndex) {
  const nameValue = escapeHtml(spec.name || '');
  return `
    <article class="service-item card" data-service-item="${rowIndex}">
      <div class="service-item-header">
        <strong>Service ${rowIndex + 1}</strong>
        <button class="btn btn-secondary service-remove-btn" type="button" data-service-remove="${rowIndex}">Remove</button>
      </div>
      <label class="service-field">
        <span>Name (optional)</span>
        <input class="config-editor mono service-editor-input" data-service-field="name" data-service-row="${rowIndex}" value="${nameValue}" autocomplete="off" />
      </label>
      ${renderServiceEndpointEditor('listen', spec, rowIndex)}
      ${renderServiceEndpointEditor('target', spec, rowIndex)}
      ${renderServiceHooksEditors(spec, rowIndex)}
    </article>
  `;
}

function renderServiceCatalogEditor(key, currentValue) {
  const specs = sanitizeServiceSpecs(currentValue);
  const serialized = escapeHtml(JSON.stringify(specs));
  const previewText = escapeHtml(JSON.stringify(specs, null, 2));
  const keyAttr = escapeHtml(key);
  return `
    <div class="service-catalog-editor" data-service-catalog-root="${keyAttr}">
      <textarea class="config-editor mono hidden" data-config-key="${keyAttr}" data-service-catalog-hidden="true">${serialized}</textarea>
      <textarea class="config-editor config-editor-textarea mono service-catalog-json-preview" data-service-catalog-preview="${keyAttr}" rows="4" readonly autocomplete="off" autocapitalize="off" autocorrect="off" spellcheck="false" aria-label="Edit ${keyAttr} services">${previewText}</textarea>
      <div class="service-modal hidden" data-service-modal="${keyAttr}" role="dialog" aria-modal="true" aria-label="Edit ${keyAttr} service"></div>
    </div>
  `;
}

function renderSecretInput(key, { readonly = false } = {}) {
  const readonlyAttr = readonly ? ' readonly aria-readonly="true"' : '';
  const placeholder = readonly ? 'Read-only secret' : 'Leave blank to keep current value';
  return `<input type="password" class="config-editor mono" data-config-key="${key}" data-secret="true"${readonlyAttr} placeholder="${placeholder}" autocomplete="new-password" data-lpignore="true" data-1p-ignore="true" />`;
}

function renderSecretRevealControls(key) {
  if (key !== 'secure_link_psk') return '';
  return `
    <div class="config-secret-reveal">
      <button class="btn btn-secondary config-secret-eye-btn" type="button" data-config-reveal-secret="${key}" aria-label="Reveal secure_link_psk" title="Reveal secure_link_psk">&#128065;</button>
    </div>
  `;
}

function renderReadonlySecretValue(key) {
  return `
    <div class="config-value-display config-value-display-readonly" data-config-readonly="${key}">
      <span class="config-value-preview config-secret-value" title="hidden">hidden</span>
    </div>
  `;
}

function renderTextConfigEditor(key, currentValue) {
  const currentRaw = configValueToEditor(currentValue);
  const escapedValue = escapeHtml(currentRaw);
  const multiline = isStructuredConfigValue(currentValue) || isLongConfigValue(currentRaw);
  if (multiline) {
    return `<textarea class="config-editor config-editor-textarea mono" data-config-key="${key}" rows="4" autocomplete="off" autocapitalize="off" autocorrect="off" spellcheck="false" data-lpignore="true" data-1p-ignore="true">${escapedValue}</textarea>`;
  }
  return `<input class="config-editor mono" data-config-key="${key}" value="${escapedValue}" autocomplete="off" autocapitalize="off" autocorrect="off" spellcheck="false" data-lpignore="true" data-1p-ignore="true" />`;
}

function renderConfigValueCell(item, current) {
  const key = item.key;
  const isSecret = Boolean(item.secret);
  const isReadonly = Boolean(item.readonly);
  const isServiceCatalogSetting = !isSecret && !isReadonly && isServiceCatalogConfigSetting(key);
  const isCompressLayerLevelSetting = isCompressionLevelConfigSetting(key);
  const isLevelSetting = isLoggingLevelSetting(key, current, item.default);
  const isLogFileSetting = isLogFileConfigSetting(key);
  const isDirectEntrySetting = isDirectEntryConfigSetting(key);
  const isBooleanSetting = isBooleanConfigSetting(current, item.default);
  const hasChoices = !isLogFileSetting
    && !isDirectEntrySetting
    && Array.isArray(item.choices)
    && item.choices.length > 0;
  const previewText = isSecret ? 'hidden' : configValueToPreview(current);
  const previewClass = isSecret ? 'config-value-preview config-secret-value' : 'config-value-preview mono';
  if (isSecret && isReadonly) {
    return `
      <div class="config-value-cell" data-config-cell="${key}">
        ${renderReadonlySecretValue(key)}
      </div>
    `;
  }
  const editorHtml = isSecret
    ? renderSecretInput(key)
      : isServiceCatalogSetting
        ? renderServiceCatalogEditor(key, current)
      : hasChoices
        ? renderChoiceSelect(key, current, item.choices)
      : (isBooleanSetting
        ? renderBooleanSelect(key, current)
        : (isCompressLayerLevelSetting
          ? renderCompressionLevelSelect(key, current)
          : (isLevelSetting
          ? renderLogLevelSelect(key, current)
          : renderTextConfigEditor(key, current))));
  return `
    <div class="config-value-cell" data-config-cell="${key}">
      <button class="config-value-display" type="button" data-config-activate="${key}" aria-label="Edit ${key}">
        <span class="${previewClass}" data-config-preview="${key}" title="${escapeHtml(previewText)}">${escapeHtml(previewText)}</span>
      </button>
      ${isSecret ? renderSecretRevealControls(key) : ''}
      <div class="config-value-editor hidden" data-config-editor-wrap="${key}">
        ${editorHtml}
        <div class="config-inline-actions">
          <button class="btn btn-secondary config-inline-btn" type="button" data-config-cancel="${key}">Cancel</button>
        </div>
      </div>
    </div>
  `;
}

function renderConfigRows(items, config) {
  return (items || []).map((item) => {
    const key = item.key;
    const current = Object.prototype.hasOwnProperty.call(config, key) ? config[key] : null;
    const defaultRaw = configValueToEditor(item.default);
    const normalizedKey = String(key || '').toLowerCase();
    const compressionControlNote = (normalizedKey === 'compress_layer' || normalizedKey.startsWith('compress_layer_'))
      ? ' Peer client settings control whether a peer connection uses compression; peer servers expose compression only for activated peer rows and do not need mirrored client values.'
      : '';
    const description = `${item.description || '(no description)'}${compressionControlNote}`;
    return `
      <tr data-config-row="${key}">
        <td class="mono">${key}</td>
        <td>${description}</td>
        <td class="mono">${defaultRaw}</td>
        <td>${renderConfigValueCell(item, current)}</td>
      </tr>
    `;
  }).join('');
}

function renderConfigCard(title, rowsHtml) {
  return `
    <section class="config-section card">
      <div class="section-header compact">
        <div>
          <h3>${title}</h3>
        </div>
      </div>
      <div class="table-wrap config-table-wrap">
        <table class="conn-table config-table">
          <thead>
            <tr>
              <th>Key</th>
              <th>Description</th>
              <th>Default</th>
              <th>Value</th>
            </tr>
          </thead>
          <tbody>${rowsHtml}</tbody>
        </table>
      </div>
    </section>
  `;
}

function renderConfigSections(schema, config) {
  const root = document.getElementById('configSections');
  if (!root) return;
  const sectionNames = Object.keys(schema || {});
  if (sectionNames.length === 0) {
    root.innerHTML = '<div class="empty-state card"><p>No configuration schema available.</p></div>';
    return;
  }

  const cards = [];

  sectionNames.forEach((section) => {
    const items = schema[section] || [];
    if (items.length > 0) {
      cards.push(renderConfigCard(section, renderConfigRows(items, config)));
    }
  });

  root.innerHTML = cards.join('');
  initConfigEditors();
}

const LOG_LEVEL_OPTIONS = ['CRITICAL', 'ERROR', 'WARNING', 'INFO', 'DEBUG', 'NOTSET'];
const COMPRESS_LEVEL_OPTIONS = ['0', '1', '2', '3', '4', '5', '6', '7', '8', '9'];

function isCompressionLevelConfigSetting(key) {
  const normalizedKey = String(key || '').toLowerCase();
  return normalizedKey === 'compress_layer_level'
    || normalizedKey.endsWith('.compress_layer_level');
}

function isLogFileConfigSetting(key) {
  const normalizedKey = String(key || '').toLowerCase();
  return normalizedKey === '--log-file'
    || normalizedKey === 'log_file'
    || normalizedKey.endsWith('.--log-file')
    || normalizedKey.endsWith('.log_file');
}

function isDirectEntryConfigSetting(key) {
  const normalizedKey = String(key || '').toLowerCase();
  return normalizedKey === 'log_udp_target'
    || normalizedKey === 'log_admin_udp_target'
    || normalizedKey.endsWith('.log_udp_target')
    || normalizedKey.endsWith('.log_admin_udp_target')
    || normalizedKey === 'log_file_backup_count'
    || normalizedKey === 'log_file_max_bytes'
    || normalizedKey.endsWith('.log_file_backup_count')
    || normalizedKey.endsWith('.log_file_max_bytes');
}

function isLoggingLevelSetting(key, currentValue, defaultValue) {
  const normalizedKey = String(key || '').toLowerCase();
  if (isCompressionLevelConfigSetting(normalizedKey)) return false;
  if (isLogFileConfigSetting(normalizedKey)) return false;
  if (isDirectEntryConfigSetting(normalizedKey)) return false;
  const byName = normalizedKey === 'log'
    || normalizedKey.startsWith('log_')
    || normalizedKey.endsWith('_level');
  if (byName) return true;

  const c = typeof currentValue === 'string' ? currentValue.toUpperCase() : '';
  const d = typeof defaultValue === 'string' ? defaultValue.toUpperCase() : '';
  return LOG_LEVEL_OPTIONS.includes(c) || LOG_LEVEL_OPTIONS.includes(d);
}

function renderLogLevelSelect(key, currentValue) {
  const normalizedCurrent = String(currentValue ?? '').toUpperCase();
  const options = LOG_LEVEL_OPTIONS.map((level) => {
    const selected = level === normalizedCurrent ? ' selected' : '';
    return `<option value="${JSON.stringify(level).replace(/"/g, '&quot;')}"${selected}>${level}</option>`;
  }).join('');
  return `<select class="config-editor mono" data-config-key="${key}" autocomplete="off" data-lpignore="true" data-1p-ignore="true">${options}</select>`;
}

function renderCompressionLevelSelect(key, currentValue) {
  const normalizedCurrent = String(currentValue ?? '3');
  const values = COMPRESS_LEVEL_OPTIONS.includes(normalizedCurrent)
    ? COMPRESS_LEVEL_OPTIONS
    : [...COMPRESS_LEVEL_OPTIONS, normalizedCurrent];
  const options = values.map((level) => {
    const selected = level === normalizedCurrent ? ' selected' : '';
    return `<option value="${JSON.stringify(Number(level))}"${selected}>${level}</option>`;
  }).join('');
  return `<select class="config-editor mono" data-config-key="${key}" autocomplete="off" data-lpignore="true" data-1p-ignore="true">${options}</select>`;
}

function isBooleanConfigSetting(currentValue, defaultValue) {
  return typeof currentValue === 'boolean' || typeof defaultValue === 'boolean';
}

function renderBooleanSelect(key, currentValue) {
  const normalizedCurrent = Boolean(currentValue);
  const options = [true, false].map((value) => {
    const selected = value === normalizedCurrent ? ' selected' : '';
    return `<option value="${JSON.stringify(value)}"${selected}>${value}</option>`;
  }).join('');
  return `<select class="config-editor mono" data-config-key="${key}" autocomplete="off" data-lpignore="true" data-1p-ignore="true">${options}</select>`;
}

function renderChoiceSelect(key, currentValue, choices) {
  const allowed = Array.isArray(choices) ? choices : [];
  const fallbackChoices = allowed.some((choice) => JSON.stringify(choice) === JSON.stringify(currentValue))
    ? allowed
    : [...allowed, currentValue];
  const options = fallbackChoices.map((choice) => {
    const selected = JSON.stringify(choice) === JSON.stringify(currentValue) ? ' selected' : '';
    const value = JSON.stringify(choice).replace(/"/g, '&quot;');
    const label = typeof choice === 'string' ? choice : JSON.stringify(choice);
    return `<option value="${value}"${selected}>${label}</option>`;
  }).join('');
  return `<select class="config-editor mono" data-config-key="${key}" autocomplete="off" data-lpignore="true" data-1p-ignore="true">${options}</select>`;
}

function setConfigRowEditing(key, editing) {
  const row = document.querySelector(`[data-config-row="${CSS.escape(key)}"]`);
  if (!row) return;
  row.classList.toggle('config-row-editing', editing);
  const editorWrap = row.querySelector(`[data-config-editor-wrap="${CSS.escape(key)}"]`);
  const display = row.querySelector(`[data-config-activate="${CSS.escape(key)}"]`);
  editorWrap?.classList.toggle('hidden', !editing);
  display?.classList.toggle('hidden', editing);
  if (editing) {
    const input = row.querySelector('.config-editor:not([data-service-catalog-hidden="true"])');
    input?.focus();
    if (input?.tagName === 'TEXTAREA') {
      input.selectionStart = input.value.length;
      input.selectionEnd = input.value.length;
    }
  }
}

function setServiceEndpointMode(root, rowIndex, endpointKind, protocol) {
  const normalized = chooseProtocol({ protocol });
  root.querySelectorAll(`[data-service-net="${endpointKind}"][data-service-row="${rowIndex}"], [data-service-net-port="${endpointKind}"][data-service-row="${rowIndex}"]`)
    .forEach((el) => el.classList.toggle('hidden', normalized === 'tun'));
  root.querySelectorAll(`[data-service-tun="${endpointKind}"][data-service-row="${rowIndex}"], [data-service-tun-mtu="${endpointKind}"][data-service-row="${rowIndex}"]`)
    .forEach((el) => el.classList.toggle('hidden', normalized !== 'tun'));
}

function parseObjectField(raw, fieldLabel) {
  const text = String(raw || '').trim();
  if (!text) return null;
  let parsed;
  try {
    parsed = JSON.parse(text);
  } catch (error) {
    throw new Error(`${fieldLabel} must be valid JSON object: ${error}`);
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error(`${fieldLabel} must be a JSON object.`);
  }
  return parsed;
}

function parsePortField(raw, fieldLabel) {
  const text = String(raw || '').trim();
  if (!text) {
    throw new Error(`${fieldLabel} is required.`);
  }
  const value = Number(text);
  if (!Number.isInteger(value) || value < 1 || value > 65535) {
    throw new Error(`${fieldLabel} must be an integer in 1..65535.`);
  }
  return value;
}

function parseOptionalMtu(raw, fieldLabel) {
  const text = String(raw || '').trim();
  if (!text) return null;
  const value = Number(text);
  if (!Number.isInteger(value) || value < 1 || value > 65535) {
    throw new Error(`${fieldLabel} must be an integer in 1..65535 when provided.`);
  }
  return value;
}

function parseServiceSpecItem(itemNode, itemIndex) {
  const rowLabel = `service ${itemIndex + 1}`;
  const readValue = (field) => itemNode.querySelector(`[data-service-field="${field}"]`)?.value || '';
  const spec = {};
  const name = String(readValue('name')).trim();
  if (name) spec.name = name;

  ['listen', 'target'].forEach((endpointKind) => {
    const endpointLabel = `${rowLabel} ${endpointKind}`;
    const protocol = chooseProtocol({ protocol: readValue(`${endpointKind}.protocol`) });
    const endpoint = { protocol };
    if (protocol === 'tun') {
      const ifname = String(readValue(`${endpointKind}.ifname`)).trim();
      if (!ifname) {
        throw new Error(`${endpointLabel} ifname is required for tun protocol.`);
      }
      endpoint.ifname = ifname;
      const mtu = parseOptionalMtu(readValue(`${endpointKind}.mtu`), `${endpointLabel} mtu`);
      if (mtu != null) endpoint.mtu = mtu;
    } else {
      const addressField = endpointKind === 'listen' ? `${endpointLabel} bind` : `${endpointLabel} host`;
      const address = String(readValue(`${endpointKind}.address`)).trim();
      if (!address) {
        throw new Error(`${addressField} is required.`);
      }
      if (endpointKind === 'listen') endpoint.bind = address;
      else endpoint.host = address;
      endpoint.port = parsePortField(readValue(`${endpointKind}.port`), `${endpointLabel} port`);
    }
    spec[endpointKind] = endpoint;
  });

  const lifecycleHooks = parseObjectField(readValue('lifecycle_hooks'), `${rowLabel} lifecycle_hooks`);
  if (lifecycleHooks) spec.lifecycle_hooks = lifecycleHooks;
  const options = parseObjectField(readValue('options'), `${rowLabel} options`);
  if (options) spec.options = options;
  return spec;
}

function setServiceCatalogValidationState(key, errorMessage = '') {
  const row = document.querySelector(`[data-config-row="${CSS.escape(key)}"]`);
  if (!row) return;
  row.classList.toggle('config-row-invalid', Boolean(errorMessage));
  if (errorMessage) {
    setText('configMessage', errorMessage);
  }
}

function syncServiceCatalogEditor(key) {
  const root = document.querySelector(`[data-service-catalog-root="${CSS.escape(key)}"]`);
  const sink = document.querySelector(`.config-editor[data-config-key="${CSS.escape(key)}"][data-service-catalog-hidden="true"]`);
  if (!root || !sink) return true;

  const specs = readServiceCatalogSpecsFromSink(root, key);
  const activeItem = root.querySelector('[data-service-item]');
  const activeIndex = Number(root.querySelector(`[data-service-modal="${CSS.escape(key)}"]`)?.getAttribute('data-service-active-index') ?? -1);
  const preview = root.querySelector(`[data-service-catalog-preview="${CSS.escape(key)}"]`);
  try {
    if (activeItem && Number.isInteger(activeIndex) && activeIndex >= 0 && activeIndex < specs.length) {
      specs[activeIndex] = parseServiceSpecItem(activeItem, activeIndex);
      sink.value = JSON.stringify(specs);
    } else {
      sink.value = JSON.stringify(specs);
    }
    if (preview) preview.value = JSON.stringify(specs, null, 2);
    root.setAttribute('data-service-catalog-draft', JSON.stringify(specs));
    setServiceCatalogValidationState(key, '');
    return true;
  } catch (error) {
    setServiceCatalogValidationState(key, String(error));
    return false;
  }
}

function renderServiceCatalogItems(root, key, specs) {
  const preview = root.querySelector(`[data-service-catalog-preview="${CSS.escape(key)}"]`);
  if (preview) preview.value = JSON.stringify(sanitizeServiceSpecs(specs), null, 2);
}

function readServiceCatalogSpecsFromSink(root, key) {
  const sink = root.querySelector(`.config-editor[data-config-key="${CSS.escape(key)}"][data-service-catalog-hidden="true"]`);
  const raw = sink?.value || '[]';
  try {
    return sanitizeServiceSpecs(JSON.parse(raw));
  } catch (_error) {
    try {
      return sanitizeServiceSpecs(JSON.parse(root.getAttribute('data-service-catalog-draft') || '[]'));
    } catch (_draftError) {
      return [];
    }
  }
}

function writeServiceCatalogSpecsToSink(root, key, specs) {
  root.setAttribute('data-service-catalog-draft', JSON.stringify(sanitizeServiceSpecs(specs)));
  const sink = root.querySelector(`.config-editor[data-config-key="${CSS.escape(key)}"][data-service-catalog-hidden="true"]`);
  if (sink) sink.value = JSON.stringify(sanitizeServiceSpecs(specs));
  const preview = root.querySelector(`[data-service-catalog-preview="${CSS.escape(key)}"]`);
  if (preview) preview.value = JSON.stringify(sanitizeServiceSpecs(specs), null, 2);
}

function defaultServiceSpecDraft() {
  return {
    listen: { protocol: 'udp', bind: '0.0.0.0', port: 16667 },
    target: { protocol: 'udp', host: '127.0.0.1', port: 16666 },
  };
}

function resetServiceCatalogEditorValue(key) {
  const root = document.querySelector(`[data-service-catalog-root="${CSS.escape(key)}"]`);
  if (!root) return;
  closeServiceCatalogModal(root, key, { rerender: false });
  const current = configState.config ? configState.config[key] : [];
  const specs = sanitizeServiceSpecs(current);
  writeServiceCatalogSpecsToSink(root, key, specs);
  renderServiceCatalogItems(root, key, specs);
  initServiceCatalogEditor(root, key);
  syncServiceCatalogEditor(key);
}

function closeServiceCatalogModal(root, key, { rerender = true, syncBeforeClose = true } = {}) {
  const modal = root.querySelector(`[data-service-modal="${CSS.escape(key)}"]`);
  if (!modal) return;
  if (syncBeforeClose && !syncServiceCatalogEditor(key)) return;
  modal.classList.add('hidden');
  modal.removeAttribute('data-service-active-index');
  modal.innerHTML = '';
  if (rerender) {
    const specs = readServiceCatalogSpecsFromSink(root, key);
    renderServiceCatalogItems(root, key, specs);
    initServiceCatalogEditor(root, key);
    refreshConfigPreview(key);
  }
}

function renderServiceCatalogModal(root, key, activeIndex) {
  const modal = root.querySelector(`[data-service-modal="${CSS.escape(key)}"]`);
  if (!modal) return;
  let specs = readServiceCatalogSpecsFromSink(root, key);
  if (!specs.length) {
    specs = [defaultServiceSpecDraft()];
    writeServiceCatalogSpecsToSink(root, key, specs);
    refreshConfigPreview(key);
  }
  const clampedIndex = Math.max(0, Math.min(Number(activeIndex) || 0, specs.length - 1));
  const spec = specs[clampedIndex];
  const serviceName = String(spec.name || '').trim() || `Service ${clampedIndex + 1}`;
  const keyAttr = escapeHtml(key);
  modal.setAttribute('data-service-active-index', String(clampedIndex));
  modal.classList.remove('hidden');
  modal.innerHTML = `
    <div class="service-modal-backdrop" data-service-close="${keyAttr}"></div>
    <section class="service-modal-card card">
      <div class="service-modal-header">
        <div>
          <p class="service-modal-eyebrow">${escapeHtml(key)} · ${clampedIndex + 1} of ${specs.length}</p>
          <h3>Edit ${escapeHtml(serviceName)}</h3>
        </div>
        <div class="service-modal-header-actions">
          <button class="btn btn-secondary" type="button" data-service-add-modal="${keyAttr}">Add service</button>
          <button class="btn btn-secondary service-modal-close" type="button" data-service-close="${keyAttr}">Close</button>
        </div>
      </div>
      <div class="service-modal-body">
        ${renderServiceCatalogItemHtml(spec, clampedIndex)}
      </div>
      <div class="service-modal-footer">
        <button class="btn btn-secondary" type="button" data-service-prev="${keyAttr}"${clampedIndex <= 0 ? ' disabled' : ''}>Left</button>
        <button class="btn btn-secondary" type="button" data-service-next="${keyAttr}"${clampedIndex >= specs.length - 1 ? ' disabled' : ''}>Right</button>
      </div>
    </section>
  `;
  initServiceCatalogEditor(root, key);
  const firstInput = modal.querySelector('.service-editor-input');
  firstInput?.focus();
}

function initServiceCatalogEditor(root, key) {
  const bindItemHandlers = () => {
    Array.from(root.querySelectorAll('[data-service-item]')).forEach((itemNode) => {
      const rowIndex = Number(itemNode.getAttribute('data-service-item'));
      ['listen', 'target'].forEach((endpointKind) => {
        const protocolInput = itemNode.querySelector(`[data-service-field="${endpointKind}.protocol"]`);
        if (!protocolInput) return;
        setServiceEndpointMode(root, rowIndex, endpointKind, protocolInput.value);
        protocolInput.addEventListener('change', () => {
          setServiceEndpointMode(root, rowIndex, endpointKind, protocolInput.value);
          syncServiceCatalogEditor(key);
          refreshConfigPreview(key);
        });
      });
      itemNode.querySelectorAll('.service-editor-input').forEach((input) => {
        input.addEventListener('input', () => {
          syncServiceCatalogEditor(key);
          refreshConfigPreview(key);
        });
        input.addEventListener('change', () => {
          syncServiceCatalogEditor(key);
          refreshConfigPreview(key);
        });
      });
      const removeBtn = itemNode.querySelector('[data-service-remove]');
      removeBtn?.addEventListener('click', () => {
        const specs = readServiceCatalogSpecsFromSink(root, key);
        specs.splice(rowIndex, 1);
        writeServiceCatalogSpecsToSink(root, key, specs);
        renderServiceCatalogItems(root, key, specs);
        refreshConfigPreview(key);
        if (specs.length) {
          renderServiceCatalogModal(root, key, Math.min(rowIndex, specs.length - 1));
          syncServiceCatalogEditor(key);
        } else {
          closeServiceCatalogModal(root, key, { rerender: false, syncBeforeClose: false });
          initServiceCatalogEditor(root, key);
          syncServiceCatalogEditor(key);
        }
      });
    });
  };

  const preview = root.querySelector(`[data-service-catalog-preview="${CSS.escape(key)}"]`);
  if (preview) {
    preview.onclick = () => renderServiceCatalogModal(root, key, 0);
    preview.onfocus = () => renderServiceCatalogModal(root, key, 0);
  }

  const addService = () => {
      const specs = readServiceCatalogSpecsFromSink(root, key);
      specs.push(defaultServiceSpecDraft());
      writeServiceCatalogSpecsToSink(root, key, specs);
      renderServiceCatalogItems(root, key, specs);
      initServiceCatalogEditor(root, key);
      syncServiceCatalogEditor(key);
      refreshConfigPreview(key);
      renderServiceCatalogModal(root, key, specs.length - 1);
  };

  const addModalBtn = root.querySelector(`[data-service-add-modal="${CSS.escape(key)}"]`);
  if (addModalBtn) {
    addModalBtn.onclick = addService;
  }

  root.querySelectorAll(`[data-service-close="${CSS.escape(key)}"]`).forEach((button) => {
    button.onclick = () => closeServiceCatalogModal(root, key);
  });

  const prevBtn = root.querySelector(`[data-service-prev="${CSS.escape(key)}"]`);
  if (prevBtn) {
    prevBtn.onclick = () => {
      if (!syncServiceCatalogEditor(key)) return;
      const current = Number(root.querySelector(`[data-service-modal="${CSS.escape(key)}"]`)?.getAttribute('data-service-active-index') ?? 0);
      renderServiceCatalogModal(root, key, current - 1);
      refreshConfigPreview(key);
    };
  }

  const nextBtn = root.querySelector(`[data-service-next="${CSS.escape(key)}"]`);
  if (nextBtn) {
    nextBtn.onclick = () => {
      if (!syncServiceCatalogEditor(key)) return;
      const current = Number(root.querySelector(`[data-service-modal="${CSS.escape(key)}"]`)?.getAttribute('data-service-active-index') ?? 0);
      renderServiceCatalogModal(root, key, current + 1);
      refreshConfigPreview(key);
    };
  }

  const removeActiveBtn = root.querySelector(`[data-service-remove-active="${CSS.escape(key)}"]`);
  if (removeActiveBtn) {
    removeActiveBtn.onclick = () => {
      const modal = root.querySelector(`[data-service-modal="${CSS.escape(key)}"]`);
      const current = Number(modal?.getAttribute('data-service-active-index') ?? -1);
      const specs = readServiceCatalogSpecsFromSink(root, key);
      if (current >= 0 && current < specs.length) specs.splice(current, 1);
      writeServiceCatalogSpecsToSink(root, key, specs);
      renderServiceCatalogItems(root, key, specs);
      refreshConfigPreview(key);
      if (specs.length) {
        renderServiceCatalogModal(root, key, Math.min(current, specs.length - 1));
      } else {
        closeServiceCatalogModal(root, key);
      }
    };
  }

  bindItemHandlers();
}

function initServiceCatalogEditors() {
  document.querySelectorAll('[data-service-catalog-root]').forEach((root) => {
    const key = root.getAttribute('data-service-catalog-root');
    if (!key) return;
    initServiceCatalogEditor(root, key);
    syncServiceCatalogEditor(key);
  });
}

function syncAllServiceCatalogEditors() {
  let ok = true;
  document.querySelectorAll('[data-service-catalog-root]').forEach((root) => {
    const key = root.getAttribute('data-service-catalog-root');
    if (!key) return;
    if (!syncServiceCatalogEditor(key)) ok = false;
    refreshConfigPreview(key);
  });
  return ok;
}

function resetConfigEditorValue(key) {
  if (isServiceCatalogConfigSetting(key)) {
    resetServiceCatalogEditorValue(key);
    return;
  }
  const input = document.querySelector(`.config-editor[data-config-key="${CSS.escape(key)}"]`);
  if (!input) return;
  const isSecret = input.getAttribute('data-secret') === 'true';
  if (isSecret) {
    input.value = '';
    return;
  }
  input.value = configValueToEditor(configState.config ? configState.config[key] : null);
}

function refreshConfigPreview(key) {
  const preview = document.querySelector(`[data-config-preview="${CSS.escape(key)}"]`);
  const input = document.querySelector(`.config-editor[data-config-key="${CSS.escape(key)}"]`);
  const row = document.querySelector(`[data-config-row="${CSS.escape(key)}"]`);
  if (!preview || !input || !row) return;

  const isSecret = input.getAttribute('data-secret') === 'true';
  if (isSecret) {
    const dirty = Boolean(input.value);
    preview.textContent = dirty ? 'updated' : 'hidden';
    preview.title = dirty ? 'updated' : 'hidden';
    row.classList.toggle('config-row-dirty', dirty);
    return;
  }

  const raw = input.value || '';
  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch (_err) {
    preview.textContent = raw || '(invalid JSON)';
    preview.title = raw || '(invalid JSON)';
    row.classList.add('config-row-invalid');
    row.classList.remove('config-row-dirty');
    return;
  }

  const previewText = configValueToPreview(parsed);
  const current = configState.config ? configState.config[key] : undefined;
  const dirty = JSON.stringify(parsed) !== JSON.stringify(current);
  preview.textContent = previewText;
  preview.title = previewText;
  row.classList.toggle('config-row-dirty', dirty);
  row.classList.remove('config-row-invalid');
}

function initConfigEditors() {
  initServiceCatalogEditors();

  document.querySelectorAll('[data-config-activate]').forEach((button) => {
    button.addEventListener('click', () => {
      const key = button.getAttribute('data-config-activate');
      if (key) setConfigRowEditing(key, true);
    });
  });

  document.querySelectorAll('[data-config-cancel]').forEach((button) => {
    button.addEventListener('click', () => {
      const key = button.getAttribute('data-config-cancel');
      if (!key) return;
      resetConfigEditorValue(key);
      refreshConfigPreview(key);
      setConfigRowEditing(key, false);
    });
  });

  document.querySelectorAll('[data-config-reveal-secret]').forEach((button) => {
    button.addEventListener('click', async () => {
      const key = button.getAttribute('data-config-reveal-secret');
      if (key === 'secure_link_psk') {
        await revealSecureLinkPsk();
      }
    });
  });

  document.querySelectorAll('.config-editor[data-config-key]').forEach((input) => {
    if (input.getAttribute('data-service-catalog-hidden') === 'true') {
      return;
    }
    const key = input.getAttribute('data-config-key');
    if (!key) return;
    const onInput = () => refreshConfigPreview(key);
    input.addEventListener('input', onInput);
    input.addEventListener('change', onInput);
    input.addEventListener('keydown', (event) => {
      if (event.key === 'Escape') {
        event.preventDefault();
        resetConfigEditorValue(key);
        refreshConfigPreview(key);
        setConfigRowEditing(key, false);
      }
    });
    if (input.tagName !== 'SELECT') {
      input.addEventListener('blur', () => {
        window.setTimeout(() => {
          const row = document.querySelector(`[data-config-row="${CSS.escape(key)}"]`);
          if (!row) return;
          if (row.contains(document.activeElement)) return;
          setConfigRowEditing(key, false);
        }, 0);
      });
    }
    refreshConfigPreview(key);
  });
}

async function loadLogs() {
  try {
    const r = await apiFetch('/api/logs?limit=500', { cache: 'no-store' });
    if (!r.ok) throw new Error('HTTP ' + r.status);
    const j = await r.json();
    const lines = Array.isArray(j.lines) ? j.lines : [];
    const box = document.getElementById('debugLogs');
    if (box) box.textContent = lines.join('\n');
  } catch (e) {
    const box = document.getElementById('debugLogs');
    if (box) box.textContent = 'debug logs load failed: ' + e;
  }
}

function initTabs() {
  const tabs = document.querySelectorAll('.nav-tab');
  const panels = document.querySelectorAll('.tab-panel');
  tabs.forEach((tab) => {
    tab.addEventListener('click', () => {
      const target = tab.dataset.tab;
      tabs.forEach((t) => t.classList.toggle('active', t === tab));
      panels.forEach((p) => p.classList.toggle('active', p.id === `tab-${target}`));
      updateLiveSubscriptions();
      if (!isApiEnabled()) return;
      if (target === 'status' && !liveState.connected) {
        loadPeers();
      }
      if (target === 'connections' && !liveState.connected) {
        loadConnections();
      }
      if (target === 'proxy') {
        loadProxy();
      }
      if (target === 'telemetry') {
        loadStatus();
      }
      if (target === 'tun-routing' && !liveState.connected) {
        loadTunRouting();
      }
      if (target === 'misc' && !liveState.connected) {
        loadMeta();
      }
    });
  });
}

function buildLiveWsUrl() {
  const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
  return `${proto}//${window.location.host}/api/live`;
}

function currentLiveTopics() {
  const topics = ['status'];
  if (isTabActive('status')) {
    topics.push('connections', 'peers');
  }
  if (isTabActive('connections')) {
    topics.push('connections');
  }
  if (isTabActive('proxy')) {
    topics.push('status');
  }
  if (isTabActive('telemetry')) {
    topics.push('status');
  }
  if (isTabActive('tun-routing')) {
    topics.push('tun_routing');
  }
  if (isTabActive('misc')) {
    topics.push('meta');
  }
  return topics;
}

function sendLiveMessage(obj) {
  const socket = liveState.socket;
  if (!socket || socket.readyState !== window.WebSocket.OPEN) return;
  socket.send(JSON.stringify(obj));
}

function updateLiveSubscriptions() {
  if (!liveState.connected) return;
  const activeTabs = [];
  if (isTabActive('status')) activeTabs.push('status');
  if (isTabActive('connections')) activeTabs.push('connections');
  if (isTabActive('proxy')) activeTabs.push('proxy');
  if (isTabActive('tun-routing')) activeTabs.push('tun-routing');
  if (isTabActive('misc')) activeTabs.push('misc');
  sendLiveMessage({
    subscribe: currentLiveTopics(),
    active_tabs: activeTabs,
  });
}

function stopHttpPollingFallback() {
  if (!liveState.pollingStarted) return;
  liveState.pollingStops.forEach((stop) => {
    try {
      stop();
    } catch (e) {
      console.error('poll stop failed', e);
    }
  });
  liveState.pollingStops = [];
  liveState.pollingStarted = false;
}

function startHttpPollingFallback() {
  if (liveState.pollingStarted) return;
  liveState.pollingStarted = true;
  liveState.pollingStops = [
    startPolling(loadStatus, 1000),
    startPolling(async () => {
      if (!isTabActive('status') && !isTabActive('connections')) return;
      await loadConnections();
    }, 1000),
    startPolling(async () => {
      if (!isTabActive('proxy')) return;
      await loadProxy();
    }, 1000),
    startPolling(async () => {
      if (!isTabActive('telemetry')) return;
      await loadStatus();
    }, 1000),
    startPolling(async () => {
      if (!isTabActive('status')) return;
      await loadPeers();
    }, 1000),
    startPolling(async () => {
      if (!isTabActive('tun-routing')) return;
      await loadTunRouting();
    }, 1000),
    startPolling(async () => {
      if (!isTabActive('misc')) return;
      await loadMeta();
    }, 5000),
  ];
}

function scheduleLiveReconnect(delayMs = 1500) {
  if (liveState.reconnectTimerId || !isApiEnabled()) return;
  liveState.reconnectTimerId = window.setTimeout(() => {
    liveState.reconnectTimerId = null;
    connectLiveUpdates();
  }, delayMs);
}

function handleLiveMessage(event) {
  let msg;
  try {
    msg = JSON.parse(String(event.data || '{}'));
  } catch (e) {
    console.error('live message parse failed', e);
    return;
  }
  if (msg.type === 'status') {
    applyStatusDoc(msg.data || {});
    return;
  }
  if (msg.type === 'connections') {
    applyConnectionsDoc(msg.data || {});
    return;
  }
  if (msg.type === 'peers') {
    applyPeersDoc(msg.data || {});
    return;
  }
  if (msg.type === 'tun_routing') {
    applyTunRoutingDoc(msg.data || {});
    return;
  }
  if (msg.type === 'meta') {
    applyMetaDoc(msg.data || {});
  }
}

function connectLiveUpdates() {
  if (!window.WebSocket) {
    startHttpPollingFallback();
    return;
  }
  const existing = liveState.socket;
  if (existing && (existing.readyState === window.WebSocket.OPEN || existing.readyState === window.WebSocket.CONNECTING)) {
    return;
  }
  try {
    const socket = new window.WebSocket(buildLiveWsUrl());
    liveState.socket = socket;
    socket.addEventListener('open', () => {
      liveState.connected = true;
      stopHttpPollingFallback();
      updateLiveSubscriptions();
      sendLiveMessage({ request: currentLiveTopics() });
    });
    socket.addEventListener('message', handleLiveMessage);
    socket.addEventListener('close', async () => {
      liveState.connected = false;
      if (liveState.socket === socket) {
        liveState.socket = null;
      }
      startHttpPollingFallback();
      try {
        await refreshAuthState();
      } catch (_err) {
        handleAuthRequired('Session expired. Please sign in again.');
      }
      scheduleLiveReconnect();
    });
    socket.addEventListener('error', (e) => {
      console.error('live socket failed', e);
    });
  } catch (e) {
    console.error('live socket init failed', e);
    startHttpPollingFallback();
  }
}

async function loginAdmin(event) {
  event?.preventDefault();
  const username = (document.getElementById('authUsername')?.value || '').trim();
  const password = document.getElementById('authPassword')?.value || '';
  if (!username || !password) {
    setAuthMessage('Username and password are required.');
    return;
  }
  setAuthMessage('Authenticating...', true);
  try {
    const challengeResp = await apiFetch('/api/auth/challenge', { cache: 'no-store', authRequest: true });
    if (!challengeResp.ok) throw new Error('HTTP ' + challengeResp.status);
    const challenge = await challengeResp.json();
    if (!challenge.auth_required) {
      authState.required = false;
      authState.authenticated = true;
      authState.username = username;
      updateAuthUi();
      await startAdminApp();
      return;
    }
    const proof = await sha256Hex(`${String(challenge.seed || '')}:${username}:${password}`);
    const loginResp = await apiFetch('/api/auth/login', {
      method: 'POST',
      authRequest: true,
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        challenge_id: String(challenge.challenge_id || ''),
        proof,
      }),
    });
    const loginDoc = await loginResp.json();
    if (!loginResp.ok || !loginDoc.ok) {
      throw new Error(loginDoc.error || `HTTP ${loginResp.status}`);
    }
    document.getElementById('authPassword').value = '';
    authState.required = true;
    authState.authenticated = true;
    authState.username = username;
    updateAuthUi();
    setAuthMessage('');
    await startAdminApp();
  } catch (e) {
    handleAuthRequired(`Login failed: ${e}`);
  }
}

async function logoutAdmin() {
  try {
    await apiFetch('/api/auth/logout', { method: 'POST', authRequest: true });
  } catch (e) {
    console.error('logout failed', e);
  }
  if (liveState.reconnectTimerId) {
    window.clearTimeout(liveState.reconnectTimerId);
    liveState.reconnectTimerId = null;
  }
  if (liveState.socket) {
    liveState.socket.close();
    liveState.socket = null;
  }
  liveState.connected = false;
  startHttpPollingFallback();
  updateTunRoutingRefreshLoop();
  authState.authenticated = false;
  authState.username = '';
  updateAuthUi();
  setAuthMessage('Signed out.');
}

async function startAdminApp() {
  if (!authState.appStarted) {
    authState.appStarted = true;
    loadStatus();
    loadConnections();
    loadPeers();
    loadProxy();
    loadTunRouting();
    loadMeta();
    loadConfig();
    startHttpPollingFallback();
    connectLiveUpdates();
    updateTunRoutingRefreshLoop();
    return;
  }
  connectLiveUpdates();
  updateTunRoutingRefreshLoop();
  if (isTabActive('status')) {
    await loadStatus();
    if (!liveState.connected) {
      await loadPeers();
    }
    return;
  }
  if (isTabActive('connections') && !liveState.connected) {
    await loadConnections();
    return;
  }
  if (isTabActive('proxy')) {
    await loadProxy();
    return;
  }
  if (isTabActive('tun-routing') && !liveState.connected) {
    await loadTunRouting();
    return;
  }
  if (isTabActive('configuration')) {
    await loadConfig();
    return;
  }
  if (isTabActive('misc') && !liveState.connected) {
    await loadMeta();
  }
}

async function bootstrapAdmin() {
  try {
    await refreshAuthState();
  } catch (e) {
    handleAuthRequired(`Authentication check failed: ${e}`);
    return;
  }
  if (isApiEnabled()) {
    await startAdminApp();
  } else {
    setAuthMessage('Authentication required.');
  }
}

function initMetaToggle() {
  const btn = document.getElementById('toggleMetaBtn');
  const meta = document.getElementById('meta');
  if (!btn || !meta) return;
  btn.addEventListener('click', () => {
    meta.classList.toggle('collapsed');
  });
}

document.getElementById('restartBtn').addEventListener('click', restart);
document.getElementById('tunRoutingToggleBtn')?.addEventListener('click', toggleTunRoutingEnabled);
document.getElementById('tunHelperRepairBtn')?.addEventListener('click', repairTunHelperState);
document.getElementById('logoutBtn')?.addEventListener('click', logoutAdmin);
document.getElementById('exitBtn')?.addEventListener('click', exitProgram);
document.getElementById('secureLinkReloadRevocationBtn')?.addEventListener('click', () => requestSecureLinkReload('revocation'));
document.getElementById('secureLinkReloadIdentityBtn')?.addEventListener('click', () => requestSecureLinkReload('local_identity'));
document.getElementById('secureLinkReloadAllBtn')?.addEventListener('click', () => requestSecureLinkReload('all'));
document.getElementById('configReloadBtn')?.addEventListener('click', loadConfig);
document.getElementById('configSaveBtn')?.addEventListener('click', saveConfig);
document.getElementById('configGateForm')?.addEventListener('submit', async (event) => {
  event.preventDefault();
  const passwordInput = document.getElementById('configGatePassword');
  const password = String(passwordInput?.value || '');
  if (!password) {
    setConfigGateMessage('Password is required.');
    return;
  }
  if (configGateState.onSubmit) {
    const shouldClose = await configGateState.onSubmit(password);
    if (shouldClose) closeConfigGate(password);
    return;
  }
  closeConfigGate(password);
});
document.getElementById('configGateCancelBtn')?.addEventListener('click', () => {
  setConfigGateMessage('');
  closeConfigGate(null);
});
document.getElementById('logsReloadBtn')?.addEventListener('click', loadLogs);
document.getElementById('openSecurityAdvisorBtn')?.addEventListener('click', () => {
  if (!uiState.statusDoc) return;
  renderSecurityAdvisorMarkup(uiState.statusDoc, 'securityAdvisorGateFindings', 'securityAdvisorGateSummary');
  openSecurityAdvisorGate();
});
document.getElementById('homeOpenStatusOnStartup')?.addEventListener('change', toggleOpenStatusOnStartup);
document.getElementById('openSetupAssistantBtn')?.addEventListener('click', openSetupAssistantGate);
document.getElementById('setupAssistantCloseBtnTop')?.addEventListener('click', closeSetupAssistantGate);
document.getElementById('setupAssistantManualBtn')?.addEventListener('click', openManualSetupGate);
document.getElementById('manualSetupCloseBtnTop')?.addEventListener('click', closeManualSetupGate);
document.getElementById('openTokenGeneratorBtn')?.addEventListener('click', openTokenGeneratorGate);
document.getElementById('tokenGeneratorCloseBtnTop')?.addEventListener('click', closeTokenGeneratorGate);
document.getElementById('onboardingModeAdvancedBtn')?.addEventListener('click', () => setOnboardingMode('advanced'));
document.getElementById('setupAssistantBackBtn')?.addEventListener('click', () => {
  const step = Number(uiState.onboarding.setupStep || 1);
  if (step > 1) setSetupAssistantStep(step - 1);
});
document.getElementById('setupAssistantNextBtn')?.addEventListener('click', async () => {
  const step = Number(uiState.onboarding.setupStep || 1);
  if (step === 1) {
    setSetupAssistantStep(2);
    return;
  }
  if (step === 2) {
    const credState = getOnboardingAdminCredentialState();
    if (credState.hasAnyTypedCredPart && !credState.hasTypedCreds) {
      setOnboardingMessage('Set both admin username and password, or leave both empty.');
      return;
    }
    if (credState.hasTypedCreds || credState.reuseExisting) {
      setSetupAssistantStep(4);
      return;
    }
    renderSetupAssistantRecommendation();
    setSetupAssistantStep(3);
    return;
  }
  if (step === 3) {
    setSetupAssistantStep(4);
    return;
  }
  if (step === 4) {
    await setupAssistantNextFromToken();
    return;
  }
  await applyOnboardingInvite();
});
document.getElementById('manualSetupBackBtn')?.addEventListener('click', () => {
  const sequence = manualSetupSequence();
  const index = sequence.indexOf(uiState.onboarding.manualStep || sequence[0]);
  if (index > 0) {
    setManualSetupStep(sequence[index - 1]);
  }
});
document.getElementById('manualSetupNextBtn')?.addEventListener('click', async () => {
  const current = uiState.onboarding.manualStep || 'guided-role';
  if (current === 'guided-role') {
    syncManualSetupFormUi({ applyDefaults: true });
    setManualSetupStep('guided-protocol');
    return;
  }
  if (current === 'guided-protocol') {
    syncManualSetupFormUi({ applyDefaults: true });
    setManualSetupStep('guided-params');
    return;
  }
  if (current === 'guided-params') {
    syncManualSetupFormUi({ applyDefaults: false });
    if (!manualSetupNeedsSpecificsStep()) {
      if (!renderManualSetupReview()) return;
      setManualSetupStep('review');
      return;
    }
    setManualSetupStep('guided-specifics');
    return;
  }
  if (current === 'guided-specifics') {
    if (!renderManualSetupReview()) return;
    setManualSetupStep('review');
    return;
  }
  await applyManualSetup();
});
document.getElementById('tokenGeneratorBackBtn')?.addEventListener('click', () => {
  const step = Number(uiState.onboarding.tokenStep || 1);
  if (step > 1) setTokenGeneratorStep(step - 1);
});
document.getElementById('tokenGeneratorNextBtn')?.addEventListener('click', async () => {
  const step = Number(uiState.onboarding.tokenStep || 1);
  if (step === 1) {
    setTokenGeneratorStep(2);
    return;
  }
  if (step === 2) {
    const selected = String(document.getElementById('onboardingConnectionSelect')?.value || '').trim();
    if (!selected) {
      setOnboardingMessage('Select a connection profile before continuing.');
      return;
    }
    if (!getTokenGeneratorAdminName()) {
      setOnboardingMessage('Enter the name to include in the invite token before continuing.');
      document.getElementById('onboardingTokenAdminName')?.focus();
      return;
    }
    setTokenGeneratorStep(3);
    return;
  }
  if (step === 3) {
    try {
      uiState.onboarding.tokenTunRoutingDraft = readTokenTunRoutingForm();
    } catch (error) {
      setOnboardingMessage(`TUN routing definition is invalid: ${error}`);
      return;
    }
    setTokenGeneratorStep(4);
    return;
  }
  if (step === 4) {
    try {
      uiState.onboarding.ownServersDraft = readOnboardingSpecsFromDom('own');
    } catch (error) {
      setOnboardingMessage(`Own service definition is invalid: ${error}`);
      return;
    }
    setTokenGeneratorStep(5);
    return;
  }
  if (step === 5) {
    try {
      uiState.onboarding.remoteServersDraft = readOnboardingSpecsFromDom('remote');
    } catch (error) {
      setOnboardingMessage(`Remote service definition is invalid: ${error}`);
      return;
    }
    setTokenGeneratorStep(6);
    return;
  }
  await generateOnboardingInvite();
});
document.getElementById('onboardingAdminExposure')?.addEventListener('change', () => {
  if (uiState.onboarding.setupStep === 3) renderSetupAssistantRecommendation();
});
document.getElementById('onboardingAdminUser')?.addEventListener('input', () => {
  syncOnboardingAdminCredentialUi();
  if (uiState.onboarding.setupStep === 3) renderSetupAssistantRecommendation();
});
document.getElementById('onboardingAdminPass')?.addEventListener('input', () => {
  syncOnboardingAdminCredentialUi();
  if (uiState.onboarding.setupStep === 3) renderSetupAssistantRecommendation();
});
document.getElementById('manualSetupRole')?.addEventListener('change', () => {
  uiState.onboarding.manualRole = getManualSetupRole();
  syncManualSetupFormUi({ applyDefaults: true });
});
document.getElementById('manualSetupProtocol')?.addEventListener('change', () => {
  uiState.onboarding.manualProtocol = getManualSetupProtocol();
  syncManualSetupFormUi({ applyDefaults: true });
});
document.getElementById('onboardingLoadServicesBtn')?.addEventListener('click', onboardingLoadServicesFromConfig);
document.getElementById('onboardingApplyBlueprintBtn')?.addEventListener('click', applyOnboardingBlueprint);
document.getElementById('onboardingCopyInviteBtn')?.addEventListener('click', copyOnboardingInvite);
document.getElementById('onboardingAddOwnServiceBtn')?.addEventListener('click', () => addOnboardingService('own'));
document.getElementById('onboardingAddRemoteServiceBtn')?.addEventListener('click', () => addOnboardingService('remote'));
document.getElementById('securityAdvisorGateDisableStartupBtn')?.addEventListener('click', disableSecurityAdvisorStartup);
document.getElementById('securityAdvisorGateCloseBtn')?.addEventListener('click', closeSecurityAdvisorGate);
document.getElementById('authForm')?.addEventListener('submit', loginAdmin);
document.getElementById('peerConnectionsBody')?.addEventListener('click', (event) => {
  const target = event.target;
  if (!(target instanceof HTMLElement)) return;
  if (target.classList.contains('peer-reconnect-btn')) {
    reconnectPeer(target.getAttribute('data-peer-id') || '', target);
    return;
  }
  if (!target.classList.contains('secure-link-rekey-btn')) return;
  requestSecureLinkRekey(target.getAttribute('data-peer-id') || '');
});
document.body?.addEventListener('click', (event) => {
  const target = event.target;
  if (!(target instanceof HTMLElement)) return;
  const tabName = target.getAttribute('data-open-tab');
  if (!tabName) return;
  if (!document.getElementById('securityAdvisorGate')?.classList.contains('hidden')) {
    closeSecurityAdvisorGate();
  }
  setActiveTab(tabName);
  if (!isApiEnabled()) return;
  if (tabName === 'configuration') {
    loadConfig();
    return;
  }
  if (tabName === 'status' && !liveState.connected) {
    loadStatus();
    loadPeers();
    return;
  }
  if (tabName === 'connections' && !liveState.connected) {
    loadConnections();
    return;
  }
  if (tabName === 'tun-routing' && !liveState.connected) {
    loadTunRouting();
    return;
  }
  if (tabName === 'misc' && !liveState.connected) {
    loadMeta();
  }
});
initTabs();
initMetaToggle();
updateAuthUi();
bootstrapAdmin();
  if (title) title.textContent = 'secure_link_psk';
  if (copy) copy.textContent = 'This value was decrypted locally and will disappear when you close this popup.';
