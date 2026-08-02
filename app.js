const state = { source: null, started: null, interval: null, captureId: null, status: null, packets: 0, bytes: 0, endpoint: null, preview: false };
const $ = (selector) => document.querySelector(selector);
const cards = $('#capture-cards');
const monitor = $('#monitor-panel');
const message = $('#message');
const consent = $('#consent-modal');
let requestedSource = null;

function formatBytes(bytes) {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

function notify(text, type = 'info') {
  message.innerHTML = `<div class="notice" style="margin:0 0 18px;color:${type === 'error' ? 'var(--danger)' : 'var(--yellow)'}">${text}</div>`;
}

function renderMonitor() {
  const elapsed = state.started ? Math.max(0, Math.floor((Date.now() - state.started) / 1000)) : 0;
  const preview = state.preview;
  const stateLabel = preview ? 'PREVIEW' : state.status === 'running' ? 'MONITORING' : (state.status || 'STOPPED').toUpperCase();
  const endpoint = state.endpoint ? `<p class="description" style="margin-bottom:0">Latest endpoint: <strong>${state.endpoint.ip}:${state.endpoint.port}</strong> (${state.endpoint.protocol}). Open Map to geolocate this infrastructure endpoint.</p>` : `<p class="description" style="margin-bottom:0">${preview ? 'Example endpoint is available on the Map tab.' : 'Waiting for packets from the local capture service. Keep WhatsApp Web open and verify Npcap, Scapy, and Administrator permission.'}</p>`;
  // If STUN/TURN was observed, show a short privacy hint to the operator
  let endpointHint = '';
  if (state.endpoint && state.endpoint.protocol && state.endpoint.protocol.toLowerCase().includes('stun')) {
    endpointHint = `<p class="description" style="margin-top:8px;color:var(--muted)">Observation: STUN/TURN traffic detected — this can indicate WebRTC negotiation and potential peer-to-peer IP exposure.</p>`;
  }
  // Always remind operator about WhatsApp Web and infrastructure vs person mapping
  const infraNote = `<p class="description" style="margin-top:8px;color:var(--muted)">Keep WhatsApp Web open on this computer while monitoring. Endpoint locations identify infrastructure, not a person.</p>`;
  monitor.innerHTML = `<div class="monitor-head"><div><h2>${preview ? 'Metadata Layout Preview' : 'WhatsApp Web Monitor Active'}</h2><p>Authorized local-device connection metadata only</p></div><span class="status">● ${stateLabel}</span></div><div class="metrics"><div class="metric"><small>Session duration</small><strong>${elapsed}s</strong></div><div class="metric"><small>Packets observed</small><strong>${state.packets}</strong></div><div class="metric"><small>Data observed</small><strong>${formatBytes(state.bytes)}</strong></div></div>${endpoint}${endpointHint}${infraNote}<button class="button secondary" id="stop-monitor" style="margin-top:16px">Stop monitor</button>`;
  // Append routing info if present
  if (state.routing) {
    const routingEl = document.createElement('div');
    routingEl.style.marginTop = '8px';
    routingEl.style.opacity = '0.9';
    routingEl.innerHTML = `<small>Routing: <strong>${state.routing.toUpperCase()}</strong></small>`;
    monitor.appendChild(routingEl);
  }
  monitor.classList.remove('hidden');
  cards.classList.add('hidden');
  $('#stop-monitor').onclick = stopMonitor;
}

async function startMonitor(source) {
  message.innerHTML = '';
  try {
    const routing = (document.getElementById('routing-select') || { value: 'p2p' }).value || 'p2p';
    const response = await fetch('/api/monitor/start', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ routing }) });
    const result = await response.json();
    if (!response.ok) throw new Error(result.error || 'Could not start the local capture service.');
    Object.assign(state, { source, started: Date.now(), captureId: result.id, status: 'running', packets: 0, bytes: 0, endpoint: null, preview: false, routing: result.routing || routing });
    renderMonitor();
    state.interval = window.setInterval(pollMonitor, 1000);
  } catch (error) {
    notify(`Capture did not start: ${error.message}`, 'error');
  }
}

async function pollMonitor() {
  try {
    const response = await fetch(`/api/monitor/status/${state.captureId}`);
    const result = await response.json();
    if (!response.ok) throw new Error(result.error || 'Status request failed.');
    state.status = result.status;
    state.packets = result.packets;
    state.bytes = result.bytes;
    if (result.endpoint) state.endpoint = result.endpoint;
    if (result.routing) state.routing = result.routing;
    renderMonitor();
    if (result.status !== 'running') {
      window.clearInterval(state.interval);
      state.interval = null;
      if (result.error) notify(`Capture stopped: ${result.error}`, 'error');
    }
  } catch (error) {
    window.clearInterval(state.interval);
    state.interval = null;
    notify(`Capture status unavailable: ${error.message}`, 'error');
  }
}

async function stopMonitor() {
  window.clearInterval(state.interval);
  if (state.captureId && !state.preview) await fetch(`/api/monitor/stop/${state.captureId}`, { method: 'POST' }).catch(() => null);
  Object.assign(state, { source: null, interval: null, captureId: null, status: 'stopped', preview: false });
  monitor.classList.add('hidden');
  cards.classList.remove('hidden');
  notify('Monitor stopped. No message content or WhatsApp account data was collected.');
}

let leafletMap = null;
let leafletMarker = null;

function renderMap() {
  const endpoint = state.endpoint;
  const mapped = endpoint?.latitude !== undefined;
  
  if (endpoint) {
    const ipInput = $('#map-ip');
    if (ipInput) ipInput.value = endpoint.ip;
  }
  
  const detailsEl = $('#map-details');
  if (detailsEl) {
    if (mapped) {
      detailsEl.innerHTML = `<strong>${endpoint.ip}</strong>: ${endpoint.city || 'Unknown city'}, ${endpoint.country || 'Unknown country'}<br/><small>ISP: ${endpoint.isp || 'n/a'} · ASN: ${endpoint.asn || 'n/a'} · Org: ${endpoint.org || 'n/a'}</small>`;
    } else if (endpoint) {
      detailsEl.innerHTML = `<strong>${endpoint.ip}</strong> (Location not mapped)`;
    } else {
      detailsEl.innerHTML = '';
    }
  }

  if ($('#map-canvas')) {
    if (!leafletMap) {
      leafletMap = L.map('map-canvas').setView([20, 0], 2);
      L.tileLayer('https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png', { maxZoom: 19, attribution: '© OpenStreetMap' }).addTo(leafletMap);
    }
    
    if (mapped) {
      if (leafletMarker) {
        leafletMarker.remove();
        leafletMarker = null;
      }
      const layers = [];
      const marker = L.marker([endpoint.latitude, endpoint.longitude]).bindPopup(`<b>${endpoint.ip}</b><br>${endpoint.city || ''} ${endpoint.country || ''}`);
      layers.push(marker);
      
      if (endpoint.accuracy) {
        const circle = L.circle([endpoint.latitude, endpoint.longitude], {
          color: 'var(--primary)',
          fillColor: 'var(--primary)',
          fillOpacity: 0.2,
          radius: endpoint.accuracy,
          weight: 2
        });
        layers.push(circle);
      }

      leafletMarker = L.featureGroup(layers).addTo(leafletMap);
      marker.openPopup();
      
      if (endpoint.accuracy) {
        leafletMap.fitBounds(leafletMarker.getBounds(), { padding: [50, 50], maxZoom: 16 });
      } else {
        leafletMap.setView([endpoint.latitude, endpoint.longitude], 14);
      }
    } else {
      if (leafletMarker) {
        leafletMarker.remove();
        leafletMarker = null;
      }
      leafletMap.setView([20, 0], 2);
    }
  }
}

function renderProviderResults() {
  const container = $('#provider-results');
  if (!container) return;
  const results = state.providerResults || [];
  if (!results.length) { container.innerHTML = ''; return; }
  const consensus = state.providerConsensus;
  const parts = [];
  if (consensus) {
    parts.push(`<div class="consensus"><strong>Consensus:</strong> ${consensus.latitude?.toFixed(4)}, ${consensus.longitude?.toFixed(4)} · Confidence: ${consensus.confidence}% (${consensus.providers.length}/${results.length} providers)</div>`);
  }
  parts.push('<div class="providers-list">');
  for (const r of results) {
    if (r.error) {
      parts.push(`<div class="provider-card error"><strong>${r.provider}</strong>: error ${escapeHtml(r.error)}</div>`);
      continue;
    }
    const res = r.result || {};
    const match = consensus && res.latitude && consensus.latitude && (Math.abs(res.latitude - consensus.latitude) <= 0.5 && Math.abs(res.longitude - consensus.longitude) <= 0.5);
    parts.push(`<div class="provider-card${match? ' match':''}"><strong>${r.provider}</strong>: ${res.city||'Unknown city'}, ${res.country||'Unknown country'}<br/><small>lat: ${res.latitude ?? 'n/a'} lon: ${res.longitude ?? 'n/a'} · ISP: ${res.isp || 'n/a'} · ASN: ${res.asn || 'n/a'} · Org: ${res.org || 'n/a'}</small></div>`);
  }
  parts.push('</div>');
  container.innerHTML = parts.join('');
}

function escapeHtml(s) { return String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;'); }

function locateCurrentDevice() {
  if (!navigator.geolocation) {
    notify('This browser does not support device location.', 'error');
    return;
  }
  const button = $('#device-location');
  button.disabled = true;
  button.textContent = 'Requesting permission…';
  navigator.geolocation.getCurrentPosition(
    (position) => {
      const { latitude, longitude, accuracy } = position.coords;
      state.endpoint = {
        ip: 'This device',
        latitude,
        longitude,
        accuracy,
        city: 'Current device location',
        country: `GPS accuracy approximately ±${Math.round(accuracy)} m`,
        isp: 'Shared with browser permission',
      };
      renderMap();
      button.disabled = false;
      button.textContent = '⌖ Use my device location';
    },
    (error) => {
      const reasons = { 1: 'Location permission was denied.', 2: 'Location is unavailable.', 3: 'Location request timed out.' };
      notify(reasons[error.code] || 'Location request failed.', 'error');
      button.disabled = false;
      button.textContent = '⌖ Use my device location';
    },
    { enableHighAccuracy: true, timeout: 15_000, maximumAge: 30_000 },
  );
}

async function locateEndpoint() {
  const ip = $('#map-ip').value.trim();
  if (!ip) return notify('Enter an authorized endpoint IP before mapping it.', 'error');
  const button = $('#map-lookup');
  button.disabled = true;
  button.textContent = 'Locating…';
  try {
    // Try ipwho.is first (no key required), fall back to ip-api.com for different coverage
    let endpointData = null;
    try {
      const response = await fetch(`https://ipwho.is/${encodeURIComponent(ip)}`);
      const result = await response.json();
      if (result && result.success) {
        endpointData = {
          ip,
          latitude: result.latitude,
          longitude: result.longitude,
          city: result.city,
          country: result.country,
          isp: result.connection?.isp || result.isp,
          asn: result.connection?.asn || null,
          org: result.connection?.org || null,
        };
      }
    } catch (err) {
      // fallthrough to next provider
    }

    if (!endpointData) {
      // Fallback to ip-api.com which often has good AS/ISP info
      const resp2 = await fetch(`http://ip-api.com/json/${encodeURIComponent(ip)}?fields=status,message,country,city,lat,lon,isp,as,org`);
      const r2 = await resp2.json();
      if (!r2 || r2.status !== 'success') throw new Error(r2?.message || 'The IP address could not be located.');
      // ip-api returns AS as a string like "AS32934 Facebook, Inc." — extract number if present
      let asn = null;
      if (r2.as) {
        const m = String(r2.as).match(/AS(\d+)/i);
        if (m) asn = Number(m[1]);
      }
      endpointData = {
        ip,
        latitude: r2.lat,
        longitude: r2.lon,
        city: r2.city,
        country: r2.country,
        isp: r2.isp || null,
        asn: asn,
        org: r2.org || null,
      };
    }

    state.endpoint = endpointData;
    renderMap();
  } catch (error) {
    notify(`Location lookup failed: ${error.message}`, 'error');
  } finally {
    button.disabled = false;
    button.textContent = 'Locate endpoint';
  }
}

document.querySelectorAll('[data-action]').forEach((button) => button.addEventListener('click', () => {
  requestedSource = button.dataset.action === 'start-web' ? 'whatsapp-web' : 'voip';
  $('#consent-check').checked = false;
  $('#confirm-monitor').disabled = true;
  consent.showModal();
}));

$('#consent-check').addEventListener('change', (event) => { $('#confirm-monitor').disabled = !event.target.checked; });
$('#confirm-monitor').addEventListener('click', (event) => { event.preventDefault(); consent.close(); startMonitor(requestedSource); });
$('#demo').addEventListener('click', () => {
  Object.assign(state, { started: Date.now() - 93_000, preview: true, status: 'preview', packets: 184, bytes: 84378, endpoint: { ip: '157.240.1.53', latitude: 37.3382, longitude: -121.8863, city: 'San Jose', country: 'United States', isp: 'Meta Platforms' } });
  renderMonitor();
});
$('#lookup').addEventListener('click', () => {
  const ip = $('#ip-input').value.trim();
  if (!ip) return notify('Enter an IP address to look up.', 'error');
  state.endpoint = { ip };
  document.querySelector('[data-tab="map"]').click();
});
$('#pcap-input').addEventListener('change', (event) => {
  const file = event.target.files[0];
  if (file) notify(`Selected ${file.name}. PCAP parsing is not yet restored in this rebuilt workspace.`, 'info');
});
document.querySelectorAll('.tab').forEach((tab) => tab.addEventListener('click', () => {
  document.querySelectorAll('.tab').forEach((item) => item.classList.toggle('active', item === tab));
  const capture = tab.dataset.tab === 'capture';
  const map = tab.dataset.tab === 'map';
  $('#capture-panel').classList.toggle('hidden', !capture);
  $('#map-panel').classList.toggle('hidden', !map);
  $('#empty-panel').classList.toggle('hidden', capture || map);
  if (map) renderMap();
  if (!capture && !map) $('#empty-title').textContent = tab.dataset.tab[0].toUpperCase() + tab.dataset.tab.slice(1);
}));
