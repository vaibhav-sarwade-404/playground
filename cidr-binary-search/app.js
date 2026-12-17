let v4Ranges = new Uint32Array(0);
let animTimer = null;
const $ = id => document.getElementById(id);

function ipv4ToUint32(s) {
  const p = s.trim().split('.');
  if (p.length !== 4) return null;
  let n = 0;
  for (let i = 0; i < 4; i++) {
    if (!/^\d+$/.test(p[i])) return null;
    const o = Number(p[i]);
    if (o < 0 || o > 255) return null;
    n = ((n << 8) | o) >>> 0;
  }
  return n;
}

function uint32ToIpv4(n) {
  return [(n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join(
    '.'
  );
}

function parseCidrEntry(e) {
  const [ipPart, prefPart] = e.includes('/') ? e.split('/') : [e, '32'];
  const ip = ipv4ToUint32(ipPart);
  if (ip === null) return null;
  const pref = Number(prefPart);
  if (!Number.isInteger(pref) || pref < 0 || pref > 32) return null;
  const mask = pref === 0 ? 0 : (~0 << (32 - pref)) >>> 0;
  const start = (ip & mask) >>> 0;
  const end = (start | (~mask >>> 0)) >>> 0;
  return [start, end];
}

function pickWorstCaseTarget(mode = 'worst-hit') {
  const total = v4Ranges.length >>> 1;
  if (total === 0) return;

  if (mode === 'last') {
    const idx = total - 1;
    const midIp =
      (v4Ranges[idx * 2] +
        ((v4Ranges[idx * 2 + 1] - v4Ranges[idx * 2]) >>> 1)) >>>
      0;
    $('targetIpInput').value = uint32ToIpv4(midIp);
    return;
  }

  // Find the index in the binary search tree that requires the maximum number of hops
  let bestIdx = total - 1;
  let maxHops = -1;
  const step = Math.max(1, Math.floor(total / 2000));
  for (let i = 0; i < total; i += step) {
    const sampleIp = v4Ranges[i * 2];
    const { hops } = lookupUint32(sampleIp);
    if (hops > maxHops) {
      maxHops = hops;
      bestIdx = i;
    }
  }

  if (mode === 'worst-miss') {
    // Pick 1 IP right after a deep leaf range (guaranteed miss at max tree depth)
    const missIp = Math.min(0xffffffff, v4Ranges[bestIdx * 2 + 1] + 1) >>> 0;
    $('targetIpInput').value = uint32ToIpv4(missIp);
  } else {
    const s = v4Ranges[bestIdx * 2];
    const e = v4Ranges[bestIdx * 2 + 1];
    const hitIp = (s + ((e - s) >>> 1)) >>> 0;
    $('targetIpInput').value = uint32ToIpv4(hitIp);
  }
}

function generateAndCompile(rawCount) {
  const count = Math.max(10, Math.min(250000, Number(rawCount) || 10000));
  $('genCountInput').value = count;
  const list = new Array(count);
  for (let i = 0; i < count; i++) {
    const a = ((i * 37 + 11) % 222) + 1;
    const b = (i * 73 + 19) % 256;
    const c = (i * 131 + 7) % 256;
    const d = (i * 19) % 256;
    const prefix = i % 7 === 0 ? 16 : i % 3 === 0 ? 24 : 32;
    list[i] =
      prefix === 32 ? `${a}.${b}.${c}.${d}` : `${a}.${b}.${c}.0/${prefix}`;
  }
  $('cidrInput').value = list.join(', ');
  compileFromText();
  pickWorstCaseTarget('worst-hit');
}

function compileFromText() {
  clearAnimation();
  const t0 = performance.now();
  const tokens = $('cidrInput')
    .value.split(/[\r\n,]+/)
    .map(s => s.trim())
    .filter(Boolean);
  const parsed = [];
  for (const tok of tokens) {
    const r = parseCidrEntry(tok);
    if (r) parsed.push(r);
  }
  parsed.sort((a, b) => a[0] - b[0]);

  const merged = [];
  for (const [start, end] of parsed) {
    const last = merged[merged.length - 1];
    if (last && start <= last[1] + 1) {
      if (end > last[1]) last[1] = end;
    } else {
      merged.push([start, end]);
    }
  }

  const buf = new Uint32Array(merged.length * 2);
  for (let i = 0; i < merged.length; i++) {
    buf[i * 2] = merged[i][0];
    buf[i * 2 + 1] = merged[i][1];
  }
  v4Ranges = buf;
  updateCompilerUI((performance.now() - t0).toFixed(2));
}

function formatBytes(b) {
  if (b < 1024) return `${b} B`;
  if (b < 1048576) return `${(b / 1024).toFixed(1)} KB`;
  return `${(b / 1048576).toFixed(2)} MB`;
}

function updateCompilerUI(ms) {
  const count = v4Ranges.length >>> 1;
  $('mRanges').textContent = count.toLocaleString();
  $('mBytes').textContent = formatBytes(v4Ranges.byteLength);
  $('mCompileTime').textContent = `${ms} ms`;
  $('mMaxHops').textContent = count > 0 ? Math.ceil(Math.log2(count + 1)) : 0;
  $('downloadBinBtn').disabled = count === 0;

  const bytes = new Uint8Array(
    v4Ranges.buffer,
    0,
    Math.min(32, v4Ranges.byteLength)
  );
  const hex = Array.from(bytes)
    .map(b => b.toString(16).padStart(2, '0'))
    .join(' ');
  $('hexPreview').textContent =
    count > 0
      ? `First ${bytes.length} bytes of ipv4.bin (Uint32 pairs):\n${hex}${v4Ranges.byteLength > 32 ? ' ...' : ''}`
      : 'No valid IPv4 CIDRs compiled.';
  renderArraySlots();
}

function renderArraySlots(st = {}) {
  const grid = $('arrayGrid');
  const total = v4Ranges.length >>> 1;
  const MAX = 250;
  $('renderNote').textContent =
    total > MAX
      ? `(Showing active window / first ${MAX} of ${total.toLocaleString()} ranges)`
      : `${total} total intervals`;

  let startIdx = 0;
  let endIdx = Math.min(total, MAX);
  if (total > MAX && st.mid !== undefined) {
    startIdx = Math.max(0, st.mid - Math.floor(MAX / 2));
    endIdx = Math.min(total, startIdx + MAX);
  }

  grid.innerHTML = '';
  for (let i = startIdx; i < endIdx; i++) {
    const s = v4Ranges[i * 2];
    const e = v4Ranges[i * 2 + 1];
    const slot = document.createElement('div');
    slot.className = 'slot';

    if (st.low !== undefined && st.high !== undefined) {
      slot.classList.add(
        i < st.low || i > st.high ? 'eliminated' : 'in-window'
      );
    }
    if (st.mid === i) slot.classList.add(st.matched ? 'matched' : 'mid');

    const ptrs = [];
    if (st.low === i) ptrs.push('<span class="ptr low">LOW</span>');
    if (st.mid === i) ptrs.push('<span class="ptr mid">MID</span>');
    if (st.high === i) ptrs.push('<span class="ptr high">HIGH</span>');

    slot.innerHTML = `
      <div class="slot-header"><span>#${i}</span><div class="pointers">${ptrs.join('')}</div></div>
      <div class="ip-range">${uint32ToIpv4(s)}</div>
      <div class="ip-range">→ ${uint32ToIpv4(e)}</div>
      <div class="uint-range">[${s} .. ${e}]</div>`;
    grid.appendChild(slot);
  }
}

function clearAnimation() {
  if (animTimer) {
    clearTimeout(animTimer);
    animTimer = null;
  }
}

function lookupUint32(target) {
  let low = 0;
  let high = (v4Ranges.length >>> 1) - 1;
  let hops = 0;
  while (low <= high) {
    hops++;
    const mid = (low + high) >>> 1;
    const base = mid << 1;
    const s = v4Ranges[base];
    const e = v4Ranges[base + 1];
    if (target < s) high = mid - 1;
    else if (target > e) low = mid + 1;
    else return { matched: true, hops };
  }
  return { matched: false, hops };
}

function benchmarkWorkerLookup(target) {
  const ITER = 10000;
  const t0 = performance.now();
  for (let r = 0; r < ITER; r++) lookupUint32(target);
  return (((performance.now() - t0) / ITER) * 1000).toFixed(3);
}

function run10kBenchmark() {
  if (v4Ranges.length === 0) {
    $('benchOutput').textContent = '⚠️ Compile or load a CIDR list first.';
    return;
  }
  const TOTAL = 10000;
  const count = v4Ranges.length >>> 1;
  const testIps = new Uint32Array(TOTAL);

  for (let i = 0; i < TOTAL; i++) {
    if (i % 2 === 0) {
      const rIdx = ((i * 2654435761) >>> 0) % count;
      const s = v4Ranges[rIdx * 2];
      const e = v4Ranges[rIdx * 2 + 1];
      testIps[i] = (s + ((e - s) >>> 1)) >>> 0;
    } else {
      testIps[i] =
        (((((i * 17 + 23) % 223) + 1) << 24) |
          (((i * 31) % 256) << 16) |
          (((i * 47) % 256) << 8) |
          ((i * 73) % 256)) >>>
        0;
    }
  }

  for (let w = 0; w < 1000; w++) lookupUint32(testIps[w % TOTAL]);

  const lats = new Float64Array(TOTAL);
  let hits = 0,
    totalHops = 0;
  const bStart = performance.now();
  for (let i = 0; i < TOTAL; i++) {
    const t0 = performance.now();
    const { matched, hops } = lookupUint32(testIps[i]);
    lats[i] = (performance.now() - t0) * 1000;
    if (matched) hits++;
    totalHops += hops;
  }
  const bMs = performance.now() - bStart;
  lats.sort();

  $('benchOutput').textContent =
    `📊 10,000 Request Benchmark (${count.toLocaleString()} CIDR ranges)\n` +
    `───────────────────────────────────────────────────────\n` +
    `Total Batch Time : ${bMs.toFixed(2)} ms  (${Math.round((TOTAL / bMs) * 1000).toLocaleString()} req/sec)\n` +
    `Matches / Misses : ${hits.toLocaleString()} hits / ${(TOTAL - hits).toLocaleString()} misses\n` +
    `Avg Search Hops  : ${(totalHops / TOTAL).toFixed(2)} comparisons per IP\n` +
    `p50 / p95 / p99  : ${lats[5000].toFixed(3)} µs  /  ${lats[9500].toFixed(3)} µs  /  ${lats[9900].toFixed(3)} µs`;
}

function runSearchAnimation() {
  clearAnimation();
  const ipStr = $('targetIpInput').value.trim();
  const target = ipv4ToUint32(ipStr);
  if (target === null || v4Ranges.length === 0) return;

  const singleUs = benchmarkWorkerLookup(target);
  const steps = [];
  let low = 0,
    high = (v4Ranges.length >>> 1) - 1,
    matchedIndex = -1;

  while (low <= high) {
    const mid = (low + high) >>> 1;
    const s = v4Ranges[mid * 2],
      e = v4Ranges[mid * 2 + 1];
    if (target < s) {
      steps.push({
        low,
        mid,
        high,
        matched: false,
        desc: `Step ${steps.length + 1}: Target < ${uint32ToIpv4(s)} at #${mid} → go LEFT (high=${mid - 1})`
      });
      high = mid - 1;
    } else if (target > e) {
      steps.push({
        low,
        mid,
        high,
        matched: false,
        desc: `Step ${steps.length + 1}: Target > ${uint32ToIpv4(e)} at #${mid} → go RIGHT (low=${mid + 1})`
      });
      low = mid + 1;
    } else {
      matchedIndex = mid;
      steps.push({
        low,
        mid,
        high,
        matched: true,
        desc: `Step ${steps.length + 1}: MATCH at #${mid}! ${uint32ToIpv4(s)} ≤ ${ipStr} ≤ ${uint32ToIpv4(e)}`
      });
      break;
    }
  }

  const logEl = $('stepLog');
  logEl.innerHTML = '';
  $('statusBanner').className = 'status-banner';
  $('statusBanner').innerHTML =
    `<span>Searching <b>${ipStr}</b>...</span><span>Real Worker speed: <b>${singleUs} µs</b></span>`;

  let idx = 0;
  function next() {
    if (idx >= steps.length) {
      if (matchedIndex !== -1) {
        const s = uint32ToIpv4(v4Ranges[matchedIndex * 2]),
          e = uint32ToIpv4(v4Ranges[matchedIndex * 2 + 1]);
        $('statusBanner').className = 'status-banner found';
        $('statusBanner').innerHTML =
          `<span>✅ <b>MATCHED</b> #${matchedIndex} (<b>${s} – ${e}</b>) in <b>${steps.length} hops</b></span><span>Worker CPU: <b>${singleUs} µs</b></span>`;
      } else {
        renderArraySlots({ low: 1, high: 0 });
        $('statusBanner').className = 'status-banner not-found';
        $('statusBanner').innerHTML =
          `<span>🚫 <b>NOT FOUND</b> after <b>${steps.length} hops</b></span><span>Worker CPU: <b>${singleUs} µs</b></span>`;
      }
      return;
    }
    const st = steps[idx++];
    renderArraySlots(st);
    const item = document.createElement('div');
    item.className = 'step-item';
    item.style.color = st.matched ? '#86efac' : '#e2e8f0';
    item.textContent = st.desc;
    logEl.appendChild(item);
    logEl.scrollTop = logEl.scrollHeight;
    animTimer = setTimeout(next, Number($('speedRange').value));
  }
  next();
}

$('genBtn').addEventListener('click', () =>
  generateAndCompile($('genCountInput').value)
);
$('compileBtn').addEventListener('click', () => {
  compileFromText();
  pickWorstCaseTarget('worst-hit');
});
$('searchBtn').addEventListener('click', runSearchAnimation);
$('bench10kBtn').addEventListener('click', run10kBenchmark);
$('pickWorstHitBtn').addEventListener('click', () => {
  pickWorstCaseTarget('worst-hit');
  runSearchAnimation();
});
$('pickLastBtn').addEventListener('click', () => {
  pickWorstCaseTarget('last');
  runSearchAnimation();
});
$('pickWorstMissBtn').addEventListener('click', () => {
  pickWorstCaseTarget('worst-miss');
  runSearchAnimation();
});
$('speedRange').addEventListener('input', e => {
  $('speedLabel').textContent = `${e.target.value} ms`;
});

$('downloadBinBtn').addEventListener('click', () => {
  const url = URL.createObjectURL(
    new Blob([v4Ranges.buffer], { type: 'application/octet-stream' })
  );
  const a = document.createElement('a');
  a.href = url;
  a.download = 'ipv4.bin';
  a.click();
  URL.revokeObjectURL(url);
});

$('binFileInput').addEventListener('change', async e => {
  const file = e.target.files[0];
  if (!file) return;
  clearAnimation();
  const t0 = performance.now();
  v4Ranges = new Uint32Array(await file.arrayBuffer());
  $('cidrInput').value =
    `/* Loaded binary file: ${file.name} (${file.size.toLocaleString()} bytes) */`;
  updateCompilerUI((performance.now() - t0).toFixed(2));
  pickWorstCaseTarget('worst-hit');
});

// Auto-generate 10,000 CIDRs and pick worst-case max-hop target IP on startup
generateAndCompile(10000);
