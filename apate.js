/**
 * apate.js — 文件格式伪装工具（离线静态版）
 * 核心逻辑完全在浏览器本地运行，使用 File API + Blob 实现
 * 基于原 apate C# 版本 (GPL v3) 改造
 */

// ============ Constants (from original C# code) ============
const MASK_LENGTH_INDICATOR_LENGTH = 4; // 4 bytes for mask length (int32)

// File headers for simple mode (简易伪装)
const FILE_HEADS = {
  jpg: new Uint8Array([0xff, 0xd8, 0xff, 0xe1]),
  mov: new Uint8Array([0x6d, 0x6f, 0x6f, 0x76]),
  mp4: new Uint8Array([
    0x00, 0x00, 0x00, 0x20, 0x66, 0x74, 0x79, 0x70, 0x69,
    0x73, 0x6F, 0x6D, 0x00, 0x00, 0x02, 0x00, 0x69, 0x73, 0x6F, 0x6D,
    0x69, 0x73, 0x6F, 0x32, 0x61, 0x76, 0x63, 0x31, 0x6D, 0x70, 0x34, 0x31
  ]),
  exe: new Uint8Array([
    0x4D, 0x5A, 0x90, 0x00, 0x03, 0x00, 0x00, 0x00, 0x04,
    0x00, 0x00, 0x00, 0xFF, 0xFF, 0x00, 0x00, 0xB8, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x80, 0x00, 0x00, 0x00, 0x0E, 0x1F, 0xBA, 0x0E, 0x00,
    0xB4, 0x09, 0xCD, 0x21, 0xB8, 0x01, 0x4C, 0xCD, 0x21, 0x54, 0x68, 0x69,
    0x73, 0x20, 0x70, 0x72, 0x6F, 0x67, 0x72, 0x61, 0x6D, 0x20, 0x63, 0x61,
    0x6E, 0x6E, 0x6F, 0x74, 0x20, 0x62, 0x65, 0x20, 0x72, 0x75, 0x6E, 0x20,
    0x69, 0x6E, 0x20, 0x44, 0x4F, 0x53, 0x20, 0x6D, 0x6F, 0x64, 0x65, 0x2E,
    0x0D, 0x0D, 0x0A, 0x24, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
  ])
};

// 一键伪装模式使用的内置 mask.mp4（从 mask_data.js 中的 base64 解码）
let ONEKEY_MASK_BYTES = null;

// JPG 简易伪装使用的内置 JPG 图片（从 jpg_mask_data.js 中的 base64 解码）
let JPG_MASK_BYTES = null;

const MODE_EXTENSIONS = {
  onekey: '.mp4',
  mask: '',
  exe: '.exe',
  jpg: '.jpg',
  mp4: '.mp4',
  mov: '.mov'
};

// ============ Utility Functions ============

/** Convert Uint8Array to hex string */
function toHex(bytes) {
  return Array.from(bytes).map(b => b.toString(16).padStart(2, '0')).join(' ');
}

/** int32 to 4-byte Uint8Array (little-endian, matching C# BitConverter) */
function intToBytes(n) {
  const buf = new ArrayBuffer(4);
  new DataView(buf).setInt32(0, n, true);
  return new Uint8Array(buf);
}

/** 4-byte Uint8Array to int32 (little-endian) */
function bytesToInt(bytes) {
  const dv = new DataView(bytes.buffer, bytes.byteOffset, 4);
  return dv.getInt32(0, true);
}

/** Reverse a Uint8Array (matching C# Array.Reverse) */
function reverseBytes(arr) {
  const result = new Uint8Array(arr.length);
  result.set(arr);
  result.reverse();
  return result;
}

/** Concatenate multiple Uint8Arrays */
function concatBytes(...arrays) {
  const totalLen = arrays.reduce((s, a) => s + a.length, 0);
  const result = new Uint8Array(totalLen);
  let offset = 0;
  for (const arr of arrays) {
    result.set(arr, offset);
    offset += arr.length;
  }
  return result;
}

// ============ Core Disguise / Reveal (matching original C# logic) ============

/**
 * Disguise a file — using Blob slices to avoid loading entire file into memory.
 * Structure: maskHead | originalFile[originalHeadLen..] | reversed(originalHead) | maskLen(4 bytes)
 *
 * @param {File|Blob} fileBlob - The true file
 * @param {Uint8Array} maskHead - The mask bytes
 * @returns {Promise<{blob: Blob, originalHead: Uint8Array, maskLen: number}>}
 */
async function disguiseFromBlob(fileBlob, maskHead) {
  const maskLen = maskHead.length;
  const fileSize = fileBlob.size;

  // Read original head (up to maskLen bytes from the start)
  const headSliceSize = Math.min(maskLen, fileSize);
  const headSlice = fileBlob.slice(0, headSliceSize);
  const headBuf = await headSlice.arrayBuffer();
  const originalHead = new Uint8Array(headBuf);

  // The remaining body of the original file (after the head we replaced)
  const bodyBlob = fileBlob.slice(originalHead.length);

  // Build the output Blob from parts — no memory copy of the whole file!
  const reversedOriginal = reverseBytes(originalHead);
  const maskLenBytes = intToBytes(maskLen);

  const resultBlob = new Blob([
    maskHead,
    bodyBlob,
    reversedOriginal,
    maskLenBytes
  ]);

  return { blob: resultBlob, originalHead, maskLen };
}

/**
 * Reveal a disguised file — using Blob slices to avoid loading entire file into memory.
 * @param {File|Blob} disguisedBlob - The disguised file
 * @returns {Promise<Blob>}
 */
async function revealFromBlob(disguisedBlob) {
  const totalLen = disguisedBlob.size;

  // Read mask length from last 4 bytes
  const tailSlice = disguisedBlob.slice(totalLen - MASK_LENGTH_INDICATOR_LENGTH);
  const tailBuf = await tailSlice.arrayBuffer();
  const maskHeadLength = bytesToInt(new Uint8Array(tailBuf));

  // Read original head (reversed, stored at end)
  let originalHeadStart, originalHeadLen;
  if (maskHeadLength <= (totalLen - MASK_LENGTH_INDICATOR_LENGTH - maskHeadLength)) {
    originalHeadStart = totalLen - MASK_LENGTH_INDICATOR_LENGTH - maskHeadLength;
    originalHeadLen = maskHeadLength;
  } else {
    originalHeadStart = maskHeadLength;
    originalHeadLen = totalLen - MASK_LENGTH_INDICATOR_LENGTH - maskHeadLength;
  }

  const headSlice = disguisedBlob.slice(originalHeadStart, originalHeadStart + originalHeadLen);
  const headBuf = await headSlice.arrayBuffer();
  const originalHead = reverseBytes(new Uint8Array(headBuf));

  // The body is between maskHead and the tail section
  const bodyEnd = totalLen - maskHeadLength - MASK_LENGTH_INDICATOR_LENGTH;
  const bodyBlob = disguisedBlob.slice(maskHeadLength, bodyEnd);

  // Output: originalHead + body
  const resultBlob = new Blob([originalHead, bodyBlob]);

  return resultBlob;
}

// ============ App State ============
const state = {
  mode: 'onekey',           // onekey | mask | exe | jpg | mp4 | mov
  maskBytes: null,          // Uint8Array of the mask file (mask mode)
  maskExtension: '',        // file extension of the mask (mask mode)
  trueFiles: [],            // Array of { name, bytes } for true files (onekey/simple)
  maskTrueFiles: [],        // Array of { name, bytes } for true files (mask mode)
  revealFiles: [],          // Array of { name, bytes } for reveal files
  results: { disguised: [], revealed: [] }
};

// ============ DOM References ============
const $ = (sel) => document.querySelector(sel);
const $$ = (sel) => document.querySelectorAll(sel);

const dom = {
  modeTabs: $$('.mode-tab'),
  cardOnekey: $('#card-onekey'),
  cardMask: $('#card-mask'),
  cardReveal: $('#card-reveal'),
  cardResults: $('#card-results'),
  modeBadge: $('#mode-badge'),
  dropTruefile: $('#drop-truefile'),
  hintTruefile: $('#hint-truefile'),
  inputTruefile: $('#input-truefile'),
  dropMaskfile: $('#drop-maskfile'),
  inputMaskfile: $('#input-maskfile'),
  dropMaskTruefile: $('#drop-mask-truefile'),
  inputMaskTruefile: $('#input-mask-truefile'),
  dropReveal: $('#drop-reveal'),
  hintReveal: $('#hint-reveal'),
  inputReveal: $('#input-reveal'),
  statusBar: $('#status-bar'),
  resultsContent: $('#results-content'),
  btnDownloadAll: $('#btn-download-all'),
  btnDownloadMaskAll: $('#btn-download-mask-all'),
  btnDownloadRevealAll: $('#btn-download-reveal-all'),
};

// ============ UI Helpers ============
function setStatus(text, type) {
  dom.statusBar.textContent = text;
  dom.statusBar.className = `status-bar ${type}`;
  // Remove processing class from all cards
  document.querySelectorAll('.card.processing').forEach(c => c.classList.remove('processing'));
  if (text.includes('正在处理') || text.includes('正在加载') || text.includes('正在初始化')) {
    const activeCard = document.querySelector('#card-onekey:not(.hidden), #card-mask:not(.hidden)');
    if (activeCard) activeCard.classList.add('processing');
  }
}

function showCard(card) { card.classList.remove('hidden'); }
function hideCard(card) { card.classList.add('hidden'); }

function enableDropZone(zone) {
  zone.classList.remove('disabled');
  // Add bounce animation when enabled
  zone.querySelector('.svg-icon') && (zone.querySelector('.svg-icon').style.animation = 'bounceIn .5s ease-out');
  setTimeout(() => {
    const icon = zone.querySelector('.svg-icon');
    if (icon) icon.style.animation = 'float 3s ease-in-out infinite';
  }, 500);
}
function disableDropZone(zone) { zone.classList.add('disabled'); }

function updateDropHint(zone, text, extraClass) {
  zone.querySelector('.hint').innerHTML = text;
  if (extraClass) {
    zone.querySelector('.hint').classList.add(extraClass);
  }
}

function resetDropZone(zone, hintText) {
  const hint = zone.querySelector('.hint');
  hint.innerHTML = hintText;
  hint.className = 'hint';
  const existing = zone.querySelector('.file-name');
  if (existing) existing.remove();
}

function showFileName(zone, fileName) {
  let el = zone.querySelector('.file-name');
  if (!el) {
    el = document.createElement('div');
    el.className = 'file-name';
    zone.appendChild(el);
  }
  el.textContent = fileName;
}

// ============ Mode Switching ============
function switchMode(mode) {
  state.mode = mode;
  state.maskBytes = null;
  state.maskExtension = '';
  state.trueFiles = [];
  state.maskTrueFiles = [];
  state.results = { disguised: [], revealed: [] };

  // Update tab active
  dom.modeTabs.forEach(t => t.classList.remove('active'));
  dom.modeTabs.forEach(t => { if (t.dataset.mode === mode) t.classList.add('active'); });

  // Update UI visibility
  if (mode === 'mask') {
    hideCard(dom.cardOnekey);
    showCard(dom.cardMask);
    dom.modeBadge.textContent = '面具伪装';
    disableDropZone(dom.dropMaskTruefile);
    resetDropZone(dom.dropMaskfile, '拖入或点击选择面具文件<br>（仅支持单个文件）');
    resetDropZone(dom.dropMaskTruefile, '拖入文件或点击此处选择文件夹<br>进行伪装');
  } else {
    showCard(dom.cardOnekey);
    hideCard(dom.cardMask);
    const modeNames = { onekey: '一键伪装', exe: '伪装为 EXE', jpg: '伪装为 JPG', mp4: '伪装为 MP4', mov: '伪装为 MOV' };
    dom.modeBadge.textContent = modeNames[mode] || mode;
    resetDropZone(dom.dropTruefile, `拖入文件或点击此处选择文件夹<br>进行伪装`);
    state.trueFiles = [];
  }

  // Reset results
  hideCard(dom.cardResults);
  dom.resultsContent.innerHTML = '';
  dom.btnDownloadAll.disabled = true;
  dom.btnDownloadMaskAll.disabled = true;
  dom.btnDownloadRevealAll.disabled = true;
  state.revealFiles = [];
  resetDropZone(dom.dropReveal, '拖入文件或点击此处选择文件夹<br>进行还原');

  setStatus('就绪 — 请选择模式并拖入文件', 'idle');
}

dom.modeTabs.forEach(tab => {
  tab.addEventListener('click', () => switchMode(tab.dataset.mode));
});

// ============ File Reading (small files only, for mask) ============
async function readFileAsBytes(file) {
  const buf = await file.arrayBuffer();
  return new Uint8Array(buf);
}

// ============ Get mask bytes for current mode ============
function getMaskBytes() {
  if (state.mode === 'mask') return state.maskBytes;
  if (state.mode === 'onekey') {
    return ONEKEY_MASK_BYTES;
  }
  if (state.mode === 'jpg') {
    return JPG_MASK_BYTES || FILE_HEADS.jpg;
  }
  return FILE_HEADS[state.mode] || null;
}

function getMaskExtension() {
  if (state.mode === 'mask') return state.maskExtension;
  return MODE_EXTENSIONS[state.mode] || '';
}

// ============ Process: Disguise (Blob-based, supports huge files) ============
async function processDisguise(files) {
  const maskBytes = getMaskBytes();
  const maskExt = getMaskExtension();

  if (!maskBytes) {
    setStatus('错误：无法获取面具数据', 'error');
    return;
  }

  const results = [];
  let successCount = 0;
  let failCount = 0;

  for (const file of files) {
    try {
      if (file.size === 0) {
        failCount++;
        results.push({ name: file.name, success: false, reason: '文件为空' });
        continue;
      }
      const result = await disguiseFromBlob(file, maskBytes);
      const outputName = file.name + maskExt;
      results.push({ name: file.name, outputName, success: true, blob: result.blob });
      successCount++;
    } catch (e) {
      failCount++;
      results.push({ name: file.name, success: false, reason: e.message });
    }
  }

  if (state.mode === 'mask') {
    state.maskTrueFiles = results.filter(r => r.success);
  } else {
    state.trueFiles = results.filter(r => r.success);
  }

  state.results.disguised = results;
  renderResults();
  setStatus(`伪装完成！成功 ${successCount} 个，失败 ${failCount} 个`, successCount > 0 ? 'success' : 'error');
}

// ============ Process: Reveal (Blob-based, supports huge files) ============
async function processReveal(files) {
  if (!confirm('如果拖入未经过伪装的文件，可能会对该文件造成严重的数据破坏，且无法恢复！请务必做好备份！\n是否继续？')) {
    return;
  }

  const results = [];
  let successCount = 0;
  let failCount = 0;

  for (const file of files) {
    try {
      if (file.size === 0) {
        failCount++;
        results.push({ name: file.name, success: false, reason: '文件为空' });
        continue;
      }
      const resultBlob = await revealFromBlob(file);
      // Remove the last extension (mask extension)
      const lastDot = file.name.lastIndexOf('.');
      const outputName = lastDot > 0 ? file.name.substring(0, lastDot) : file.name + '_revealed';
      results.push({ name: file.name, outputName, success: true, blob: resultBlob });
      successCount++;
    } catch (e) {
      failCount++;
      results.push({ name: file.name, success: false, reason: e.message });
    }
  }

  state.results.revealed = results;
  state.revealFiles = results.filter(r => r.success);
  renderResults();
  setStatus(`还原完成！成功 ${successCount} 个，失败 ${failCount} 个`, successCount > 0 ? 'success' : 'error');
}

// ============ Render Results ============
function renderResults() {
  const all = [...state.results.disguised, ...state.results.revealed];
  if (all.length === 0) {
    hideCard(dom.cardResults);
    return;
  }

  showCard(dom.cardResults);
  let html = '';
  const disguised = state.results.disguised;
  const revealed = state.results.revealed;

  if (disguised.length > 0) {
    const succ = disguised.filter(r => r.success).length;
    const fail = disguised.length - succ;
    html += `<p class="batch-count" style="color:var(--success);">伪装结果：成功 ${succ}，失败 ${fail}</p>`;
    html += '<table class="result-table"><tr><th>原文件名</th><th>输出文件名</th><th>状态</th><th>操作</th></tr>';
    disguised.forEach((r, i) => {
      const status = r.success ? '✅ 成功' : `❌ ${r.reason || '失败'}`;
      const downloadBtn = r.success
        ? `<button class="btn btn-primary" style="padding:4px 12px;font-size:.75rem;" data-dl="${i}" data-type="disguised">下载</button>`
        : '';
      html += `<tr><td>${esc(r.name)}</td><td>${r.success ? esc(r.outputName) : '-'}</td><td>${status}</td><td>${downloadBtn}</td></tr>`;
    });
    html += '</table>';
  }

  if (revealed.length > 0) {
    const succ = revealed.filter(r => r.success).length;
    const fail = revealed.length - succ;
    html += `<p class="batch-count" style="color:var(--accent2);">还原结果：成功 ${succ}，失败 ${fail}</p>`;
    html += '<table class="result-table"><tr><th>原文件名</th><th>输出文件名</th><th>状态</th><th>操作</th></tr>';
    revealed.forEach((r, i) => {
      const status = r.success ? '✅ 成功' : `❌ ${r.reason || '失败'}`;
      const downloadBtn = r.success
        ? `<button class="btn btn-primary" style="padding:4px 12px;font-size:.75rem;" data-dl="${i}" data-type="revealed">下载</button>`
        : '';
      html += `<tr><td>${esc(r.name)}</td><td>${r.success ? esc(r.outputName) : '-'}</td><td>${status}</td><td>${downloadBtn}</td></tr>`;
    });
    html += '</table>';
  }

  dom.resultsContent.innerHTML = html;

  // Attach download listeners
  dom.resultsContent.querySelectorAll('[data-dl]').forEach(btn => {
    btn.addEventListener('click', (e) => {
      e.stopPropagation();
      const idx = parseInt(btn.dataset.dl);
      const type = btn.dataset.type;
      const list = type === 'disguised' ? state.results.disguised : state.results.revealed;
      const item = list[idx];
      if (item && item.blob) {
        downloadBlob(item.blob, item.outputName);
      }
    });
  });

  // Update batch download buttons
  dom.btnDownloadAll.disabled = state.trueFiles.length === 0;
  dom.btnDownloadMaskAll.disabled = state.maskTrueFiles.length === 0;
  dom.btnDownloadRevealAll.disabled = state.revealFiles.length === 0;
}

function esc(str) {
  const div = document.createElement('div');
  div.textContent = str;
  return div.innerHTML;
}

// ============ Download ============
function downloadBlob(blob, fileName) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = fileName;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  // Delay revoke for large files to allow browser to start download
  setTimeout(() => URL.revokeObjectURL(url), 60000);
}

function downloadAll(type) {
  let files;
  if (type === 'disguised') files = state.trueFiles;
  else if (type === 'mask') files = state.maskTrueFiles;
  else files = state.revealFiles;

  if (files.length === 0) {
    setStatus('没有可下载的文件', 'error');
    return;
  }

  setStatus(`正在准备下载 ${files.length} 个文件...`, 'info');
  files.forEach((f, i) => {
    setTimeout(() => {
      downloadBlob(f.blob, f.outputName);
      setStatus(`已触发下载 ${i + 1}/${files.length}: ${f.outputName}`, 'success');
    }, i * 300);
  });
}

dom.btnDownloadAll.addEventListener('click', () => downloadAll('disguised'));
dom.btnDownloadMaskAll.addEventListener('click', () => downloadAll('mask'));
dom.btnDownloadRevealAll.addEventListener('click', () => downloadAll('revealed'));

// ============ Drop Zone Setup ============
// Recursively get all files from a drop DataTransfer (supports folder drops)
async function getFilesFromDataTransfer(dataTransfer) {
  // Fast path: use files directly if no items support (e.g. some browsers)
  if (!dataTransfer.items || dataTransfer.items.length === 0) {
    return Array.from(dataTransfer.files);
  }

  // Check if any item is a directory entry
  let hasDirectory = false;
  for (let i = 0; i < dataTransfer.items.length; i++) {
    const entry = dataTransfer.items[i].webkitGetAsEntry && dataTransfer.items[i].webkitGetAsEntry();
    if (entry && entry.isDirectory) { hasDirectory = true; break; }
  }

  // If no directories, just return the flat file list
  if (!hasDirectory) {
    return Array.from(dataTransfer.files);
  }

  // Has directories: recursively traverse
  const files = [];

  async function traverse(entry, path) {
    if (entry.isFile) {
      return new Promise((resolve) => {
        entry.file((file) => {
          files.push(file);
          resolve();
        });
      });
    } else if (entry.isDirectory) {
      const reader = entry.createReader();
      return new Promise((resolve) => {
        const readAllEntries = async () => {
          const allEntries = [];
          let batch;
          do {
            batch = await new Promise((r) => reader.readEntries(r));
            allEntries.push(...batch);
          } while (batch.length > 0);
          for (const e of allEntries) {
            await traverse(e, path + entry.name + '/');
          }
          resolve();
        };
        readAllEntries();
      });
    }
  }

  for (let i = 0; i < dataTransfer.items.length; i++) {
    const entry = dataTransfer.items[i].webkitGetAsEntry && dataTransfer.items[i].webkitGetAsEntry();
    if (entry) {
      await traverse(entry, '');
    } else {
      files.push(dataTransfer.files[i]);
    }
  }
  return files;
}

function setupDropZone(zone, inputEl, onFiles) {
  // Click to select (supports folder via webkitdirectory attribute)
  zone.addEventListener('click', () => inputEl.click());
  inputEl.addEventListener('change', () => {
    if (inputEl.files.length > 0) {
      onFiles(Array.from(inputEl.files));
      inputEl.value = '';
    }
  });

  // Drag events
  zone.addEventListener('dragover', (e) => {
    e.preventDefault();
    e.stopPropagation();
    zone.classList.add('dragover');
  });
  zone.addEventListener('dragleave', (e) => {
    e.preventDefault();
    e.stopPropagation();
    zone.classList.remove('dragover');
  });
  zone.addEventListener('drop', async (e) => {
    e.preventDefault();
    e.stopPropagation();
    zone.classList.remove('dragover');
    const files = await getFilesFromDataTransfer(e.dataTransfer);
    if (files.length > 0) onFiles(files);
  });
}

// True file drop (onekey/simple mode)
setupDropZone(dom.dropTruefile, dom.inputTruefile, async (files) => {
  setStatus('正在处理...', 'info');
  state.results = { disguised: [], revealed: [] };
  hideCard(dom.cardResults);
  await processDisguise(files);
  if (files.length === 1) {
    showFileName(dom.dropTruefile, files[0].name);
  } else {
    showFileName(dom.dropTruefile, `${files.length} 个文件`);
  }
});

// Mask file drop
setupDropZone(dom.dropMaskfile, dom.inputMaskfile, async (files) => {
  if (files.length > 1) {
    setStatus('仅可拖入 1 份面具文件，请重新拖入', 'error');
    return;
  }
  const file = files[0];
  if (file.size > 300 * 1024 * 1024) {
    setStatus('面具文件过大（超过 300MB），请更换其他面具文件', 'error');
    return;
  }
  try {
    setStatus('正在加载面具文件...', 'info');
    state.maskBytes = await readFileAsBytes(file);
    state.maskExtension = file.name.includes('.') ? file.name.substring(file.name.lastIndexOf('.')) : '';
    state.maskTrueFiles = [];
    state.results.disguised = [];
    hideCard(dom.cardResults);

    showFileName(dom.dropMaskfile, file.name);
    enableDropZone(dom.dropMaskTruefile);
    resetDropZone(dom.dropMaskTruefile, '拖入文件或点击此处选择文件夹<br>进行伪装');
    dom.btnDownloadMaskAll.disabled = true;
    setStatus('面具文件已加载！请在右侧拖入真身文件', 'success');
  } catch (e) {
    setStatus('面具文件加载失败：' + e.message, 'error');
  }
});

// Mask true file drop
setupDropZone(dom.dropMaskTruefile, dom.inputMaskTruefile, async (files) => {
  if (!state.maskBytes) {
    setStatus('请先拖入面具文件', 'error');
    return;
  }
  setStatus('正在处理...', 'info');
  state.results = { disguised: [], revealed: [] };
  hideCard(dom.cardResults);
  await processDisguise(files);
  if (files.length === 1) {
    showFileName(dom.dropMaskTruefile, files[0].name);
  } else {
    showFileName(dom.dropMaskTruefile, `${files.length} 个文件`);
  }
});

// Reveal drop
setupDropZone(dom.dropReveal, dom.inputReveal, async (files) => {
  setStatus('正在处理...', 'info');
  state.results = { disguised: [], revealed: [] };
  hideCard(dom.cardResults);
  await processReveal(files);
  if (files.length === 1) {
    showFileName(dom.dropReveal, files[0].name);
  } else {
    showFileName(dom.dropReveal, `${files.length} 个文件`);
  }
});

// ============ Theme Toggle ============
const themeToggle = document.getElementById('theme-toggle');
const savedTheme = localStorage.getItem('apate-theme');
if (savedTheme === 'light') {
  document.documentElement.classList.add('light');
}
themeToggle.addEventListener('click', () => {
  const root = document.documentElement;
  root.classList.toggle('light');
  const isLight = root.classList.contains('light');
  localStorage.setItem('apate-theme', isLight ? 'light' : 'dark');
});

// ============ Init ============
console.log('apate - 文件格式伪装工具 已就绪');
console.log('所有处理均在本地浏览器中完成，文件不会上传到任何服务器');

// 从 mask_data.js 加载内嵌的 mask.mp4 base64 数据
try {
  ONEKEY_MASK_BYTES = getOneKeyMaskBytes();
  console.log('内置 mask.mp4 加载成功，大小:', (ONEKEY_MASK_BYTES.length / 1024 / 1024).toFixed(2), 'MB');
} catch (e) {
  console.warn('mask.mp4 解码失败，回退使用简易 MP4 文件头:', e.message);
  ONEKEY_MASK_BYTES = FILE_HEADS.mp4;
}

// 加载内嵌的 JPG 面具
try {
  JPG_MASK_BYTES = getJpgMaskBytes();
  console.log('内置 JPG 面具加载成功，大小:', (JPG_MASK_BYTES.length / 1024).toFixed(1), 'KB');
} catch (e) {
  console.warn('JPG 面具解码失败，回退使用简易 JPG 文件头:', e.message);
  JPG_MASK_BYTES = null;
}

setStatus('就绪 — 请选择模式并拖入文件', 'idle');
