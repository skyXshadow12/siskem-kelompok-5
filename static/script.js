/* ============================================================
   STATE MANAJEMEN
============================================================ */
const state = {
  user: null,
  stats: { enc: 0, dec: 0 },
  log: [],
  encFile: null,
  decFile: null,
  encResult: null,
  decResult: null,
};

function toast(msg, type = 'info', duration = 3000) {
  const container = document.getElementById('toast-container');
  const t = document.createElement('div');
  t.className = `toast ${type}`;
  t.textContent = msg;
  container.appendChild(t);
  setTimeout(() => {
    t.style.animation = 'slideIn 0.3s reverse forwards';
    setTimeout(() => t.remove(), 300);
  }, duration);
}

function getWaktuSekarang() {
  return new Date().toLocaleTimeString('id-ID', { hour: '2-digit', minute: '2-digit', second: '2-digit' });
}

function showPage(id) {
  document.querySelectorAll('.page').forEach(p => p.classList.remove('active'));
  document.getElementById(id).classList.add('active');
}

function showSection(id) {
  document.querySelectorAll('.content-section').forEach(s => s.classList.remove('active'));
  document.querySelectorAll('.nav-item').forEach(n => n.classList.remove('active'));
  document.getElementById(`section-${id}`).classList.add('active');
  const navItem = document.querySelector(`[data-section="${id}"]`);
  if(navItem) navItem.classList.add('active');
}

document.querySelectorAll('.nav-item').forEach(item => {
  item.addEventListener('click', () => showSection(item.dataset.section));
});

document.getElementById('to-register').addEventListener('click', () => {
  document.getElementById('form-login-section').style.display = 'none';
  document.getElementById('form-register-section').style.display = 'block';
});

document.getElementById('to-login').addEventListener('click', () => {
  document.getElementById('form-register-section').style.display = 'none';
  document.getElementById('form-login-section').style.display = 'block';
});

function setupPasswordToggle(toggleId, inputId) {
  document.getElementById(toggleId).addEventListener('click', function() {
    const inp = document.getElementById(inputId);
    if (inp.type === 'password') { inp.type = 'text'; this.textContent = 'Tutup'; } 
    else { inp.type = 'password'; this.textContent = 'Lihat'; }
  });
}
setupPasswordToggle('toggle-login-pass', 'login-pass');
setupPasswordToggle('toggle-reg-pass', 'reg-pass');

const EMAIL_REGEX = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const KEY_IDEA_REGEX = /^[A-Za-z0-9]{16}$/;

/* ============================================================
   API: REGISTER (TERHUBUNG KE FLASK)
============================================================ */
document.getElementById('btn-register').addEventListener('click', async () => {
  const email = document.getElementById('reg-email').value.trim();
  const p = document.getElementById('reg-pass').value;
  const errEmail = document.getElementById('err-reg-email');
  const errPass = document.getElementById('err-reg-pass');
  const errMain = document.getElementById('err-reg-main');
  const btn = document.getElementById('btn-register');

  document.getElementById('reg-email').classList.remove('error');
  document.getElementById('reg-pass').classList.remove('error');
  errEmail.textContent = ''; errPass.textContent = ''; errMain.textContent = '';

  let isValid = true;
  if (!email) { errEmail.textContent = '⚠ Email tidak boleh kosong'; isValid = false; document.getElementById('reg-email').classList.add('error'); } 
  else if (!EMAIL_REGEX.test(email)) { errEmail.textContent = '⚠ Format email tidak valid'; isValid = false; document.getElementById('reg-email').classList.add('error'); }
  if (p.length < 6) { errPass.textContent = '⚠ Kata sandi minimal 6 karakter'; isValid = false; document.getElementById('reg-pass').classList.add('error'); }
  if (!isValid) return;

  btn.disabled = true;
  btn.textContent = 'Memproses...';

  try {
    const res = await fetch('/api/register', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email, password: p })
    });
    const data = await res.json();
    
    if (data.success) {
      toast(data.message, 'success');
      document.getElementById('reg-email').value = '';
      document.getElementById('reg-pass').value = '';
      document.getElementById('to-login').click();
      document.getElementById('login-email').value = email;
    } else {
      errMain.textContent = '⚠ ' + data.message;
    }
  } catch (err) {
    errMain.textContent = '⚠ Gagal terhubung ke server Flask.';
  } finally {
    btn.disabled = false;
    btn.textContent = 'Buat Akun';
  }
});

/* ============================================================
   API: LOGIN (TERHUBUNG KE FLASK)
============================================================ */
document.getElementById('btn-login').addEventListener('click', handleLogin);
document.getElementById('login-pass').addEventListener('keydown', e => { if (e.key === 'Enter') handleLogin(); });

async function handleLogin() {
  const email = document.getElementById('login-email').value.trim();
  const p = document.getElementById('login-pass').value;
  const errEmail = document.getElementById('err-login-email');
  const errPass = document.getElementById('err-login-pass');
  const errMain = document.getElementById('err-login-main');
  const btn = document.getElementById('btn-login');

  document.getElementById('login-email').classList.remove('error');
  document.getElementById('login-pass').classList.remove('error');
  errEmail.textContent = ''; errPass.textContent = ''; errMain.textContent = '';

  let isValid = true;
  if (!email) { errEmail.textContent = '⚠ Email tidak boleh kosong'; isValid = false; document.getElementById('login-email').classList.add('error'); } 
  if (!p) { errPass.textContent = '⚠ Password tidak boleh kosong'; isValid = false; document.getElementById('login-pass').classList.add('error'); }
  if (!isValid) return;

  btn.disabled = true;
  btn.textContent = 'Memverifikasi...';

  try {
    const res = await fetch('/api/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email, password: p })
    });
    const data = await res.json();

    if (data.success) {
      state.user = data.email;
      document.getElementById('topbar-uname').textContent = data.nama_depan;
      document.getElementById('topbar-avatar').textContent = data.nama_depan.charAt(0).toUpperCase();
      document.getElementById('session-token').textContent = 'AUTH-' + Math.floor(Math.random() * 9000 + 1000);
      
      showPage('page-dashboard');
      toast(data.message, 'success');
    } else {
      errMain.textContent = '⚠ ' + data.message;
      document.getElementById('login-email').classList.add('error');
      document.getElementById('login-pass').classList.add('error');
    }
  } catch (err) {
    errMain.textContent = '⚠ Gagal terhubung ke server Flask.';
  } finally {
    btn.disabled = false;
    btn.textContent = 'Masuk ke Sistem';
  }
}

/* ============================================================
   LOGOUT & PEMBERSIHAN MEMORI (MEMORY ZEROING)
============================================================ */
document.getElementById('btn-logout').addEventListener('click', () => { document.getElementById('modal-logout').classList.add('active'); });
document.getElementById('modal-cancel').addEventListener('click', () => { document.getElementById('modal-logout').classList.remove('active'); });
document.getElementById('modal-confirm').addEventListener('click', () => {
  document.getElementById('modal-logout').classList.remove('active');
  
  // 1. Bersihkan Kunci dan Penghitung Karakter Kunci
  document.getElementById('enc-key').value = '';
  document.getElementById('dec-key').value = '';
  document.getElementById('enc-key-count').textContent = '0/16';
  document.getElementById('dec-key-count').textContent = '0/16';
  
  // 2. Bersihkan Form Ketikan Login agar tidak sisa email akun sebelah
  document.getElementById('login-email').value = '';
  document.getElementById('login-pass').value = '';
  
  // 3. Bersihkan Seluruh State Manajemen JavaScript (Paling Krusial!)
  state.user = null;
  state.stats.enc = 0;
  state.stats.dec = 0;
  state.log = [];
  state.encFile = null;
  state.decFile = null;
  state.encResult = null;
  state.decResult = null;
  
  // 4. Reset Tampilan UI Angka Ringkasan Dasbor & Log Aktivitas ke Nol
  const statEnc = document.getElementById('stat-enc');
  const statDec = document.getElementById('stat-dec');
  if(statEnc) statEnc.textContent = '0';
  if(statDec) statDec.textContent = '0';
  document.getElementById('full-log').innerHTML = `<div class="empty-state" id="log-empty">Belum ada riwayat operasi.</div>`;
  
  // 5. Sembunyikan Kembali Kotak Hasil Operasi Akun Sebelumnya
  document.getElementById('enc-result-box').classList.remove('visible');
  document.getElementById('enc-result-empty').style.display = 'flex';
  document.getElementById('enc-download-area').style.display = 'none';
  
  document.getElementById('dec-result-box').classList.remove('visible');
  document.getElementById('dec-result-empty').style.display = 'flex';
  document.getElementById('dec-download-area').style.display = 'none';
  
  // 6. Bersihkan Sisa Berkas yang Pernah Di-drop/Diunggah
  document.getElementById('enc-file').value = '';
  document.getElementById('enc-filename').textContent = '';
  document.getElementById('enc-drop').classList.remove('has-file');
  
  document.getElementById('dec-file').value = '';
  document.getElementById('dec-filename').textContent = '';
  document.getElementById('dec-drop').classList.remove('has-file');

  // 7. Pindah ke Halaman Login Utama
  showPage('page-login');
  toast('Log out berhasil.', 'info');
});

function validateKey(val, errId, inputEl, counterId) {
  const err = document.getElementById(errId);
  document.getElementById(counterId).textContent = `${val.length}/16`;

  if (!val) { err.textContent = '⚠ Kunci rahasia wajib diisi.'; inputEl.classList.add('error'); return false; }
  if (val.length !== 16) { err.textContent = `⚠ Kunci harus tepat 16 karakter.`; inputEl.classList.add('error'); return false; }
  if (!KEY_IDEA_REGEX.test(val)) { err.textContent = '⚠ Format tidak valid. Hanya Huruf dan Angka.'; inputEl.classList.add('error'); return false; }
  
  err.textContent = ''; inputEl.classList.remove('error'); return true;
}

['enc', 'dec'].forEach(mode => {
  const inp = document.getElementById(`${mode}-key`);
  inp.addEventListener('input', () => validateKey(inp.value, `err-${mode}-key`, inp, `${mode}-key-count`));
});

function setupFileDrop(dropId, inputId, filenameId, errId, stateKey) {
  const zone = document.getElementById(dropId);
  const input = document.getElementById(inputId);

  function handleFile(f) {
    const err = document.getElementById(errId);
    if (!f) return;
    if (!f.name.toLowerCase().endsWith('.txt')) {
      err.textContent = '⚠ Ditolak: Hanya berkas format .txt yang diizinkan.';
      zone.classList.remove('has-file'); input.value = ''; return;
    }
    state[stateKey] = f;
    document.getElementById(filenameId).textContent = `✓ ${f.name} (${(f.size / 1024).toFixed(1)} KB)`;
    zone.classList.add('has-file'); err.textContent = '';
  }

  input.addEventListener('change', () => handleFile(input.files[0]));
  zone.addEventListener('dragover', e => { e.preventDefault(); zone.classList.add('dragover'); });
  zone.addEventListener('dragleave', () => zone.classList.remove('dragover'));
  zone.addEventListener('drop', e => { e.preventDefault(); zone.classList.remove('dragover'); handleFile(e.dataTransfer.files[0]); });
}
setupFileDrop('enc-drop', 'enc-file', 'enc-filename', 'err-enc-file', 'encFile');
setupFileDrop('dec-drop', 'dec-file', 'dec-filename', 'err-dec-file', 'decFile');

/* ============================================================
   API: ENCRYPT & DECRYPT
============================================================ */
document.getElementById('btn-encrypt').addEventListener('click', async () => {
  const keyInp = document.getElementById('enc-key');
  const keyVal = keyInp.value;
  if (!state.encFile) { document.getElementById('err-enc-file').textContent = '⚠ Berkas teks belum diunggah.'; return; }
  if (!validateKey(keyVal, 'err-enc-key', keyInp, 'enc-key-count')) return;

  const btn = document.getElementById('btn-encrypt');
  const proc = document.getElementById('enc-processing');
  btn.disabled = true; proc.classList.add('visible');

  const formData = new FormData();
  formData.append('file', state.encFile);
  formData.append('kunci', keyVal);

  try {
    const res = await fetch('/api/encrypt', { method: 'POST', body: formData });
    const data = await res.json();

    if (data.success) {
      state.encResult = { hex: data.ciphertext_hex, filename: data.nama_file_asal };
      state.stats.enc++; 
      const statEnc = document.getElementById('stat-enc');
      if(statEnc) statEnc.textContent = state.stats.enc;
      addLog('ENKRIPSI', state.encFile.name, 'Berhasil');

      document.getElementById('enc-result-empty').style.display = 'none';
      document.getElementById('enc-result-box').classList.add('visible');
      document.getElementById('enc-result-hex').textContent = data.ciphertext_hex;
      document.getElementById('enc-result-size').textContent = `${data.panjang} Karakter`;
      document.getElementById('enc-download-area').style.display = 'block';
      toast('Enkripsi berhasil!', 'success');
    } else {
      toast(data.message, 'error');
      addLog('ENKRIPSI', state.encFile.name, 'Gagal');
    }
  } catch (err) {
    toast('Kesalahan komunikasi dengan server Flask', 'error');
  } finally {
    proc.classList.remove('visible'); btn.disabled = false;
    keyInp.value = ''; document.getElementById('enc-key-count').textContent = '0/16'; 
  }
});

document.getElementById('btn-decrypt').addEventListener('click', async () => {
  const keyInp = document.getElementById('dec-key');
  const keyVal = keyInp.value;
  if (!state.decFile) { document.getElementById('err-dec-file').textContent = '⚠ Berkas ciphertext belum diunggah.'; return; }
  if (!validateKey(keyVal, 'err-dec-key', keyInp, 'dec-key-count')) return;

  const btn = document.getElementById('btn-decrypt');
  const proc = document.getElementById('dec-processing');
  btn.disabled = true; proc.classList.add('visible');

  const formData = new FormData();
  formData.append('file', state.decFile);
  formData.append('kunci', keyVal);

  try {
    const res = await fetch('/api/decrypt', { method: 'POST', body: formData });
    const data = await res.json();

    if (data.success) {
      state.decResult = { plain: data.plaintext, filename: data.nama_file_asal };
      state.stats.dec++; 
      const statDec = document.getElementById('stat-dec');
      if(statDec) statDec.textContent = state.stats.dec;
      addLog('DEKRIPSI', state.decFile.name, 'Berhasil');

      document.getElementById('dec-result-empty').style.display = 'none';
      document.getElementById('dec-result-box').classList.add('visible');
      document.getElementById('dec-result-plain').textContent = data.plaintext;
      document.getElementById('dec-download-area').style.display = 'block';
      toast('Dekripsi berhasil!', 'success');
    } else {
      toast(data.message, 'error');
      addLog('DEKRIPSI', state.decFile.name, 'Gagal');
    }
  } catch (err) {
    toast('Kesalahan komunikasi dengan server Flask', 'error');
  } finally {
    proc.classList.remove('visible'); btn.disabled = false;
    keyInp.value = ''; document.getElementById('dec-key-count').textContent = '0/16';
  }
});

/* ============================================================
   DOWNLOAD, RESET, LOG
============================================================ */
function downloadText(text, filename) {
  const blob = new Blob([text], { type: 'text/plain' });
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = filename; a.click(); URL.revokeObjectURL(a.href);
}
document.getElementById('btn-enc-download').addEventListener('click', () => { if (state.encResult) downloadText(state.encResult.hex, `enc_${state.encResult.filename}`); });
document.getElementById('btn-dec-download').addEventListener('click', () => { if (state.decResult) downloadText(state.decResult.plain, `dec_${state.decResult.filename}`); });

document.getElementById('btn-enc-reset').addEventListener('click', () => {
  state.encFile = null; state.encResult = null;
  document.getElementById('enc-file').value = ''; document.getElementById('enc-filename').textContent = '';
  document.getElementById('enc-drop').classList.remove('has-file');
  document.getElementById('enc-result-box').classList.remove('visible');
  document.getElementById('enc-result-empty').style.display = 'flex';
  document.getElementById('enc-download-area').style.display = 'none';
});

document.getElementById('btn-dec-reset').addEventListener('click', () => {
  state.decFile = null; state.decResult = null;
  document.getElementById('dec-file').value = ''; document.getElementById('dec-filename').textContent = '';
  document.getElementById('dec-drop').classList.remove('has-file');
  document.getElementById('dec-result-box').classList.remove('visible');
  document.getElementById('dec-result-empty').style.display = 'flex';
  document.getElementById('dec-download-area').style.display = 'none';
});

function addLog(jenis, namaFile, status) {
  state.log.unshift({ waktu: getWaktuSekarang(), jenis, namaFile, status });
  const container = document.getElementById('full-log');
  container.innerHTML = state.log.map(item => `
    <div class="log-item">
      <div class="log-time">${item.waktu}</div>
      <div><span class="log-badge ${item.jenis === 'ENKRIPSI' ? 'enc' : 'dec'}">${item.jenis}</span></div>
      <div class="log-file">${item.namaFile}</div>
      <div class="log-status">✓ ${item.status}</div>
    </div>
  `).join('');
}

document.getElementById('btn-clear-log').addEventListener('click', () => {
  state.log = []; document.getElementById('full-log').innerHTML = `<div class="empty-state" id="log-empty">Belum ada riwayat operasi.</div>`;
  toast('Riwayat log dibersihkan.', 'info');
});