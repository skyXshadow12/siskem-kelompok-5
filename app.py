"""
=============================================================
  app.py — Backend Flask untuk Brankas Arsip Digital
  Algoritma IDEA (International Data Encryption Algorithm)
  
  Struktur folder yang diharapkan:
    /
    ├── app.py              ← File ini
    ├── idea.py             ← Mesin IDEA murni
    ├── brankas.db          ← Database SQLite (dibuat otomatis)
    ├── templates/
    │   └── index.html
    └── static/
        ├── script.js
        └── style.css
=============================================================
"""

import sqlite3
import re
import os
import hashlib
from flask import Flask, request, jsonify, render_template, session
from idea import IDEACipher  # Memanggil mesin IDEA buatan sendiri

# ─────────────────────────────────────────────────────────────
#  INISIALISASI APLIKASI
# ─────────────────────────────────────────────────────────────
app = Flask(__name__)

# Secret key untuk session Flask
app.secret_key = os.environ.get('FLASK_SECRET_KEY', 'ganti-dengan-kunci-rahasia-yang-sangat-kuat-di-production')

DB_PATH = 'brankas.db'

# ─────────────────────────────────────────────────────────────
#  KONSTANTA VALIDASI
# ─────────────────────────────────────────────────────────────
EMAIL_REGEX    = re.compile(r'^[^\s@]+@[^\s@]+\.[^\s@]+$')
KEY_IDEA_REGEX = re.compile(r'^[A-Za-z0-9]{16}$')
MAX_FILE_BYTES = 1 * 1024 * 1024  # 1 MB


# ─────────────────────────────────────────────────────────────
#  DATABASE: INISIALISASI
# ─────────────────────────────────────────────────────────────
def init_db():
    """
    Membuat file database SQLite dan tabel 'users' jika belum ada.
    Dipanggil sekali saat aplikasi pertama kali dijalankan.
    """
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS users (
            id       INTEGER PRIMARY KEY AUTOINCREMENT,
            email    TEXT    NOT NULL UNIQUE,
            password TEXT    NOT NULL
        )
    ''')
    conn.commit()
    conn.close()


def hash_password(password: str) -> str:
    """Mengembalikan hash SHA-256 dari password sebagai string hex."""
    return hashlib.sha256(password.encode('utf-8')).hexdigest()


def get_db_connection():
    """Membuka koneksi SQLite dan mengembalikannya."""
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row  
    return conn


# ─────────────────────────────────────────────────────────────
#  MESIN KRIPTOGRAFI IDEA (ASLI)
# ─────────────────────────────────────────────────────────────
def proses_idea_enkripsi(teks: str, kunci: str) -> str:
    """Mengenkripsi teks menggunakan algoritma IDEA dari idea.py"""
    cipher = IDEACipher(kunci)
    try:
        return cipher.encrypt(teks)
    finally:
        cipher.hapus_kunci_dari_memori()


def proses_idea_dekripsi(hex_ciphertext: str, kunci: str) -> str:
    """Mendekripsi ciphertext heksadesimal menggunakan algoritma IDEA dari idea.py"""
    cipher = IDEACipher(kunci)
    try:
        return cipher.decrypt(hex_ciphertext)
    finally:
        cipher.hapus_kunci_dari_memori()


# ─────────────────────────────────────────────────────────────
#  ROUTE UTAMA
# ─────────────────────────────────────────────────────────────
@app.route('/')
def index():
    """Melayani halaman utama SPA (Single Page Application)."""
    return render_template('index.html')


# ─────────────────────────────────────────────────────────────
#  API: REGISTRASI PENGGUNA
# ─────────────────────────────────────────────────────────────
@app.route('/api/register', methods=['POST'])
def api_register():
    data     = request.get_json(silent=True)
    email    = (data.get('email', '') or '').strip()
    password = (data.get('password', '') or '')

    # ── Validasi input ──
    if not email:
        return jsonify({'success': False, 'message': 'Email tidak boleh kosong.'}), 400
    if not EMAIL_REGEX.match(email):
        return jsonify({'success': False, 'message': 'Format email tidak valid.'}), 400
    if len(password) < 6:
        return jsonify({'success': False, 'message': 'Kata sandi minimal 6 karakter.'}), 400

    # ── Simpan ke database ──
    conn = get_db_connection()
    try:
        conn.execute(
            'INSERT INTO users (email, password) VALUES (?, ?)',
            (email.lower(), hash_password(password))
        )
        conn.commit()
        return jsonify({'success': True, 'message': 'Pendaftaran berhasil! Silakan masuk.'}), 201
    except sqlite3.IntegrityError:
        return jsonify({'success': False, 'message': 'Email sudah terdaftar, gunakan email lain.'}), 409
    finally:
        conn.close()


# ─────────────────────────────────────────────────────────────
#  API: LOGIN PENGGUNA
# ─────────────────────────────────────────────────────────────
@app.route('/api/login', methods=['POST'])
def api_login():
    data     = request.get_json(silent=True)
    email    = (data.get('email', '') or '').strip().lower()
    password = (data.get('password', '') or '')

    if not email or not password:
        return jsonify({'success': False, 'message': 'Email dan kata sandi wajib diisi.'}), 400

    conn = get_db_connection()
    try:
        user = conn.execute(
            'SELECT * FROM users WHERE email = ? AND password = ?',
            (email, hash_password(password))
        ).fetchone()
    finally:
        conn.close()

    if user:
        session['user_email'] = email
        nama_depan = email.split('@')[0]
        return jsonify({
            'success'   : True,
            'message'   : f'Selamat datang, {nama_depan}!',
            'email'     : email,
            'nama_depan': nama_depan
        }), 200
    else:
        return jsonify({'success': False, 'message': 'Email atau kata sandi tidak valid.'}), 401


# ─────────────────────────────────────────────────────────────
#  API: ENKRIPSI FILE
# ─────────────────────────────────────────────────────────────
@app.route('/api/encrypt', methods=['POST'])
def api_encrypt():
    file = request.files.get('file')
    if not file:
        return jsonify({'success': False, 'message': 'Tidak ada berkas yang dikirim.'}), 400
    if not file.filename.lower().endswith('.txt'):
        return jsonify({'success': False, 'message': 'Ditolak: hanya berkas .txt yang diizinkan.'}), 400

    raw_bytes = file.read()
    if len(raw_bytes) > MAX_FILE_BYTES:
        return jsonify({'success': False, 'message': 'Berkas terlalu besar. Maksimal 1 MB.'}), 413

    try:
        plaintext = raw_bytes.decode('utf-8')
    except UnicodeDecodeError:
        return jsonify({'success': False, 'message': 'Berkas tidak dapat dibaca sebagai teks UTF-8.'}), 400

    kunci = (request.form.get('kunci') or '').strip()
    if not KEY_IDEA_REGEX.match(kunci):
        return jsonify({'success': False, 'message': 'Kunci tidak valid. Harus tepat 16 karakter alfanumerik (A-Z, a-z, 0-9).'}), 400

    try:
        ciphertext_hex = proses_idea_enkripsi(plaintext, kunci)
    except Exception as e:
        return jsonify({'success': False, 'message': f'Kesalahan mesin enkripsi: {str(e)}'}), 500
    finally:
        kunci = '\x00' * 16
        del kunci

    return jsonify({
        'success'       : True,
        'message'       : 'Enkripsi berhasil.',
        'ciphertext_hex': ciphertext_hex,
        'panjang'       : len(ciphertext_hex),
        'nama_file_asal': file.filename
    }), 200


# ─────────────────────────────────────────────────────────────
#  API: DEKRIPSI FILE
# ─────────────────────────────────────────────────────────────
@app.route('/api/decrypt', methods=['POST'])
def api_decrypt():
    file = request.files.get('file')
    if not file:
        return jsonify({'success': False, 'message': 'Tidak ada berkas yang dikirim.'}), 400
    if not file.filename.lower().endswith('.txt'):
        return jsonify({'success': False, 'message': 'Ditolak: berkas ciphertext harus berekstensi .txt.'}), 400

    raw_bytes = file.read()
    if len(raw_bytes) > MAX_FILE_BYTES:
        return jsonify({'success': False, 'message': 'Berkas terlalu besar. Maksimal 1 MB.'}), 413

    try:
        hex_ciphertext = raw_bytes.decode('utf-8').strip()
    except UnicodeDecodeError:
        return jsonify({'success': False, 'message': 'Berkas ciphertext tidak dapat dibaca.'}), 400

    kunci = (request.form.get('kunci') or '').strip()
    if not KEY_IDEA_REGEX.match(kunci):
        return jsonify({'success': False, 'message': 'Kunci tidak valid. Harus tepat 16 karakter alfanumerik (A-Z, a-z, 0-9).'}), 400

    try:
        plaintext = proses_idea_dekripsi(hex_ciphertext, kunci)
    except Exception as e:
        return jsonify({'success': False, 'message': f'Kesalahan mesin dekripsi: {str(e)}'}), 500
    finally:
        kunci = '\x00' * 16
        del kunci

    return jsonify({
        'success'       : True,
        'message'       : 'Dekripsi berhasil.',
        'plaintext'     : plaintext,
        'nama_file_asal': file.filename
    }), 200


# ─────────────────────────────────────────────────────────────
#  ENTRY POINT
# ─────────────────────────────────────────────────────────────
if __name__ == '__main__':
    init_db()  
    print("✅ Database diinisialisasi. Server berjalan di http://127.0.0.1:5000")
    app.run(debug=True)