# =============================================================================
# idea.py
# Implementasi Algoritma Kriptografi IDEA (International Data Encryption Algorithm)
# Dibangun murni dari awal (from scratch) tanpa pustaka kriptografi eksternal.
#
# Referensi: Xuejia Lai & James L. Massey (1991), ETH Zürich
# Kompatibel dengan: Python 3.x
# Siap di-import oleh app.py Flask
# =============================================================================


class IDEACipher:
    """
    Implementasi lengkap algoritma IDEA (International Data Encryption Algorithm).

    Spesifikasi:
    - Ukuran blok : 64-bit (8 byte)
    - Ukuran kunci : 128-bit (16 karakter alfanumerik)
    - Jumlah putaran: 8 putaran reguler + 1 transformasi output akhir
    - Subkunci     : 52 subkunci @ 16-bit
    - Padding      : PKCS#7

    Tiga operasi aljabar yang digunakan (dari kelompok berbeda):
    1. XOR bitwise          → (Z₂)¹⁶
    2. Penjumlahan mod 2¹⁶  → ℤ₂₁₆     (mod 65536)
    3. Perkalian mod 2¹⁶+1  → ℤ*₂₁₆₊₁   (mod 65537)
    """

    # -------------------------------------------------------------------------
    # Konstanta Algoritma
    # -------------------------------------------------------------------------
    MODULO_ADD  = 65536          # 2¹⁶        → untuk penjumlahan modulo
    MODULO_MUL  = 65537          # 2¹⁶ + 1    → untuk perkalian modulo (prima Fermat)
    MASK_16BIT  = 0xFFFF         # Masker 16-bit
    NUM_ROUNDS  = 8              # Jumlah putaran reguler
    NUM_SUBKEYS = 52             # Total subkunci yang dibutuhkan

    def __init__(self, kunci: str):
        """
        Inisialisasi cipher dengan kunci rahasia.
        """
        if len(kunci) != 16:
            raise ValueError(
                f"Kunci harus tepat 16 karakter (128-bit). "
                f"Panjang kunci yang diberikan: {len(kunci)} karakter."
            )
        # Encode kunci string UTF-8 → bytes, ambil 16 byte pertama sebagai kunci 128-bit
        self._kunci_bytes = kunci.encode('utf-8')[:16]
        # Bangkitkan subkunci enkripsi satu kali saat inisialisasi
        self._subkunci_enkripsi = self._key_schedule(self._kunci_bytes)
        # Hitung subkunci dekripsi dari subkunci enkripsi
        self._subkunci_dekripsi = self._hitung_subkunci_dekripsi(self._subkunci_enkripsi)

    # =========================================================================
    # BAGIAN 1: OPERASI MATEMATIKA DASAR
    # =========================================================================

    @staticmethod
    def _mul_mod(a: int, b: int) -> int:
        """
        Perkalian Modulo 65537 (2¹⁶ + 1).
        Aturan khusus IDEA: nilai 0 diperlakukan sebagai 65536 (= 2¹⁶)
        """
        if a == 0:
            a = 65536
        if b == 0:
            b = 65536
        hasil = (a * b) % 65537
        return 0 if hasil == 65536 else hasil

    @staticmethod
    def _add_mod(a: int, b: int) -> int:
        """
        Penjumlahan Modulo 65536 (2¹⁶).
        """
        return (a + b) % 65536

    @staticmethod
    def _xor(a: int, b: int) -> int:
        """
        Operasi XOR Bitwise (Exclusive-OR) 16-bit.
        """
        return (a ^ b) & 0xFFFF

    # =========================================================================
    # BAGIAN 2: INVERS ALJABAR (untuk subkunci dekripsi)
    # =========================================================================

    def _mul_inv(self, a: int) -> int:
        """
        Menghitung invers multiplikatif dari a terhadap modulo 65537 menggunakan
        Extended Euclidean Algorithm.
        """
        if a == 0:
            return 0  

        g, x, _ = self._extended_gcd(a, self.MODULO_MUL)
        if g != 1:
            raise ValueError(
                f"Invers multiplikatif tidak ada untuk a={a}, mod={self.MODULO_MUL}"
            )
        return x % self.MODULO_MUL

    @staticmethod
    def _extended_gcd(a: int, b: int):
        """
        Algoritma Euclid yang Diperluas (Extended Euclidean Algorithm).
        """
        if a == 0:
            return b, 0, 1
        g, x, y = IDEACipher._extended_gcd(b % a, a)
        return g, y - (b // a) * x, x

    @staticmethod
    def _add_inv(a: int) -> int:
        """
        Menghitung invers aditif dari a terhadap modulo 65536.
        """
        return (-a) % 65536

    # =========================================================================
    # BAGIAN 3: KEY SCHEDULE — Pembangkitan 52 Subkunci
    # =========================================================================

    def _key_schedule(self, kunci_bytes: bytes) -> list:
        """
        Pembangkitan Subkunci (Key Schedule) Algoritma IDEA melalui rotasi sirkular kiri 25-bit.
        """
        subkunci = []
        kunci_int = int.from_bytes(kunci_bytes, byteorder='big')

        while len(subkunci) < self.NUM_SUBKEYS:
            for i in range(8):
                if len(subkunci) >= self.NUM_SUBKEYS:
                    break
                geser = 112 - (i * 16)
                subkunci_16bit = (kunci_int >> geser) & self.MASK_16BIT
                subkunci.append(subkunci_16bit)

            kunci_int = (
                (kunci_int << 25) | (kunci_int >> (128 - 25))
            ) & ((1 << 128) - 1)

        return subkunci[:self.NUM_SUBKEYS]

    def _hitung_subkunci_dekripsi(self, sk_enc: list) -> list:
        """
        Menghitung 52 Subkunci Dekripsi dari Subkunci Enkripsi (VERSI PERBAIKAN).

        Memperbaiki sinkronisasi indeks subkunci utama (Z1-Z4) dan subkunci MA (Z5-Z6)
        yang sebelumnya mengalami pergeseran putaran.
        """
        sk_dec = [0] * self.NUM_SUBKEYS

        # ── Putaran Dekripsi ke-1 (dk[0..5]) ────────────────────────────────
        sk_dec[0] = self._mul_inv(sk_enc[48])
        sk_dec[1] = self._add_inv(sk_enc[49])
        sk_dec[2] = self._add_inv(sk_enc[50])
        sk_dec[3] = self._mul_inv(sk_enc[51])

        # ── Putaran Dekripsi ke-2 s/d ke-8 (dk[6..47]) ──────────────────────
        for r in range(1, 8):
            ek_idx = (8 - r) * 6
            dk_idx = r * 6

            # Subkunci MA (Z5, Z6) diambil dari putaran enkripsi sebelumnya
            sk_dec[dk_idx - 2] = sk_enc[ek_idx + 4]
            sk_dec[dk_idx - 1] = sk_enc[ek_idx + 5]

            # Subkunci Utama (Z1 s/d Z4) dengan penukaran posisi inversi Z2 & Z3
            sk_dec[dk_idx + 0] = self._mul_inv(sk_enc[ek_idx + 0])
            sk_dec[dk_idx + 1] = self._add_inv(sk_enc[ek_idx + 2])
            sk_dec[dk_idx + 2] = self._add_inv(sk_enc[ek_idx + 1])
            sk_dec[dk_idx + 3] = self._mul_inv(sk_enc[ek_idx + 3])

        # Subkunci MA terakhir sebelum transformasi output akhir
        sk_dec[46] = sk_enc[4]
        sk_dec[47] = sk_enc[5]

        # ── Transformasi Output Dekripsi (dk[48..51]) ─────────────────────────
        sk_dec[48] = self._mul_inv(sk_enc[0])
        sk_dec[49] = self._add_inv(sk_enc[1])
        sk_dec[50] = self._add_inv(sk_enc[2])
        sk_dec[51] = self._mul_inv(sk_enc[3])

        return sk_dec

    # =========================================================================
    # BAGIAN 4: PROSES ENKRIPSI SATU BLOK 64-BIT
    # =========================================================================

    def _enkripsi_blok(self, blok_64bit: int, subkunci: list) -> int:
        """
        Mengenkripsi atau mendekripsi satu blok data 64-bit menggunakan arsitektur IDEA.
        """
        X1 = (blok_64bit >> 48) & self.MASK_16BIT
        X2 = (blok_64bit >> 32) & self.MASK_16BIT
        X3 = (blok_64bit >> 16) & self.MASK_16BIT
        X4 =  blok_64bit        & self.MASK_16BIT

        for r in range(self.NUM_ROUNDS):
            z = subkunci[r * 6 : r * 6 + 6]

            a1 = self._mul_mod(X1, z[0])
            a2 = self._add_mod(X2, z[1])
            a3 = self._add_mod(X3, z[2])
            a4 = self._mul_mod(X4, z[3])

            t0 = self._xor(a1, a3)
            t1 = self._xor(a2, a4)

            # Struktur MA-Box
            t2 = self._mul_mod(t0, z[4])
            t3 = self._add_mod(t1, t2)
            t4 = self._mul_mod(t3, z[5])
            t5 = self._add_mod(t2, t4)

            Y1 = self._xor(a1, t4)
            Y3 = self._xor(a3, t4)
            Y2 = self._xor(a2, t5)
            Y4 = self._xor(a4, t5)

            if r < self.NUM_ROUNDS - 1:
                X1, X2, X3, X4 = Y1, Y3, Y2, Y4
            else:
                X1, X2, X3, X4 = Y1, Y2, Y3, Y4

        W1 = self._mul_mod(X1, subkunci[48])
        W2 = self._add_mod(X2, subkunci[49])
        W3 = self._add_mod(X3, subkunci[50])
        W4 = self._mul_mod(X4, subkunci[51])

        return (W1 << 48) | (W2 << 32) | (W3 << 16) | W4

    # =========================================================================
    # BAGIAN 5: PADDING PKCS#7
    # =========================================================================

    @staticmethod
    def _tambah_padding(data: bytes) -> bytes:
        """
        Menambahkan padding PKCS#7 pada data agar kelipatan 8 byte.
        """
        ukuran_blok = 8  
        sisa = len(data) % ukuran_blok
        jumlah_padding = ukuran_blok - sisa  
        byte_padding = bytes([jumlah_padding] * jumlah_padding)
        return data + byte_padding

    @staticmethod
    def _hapus_padding(data: bytes) -> bytes:
        """
        Menghapus padding PKCS#7 dari data setelah dekripsi.
        """
        if not data:
            raise ValueError("Data kosong, tidak dapat menghapus padding.")

        jumlah_padding = data[-1]  

        if jumlah_padding < 1 or jumlah_padding > 8:
            raise ValueError(
                f"Padding tidak valid (nilai={jumlah_padding}). "
                "Kemungkinan kunci salah atau data rusak."
            )

        for byte in data[-jumlah_padding:]:
            if byte != jumlah_padding:
                raise ValueError(
                    "Padding PKCS#7 tidak konsisten. "
                    "Kemungkinan kunci salah atau data rusak."
                )

        return data[:-jumlah_padding]

    # =========================================================================
    # BAGIAN 6: API PUBLIK — encrypt() dan decrypt()
    # =========================================================================

    def encrypt(self, teks_plain: str) -> str:
        """
        Mengenkripsi string plaintext UTF-8 menjadi string heksadesimal.
        """
        if not teks_plain:
            raise ValueError("Teks plaintext tidak boleh kosong.")

        data_bytes = teks_plain.encode('utf-8')
        data_padded = self._tambah_padding(data_bytes)
        hasil_cipher_bytes = bytearray()

        for i in range(0, len(data_padded), 8):
            blok_bytes = data_padded[i:i + 8]
            blok_int = int.from_bytes(blok_bytes, byteorder='big')
            cipher_int = self._enkripsi_blok(blok_int, self._subkunci_enkripsi)
            hasil_cipher_bytes.extend(cipher_int.to_bytes(8, byteorder='big'))

        return hasil_cipher_bytes.hex()

    def decrypt(self, teks_hex: str) -> bytes:
        """
        Mendekripsi string heksadesimal ciphertext kembali menjadi string UTF-8.
        """
        if not teks_hex:
            raise ValueError("String heksadesimal tidak boleh kosong.")

        teks_hex = teks_hex.strip()

        if len(teks_hex) % 2 != 0:
            raise ValueError(
                "String heksadesimal memiliki panjang ganjil, format tidak valid."
            )

        try:
            cipher_bytes = bytes.fromhex(teks_hex)
        except ValueError:
            raise ValueError(
                "String heksadesimal mengandung karakter tidak valid. "
                "Pastikan input hanya berisi karakter 0-9 dan a-f/A-F."
            )

        if len(cipher_bytes) % 8 != 0:
            raise ValueError(
                f"Panjang ciphertext ({len(cipher_bytes)} byte) bukan kelipatan 8. "
                "Data kemungkinan rusak atau tidak lengkap."
            )

        hasil_plain_bytes = bytearray()

        for i in range(0, len(cipher_bytes), 8):
            blok_bytes = cipher_bytes[i:i + 8]
            blok_int = int.from_bytes(blok_bytes, byteorder='big')
            plain_int = self._enkripsi_blok(blok_int, self._subkunci_dekripsi)
            hasil_plain_bytes.extend(plain_int.to_bytes(8, byteorder='big'))

        data_tanpa_padding = self._hapus_padding(bytes(hasil_plain_bytes))

        try:
            return data_tanpa_padding.decode('utf-8')
        except UnicodeDecodeError:
            raise ValueError(
                "Gagal mendekode hasil dekripsi sebagai UTF-8. "
                "Kemungkinan kunci yang digunakan salah."
            )

    # =========================================================================
    # BAGIAN 7: KEAMANAN MEMORI — Penghapusan Kunci
    # =========================================================================

    def hapus_kunci_dari_memori(self):
        """
        Menghapus representasi kunci rahasia dari memori (Memory Zeroing).
        """
        if hasattr(self, '_kunci_bytes'):
            self._kunci_bytes = b'\x00' * 16

        if hasattr(self, '_subkunci_enkripsi'):
            self._subkunci_enkripsi = [0] * self.NUM_SUBKEYS

        if hasattr(self, '_subkunci_dekripsi'):
            self._subkunci_dekripsi = [0] * self.NUM_SUBKEYS


# =============================================================================
# PENGUJIAN MANDIRI (Self-Test)
# =============================================================================

if __name__ == '__main__':
    import hashlib

    print("=" * 65)
    print("  IDEA Cipher — Pengujian Mandiri (Self-Test)")
    print("  Proyek: Brankas Arsip Digital — Kelompok 5 UMRAH")
    print("=" * 65)

    LULUS = "✅ LULUS"
    GAGAL = "❌ GAGAL"

    # ── Test 1: Enkripsi dan Dekripsi Teks Biasa ─────────────────────────
    print("\n[Test 1] Enkripsi & Dekripsi — Teks Biasa")
    kunci_uji   = "KunciRahasia2026"   
    plaintext_1 = "Tetapi hari ini di Yogya saya sampaikan, saya akan lawan!! "

    cipher = IDEACipher(kunci_uji)
    hex_1       = cipher.encrypt(plaintext_1)
    dekripsi_1  = cipher.decrypt(hex_1)
    status_1    = LULUS if dekripsi_1 == plaintext_1 else GAGAL

    print(f"  Kunci          : {kunci_uji}")
    print(f"  Plaintext      : {plaintext_1}")
    print(f"  Ciphertext Hex : {hex_1}")
    print(f"  Hasil Dekripsi : {dekripsi_1}")
    print(f"  Integritas     : {status_1} — {'Identik 100%' if dekripsi_1 == plaintext_1 else 'Ada perbedaan!'}")

    # ── Test 2: Verifikasi Hash SHA-256 ──────────────────────────────────
    print("\n[Test 2] Verifikasi Integritas — Perbandingan Hash SHA-256")
    hash_asli    = hashlib.sha256(plaintext_1.encode('utf-8')).hexdigest()
    hash_dekripsi = hashlib.sha256(dekripsi_1.encode('utf-8')).hexdigest()
    status_hash  = LULUS if hash_asli == hash_dekripsi else GAGAL

    print(f"  SHA-256 Plaintext Asli   : {hash_asli}")
    print(f"  SHA-256 Hasil Dekripsi   : {hash_dekripsi}")
    print(f"  Kecocokan Hash           : {status_hash}")

    # ── Test 3: Kunci Salah ───────────────────────────────────────────────
    print("\n[Test 3] Keamanan — Dekripsi dengan Kunci Salah")
    kunci_salah  = "KunciSalahXXXXX1"
    cipher_salah = IDEACipher(kunci_salah)
    try:
        hasil_salah = cipher_salah.decrypt(hex_1)
        sama        = (hasil_salah == plaintext_1)
        print(f"  Hasil Dekripsi : {hasil_salah[:50]}...")
        print(f"  Status         : {GAGAL if sama else LULUS}")
    except ValueError as e:
        print(f"  Error (diharapkan): {e}")
        print(f"  Status         : {LULUS} — Sistem mendeteksi kunci salah")

    # ── Test 4: Teks Sangat Pendek (Uji Padding) ──────────────────────────
    print("\n[Test 4] Padding — Teks 1 Karakter")
    teks_4   = "A"
    hex_4    = cipher.encrypt(teks_4)
    hasil_4  = cipher.decrypt(hex_4)
    status_4 = LULUS if hasil_4 == teks_4 else GAGAL
    print(f"  Plaintext      : '{teks_4}'")
    print(f"  Ciphertext Hex : {hex_4}")
    print(f"  Hasil Dekripsi : '{hasil_4}'")
    print(f"  Integritas     : {status_4}")

    # ── Test 5: Teks Tepat 8 Byte (Tepat 1 Blok) ─────────────────────────
    print("\n[Test 5] Padding — Teks Tepat 8 Byte (1 Blok Penuh)")
    teks_5   = "12345678"   
    hex_5    = cipher.encrypt(teks_5)
    hasil_5  = cipher.decrypt(hex_5)
    status_5 = LULUS if hasil_5 == teks_5 else GAGAL
    print(f"  Plaintext      : '{teks_5}'  ({len(teks_5.encode())} byte)")
    print(f"  Ciphertext Hex : {hex_5}")
    print(f"  Hasil Dekripsi : '{hasil_5}'")
    print(f"  Integritas     : {status_5}")

    # ── Test 6: Teks UTF-8 Multi-Byte ────────────────────────────────────
    print("\n[Test 6] Encoding — Teks UTF-8 Multi-Byte")
    teks_6   = "Keamanan: αβγ, 中文字, العربية, émoji"
    hex_6    = cipher.encrypt(teks_6)
    hasil_6  = cipher.decrypt(hex_6)
    status_6 = LULUS if hasil_6 == teks_6 else GAGAL
    print(f"  Plaintext      : {teks_6}")
    print(f"  Integritas     : {status_6}")

    # ── Test 7: Teks Panjang (Simulasi File .txt) ─────────────────────────
    print("\n[Test 7] Performa — Teks Panjang (~1 KB)")
    teks_7   = "Ini adalah simulasi isi file dokumen arsip digital. " * 20
    import time
    t_mulai  = time.perf_counter()
    hex_7    = cipher.encrypt(teks_7)
    hasil_7  = cipher.decrypt(hex_7)
    t_selesai = time.perf_counter()
    status_7 = LULUS if hasil_7 == teks_7 else GAGAL
    print(f"  Panjang Plaintext : {len(teks_7.encode())} byte")
    print(f"  Waktu Eksekusi    : {(t_selesai - t_mulai)*1000:.3f} ms")
    print(f"  Integritas        : {status_7}")

    # ── Test 8: Validasi Kunci ─────────────────────────────────────────────
    print("\n[Test 8] Validasi — Kunci Tidak Tepat 16 Karakter")
    kunci_pendek = "TerlalPendek"   
    kunci_panjang = "IniKunciTerlaluPanjang"  
    for k in [kunci_pendek, kunci_panjang]:
        try:
            IDEACipher(k)
            print(f"  Kunci '{k}': ❌ GAGAL — Seharusnya menolak")
        except ValueError as e:
            print(f"  Kunci '{k}' ({len(k)} karakter): {LULUS} — {e}")

    # ── Test 9: Memory Zeroing ────────────────────────────────────────────
    print("\n[Test 9] Keamanan — Penghapusan Kunci dari Memori")
    cipher_temp = IDEACipher("KunciUntukHapus1")
    cipher_temp.hapus_kunci_dari_memori()
    kunci_nol  = all(k == 0 for k in cipher_temp._subkunci_enkripsi)
    kunci_nol &= all(k == 0 for k in cipher_temp._subkunci_dekripsi)
    print(f"  Semua subkunci bernilai 0 setelah hapus: {LULUS if kunci_nol else GAGAL}")

    print("\n" + "=" * 65)
    print("  Semua pengujian selesai.")
    print("  idea.py siap di-import oleh app.py Flask.")
    print("=" * 65)