# E-Voting PoC dengan Paillier Homomorphic Encryption

Proof of Concept (PoC) sistem e-voting untuk simulasi Pemilihan Umum Raya (Pemira) tingkat fakultas di universitas. Proyek ini merupakan bagian dari penelitian skripsi tentang penerapan **Paillier Homomorphic Encryption** pada sistem e-voting.

## Fitur Utama

- **Homomorphic Encryption**: Suara dienkripsi dan dapat dijumlahkan tanpa dekripsi
- **Per-Candidate Encoding**: Setiap kandidat punya "kolom" ciphertext terpisah
- **Vote Privacy**: Server tidak bisa mengetahui pilihan voter tanpa private key
- **Verifiable Tally**: Hasil penjumlahan dapat diverifikasi secara kriptografis

## Desain Kriptografi

### Per-Candidate One-Hot Encoding

Setiap suara direpresentasikan sebagai **vektor biner one-hot** yang dienkripsi per elemen:

```
Contoh: 3 kandidat, voter memilih kandidat #2

Plaintext:  [0, 1, 0]
Encrypted:  [E(0), E(1), E(0)]
```

### Mengapa Bukan Place-Value Encoding?

Pendekatan alternatif (place-value) meletakkan suara di digit berbeda:
- Kandidat 1 = E(1)
- Kandidat 2 = E(10)
- Kandidat 3 = E(100)

**Masalah place-value:**
1. **Overflow**: 1000 suara untuk kandidat 3 = E(100000), digit meluap
2. **Ambiguitas**: Sulit membedakan overflow dari suara valid
3. **Kompleksitas**: Perlu hitung base aman berdasarkan voter maksimal

**Keunggulan per-candidate:**
- Tidak ada overflow (setiap kandidat terpisah)
- Tidak ambigu (hasil langsung per kandidat)
- Sederhana (pakai operator + dari python-paillier)

### Homomorphic Property

```
E(m1) * E(m2) mod n² = E(m1 + m2 mod n)
```

### Implementasi Native (Tanpa Library Kriptografi)

Skema Paillier diimplementasikan langsung dari persamaan matematis di
`backend/app/crypto/paillier_native.py` — tanpa library kriptografi eksternal.
Setiap fungsi dipetakan ke persamaan skripsi:

| Operasi | Persamaan | Implementasi |
|---------|-----------|--------------|
| Modulus | n = p·q | `derive_keypair()` |
| Carmichael | λ = lcm(p−1, q−1) | `lcm()` |
| Syarat g | gcd(L(g^λ mod n²), n) = 1 | uji saat keygen, g dipilih acak ∈ Z*\_n² |
| Invers μ | μ = L(g^λ mod n²)⁻¹ mod n | `mod_inverse()` via extended Euclidean |
| Enkripsi | C = g^m · r^n mod n² | `PublicKey.encrypt()` |
| Dekripsi | m = L(C^λ mod n²) · μ mod n | `PrivateKey.decrypt()` |
| Tally | Π Cᵢ mod n² = E(Σ mᵢ) | `tally()` |
| Prima besar | Miller-Rabin | `is_probable_prime()`, `generate_prime()` |

Pembangkitan prima memakai uji probabilistik Miller-Rabin (40 ronde basis
acak). Nilai g dipilih **acak** dan diuji terhadap syarat gcd — sesuai
formulasi Paillier (1999) — bukan shortcut g = n+1.

Library python-paillier (`phe`) **tidak dipakai saat runtime**; hanya sebagai
pembanding pada suite pengujian silang:

```bash
cd backend
python crosscheck_phe.py
```

Suite ini menguji: correctness dekripsi, sifat homomorphic, keunikan
ciphertext (r beda → C beda), saling-dekripsi antar implementasi pada
(p, q, g) identik, simulasi e-voting end-to-end, dan perbandingan waktu
key 2048-bit.

## Tech Stack

| Komponen | Teknologi |
|----------|-----------|
| Backend | Python 3.14, Flask |
| Frontend | Astro |
| Database | PostgreSQL |
| Crypto | Paillier native — implementasi sendiri dari persamaan skripsi |
| Deploy | Railway-ready |

## Struktur Proyek

```
/FinalProj
├── backend/
│   ├── app/
│   │   ├── __init__.py       # Flask app factory
│   │   ├── config.py         # Configuration
│   │   ├── models/           # SQLAlchemy models
│   │   ├── routes/           # API endpoints
│   │   └── crypto/
│   │       ├── paillier_native.py  # Implementasi Paillier dari nol
│   │       └── paillier.py         # Wrapper e-voting (one-hot, tally)
│   ├── crosscheck_phe.py     # Pengujian & pembanding vs library phe
│   ├── requirements.txt
│   ├── Procfile              # Railway deployment
│   └── run.py                # Entry point + CLI commands
├── frontend/
│   ├── src/
│   │   ├── pages/            # Astro pages
│   │   ├── components/
│   │   └── layouts/
│   ├── astro.config.mjs
│   └── package.json
├── .env.example
└── README.md
```

## Setup Lokal

### Prerequisites

- Python 3.11+
- Node.js 18+
- PostgreSQL 14+

### 1. Clone & Setup Environment

```bash
# Clone repository
cd FinalProj

# Copy environment template
cp .env.example .env
# Edit .env dengan konfigurasi database Anda
```

### 2. Setup PostgreSQL

```bash
# Buat database
psql -U postgres
CREATE DATABASE pemira_db;
\q
```

Update `.env`:
```
DATABASE_URL=postgresql://postgres:password@localhost:5432/pemira_db
FLASK_SECRET_KEY=your-random-secret-key
FLASK_ENV=development
```

### 3. Setup Backend

```bash
cd backend

# Buat virtual environment
python -m venv venv
source venv/bin/activate  # Linux/Mac
# atau: venv\Scripts\activate  # Windows

# Install dependencies
pip install -r requirements.txt

# Initialize database
flask init-db

# (Opsional) Seed data dummy
flask seed

# Jalankan server
flask run
```

Backend akan berjalan di `http://localhost:5001` (port 5000 di macOS dipakai AirPlay Receiver)

### 4. Setup Frontend

```bash
cd frontend

# Install dependencies
npm install

# Jalankan development server
npm run dev
```

Frontend akan berjalan di `http://localhost:4321`

## API Endpoints

### Auth (`/api/auth`)
| Method | Endpoint | Deskripsi |
|--------|----------|-----------|
| POST | `/login` | Login voter |
| POST | `/logout` | Logout voter |
| GET | `/me` | Info voter saat ini |

### Voter (`/api/voter`)
| Method | Endpoint | Deskripsi |
|--------|----------|-----------|
| GET | `/candidates` | Daftar kandidat |
| GET | `/status` | Status election |
| POST | `/vote` | Kirim suara (encrypted) |

### Admin (`/api/admin`)
| Method | Endpoint | Deskripsi |
|--------|----------|-----------|
| POST | `/keygen` | Generate Paillier keypair |
| POST | `/open-voting` | Buka voting |
| POST | `/close-voting` | Tutup voting |
| POST | `/tally` | Homomorphic tally |
| POST | `/decrypt` | Decrypt hasil |
| GET | `/stats` | Statistik partisipasi |
| GET | `/results` | Hasil akhir |
| POST | `/reset` | Reset election |

## Alur Demo

1. **Admin**: Buka `/admin`
2. **Admin**: Klik "Seed Data Dummy" untuk buat kandidat & voter
3. **Admin**: Klik "Generate Keys" untuk buat Paillier keypair
4. **Admin**: Klik "Buka Voting"
5. **Voter**: Buka `/` → Login dengan NIK: `3201010101900001`, Password: `pass123`
6. **Voter**: Pilih kandidat → Kirim Suara
7. **(Ulangi step 5-6 dengan voter berbeda)**
8. **Admin**: Klik "Tutup Voting"
9. **Admin**: Klik "Tally (Homomorphic)" - hasil masih terenkripsi!
10. **Admin**: Klik "Decrypt Hasil" - hasil akhir terungkap

## Deploy ke Railway

### Backend

1. Buat project baru di Railway
2. Add PostgreSQL addon
3. Connect ke GitHub repo, pilih folder `backend`
4. Set environment variables:
   ```
   DATABASE_URL (otomatis dari addon)
   FLASK_SECRET_KEY=<random-string>
   FLASK_ENV=production
   ```
5. Railway akan otomatis detect Procfile

### Frontend

1. Build frontend: `npm run build`
2. Deploy folder `dist` ke Railway/Vercel/Netlify
3. Set `PUBLIC_API_URL` ke URL backend Railway

## Catatan Keamanan (Penting!)

Ini adalah **Proof of Concept untuk keperluan akademik**. Untuk sistem produksi:

### Private Key Storage
Di PoC ini, private key disimpan di database yang sama dengan votes. Di produksi:
- Gunakan **threshold cryptography** (split key ke multiple trustees)
- Simpan di **Hardware Security Module (HSM)**
- Implementasi **multi-party computation** untuk dekripsi

### Authentication
Di PoC ini, password plaintext dan auth dummy. Di produksi:
- Gunakan **OAuth/SAML** dengan SSO kampus
- **Hash password** dengan bcrypt/argon2
- Implementasi **rate limiting**

### Vote Encryption Location
Di PoC ini, enkripsi di backend. Untuk keamanan lebih:
- Enkripsi di **client-side** (browser voter)
- Backend tidak pernah melihat plaintext vote
- Tambahkan **zero-knowledge proofs** untuk validitas

## Referensi

- Paillier, P. (1999). "Public-Key Cryptosystems Based on Composite Degree Residuosity Classes." EUROCRYPT.
- python-paillier documentation: https://python-paillier.readthedocs.io/
