# E-Voting dengan Paillier Cryptosystem

Sistem e-voting menggunakan enkripsi homomorfik Paillier untuk menjamin kerahasiaan suara.

## Fitur

- Enkripsi suara dengan Paillier cryptosystem
- Homomorphic tally (penjumlahan dalam domain terenkripsi)
- Verifikasi suara dengan kode bukti
- Dashboard admin

## Tech Stack

| Komponen | Teknologi |
|----------|-----------|
| Backend | Python Flask, SQLite |
| Frontend | Astro |
| Kriptografi | Paillier native |

## Setup

### Backend
```bash
cd backend
python -m venv venv
source venv/bin/activate
pip install -r requirements.txt
python run.py
```

### Frontend
```bash
cd frontend
npm install
npm run dev
```

## Alur Voting

1. Admin generate keypair Paillier
2. Admin buka voting
3. Voter login dan pilih kandidat
4. Suara dienkripsi (vektor one-hot)
5. Admin tutup voting
6. Admin tally (homomorphic)
7. Admin decrypt hasil
8. Admin umumkan hasil

## Formula Paillier

| Operasi | Formula |
|---------|---------|
| Key Gen | n = p × q, λ = lcm(p-1, q-1), μ = L(g^λ mod n²)⁻¹ mod n |
| Enkripsi | C = g^m × r^n mod n² |
| Dekripsi | m = L(C^λ mod n²) × μ mod n |
| Tally | Π Cᵢ mod n² = E(Σ mᵢ) |

## Demo

```
Admin: admin / admin123
Voter: 3201010101900001 / pass123
```
