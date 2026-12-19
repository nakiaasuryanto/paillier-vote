"""
Admin routes untuk manajemen election.

Endpoints:
- POST /keygen - Generate Paillier keypair
- POST /open-voting - Buka voting
- POST /close-voting - Tutup voting
- POST /tally - Jalankan homomorphic tally
- POST /decrypt - Decrypt hasil tally
- GET /stats - Statistik voter
- GET /results - Hasil akhir
- POST /seed-candidates - Seed kandidat dummy
- POST /seed-voters - Seed voter dummy

CATATAN (PoC):
Admin endpoints tidak dilindungi auth untuk kemudahan demo.
Di produksi, wajib ada autentikasi admin yang proper.
"""

import json
from datetime import datetime
from flask import Blueprint, request, jsonify
from app import db
from app.models import Voter, Candidate, Vote, ElectionKey
from app.crypto import (
    generate_keypair,
    serialize_public_key,
    serialize_private_key,
    deserialize_public_key,
    deserialize_private_key,
    deserialize_encrypted_vote,
    tally_votes,
    decrypt_tally,
    serialize_encrypted_vote
)
from app.crypto import paillier_native as native
from app.crypto import calculation_steps

bp = Blueprint('admin', __name__)


@bp.route('/keygen', methods=['POST'])
def generate_keys():
    """
    Generate Paillier keypair untuk election.

    Keypair di-generate sekali per sesi Pemira.
    Jika sudah ada election dengan status bukan 'setup', tolak request.

    Response:
        {
            "success": true,
            "message": "Keypair berhasil di-generate",
            "election_id": 1
        }

    CATATAN KEAMANAN:
    Di sistem produksi, key generation seharusnya:
    - Dilakukan offline oleh election officials
    - Menggunakan ceremony dengan multiple trustees
    - Private key di-split menggunakan threshold cryptography
    """
    # Check existing election
    existing = ElectionKey.query.order_by(ElectionKey.id.desc()).first()
    if existing and existing.status != 'setup':
        return jsonify({
            'success': False,
            'error': f'Election sudah dalam status {existing.status}, tidak bisa generate key baru'
        }), 400

    # Generate keypair
    public_key, private_key = generate_keypair(key_size=2048)

    # Create or update election
    if existing:
        existing.public_key = serialize_public_key(public_key)
        existing.private_key = serialize_private_key(private_key)
        election = existing
    else:
        election = ElectionKey(
            public_key=serialize_public_key(public_key),
            private_key=serialize_private_key(private_key),
            status='setup'
        )
        db.session.add(election)

    db.session.commit()

    return jsonify({
        'success': True,
        'message': 'Keypair Paillier berhasil di-generate',
        'election_id': election.id
    })


@bp.route('/open-voting', methods=['POST'])
def open_voting():
    """
    Buka voting (ubah status ke 'open').

    Prerequisite: keypair sudah di-generate.

    Response:
        { "success": true, "message": "Voting dibuka" }
    """
    election = ElectionKey.query.order_by(ElectionKey.id.desc()).first()

    if not election:
        return jsonify({
            'success': False,
            'error': 'Election belum dibuat. Generate keys terlebih dahulu.'
        }), 400

    if not election.public_key:
        return jsonify({
            'success': False,
            'error': 'Keypair belum di-generate'
        }), 400

    if election.status != 'setup':
        return jsonify({
            'success': False,
            'error': f'Election dalam status {election.status}, tidak bisa dibuka'
        }), 400

    election.status = 'open'
    election.opened_at = datetime.utcnow()
    db.session.commit()

    return jsonify({
        'success': True,
        'message': 'Voting berhasil dibuka'
    })


@bp.route('/close-voting', methods=['POST'])
def close_voting():
    """
    Tutup voting (ubah status ke 'closed').

    Response:
        { "success": true, "message": "Voting ditutup" }
    """
    election = ElectionKey.query.order_by(ElectionKey.id.desc()).first()

    if not election or election.status != 'open':
        return jsonify({
            'success': False,
            'error': 'Voting tidak dalam status open'
        }), 400

    election.status = 'closed'
    election.closed_at = datetime.utcnow()
    db.session.commit()

    return jsonify({
        'success': True,
        'message': 'Voting berhasil ditutup'
    })


@bp.route('/tally', methods=['POST'])
def run_tally():
    """
    Jalankan homomorphic tally.

    Proses:
    1. Ambil semua encrypted votes dari database
    2. Lakukan homomorphic addition per kolom kandidat
    3. Simpan hasil tally (masih terenkripsi) untuk decrypt nanti

    PENTING: Hasil tally masih TERENKRIPSI!
    Ini menunjukkan bahwa kita bisa menghitung total tanpa
    mengetahui isi suara individual.

    Response:
        {
            "success": true,
            "message": "Tally berhasil",
            "total_votes": 150
        }
    """
    election = ElectionKey.query.order_by(ElectionKey.id.desc()).first()

    if not election or election.status != 'closed':
        return jsonify({
            'success': False,
            'error': 'Voting harus ditutup terlebih dahulu'
        }), 400

    # Get all votes
    votes = Vote.query.all()
    if not votes:
        return jsonify({
            'success': False,
            'error': 'Tidak ada suara untuk di-tally'
        }), 400

    # Deserialize public key
    public_key = deserialize_public_key(election.public_key)

    # Deserialize all encrypted votes
    all_encrypted_votes = []
    for vote in votes:
        encrypted_vote = deserialize_encrypted_vote(vote.encrypted_vote, public_key)
        all_encrypted_votes.append(encrypted_vote)

    # Run homomorphic tally
    # Ini adalah operasi kunci: menjumlahkan semua suara TANPA decrypt
    tally_result = tally_votes(all_encrypted_votes, public_key)

    # Serialize tally result untuk disimpan
    serialized_tally = serialize_encrypted_vote(tally_result)

    # Save tally result (still encrypted!)
    election.tally_result = {
        'encrypted_tally': serialized_tally,
        'total_votes': len(votes),
        'tallied': False  # Belum di-decrypt
    }
    db.session.commit()

    return jsonify({
        'success': True,
        'message': 'Homomorphic tally berhasil dilakukan',
        'total_votes': len(votes),
        # Ciphertext agregat per kandidat — buat ditampilkan di UI
        # (tetap terenkripsi, tidak bocorkan suara apa pun)
        'encrypted_tally': serialized_tally
    })


@bp.route('/decrypt', methods=['POST'])
def decrypt_results():
    """
    Decrypt hasil tally.

    Proses:
    1. Ambil encrypted tally dari database
    2. Decrypt menggunakan private key
    3. Simpan hasil final per kandidat

    CATATAN KEAMANAN:
    Operasi ini adalah yang paling sensitif. Di produksi:
    - Memerlukan multi-party authorization
    - Private key di-reconstruct dari shares (threshold)
    - Semua akses di-log untuk audit

    Response:
        {
            "success": true,
            "results": [
                { "candidate": "Kandidat A", "votes": 45 },
                { "candidate": "Kandidat B", "votes": 38 },
                ...
            ]
        }
    """
    election = ElectionKey.query.order_by(ElectionKey.id.desc()).first()

    if not election:
        return jsonify({
            'success': False,
            'error': 'Election tidak ditemukan'
        }), 400

    if not election.tally_result or 'encrypted_tally' not in election.tally_result:
        return jsonify({
            'success': False,
            'error': 'Tally belum dilakukan'
        }), 400

    if election.tally_result.get('tallied'):
        # Already decrypted, return existing results
        return jsonify({
            'success': True,
            'results': election.tally_result.get('results', []),
            'encrypted_tally': election.tally_result['encrypted_tally'],
            'already_decrypted': True
        })

    # Deserialize keys
    public_key = deserialize_public_key(election.public_key)
    private_key = deserialize_private_key(election.private_key, public_key)

    # Deserialize encrypted tally
    encrypted_tally = deserialize_encrypted_vote(
        election.tally_result['encrypted_tally'],
        public_key
    )

    # Decrypt tally
    plaintext_results = decrypt_tally(encrypted_tally, private_key)

    # Get candidates untuk mapping hasil
    candidates = Candidate.query.order_by(Candidate.nomor_urut).all()

    # Build results
    results = []
    for i, candidate in enumerate(candidates):
        results.append({
            'candidate_id': candidate.id,
            'nama': candidate.nama,
            'nomor_urut': candidate.nomor_urut,
            'votes': plaintext_results[i] if i < len(plaintext_results) else 0
        })

    # Update election with final results
    election.tally_result = {
        'encrypted_tally': election.tally_result['encrypted_tally'],
        'total_votes': election.tally_result['total_votes'],
        'tallied': True,
        'results': results
    }
    election.status = 'tallied'
    election.tallied_at = datetime.utcnow()
    db.session.commit()

    return jsonify({
        'success': True,
        'results': results,
        'total_votes': election.tally_result['total_votes'],
        'encrypted_tally': election.tally_result['encrypted_tally']
    })


@bp.route('/stats', methods=['GET'])
def get_stats():
    """
    Get statistik election.

    Response:
        {
            "total_voters": 100,
            "voted": 75,
            "participation_rate": 75.0,
            "election_status": "open"
        }
    """
    total_voters = Voter.query.count()
    voted = Voter.query.filter_by(has_voted=True).count()

    election = ElectionKey.query.order_by(ElectionKey.id.desc()).first()
    status = election.status if election else 'setup'

    participation_rate = (voted / total_voters * 100) if total_voters > 0 else 0

    return jsonify({
        'total_voters': total_voters,
        'voted': voted,
        'participation_rate': round(participation_rate, 2),
        'election_status': status,
        'has_keys': election.public_key is not None if election else False,
        'has_tally': election.tally_result is not None if election else False,
        # Timestamps (UTC isoformat) — dipakai pipeline UI buat hitung durasi tiap tahap
        'keys_created_at': election.created_at.isoformat() if election and election.created_at else None,
        'opened_at': election.opened_at.isoformat() if election and election.opened_at else None,
        'closed_at': election.closed_at.isoformat() if election and election.closed_at else None,
        'tallied_at': election.tallied_at.isoformat() if election and election.tallied_at else None
    })


@bp.route('/results', methods=['GET'])
def get_results():
    """
    Get hasil akhir election.

    Response (jika sudah tallied):
        {
            "status": "tallied",
            "results": [...],
            "total_votes": 150
        }

    Response (belum tallied):
        {
            "status": "open",
            "results": null
        }
    """
    election = ElectionKey.query.order_by(ElectionKey.id.desc()).first()

    if not election:
        return jsonify({
            'status': 'setup',
            'results': None
        })

    if election.status == 'tallied' and election.tally_result:
        return jsonify({
            'status': 'tallied',
            'results': election.tally_result.get('results', []),
            'total_votes': election.tally_result.get('total_votes', 0),
            'encrypted_tally': election.tally_result.get('encrypted_tally')
        })

    # Sudah di-tally tapi belum di-decrypt (status masih 'closed'):
    # ciphertext agregat tetap ditampilkan di step 4
    if election.tally_result and 'encrypted_tally' in election.tally_result:
        return jsonify({
            'status': election.status,
            'results': None,
            'encrypted_tally': election.tally_result['encrypted_tally']
        })

    return jsonify({
        'status': election.status,
        'results': None
    })


@bp.route('/public-key', methods=['GET'])
def get_public_key():
    """
    Umumkan public key election (n, g).

    Public key by definition memang boleh dipublikasikan — ini yang
    dipakai pihak luar (verifier independen) buat ngecek:

        E(total)_j = v_1[j] · v_2[j] ⋯ v_n[j]  (mod n²)

    TANPA private key, TANPA akses database — cukup endpoint publik ini
    + /ballots + E(total) yang diumumin.

    Response:
        { "n": "<617 digit>", "g": "<...>" }
    """
    election = ElectionKey.query.order_by(ElectionKey.id.desc()).first()

    if not election or not election.public_key:
        return jsonify({
            'success': False,
            'error': 'Belum ada keypair. Generate keys dulu.'
        }), 400

    # public_key tersimpan sebagai JSON string '{"n": "...", "g": "..."}'
    # langsung parse & umumkan — tidak perlu deserialize ke objek
    return jsonify(json.loads(election.public_key))


@bp.route('/ballots', methods=['GET'])
def get_ballots():
    """
    Bulletin board: daftar SEMUA suara terenkripsi (anonim).

    Ini pilar verifiability — siapapun bisa:
    1. Cek tiap ballot decrypt ke vektor one-hot (0/1) — butuh private key
    2. Kalikan semua ciphertext per kolom mod n^2 → harus sama dengan
       E(total) yang diumumin (butuh PUBLIC key doang!)

    voter_id SENGAJA tidak diikutkan — ballot box anonim.

    Response:
        {
            "count": 10,
            "ballots": [
                { "id": 1, "encrypted_vote": ["...", "...", "..."] }
            ]
        }
    """
    votes = Vote.query.order_by(Vote.id).all()

    return jsonify({
        'count': len(votes),
        'ballots': [
            {'id': v.id, 'encrypted_vote': v.encrypted_vote}
            for v in votes
        ]
    })


@bp.route('/seed-candidates', methods=['POST'])
def seed_candidates():
    """
    Seed data kandidat dummy untuk testing.

    Response:
        { "success": true, "count": 3 }
    """
    # Clear existing
    Candidate.query.delete()

    # Dummy candidates
    candidates_data = [
        {
            'nama': 'Ahmad Fauzi Rahman',
            'deskripsi': 'Calon Ketua BEM dengan visi "Fakultas Bersatu untuk Kemajuan". '
                        'Fokus pada peningkatan kesejahteraan mahasiswa dan digitalisasi layanan.',
            'nomor_urut': 1
        },
        {
            'nama': 'Siti Nurhaliza Putri',
            'deskripsi': 'Calon Ketua BEM dengan visi "Suara Mahasiswa, Aksi Nyata". '
                        'Fokus pada advokasi hak mahasiswa dan pengembangan soft skills.',
            'nomor_urut': 2
        },
        {
            'nama': 'Budi Santoso Wijaya',
            'deskripsi': 'Calon Ketua BEM dengan visi "Inovasi Tanpa Batas". '
                        'Fokus pada entrepreneurship mahasiswa dan kolaborasi industri.',
            'nomor_urut': 3
        }
    ]

    for data in candidates_data:
        candidate = Candidate(**data)
        db.session.add(candidate)

    db.session.commit()

    return jsonify({
        'success': True,
        'count': len(candidates_data),
        'candidates': [c.to_dict() for c in Candidate.query.all()]
    })


@bp.route('/seed-voters', methods=['POST'])
def seed_voters():
    """
    Seed data voter dummy untuk testing.

    Response:
        { "success": true, "count": 10 }
    """
    # Clear existing
    Vote.query.delete()
    Voter.query.delete()

    # Dummy voters (NIK format: 16 digit)
    voters_data = [
        '3201010101900001',
        '3201010101900002',
        '3201010101900003',
        '3201010101900004',
        '3201010101900005',
        '3201010101900006',
        '3201010101900007',
        '3201010101900008',
        '3201010101900009',
        '3201010101900010',
    ]

    for nik in voters_data:
        voter = Voter(nik=nik)
        voter.set_password('pass123')
        db.session.add(voter)

    db.session.commit()

    return jsonify({
        'success': True,
        'count': len(voters_data),
        'voters': [v.to_dict() for v in Voter.query.all()]
    })


@bp.route('/reset', methods=['POST'])
def reset_election():
    """
    Reset election untuk testing ulang.
    Hapus semua votes, reset voter has_voted, dan reset election status.

    Response:
        { "success": true }
    """
    # Delete all votes
    Vote.query.delete()

    # Reset all voters
    Voter.query.update({Voter.has_voted: False})

    # Delete election keys
    ElectionKey.query.delete()

    db.session.commit()

    return jsonify({
        'success': True,
        'message': 'Election berhasil di-reset'
    })


@bp.route('/init-db', methods=['POST'])
def init_database():
    """
    Inisialisasi database - drop semua tabel dan buat ulang.
    HANYA UNTUK PoC/DEVELOPMENT - JANGAN PAKAI DI PRODUKSI SEBENARNYA.

    Response:
        { "success": true, "message": "..." }
    """
    try:
        # Drop all tables and recreate
        db.drop_all()
        db.create_all()

        return jsonify({
            'success': True,
            'message': 'Database berhasil di-inisialisasi ulang'
        })
    except Exception as e:
        return jsonify({
            'success': False,
            'error': str(e)
        }), 500


@bp.route('/add-candidate', methods=['POST'])
def add_candidate():
    """
    Tambah kandidat baru.

    Request body:
        {
            "nomor_urut": 1,
            "nama": "Nama Kandidat",
            "deskripsi": "Visi misi..."
        }

    Response:
        { "success": true, "candidate": {...} }
    """
    data = request.get_json()

    nomor_urut = data.get('nomor_urut')
    nama = data.get('nama', '').strip()
    deskripsi = data.get('deskripsi', '').strip()
    foto = data.get('foto')  # base64 encoded image

    if not nomor_urut or not nama:
        return jsonify({
            'success': False,
            'error': 'Nomor urut dan nama wajib diisi'
        }), 400

    # Check duplicate nomor_urut
    existing = Candidate.query.filter_by(nomor_urut=nomor_urut).first()
    if existing:
        return jsonify({
            'success': False,
            'error': f'Nomor urut {nomor_urut} sudah dipakai'
        }), 400

    candidate = Candidate(
        nomor_urut=nomor_urut,
        nama=nama,
        deskripsi=deskripsi,
        foto=foto
    )
    db.session.add(candidate)
    db.session.commit()

    return jsonify({
        'success': True,
        'candidate': candidate.to_dict()
    })


@bp.route('/update-candidate/<int:candidate_id>', methods=['PUT'])
def update_candidate(candidate_id):
    """
    Update kandidat.

    Request body:
        {
            "nomor_urut": 1,
            "nama": "Nama Kandidat",
            "deskripsi": "Visi misi...",
            "foto": "data:image/..."
        }

    Response:
        { "success": true, "candidate": {...} }
    """
    candidate = Candidate.query.get(candidate_id)
    if not candidate:
        return jsonify({
            'success': False,
            'error': 'Kandidat tidak ditemukan'
        }), 404

    data = request.get_json()

    nomor_urut = data.get('nomor_urut')
    nama = data.get('nama', '').strip()
    deskripsi = data.get('deskripsi', '').strip()
    foto = data.get('foto')

    if not nomor_urut or not nama:
        return jsonify({
            'success': False,
            'error': 'Nomor urut dan nama wajib diisi'
        }), 400

    # Check duplicate nomor_urut (exclude current candidate)
    existing = Candidate.query.filter(
        Candidate.nomor_urut == nomor_urut,
        Candidate.id != candidate_id
    ).first()
    if existing:
        return jsonify({
            'success': False,
            'error': f'Nomor urut {nomor_urut} sudah dipakai'
        }), 400

    candidate.nomor_urut = nomor_urut
    candidate.nama = nama
    candidate.deskripsi = deskripsi
    if foto is not None:
        candidate.foto = foto

    db.session.commit()

    return jsonify({
        'success': True,
        'candidate': candidate.to_dict()
    })


@bp.route('/delete-candidate/<int:candidate_id>', methods=['DELETE'])
def delete_candidate(candidate_id):
    """
    Hapus kandidat.

    Response:
        { "success": true }
    """
    candidate = Candidate.query.get(candidate_id)
    if not candidate:
        return jsonify({
            'success': False,
            'error': 'Kandidat tidak ditemukan'
        }), 404

    db.session.delete(candidate)
    db.session.commit()

    return jsonify({
        'success': True,
        'message': f'Kandidat {candidate.nama} dihapus'
    })


# =============================================================================
# SIMULASI BAB 4 SKRIPSI
# =============================================================================

# Parameter tetap dari Bab 4 skripsi
_THESIS_P = 7
_THESIS_Q = 11
_THESIS_G = 78  # = 1 + n = 1 + 77

_THESIS_CHOICES = [1, 2, 1, 3, 1, 2, 1, 3, 2, 1]  # 1-indexed

_THESIS_R_VALUES = [
    [10, 27, 43],   # P1
    [73, 54,  9],   # P2
    [19, 51, 52],   # P3
    [47, 36, 48],   # P4
    [64, 41, 50],   # P5
    [38, 20,  2],   # P6
    [65,  8, 75],   # P7
    [25, 69, 57],   # P8
    [53, 59, 74],   # P9
    [60, 17, 12],   # P10
]


@bp.route('/simulation/thesis', methods=['POST'])
def run_thesis_simulation():
    """
    Jalankan simulasi lengkap sesuai Bab 4 skripsi.

    Menggunakan parameter tetap:
    - p = 7, q = 11, g = 78 (= 1 + n)
    - 3 kandidat, 10 pemilih
    - Pilihan dan nilai r deterministik

    Response berisi seluruh nilai intermediate untuk verifikasi
    terhadap perhitungan manual di skripsi.
    """
    # 1. Reset election
    Vote.query.delete()
    Voter.query.update({Voter.has_voted: False})
    ElectionKey.query.delete()
    Candidate.query.delete()
    Voter.query.delete()
    db.session.commit()

    # 2. Setup kandidat (3 kandidat)
    candidates_data = [
        {'nama': 'Kandidat 1', 'deskripsi': 'Kandidat pertama (Bab 4)', 'nomor_urut': 1},
        {'nama': 'Kandidat 2', 'deskripsi': 'Kandidat kedua (Bab 4)', 'nomor_urut': 2},
        {'nama': 'Kandidat 3', 'deskripsi': 'Kandidat ketiga (Bab 4)', 'nomor_urut': 3},
    ]
    for data in candidates_data:
        db.session.add(Candidate(**data))

    # 3. Setup voters (10 pemilih)
    for i in range(10):
        voter = Voter(nik=f'320101010190000{i+1}')
        voter.set_password('thesis')
        db.session.add(voter)

    db.session.commit()

    # 4. Generate keypair dengan p, q, g tetap (derive, bukan generate)
    pub, priv = native.derive_keypair(_THESIS_P, _THESIS_Q, _THESIS_G)
    n = pub.n
    n2 = pub.n2
    lam = priv.lam
    mu = priv.mu

    election = ElectionKey(
        public_key=serialize_public_key(pub),
        private_key=serialize_private_key(priv),
        status='open'
    )
    election.opened_at = datetime.utcnow()
    db.session.add(election)
    db.session.commit()

    # 5. Enkripsi suara dengan r deterministik
    voters = Voter.query.order_by(Voter.id).all()
    num_candidates = 3

    encryption_details = []  # untuk response
    all_encrypted_votes = []

    for i, voter in enumerate(voters):
        choice = _THESIS_CHOICES[i]  # 1-indexed
        onehot = [1 if j + 1 == choice else 0 for j in range(num_candidates)]
        r_values = _THESIS_R_VALUES[i]

        voter_ciphertexts = []
        voter_details = {
            'voter': f'P{i+1}',
            'choice': choice,
            'onehot': onehot,
            'ciphertexts': []
        }

        for j in range(num_candidates):
            m = onehot[j]
            r = r_values[j]
            c = pub.encrypt(m, r=r)
            voter_ciphertexts.append(c)

            voter_details['ciphertexts'].append({
                'kandidat': j + 1,
                'm': m,
                'r': r,
                'c': c
            })

        encryption_details.append(voter_details)
        all_encrypted_votes.append(voter_ciphertexts)

        # Simpan vote ke database (tanpa voter_id untuk menjaga anonimitas)
        vote = Vote(
            encrypted_vote=serialize_encrypted_vote(voter_ciphertexts)
        )
        db.session.add(vote)
        voter.has_voted = True

    db.session.commit()

    # 6. Homomorphic tally
    tally_details = []
    tallies = []

    for j in range(num_candidates):
        acc = 1
        steps = []
        for i in range(len(voters)):
            c_ij = all_encrypted_votes[i][j]
            acc_prev = acc
            acc = (acc * c_ij) % n2
            steps.append({
                'step': i + 1,
                'c_ij': c_ij,
                'acc_prev': acc_prev,
                'acc': acc
            })
        tallies.append(acc)
        tally_details.append({
            'kandidat': j + 1,
            'T': acc,
            'steps': steps
        })

    # 7. Dekripsi hasil
    decryption_details = []
    results = []

    for j in range(num_candidates):
        T_j = tallies[j]
        T_lam = pow(T_j, lam, n2)
        L_T = native.L(T_lam, n)
        m_j = (L_T * mu) % n

        decryption_details.append({
            'kandidat': j + 1,
            'T': T_j,
            'T_lam_mod_n2': T_lam,
            'L_T': L_T,
            'result': m_j
        })
        results.append(m_j)

    # 8. Ground truth
    ground_truth = [_THESIS_CHOICES.count(j + 1) for j in range(num_candidates)]

    # Update election status
    election.status = 'tallied'
    election.closed_at = datetime.utcnow()
    election.tallied_at = datetime.utcnow()
    election.tally_result = {
        'encrypted_tally': serialize_encrypted_vote(tallies),
        'total_votes': len(voters),
        'tallied': True,
        'results': [
            {'kandidat': j + 1, 'nama': f'Kandidat {j+1}', 'votes': results[j]}
            for j in range(num_candidates)
        ]
    }
    db.session.commit()

    return jsonify({
        'success': True,
        'message': 'Simulasi Bab 4 skripsi berhasil dijalankan',

        # Parameter kunci
        'key_params': {
            'p': _THESIS_P,
            'q': _THESIS_Q,
            'n': n,
            'n2': n2,
            'g': _THESIS_G,
            'lambda': lam,
            'mu': mu
        },

        # Detail enkripsi per pemilih
        'encryption': encryption_details,

        # Detail tally per kandidat
        'tally': tally_details,

        # Detail dekripsi
        'decryption': decryption_details,

        # Hasil akhir
        'results': results,
        'ground_truth': ground_truth,
        'verified': results == ground_truth
    })


@bp.route('/simulation/thesis-detailed', methods=['POST'])
def run_thesis_simulation_detailed():
    """
    Jalankan simulasi Bab 4 skripsi dengan LANGKAH PERHITUNGAN LENGKAP.

    Menampilkan setiap langkah sesuai langkah.md:
    - Algoritma Euclidean untuk gcd
    - Algoritma Euclidean diperluas untuk invers modular
    - Ekspansi binomial untuk (1+n)^m mod n²
    - CRT untuk perpangkatan modular

    Response berisi detail lengkap setiap operasi matematika.
    """
    # Gunakan parameter thesis yang sama
    result = calculation_steps.full_simulation_steps(
        p=_THESIS_P,
        q=_THESIS_Q,
        choices=_THESIS_CHOICES,
        r_values=_THESIS_R_VALUES
    )

    return jsonify({
        'success': True,
        'message': 'Simulasi dengan langkah perhitungan lengkap',
        **result
    })
