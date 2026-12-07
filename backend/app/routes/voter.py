"""
Voter routes untuk operasi voting.

Endpoints:
- GET /candidates - List semua kandidat
- GET /status - Status election (open/closed)
- POST /vote - Submit encrypted vote
"""

from flask import Blueprint, request, jsonify, session
from app import db
from app.models import Voter, Candidate, Vote, ElectionKey
from app.crypto import (
    encrypt_vote,
    serialize_encrypted_vote,
    deserialize_public_key
)

bp = Blueprint('voter', __name__)


def get_current_voter():
    """Helper untuk mendapatkan voter yang sedang login."""
    voter_id = session.get('voter_id')
    if not voter_id:
        return None
    return Voter.query.get(voter_id)


@bp.route('/candidates', methods=['GET'])
def list_candidates():
    """
    Get daftar kandidat.

    Response:
        {
            "candidates": [
                { "id": 1, "nama": "Kandidat A", "deskripsi": "...", "nomor_urut": 1 },
                ...
            ]
        }
    """
    candidates = Candidate.query.order_by(Candidate.nomor_urut).all()
    return jsonify({
        'candidates': [c.to_dict() for c in candidates]
    })


@bp.route('/status', methods=['GET'])
def election_status():
    """
    Get status election saat ini.

    Response:
        {
            "status": "open",  // setup, open, closed, tallied
            "can_vote": true,
            "has_keys": true
        }
    """
    election = ElectionKey.query.order_by(ElectionKey.id.desc()).first()

    if not election:
        return jsonify({
            'status': 'setup',
            'can_vote': False,
            'has_keys': False
        })

    return jsonify({
        'status': election.status,
        'can_vote': election.status == 'open',
        'has_keys': election.public_key is not None
    })


@bp.route('/vote', methods=['POST'])
def cast_vote():
    """
    Submit vote untuk kandidat tertentu.

    Proses:
    1. Validasi voter sudah login dan belum voting
    2. Validasi election status = 'open'
    3. Buat vektor one-hot berdasarkan candidate_id
    4. Encrypt vektor menggunakan Paillier public key
    5. Simpan encrypted vote ke database
    6. Tandai voter sebagai sudah voting

    Request body:
        { "candidate_id": 2 }

    Response (success):
        { "success": true, "message": "Suara berhasil disimpan" }

    Response (error):
        { "success": false, "error": "..." }

    DESAIN KRIPTOGRAFI:
    - Enkripsi dilakukan di backend, bukan di browser
    - Untuk keamanan lebih tinggi (future work), enkripsi bisa dilakukan
      client-side dengan public key, sehingga backend tidak pernah melihat
      plaintext vote sama sekali
    """
    # Check voter login
    voter = get_current_voter()
    if not voter:
        return jsonify({
            'success': False,
            'error': 'Anda harus login terlebih dahulu'
        }), 401

    # Check belum voting
    if voter.has_voted:
        return jsonify({
            'success': False,
            'error': 'Anda sudah memberikan suara'
        }), 400

    # Check election status
    election = ElectionKey.query.order_by(ElectionKey.id.desc()).first()
    if not election or election.status != 'open':
        return jsonify({
            'success': False,
            'error': 'Voting belum dibuka atau sudah ditutup'
        }), 400

    if not election.public_key:
        return jsonify({
            'success': False,
            'error': 'Kunci enkripsi belum di-generate'
        }), 400

    # Get request data
    data = request.get_json()
    candidate_id = data.get('candidate_id')

    if not candidate_id:
        return jsonify({
            'success': False,
            'error': 'Pilih salah satu kandidat'
        }), 400

    # Get candidate
    candidate = Candidate.query.get(candidate_id)
    if not candidate:
        return jsonify({
            'success': False,
            'error': 'Kandidat tidak ditemukan'
        }), 400

    # Get all candidates (untuk mengetahui jumlah kandidat)
    all_candidates = Candidate.query.order_by(Candidate.nomor_urut).all()
    num_candidates = len(all_candidates)

    # Find index of selected candidate (based on nomor_urut order)
    candidate_index = None
    for i, c in enumerate(all_candidates):
        if c.id == candidate_id:
            candidate_index = i
            break

    if candidate_index is None:
        return jsonify({
            'success': False,
            'error': 'Kandidat tidak valid'
        }), 400

    # Deserialize public key
    public_key = deserialize_public_key(election.public_key)

    # Encrypt vote sebagai vektor one-hot
    # Contoh: 3 kandidat, pilih kandidat index 1 -> [E(0), E(1), E(0)]
    encrypted_vector = encrypt_vote(candidate_index, num_candidates, public_key)

    # Serialize untuk disimpan ke database
    serialized_vote = serialize_encrypted_vote(encrypted_vector)

    # Save vote
    vote = Vote(
        voter_id=voter.id,
        encrypted_vote=serialized_vote
    )
    db.session.add(vote)

    # Mark voter as voted
    voter.has_voted = True

    db.session.commit()

    return jsonify({
        'success': True,
        'message': 'Suara Anda berhasil disimpan secara terenkripsi'
    })
