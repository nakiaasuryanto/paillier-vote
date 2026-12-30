import secrets
from flask import Blueprint, request, jsonify, session
from app import db
from app.models import Voter, Candidate, Vote, ElectionKey
from app.crypto import encrypt_vote, serialize_encrypted_vote, deserialize_public_key

bp = Blueprint('voter', __name__)


@bp.route('/candidates', methods=['GET'])
def list_candidates():
    """Get daftar kandidat."""
    candidates = Candidate.query.order_by(Candidate.nomor_urut).all()
    return jsonify({'candidates': [c.to_dict() for c in candidates]})


@bp.route('/status', methods=['GET'])
def election_status():
    """Get status election saat ini."""
    election = ElectionKey.query.order_by(ElectionKey.id.desc()).first()
    if not election:
        return jsonify({'status': 'setup', 'can_vote': False, 'has_keys': False})
    return jsonify({
        'status': election.status,
        'can_vote': election.status == 'open',
        'has_keys': election.public_key is not None
    })


@bp.route('/vote', methods=['POST'])
def cast_vote():
    """
    Submit vote untuk kandidat.

    Proses:
    1. Validasi voter login dan belum voting
    2. Buat vektor one-hot dan enkripsi dengan Paillier
    3. Simpan encrypted vote (tanpa voter_id untuk anonimitas)
    4. Tandai voter sebagai sudah voting
    """
    voter_id = session.get('voter_id')
    if not voter_id:
        return jsonify({'success': False, 'error': 'Anda harus login terlebih dahulu'}), 401

    data = request.get_json()
    candidate_id = data.get('candidate_id')
    if not candidate_id:
        return jsonify({'success': False, 'error': 'Pilih salah satu kandidat'}), 400

    try:
        # Lock voter row untuk mencegah double voting
        voter = db.session.query(Voter).filter(Voter.id == voter_id).with_for_update().first()
        if not voter:
            return jsonify({'success': False, 'error': 'Voter tidak ditemukan'}), 401

        if voter.has_voted:
            db.session.rollback()
            return jsonify({'success': False, 'error': 'Anda sudah memberikan suara'}), 400

        # Check election status
        election = ElectionKey.query.order_by(ElectionKey.id.desc()).first()
        if not election or election.status != 'open':
            db.session.rollback()
            return jsonify({'success': False, 'error': 'Voting belum dibuka atau sudah ditutup'}), 400

        if not election.public_key:
            db.session.rollback()
            return jsonify({'success': False, 'error': 'Kunci enkripsi belum di-generate'}), 400

        # Get candidate
        candidate = Candidate.query.get(candidate_id)
        if not candidate:
            db.session.rollback()
            return jsonify({'success': False, 'error': 'Kandidat tidak ditemukan'}), 400

        # Find candidate index
        all_candidates = Candidate.query.order_by(Candidate.nomor_urut).all()
        candidate_index = next((i for i, c in enumerate(all_candidates) if c.id == candidate_id), None)
        if candidate_index is None:
            db.session.rollback()
            return jsonify({'success': False, 'error': 'Kandidat tidak valid'}), 400

        # Encrypt vote sebagai vektor one-hot
        public_key = deserialize_public_key(election.public_key)
        encrypted_vector = encrypt_vote(candidate_index, len(all_candidates), public_key)
        serialized_vote = serialize_encrypted_vote(encrypted_vector)

        # Generate vote_code (XXXX-XXXX)
        vote_code = secrets.token_hex(2).upper() + '-' + secrets.token_hex(2).upper()

        # Save vote tanpa voter_id (anonimitas)
        vote = Vote(encrypted_vote=serialized_vote, vote_code=vote_code)
        db.session.add(vote)
        voter.has_voted = True
        db.session.commit()

        return jsonify({
            'success': True,
            'message': 'Suara Anda berhasil disimpan secara terenkripsi',
            'verification_code': vote_code
        })

    except Exception as e:
        db.session.rollback()
        return jsonify({'success': False, 'error': f'Terjadi kesalahan: {str(e)}'}), 500


@bp.route('/verify', methods=['GET'])
def verify_vote():
    """Verifikasi kode bukti suara."""
    code = request.args.get('code', '').strip().upper()
    if not code:
        return jsonify({'valid': False, 'error': 'Kode verifikasi tidak boleh kosong'}), 400

    vote = Vote.query.filter_by(vote_code=code).first()
    if vote:
        return jsonify({'valid': True, 'message': 'Suara Anda tercatat di ballot box', 'ballot_id': vote.id})
    return jsonify({'valid': False, 'error': 'Kode tidak ditemukan dalam ballot box'})
