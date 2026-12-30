"""Admin routes untuk manajemen election."""

import json
import time
import queue
import threading
from datetime import datetime
from flask import Blueprint, request, jsonify, Response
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


def resize_base64_photo(foto_base64: str, max_size: tuple = (400, 500)) -> str:
    """Resize base64 encoded photo untuk tampilan optimal."""
    if not foto_base64 or not foto_base64.startswith('data:image'):
        return foto_base64

    try:
        from PIL import Image
        from io import BytesIO
        import base64

        header, data = foto_base64.split(',', 1)
        image_data = base64.b64decode(data)

        img = Image.open(BytesIO(image_data))
        img.thumbnail(max_size, Image.Resampling.LANCZOS)

        if img.mode in ('RGBA', 'P'):
            img = img.convert('RGB')

        buffer = BytesIO()
        img.save(buffer, format='JPEG', quality=85)
        b64 = base64.b64encode(buffer.getvalue()).decode('utf-8')

        return f'data:image/jpeg;base64,{b64}'
    except Exception as e:
        print(f"Error resizing photo: {e}")
        return foto_base64


# SSE Log Streaming
_log_buffer = []
_log_buffer_max = 100
_log_clients = []
_log_lock = threading.Lock()


def push_log(message: str, level: str = 'info'):
    """Push log message ke semua SSE clients."""
    timestamp = datetime.now().strftime('%H:%M:%S')
    log_entry = {'timestamp': timestamp, 'level': level, 'message': message}

    with _log_lock:
        _log_buffer.append(log_entry)
        if len(_log_buffer) > _log_buffer_max:
            _log_buffer.pop(0)

        dead_clients = []
        for client_queue in _log_clients:
            try:
                client_queue.put_nowait(log_entry)
            except:
                dead_clients.append(client_queue)

        for dead in dead_clients:
            _log_clients.remove(dead)


def clear_logs():
    """Clear semua logs dari buffer."""
    global _log_buffer
    with _log_lock:
        _log_buffer.clear()


@bp.route('/logs/stream')
def stream_logs():
    """SSE endpoint untuk realtime log streaming."""
    def generate():
        client_queue = queue.Queue()

        with _log_lock:
            _log_clients.append(client_queue)
            for entry in _log_buffer:
                yield f"data: {json.dumps(entry)}\n\n"

        try:
            while True:
                try:
                    entry = client_queue.get(timeout=30)
                    yield f"data: {json.dumps(entry)}\n\n"
                except queue.Empty:
                    yield ": keepalive\n\n"
        except GeneratorExit:
            with _log_lock:
                if client_queue in _log_clients:
                    _log_clients.remove(client_queue)

    return Response(
        generate(),
        mimetype='text/event-stream',
        headers={
            'Cache-Control': 'no-cache',
            'Connection': 'keep-alive',
            'X-Accel-Buffering': 'no'
        }
    )


@bp.route('/keygen', methods=['POST'])
def generate_keys():
    """Generate Paillier keypair untuk election."""
    data = request.get_json() or {}
    bit_length = data.get('bit_length', 2048)

    push_log('Memulai key generation...', 'info')

    existing = ElectionKey.query.order_by(ElectionKey.id.desc()).first()
    if existing and existing.status != 'setup':
        push_log(f'Gagal: Election sudah dalam status {existing.status}', 'error')
        return jsonify({
            'success': False,
            'error': f'Election sudah dalam status {existing.status}'
        }), 400

    push_log(f'Generating bilangan prima p dan q ({bit_length//2}-bit each)...', 'info')

    public_key, private_key = generate_keypair(key_size=bit_length)

    def trunc(n, length=20):
        s = str(n)
        if len(s) <= length:
            return s
        return s[:length//2] + '...' + s[-(length//2):]

    push_log(f'p = {trunc(private_key.p)}', 'info')
    push_log(f'q = {trunc(private_key.q)}', 'info')
    push_log(f'n = p × q = {trunc(public_key.n)}', 'info')
    push_log(f'g = n + 1 = {trunc(public_key.g)}', 'info')
    push_log(f'λ = lcm(p-1, q-1) = {trunc(private_key.lam)}', 'info')
    push_log(f'μ = L(g^λ mod n²)⁻¹ mod n = {trunc(private_key.mu)}', 'info')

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
    push_log('Keypair Paillier berhasil di-generate ✓', 'success')

    return jsonify({
        'success': True,
        'message': 'Keypair Paillier berhasil di-generate',
        'election_id': election.id
    })


@bp.route('/open-voting', methods=['POST'])
def open_voting():
    """Buka voting (ubah status ke 'open')."""
    push_log('Membuka sesi voting...', 'info')
    election = ElectionKey.query.order_by(ElectionKey.id.desc()).first()

    if not election:
        push_log('Gagal: Election belum dibuat', 'error')
        return jsonify({'success': False, 'error': 'Election belum dibuat'}), 400

    if not election.public_key:
        push_log('Gagal: Keypair belum di-generate', 'error')
        return jsonify({'success': False, 'error': 'Keypair belum di-generate'}), 400

    if election.status != 'setup':
        push_log(f'Gagal: Election dalam status {election.status}', 'error')
        return jsonify({'success': False, 'error': f'Status: {election.status}'}), 400

    election.status = 'open'
    election.opened_at = datetime.utcnow()
    db.session.commit()

    push_log('Voting berhasil dibuka ✓', 'success')
    return jsonify({'success': True, 'message': 'Voting berhasil dibuka'})


@bp.route('/close-voting', methods=['POST'])
def close_voting():
    """Tutup voting (ubah status ke 'closed')."""
    push_log('Menutup sesi voting...', 'info')
    election = ElectionKey.query.order_by(ElectionKey.id.desc()).first()

    if not election or election.status != 'open':
        push_log('Gagal: Voting tidak dalam status open', 'error')
        return jsonify({'success': False, 'error': 'Voting tidak dalam status open'}), 400

    election.status = 'closed'
    election.closed_at = datetime.utcnow()
    db.session.commit()

    push_log('Voting berhasil ditutup ✓', 'success')
    return jsonify({'success': True, 'message': 'Voting berhasil ditutup'})


@bp.route('/tally', methods=['POST'])
def run_tally():
    """Jalankan homomorphic tally: Tally = Π Cᵢ mod n²"""
    push_log('Memulai homomorphic tally...', 'info')
    election = ElectionKey.query.order_by(ElectionKey.id.desc()).first()

    if not election or election.status != 'closed':
        push_log('Gagal: Voting harus ditutup terlebih dahulu', 'error')
        return jsonify({'success': False, 'error': 'Voting harus ditutup dulu'}), 400

    votes = Vote.query.all()
    if not votes:
        push_log('Gagal: Tidak ada suara untuk di-tally', 'error')
        return jsonify({'success': False, 'error': 'Tidak ada suara'}), 400

    push_log(f'Mengambil {len(votes)} encrypted votes dari database', 'info')

    public_key = deserialize_public_key(election.public_key)

    push_log('Deserialize encrypted votes...', 'info')
    all_encrypted_votes = []
    for vote in votes:
        encrypted_vote = deserialize_encrypted_vote(vote.encrypted_vote, public_key)
        all_encrypted_votes.append(encrypted_vote)

    push_log('Menjalankan homomorphic addition: Tally = Π Cᵢ mod n²', 'info')

    num_candidates = len(all_encrypted_votes[0]) if all_encrypted_votes else 0
    num_voters = len(all_encrypted_votes)
    n2 = public_key.n2
    tally_result = []

    for j in range(num_candidates):
        push_log(f'Kandidat {j+1}: mengalikan {num_voters} ciphertext...', 'info')

        acc = 1
        mult_parts = []
        for i in range(num_voters):
            c_ij = all_encrypted_votes[i][j]
            mult_parts.append(f'c{i+1}')
            acc = (acc * c_ij) % n2

        push_log(f'  T{j+1} = {" × ".join(mult_parts)} mod n²', 'info')

        acc_str = str(acc)
        if len(acc_str) > 24:
            acc_str = acc_str[:12] + '...' + acc_str[-8:]
        push_log(f'  T{j+1} = {acc_str}', 'info')

        tally_result.append(acc)

    serialized_tally = serialize_encrypted_vote(tally_result)

    election.tally_result = {
        'encrypted_tally': serialized_tally,
        'total_votes': len(votes),
        'tallied': False
    }
    db.session.commit()

    push_log(f'Homomorphic tally berhasil ({len(votes)} suara) ✓', 'success')
    return jsonify({
        'success': True,
        'message': 'Homomorphic tally berhasil',
        'total_votes': len(votes),
        'encrypted_tally': serialized_tally
    })


@bp.route('/decrypt', methods=['POST'])
def decrypt_results():
    """Decrypt hasil tally: m = L(C^λ mod n²) × μ mod n"""
    push_log('Memulai dekripsi hasil tally...', 'info')
    election = ElectionKey.query.order_by(ElectionKey.id.desc()).first()

    if not election:
        push_log('Gagal: Election tidak ditemukan', 'error')
        return jsonify({'success': False, 'error': 'Election tidak ditemukan'}), 400

    if not election.tally_result or 'encrypted_tally' not in election.tally_result:
        push_log('Gagal: Tally belum dilakukan', 'error')
        return jsonify({'success': False, 'error': 'Tally belum dilakukan'}), 400

    if election.tally_result.get('tallied'):
        push_log('Hasil dekripsi sudah ada, mengembalikan cache', 'info')
        return jsonify({
            'success': True,
            'results': election.tally_result.get('results', []),
            'encrypted_tally': election.tally_result['encrypted_tally'],
            'already_decrypted': True
        })

    push_log('Loading private key untuk dekripsi...', 'info')
    public_key = deserialize_public_key(election.public_key)
    private_key = deserialize_private_key(election.private_key, public_key)

    push_log('Deserialize encrypted tally...', 'info')
    encrypted_tally = deserialize_encrypted_vote(
        election.tally_result['encrypted_tally'],
        public_key
    )

    n = private_key.public_key.n
    n2 = private_key.public_key.n2
    lam = private_key.lam
    mu = private_key.mu

    def L(u, n):
        return (u - 1) // n

    def trunc(x):
        s = str(x)
        if len(s) > 20:
            return s[:8] + '...' + s[-8:]
        return s

    push_log('Menjalankan dekripsi: m = L(C^λ mod n²) × μ mod n', 'info')
    push_log(f'  λ = {trunc(lam)}', 'info')
    push_log(f'  μ = {trunc(mu)}', 'info')
    push_log(f'  n = {trunc(n)}', 'info')

    candidates = Candidate.query.order_by(Candidate.nomor_urut).all()
    results = []

    for i, c in enumerate(encrypted_tally):
        candidate = candidates[i] if i < len(candidates) else None
        cand_name = candidate.nama if candidate else f'Kandidat {i+1}'

        push_log(f'Kandidat {i+1} ({cand_name}):', 'info')
        push_log(f'  T{i+1} = {trunc(c)}', 'info')

        c_lambda = pow(c, lam, n2)
        push_log(f'  T{i+1}^λ mod n² = {trunc(c_lambda)}', 'info')

        lx = L(c_lambda, n)
        push_log(f'  L(T{i+1}^λ mod n²) = {trunc(lx)}', 'info')

        m = (lx * mu) % n
        push_log(f'  m{i+1} = L(...) × μ mod n = {m}', 'success')

        results.append({
            'candidate_id': candidate.id if candidate else None,
            'nama': cand_name,
            'nomor_urut': candidate.nomor_urut if candidate else i + 1,
            'votes': m,
            'foto': candidate.foto if candidate else None
        })

    election.tally_result = {
        'encrypted_tally': election.tally_result['encrypted_tally'],
        'total_votes': election.tally_result['total_votes'],
        'tallied': True,
        'results': results
    }
    election.status = 'tallied'
    election.tallied_at = datetime.utcnow()
    db.session.commit()

    push_log('Dekripsi berhasil, hasil final tersedia ✓', 'success')
    return jsonify({
        'success': True,
        'results': results,
        'total_votes': election.tally_result['total_votes'],
        'encrypted_tally': election.tally_result['encrypted_tally']
    })


@bp.route('/announce', methods=['POST'])
def announce_results():
    """Umumkan hasil election (ubah status ke 'announced')."""
    push_log('Mengumumkan hasil election...', 'info')
    election = ElectionKey.query.order_by(ElectionKey.id.desc()).first()

    if not election or election.status != 'tallied':
        push_log('Gagal: Election belum di-decrypt', 'error')
        return jsonify({'success': False, 'error': 'Election belum di-decrypt'}), 400

    election.status = 'announced'
    election.announced_at = datetime.utcnow()
    db.session.commit()

    push_log('Hasil election berhasil diumumkan ✓', 'success')
    return jsonify({'success': True, 'message': 'Hasil berhasil diumumkan'})


@bp.route('/stats', methods=['GET'])
def get_stats():
    """Get statistik election."""
    total_voters = Voter.query.count()
    voted = Voter.query.filter_by(has_voted=True).count()

    election = ElectionKey.query.order_by(ElectionKey.id.desc()).first()
    status = election.status if election else 'setup'

    participation_rate = (voted / total_voters * 100) if total_voters > 0 else 0

    keys = None
    if election and election.public_key and election.private_key:
        pub_data = json.loads(election.public_key)
        priv_data = json.loads(election.private_key)
        keys = {
            'n': pub_data.get('n'),
            'g': pub_data.get('g'),
            'lambda': None,
            'mu': None
        }
        if 'p' in priv_data and 'q' in priv_data:
            from app.crypto.paillier_native import lcm, L, mod_inverse
            p = int(priv_data['p'])
            q = int(priv_data['q'])
            g = int(priv_data['g'])
            n = p * q
            n2 = n * n
            lam = lcm(p - 1, q - 1)
            gl = L(pow(g, lam, n2), n)
            mu = mod_inverse(gl, n)
            keys['lambda'] = str(lam)
            keys['mu'] = str(mu)

    tally_result = None
    if election and election.tally_result:
        tally_result = election.tally_result

    return jsonify({
        'total_voters': total_voters,
        'voted': voted,
        'participation_rate': round(participation_rate, 2),
        'election_status': status,
        'has_keys': election.public_key is not None if election else False,
        'has_tally': election.tally_result is not None if election else False,
        'keys': keys,
        'tally_result': tally_result,
        'keys_created_at': election.created_at.isoformat() if election and election.created_at else None,
        'opened_at': election.opened_at.isoformat() if election and election.opened_at else None,
        'closed_at': election.closed_at.isoformat() if election and election.closed_at else None,
        'tallied_at': election.tallied_at.isoformat() if election and election.tallied_at else None
    })


@bp.route('/voters', methods=['GET'])
def get_voters():
    """Get daftar semua voter dengan status voting."""
    voters = Voter.query.order_by(Voter.id).all()
    return jsonify({
        'count': len(voters),
        'voters': [{'username': v.username, 'has_voted': v.has_voted} for v in voters]
    })


@bp.route('/results', methods=['GET'])
def get_results():
    """Get hasil akhir election."""
    election = ElectionKey.query.order_by(ElectionKey.id.desc()).first()

    if not election:
        return jsonify({'status': 'setup', 'results': None})

    if election.status in ('tallied', 'announced') and election.tally_result:
        results = election.tally_result.get('results', [])
        candidates = {c.id: c for c in Candidate.query.all()}
        for r in results:
            if not r.get('foto') and r.get('candidate_id'):
                c = candidates.get(r['candidate_id'])
                if c:
                    r['foto'] = c.foto
        return jsonify({
            'status': 'tallied',
            'results': results,
            'total_votes': election.tally_result.get('total_votes', 0),
            'encrypted_tally': election.tally_result.get('encrypted_tally')
        })

    if election.tally_result and 'encrypted_tally' in election.tally_result:
        return jsonify({
            'status': election.status,
            'results': None,
            'encrypted_tally': election.tally_result['encrypted_tally']
        })

    return jsonify({'status': election.status, 'results': None})


@bp.route('/public-key', methods=['GET'])
def get_public_key():
    """Get public key election (n, g)."""
    election = ElectionKey.query.order_by(ElectionKey.id.desc()).first()

    if not election or not election.public_key:
        return jsonify({'success': False, 'error': 'Belum ada keypair'}), 400

    return jsonify(json.loads(election.public_key))


@bp.route('/ballots', methods=['GET'])
def get_ballots():
    """Bulletin board: daftar semua suara terenkripsi (anonim)."""
    votes = Vote.query.order_by(Vote.id).all()
    return jsonify({
        'count': len(votes),
        'ballots': [
            {'id': v.id, 'encrypted_vote': v.encrypted_vote, 'vote_code': v.vote_code}
            for v in votes
        ]
    })


@bp.route('/seed-candidates', methods=['POST'])
def seed_candidates():
    """Seed data kandidat dengan foto real."""
    import base64
    import os
    from PIL import Image
    from io import BytesIO

    Candidate.query.delete()

    photos_dir = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(__file__))), '..', 'frontend', 'public', 'candidates')

    def load_photo(filename):
        try:
            filepath = os.path.join(photos_dir, filename)
            if not os.path.exists(filepath):
                return None
            with Image.open(filepath) as img:
                img.thumbnail((400, 500), Image.Resampling.LANCZOS)
                if img.mode in ('RGBA', 'P'):
                    img = img.convert('RGB')
                buffer = BytesIO()
                img.save(buffer, format='JPEG', quality=85)
                b64 = base64.b64encode(buffer.getvalue()).decode('utf-8')
                return f'data:image/jpeg;base64,{b64}'
        except Exception as e:
            print(f"Error loading photo {filename}: {e}")
            return None

    candidates_data = [
        {
            'nama': 'Annisa Choirun Nadzifah',
            'deskripsi': 'Mewujudkan Indonesia maju, mandiri, dan berdaya saing global.',
            'nomor_urut': 1,
            'foto': load_photo('Annisa.JPG'),
            'visi': 'Mewujudkan Indonesia maju, mandiri, dan berdaya saing global.',
            'misi': '1. Meningkatkan kualitas pendidikan dan keterampilan masyarakat.\n2. Mendorong inovasi, riset, dan pengembangan teknologi.\n3. Memperkuat UMKM dan industri dalam negeri.\n4. Memeratakan pembangunan dan infrastruktur nasional.'
        },
        {
            'nama': 'Dini Naily Farchati',
            'deskripsi': 'Mewujudkan Indonesia yang adil, sejahtera, dan inklusif.',
            'nomor_urut': 2,
            'foto': load_photo('Dini.JPG'),
            'visi': 'Mewujudkan Indonesia yang adil, sejahtera, dan inklusif.',
            'misi': '1. Memperluas akses pendidikan dan kesehatan berkualitas.\n2. Mengurangi kesenjangan sosial dan ekonomi.\n3. Menciptakan lapangan kerja yang layak.\n4. Memperkuat perlindungan sosial masyarakat.'
        },
        {
            'nama': 'Muyassaroh',
            'deskripsi': 'Mewujudkan Indonesia lestari melalui pembangunan berkelanjutan.',
            'nomor_urut': 3,
            'foto': load_photo('Muyassaroh.JPG'),
            'visi': 'Mewujudkan Indonesia lestari melalui pembangunan berkelanjutan.',
            'misi': '1. Mengembangkan energi bersih dan terbarukan.\n2. Melindungi ekosistem dan keanekaragaman hayati.\n3. Mendorong ekonomi hijau dan industri ramah lingkungan.\n4. Meningkatkan kesadaran masyarakat terhadap lingkungan.'
        },
        {
            'nama': 'Ninik Hikmatus Soliha',
            'deskripsi': 'Mewujudkan Indonesia bersatu, demokratis, dan berintegritas.',
            'nomor_urut': 4,
            'foto': load_photo('Ninik.JPG'),
            'visi': 'Mewujudkan Indonesia bersatu, demokratis, dan berintegritas.',
            'misi': '1. Memperkuat persatuan dan toleransi dalam keberagaman.\n2. Mewujudkan pemerintahan transparan dan akuntabel.\n3. Menegakkan hukum secara adil tanpa diskriminasi.\n4. Meningkatkan partisipasi masyarakat dalam pembangunan.'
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
    """Seed data voter dummy untuk testing."""
    Vote.query.delete()
    Voter.query.delete()

    voters_data = [
        '3201010101900001', '3201010101900002', '3201010101900003',
        '3201010101900004', '3201010101900005', '3201010101900006',
        '3201010101900007', '3201010101900008', '3201010101900009',
        '3201010101900010',
    ]

    for username in voters_data:
        voter = Voter(username=username, password='pass123')
        db.session.add(voter)

    db.session.commit()

    return jsonify({
        'success': True,
        'count': len(voters_data),
        'voters': [v.to_dict() for v in Voter.query.all()]
    })


@bp.route('/reset-keys', methods=['POST'])
def reset_keys():
    """Reset kunci dan votes saja, kandidat tetap ada."""
    clear_logs()
    Vote.query.delete()
    ElectionKey.query.delete()
    Voter.query.update({Voter.has_voted: False})
    db.session.commit()

    push_log('Kunci dan suara berhasil direset', 'success')
    return jsonify({'success': True, 'message': 'Kunci dan suara berhasil direset'})


@bp.route('/reset', methods=['POST'])
def reset_election():
    """Reset election - hapus SEMUA data."""
    clear_logs()
    Vote.query.delete()
    Candidate.query.delete()
    ElectionKey.query.delete()
    Voter.query.update({Voter.has_voted: False})
    db.session.commit()

    push_log('Semua data berhasil dihapus', 'success')
    return jsonify({'success': True, 'message': 'Semua data berhasil dihapus'})


@bp.route('/init-db', methods=['POST'])
def init_database():
    """Inisialisasi database - drop semua tabel dan buat ulang."""
    try:
        db.drop_all()
        db.create_all()
        return jsonify({'success': True, 'message': 'Database berhasil di-inisialisasi'})
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500


@bp.route('/add-candidate', methods=['POST'])
def add_candidate():
    """Tambah kandidat baru."""
    data = request.get_json()

    nomor_urut = data.get('nomor_urut')
    nama = data.get('nama', '').strip()
    deskripsi = data.get('deskripsi', '').strip()
    foto_raw = data.get('foto')
    foto = resize_base64_photo(foto_raw) if foto_raw else None

    if not nomor_urut or not nama:
        return jsonify({'success': False, 'error': 'Nomor urut dan nama wajib diisi'}), 400

    existing = Candidate.query.filter_by(nomor_urut=nomor_urut).first()
    if existing:
        return jsonify({'success': False, 'error': f'Nomor urut {nomor_urut} sudah dipakai'}), 400

    candidate = Candidate(nomor_urut=nomor_urut, nama=nama, deskripsi=deskripsi, foto=foto)
    db.session.add(candidate)
    db.session.commit()

    return jsonify({'success': True, 'candidate': candidate.to_dict()})


@bp.route('/update-candidate/<int:candidate_id>', methods=['PUT'])
def update_candidate(candidate_id):
    """Update kandidat."""
    candidate = Candidate.query.get(candidate_id)
    if not candidate:
        return jsonify({'success': False, 'error': 'Kandidat tidak ditemukan'}), 404

    data = request.get_json()

    nomor_urut = data.get('nomor_urut')
    nama = data.get('nama', '').strip()
    deskripsi = data.get('deskripsi', '').strip()
    foto_raw = data.get('foto')
    foto = resize_base64_photo(foto_raw) if foto_raw else None

    if not nomor_urut or not nama:
        return jsonify({'success': False, 'error': 'Nomor urut dan nama wajib diisi'}), 400

    existing = Candidate.query.filter(
        Candidate.nomor_urut == nomor_urut,
        Candidate.id != candidate_id
    ).first()
    if existing:
        return jsonify({'success': False, 'error': f'Nomor urut {nomor_urut} sudah dipakai'}), 400

    candidate.nomor_urut = nomor_urut
    candidate.nama = nama
    candidate.deskripsi = deskripsi
    if foto is not None:
        candidate.foto = foto

    db.session.commit()
    return jsonify({'success': True, 'candidate': candidate.to_dict()})


@bp.route('/delete-candidate/<int:candidate_id>', methods=['DELETE'])
def delete_candidate(candidate_id):
    """Hapus kandidat."""
    candidate = Candidate.query.get(candidate_id)
    if not candidate:
        return jsonify({'success': False, 'error': 'Kandidat tidak ditemukan'}), 404

    db.session.delete(candidate)
    db.session.commit()

    return jsonify({'success': True, 'message': f'Kandidat {candidate.nama} dihapus'})


# Simulasi Bab 4 Skripsi
_THESIS_P = 7
_THESIS_Q = 11
_THESIS_G = 78  # = 1 + n = 1 + 77
_THESIS_CHOICES = [1, 2, 1, 3, 1, 2, 1, 3, 2, 1]  # 1-indexed
_THESIS_R_VALUES = [
    [10, 27, 43], [73, 54, 9], [19, 51, 52], [47, 36, 48], [64, 41, 50],
    [38, 20, 2], [65, 8, 75], [25, 69, 57], [53, 59, 74], [60, 17, 12],
]


@bp.route('/simulation/thesis', methods=['POST'])
def run_thesis_simulation():
    """Jalankan simulasi lengkap sesuai Bab 4 skripsi."""
    # Reset
    Vote.query.delete()
    Voter.query.update({Voter.has_voted: False})
    ElectionKey.query.delete()
    Candidate.query.delete()
    Voter.query.delete()
    db.session.commit()

    # Setup kandidat
    for i in range(3):
        db.session.add(Candidate(nama=f'Kandidat {i+1}', deskripsi=f'Kandidat {i+1} (Bab 4)', nomor_urut=i+1))

    # Setup voters
    for i in range(10):
        db.session.add(Voter(username=f'320101010190000{i+1}', password='thesis'))

    db.session.commit()

    # Generate keypair dengan p, q, g tetap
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

    # Enkripsi suara
    voters = Voter.query.order_by(Voter.id).all()
    encryption_details = []
    all_encrypted_votes = []

    for i, voter in enumerate(voters):
        choice = _THESIS_CHOICES[i]
        onehot = [1 if j + 1 == choice else 0 for j in range(3)]
        r_values = _THESIS_R_VALUES[i]

        voter_ciphertexts = []
        voter_details = {'voter': f'P{i+1}', 'choice': choice, 'onehot': onehot, 'ciphertexts': []}

        for j in range(3):
            m = onehot[j]
            r = r_values[j]
            c = pub.encrypt(m, r=r)
            voter_ciphertexts.append(c)
            voter_details['ciphertexts'].append({'kandidat': j + 1, 'm': m, 'r': r, 'c': c})

        encryption_details.append(voter_details)
        all_encrypted_votes.append(voter_ciphertexts)

        vote = Vote(encrypted_vote=serialize_encrypted_vote(voter_ciphertexts))
        db.session.add(vote)
        voter.has_voted = True

    db.session.commit()

    # Homomorphic tally
    tally_details = []
    tallies = []

    for j in range(3):
        acc = 1
        steps = []
        for i in range(len(voters)):
            c_ij = all_encrypted_votes[i][j]
            acc_prev = acc
            acc = (acc * c_ij) % n2
            steps.append({'step': i + 1, 'c_ij': c_ij, 'acc_prev': acc_prev, 'acc': acc})
        tallies.append(acc)
        tally_details.append({'kandidat': j + 1, 'T': acc, 'steps': steps})

    # Dekripsi
    decryption_details = []
    results = []

    for j in range(3):
        T_j = tallies[j]
        T_lam = pow(T_j, lam, n2)
        L_T = native.L(T_lam, n)
        m_j = (L_T * mu) % n

        decryption_details.append({
            'kandidat': j + 1, 'T': T_j, 'T_lam_mod_n2': T_lam, 'L_T': L_T, 'result': m_j
        })
        results.append(m_j)

    ground_truth = [_THESIS_CHOICES.count(j + 1) for j in range(3)]

    # Update election
    election.status = 'tallied'
    election.closed_at = datetime.utcnow()
    election.tallied_at = datetime.utcnow()
    election.tally_result = {
        'encrypted_tally': serialize_encrypted_vote(tallies),
        'total_votes': len(voters),
        'tallied': True,
        'results': [{'kandidat': j + 1, 'nama': f'Kandidat {j+1}', 'votes': results[j]} for j in range(3)]
    }
    db.session.commit()

    return jsonify({
        'success': True,
        'message': 'Simulasi Bab 4 skripsi berhasil',
        'key_params': {'p': _THESIS_P, 'q': _THESIS_Q, 'n': n, 'n2': n2, 'g': _THESIS_G, 'lambda': lam, 'mu': mu},
        'encryption': encryption_details,
        'tally': tally_details,
        'decryption': decryption_details,
        'results': results,
        'ground_truth': ground_truth,
        'verified': results == ground_truth
    })


@bp.route('/simulation/thesis-detailed', methods=['POST'])
def run_thesis_simulation_detailed():
    """Simulasi Bab 4 dengan langkah perhitungan lengkap."""
    result = calculation_steps.full_simulation_steps(
        p=_THESIS_P, q=_THESIS_Q, choices=_THESIS_CHOICES, r_values=_THESIS_R_VALUES
    )
    return jsonify({'success': True, 'message': 'Simulasi dengan langkah lengkap', **result})
