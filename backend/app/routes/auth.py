"""
Auth routes untuk voter authentication.

CATATAN (PoC):
Autentikasi di sini bersifat DUMMY untuk demonstrasi.
- Tidak ada password hashing
- Session menggunakan Flask session (cookie-based)
- Validasi minimal (hanya cek non-empty)

Di sistem produksi, gunakan:
- OAuth/SAML dengan SSO kampus
- Password hashing (bcrypt/argon2)
- JWT atau secure session management
- Rate limiting dan brute-force protection
"""

from flask import Blueprint, request, jsonify, session
from app import db
from app.models import Voter

bp = Blueprint('auth', __name__)


@bp.route('/login', methods=['POST'])
def login():
    """
    Login voter dengan NIK dan password.

    Request body:
        {
            "nik": "3201234567890001",
            "password": "password123"
        }

    Response:
        {
            "success": true,
            "voter": { "id": 1, "nik": "3201234567890001", "has_voted": false }
        }
    """
    data = request.get_json()

    nik = data.get('nik', '').strip()
    password = data.get('password', '').strip()

    # Validasi input non-empty
    if not nik or not password:
        return jsonify({
            'success': False,
            'error': 'NIK dan password wajib diisi'
        }), 400

    # Cari voter di database
    voter = Voter.query.filter_by(nik=nik).first()

    if not voter:
        return jsonify({
            'success': False,
            'error': 'NIK belum terdaftar. pakai salah satu akun testing ya!'
        }), 401

    # Validasi password (plaintext comparison untuk PoC)
    if voter.password != password:
        return jsonify({
            'success': False,
            'error': 'Password salah'
        }), 401

    # Set session
    session['voter_id'] = voter.id
    session['nik'] = voter.nik

    return jsonify({
        'success': True,
        'voter': voter.to_dict()
    })


@bp.route('/logout', methods=['POST'])
def logout():
    """
    Logout voter (clear session).

    Response:
        { "success": true }
    """
    session.clear()
    return jsonify({'success': True})


@bp.route('/me', methods=['GET'])
def get_current_voter():
    """
    Get informasi voter yang sedang login.

    Response (logged in):
        {
            "logged_in": true,
            "voter": { "id": 1, "nik": "3201010101900001", "has_voted": false }
        }

    Response (not logged in):
        { "logged_in": false }
    """
    voter_id = session.get('voter_id')

    if not voter_id:
        return jsonify({'logged_in': False})

    voter = Voter.query.get(voter_id)
    if not voter:
        session.clear()
        return jsonify({'logged_in': False})

    return jsonify({
        'logged_in': True,
        'voter': voter.to_dict()
    })
