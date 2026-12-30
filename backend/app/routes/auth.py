from flask import Blueprint, request, jsonify, session
from app.models import Voter

bp = Blueprint('auth', __name__)


@bp.route('/login', methods=['POST'])
def login():
    """Login voter dengan username dan password."""
    data = request.get_json()
    username = data.get('username', '').strip()
    password = data.get('password', '').strip()

    if not username or not password:
        return jsonify({'success': False, 'error': 'Username dan password wajib diisi'}), 400

    voter = Voter.query.filter_by(username=username).first()
    if not voter:
        return jsonify({'success': False, 'error': 'Username belum terdaftar'}), 401

    if not voter.check_password(password):
        return jsonify({'success': False, 'error': 'Password salah'}), 401

    session['voter_id'] = voter.id
    session['username'] = voter.username
    if voter.is_admin:
        session['is_admin'] = True

    return jsonify({'success': True, 'voter': voter.to_dict()})


@bp.route('/logout', methods=['POST'])
def logout():
    """Logout voter."""
    session.clear()
    return jsonify({'success': True})


@bp.route('/me', methods=['GET'])
def get_current_voter():
    """Get informasi voter yang sedang login."""
    voter_id = session.get('voter_id')
    is_admin = session.get('is_admin', False)

    if is_admin:
        return jsonify({
            'logged_in': True,
            'is_admin': True,
            'username': session.get('admin_username', 'admin')
        })

    if not voter_id:
        return jsonify({'logged_in': False})

    voter = Voter.query.get(voter_id)
    if not voter:
        session.clear()
        return jsonify({'logged_in': False})

    return jsonify({'logged_in': True, 'voter': voter.to_dict(), 'is_admin': False})


@bp.route('/admin-login', methods=['POST'])
def admin_login():
    """Login admin."""
    data = request.get_json()
    username = data.get('username', '').strip()
    password = data.get('password', '').strip()

    if not username or not password:
        return jsonify({'success': False, 'error': 'Username dan password wajib diisi'}), 400

    # Admin credentials (demo)
    if username != 'admin' or password != 'admin123':
        return jsonify({'success': False, 'error': 'Username atau password salah'}), 401

    session['is_admin'] = True
    session['admin_username'] = username
    return jsonify({'success': True})
