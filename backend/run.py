"""
Entry point untuk menjalankan Flask application.

Usage:
    flask run                    # Start development server
    flask db init                # Initialize migrations folder
    flask db migrate -m "msg"    # Create migration
    flask db upgrade             # Apply migrations
    flask init-db                # Create all tables (shortcut)
    flask seed                   # Seed dummy data
"""

import click
from app import create_app, db
from app.models import Voter, Candidate, Vote, ElectionKey

app = create_app()


@app.cli.command('init-db')
def init_db():
    """Create all database tables."""
    with app.app_context():
        db.create_all()
        click.echo('Database tables created.')


@app.cli.command('seed')
def seed_data():
    """Seed database with dummy data."""
    with app.app_context():
        # Clear existing data
        Vote.query.delete()
        Voter.query.delete()
        Candidate.query.delete()
        ElectionKey.query.delete()

        # Seed candidates
        candidates = [
            Candidate(
                nama='Ahmad Fauzi Rahman',
                deskripsi='Calon Ketua BEM dengan visi "Fakultas Bersatu untuk Kemajuan". '
                          'Fokus pada peningkatan kesejahteraan mahasiswa dan digitalisasi layanan.',
                nomor_urut=1
            ),
            Candidate(
                nama='Siti Nurhaliza Putri',
                deskripsi='Calon Ketua BEM dengan visi "Suara Mahasiswa, Aksi Nyata". '
                          'Fokus pada advokasi hak mahasiswa dan pengembangan soft skills.',
                nomor_urut=2
            ),
            Candidate(
                nama='Budi Santoso Wijaya',
                deskripsi='Calon Ketua BEM dengan visi "Inovasi Tanpa Batas". '
                          'Fokus pada entrepreneurship mahasiswa dan kolaborasi industri.',
                nomor_urut=3
            ),
        ]
        for c in candidates:
            db.session.add(c)

        # Seed voters (NIK: 16 digit)
        for i in range(1, 11):
            voter = Voter(nik=f'320101010190{i:04d}', password='pass123')
            db.session.add(voter)

        db.session.commit()
        click.echo('Seeded 3 candidates and 10 voters.')


@app.cli.command('drop-db')
def drop_db():
    """Drop all database tables (DANGER!)."""
    if click.confirm('This will delete ALL data. Continue?'):
        with app.app_context():
            db.drop_all()
            click.echo('All tables dropped.')


if __name__ == '__main__':
    # Port 5001: port 5000 di macOS dipakai AirPlay Receiver (ControlCenter)
    app.run(debug=True, port=5001)
