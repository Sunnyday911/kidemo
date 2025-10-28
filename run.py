# run.py
from app import create_app

app = create_app()

if __name__ == '__main__':
    # Pastikan ada debug=True di sini
    app.run(debug=True)