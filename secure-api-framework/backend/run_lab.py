import os
from app import create_lab_app

if __name__ == "__main__":
    app = create_lab_app()
    app.run(host="127.0.0.1", port=int(os.getenv("LAB_PORT", "5001")), debug=False)
