"""Flask application entry point for the NIDS backend."""

import os
import sys
from pathlib import Path

from flask import Flask, jsonify
from flask_cors import CORS

# Allow running `python app.py` directly inside backend/
BACKEND_DIR = Path(__file__).resolve().parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

import config
import db
from routes.alerts_routes import alerts_bp
from routes.auth_routes import auth_bp
from routes.monitor_routes import monitor_bp
from routes.system_routes import system_bp


def create_app() -> Flask:
    config.validate_config()
    app = Flask(__name__)
    CORS(app, resources={r"/api/*": {"origins": config.CORS_ORIGINS}})
    db.init_db()

    app.register_blueprint(auth_bp)
    app.register_blueprint(monitor_bp)
    app.register_blueprint(alerts_bp)
    app.register_blueprint(system_bp)

    @app.errorhandler(400)
    def handle_400(err):
        return jsonify({"error": "Bad request."}), 400

    @app.errorhandler(404)
    def handle_404(err):
        return jsonify({"error": "Resource not found."}), 404

    @app.errorhandler(405)
    def handle_405(err):
        return jsonify({"error": "Method not allowed."}), 405

    @app.errorhandler(500)
    def handle_500(err):
        return jsonify({"error": "Internal server error."}), 500

    return app


if __name__ == "__main__":
    app = create_app()
    port = int(os.environ.get("PORT", 5000))
    app.run(host="127.0.0.1", port=port, debug=False, threaded=True)
