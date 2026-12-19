"""Compatibility launcher for the current collapsible dashboard."""
from dashboard_collapsible import app

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5001, debug=False)
