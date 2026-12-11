"""Desktop wrapper for CyberShield; original app.py and web assets remain unchanged."""
import threading
import time
import webbrowser
from werkzeug.serving import make_server
from app import app

class ServerThread(threading.Thread):
    def __init__(self):
        super().__init__(daemon=True)
        self.server = make_server('127.0.0.1', 5001, app)
        self.ctx = app.app_context()
        self.ctx.push()
    def run(self):
        self.server.serve_forever()
    def shutdown(self):
        self.server.shutdown()

if __name__ == '__main__':
    server = ServerThread()
    server.start()
    time.sleep(1.0)
    webbrowser.open('http://127.0.0.1:5001')
    try:
        while server.is_alive():
            time.sleep(1)
    except KeyboardInterrupt:
        server.shutdown()
