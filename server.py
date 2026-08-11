from __future__ import annotations

import argparse
import base64
import ctypes
from dataclasses import dataclass
import json
import os
import queue
import socket
import subprocess
import sys
import threading
import webbrowser
from datetime import datetime
from http import HTTPStatus
from pathlib import Path
from typing import Any, Callable

import tkinter as tk
from tkinter import filedialog, messagebox, ttk

try:
    from flask import Flask, jsonify, request, send_file
    from werkzeug.serving import make_server
except ImportError:
    Flask = None
    jsonify = None
    request = None
    send_file = None
    make_server = None

try:
    from PIL import Image, ImageDraw, ImageTk
except ImportError:
    Image = None
    ImageDraw = None
    ImageTk = None

try:
    import qrcode
except ImportError:
    qrcode = None


@dataclass(frozen=True)
class RuntimePaths:
    app_dir: Path
    resource_dir: Path
    html_file: Path
    settings_file: Path
    icon_file: Path


def resolve_runtime_paths(
    *,
    frozen: bool,
    executable: Path,
    source_file: Path,
    meipass: Path | str | None,
) -> RuntimePaths:
    app_dir = executable.resolve().parent if frozen else source_file.resolve().parent
    resource_dir = Path(meipass).resolve() if frozen and meipass else app_dir
    return RuntimePaths(
        app_dir=app_dir,
        resource_dir=resource_dir,
        html_file=resource_dir / "index.html",
        settings_file=app_dir / "host_settings.json",
        icon_file=resource_dir / "imagelan drop .ico",
    )


RUNTIME_PATHS = resolve_runtime_paths(
    frozen=bool(getattr(sys, "frozen", False)),
    executable=Path(sys.executable),
    source_file=Path(__file__),
    meipass=getattr(sys, "_MEIPASS", None),
)
APP_DIR = RUNTIME_PATHS.app_dir
RESOURCE_DIR = RUNTIME_PATHS.resource_dir
BASE_DIR = APP_DIR
HTML_FILE = RUNTIME_PATHS.html_file
SETTINGS_FILE = RUNTIME_PATHS.settings_file
ICON_FILE = RUNTIME_PATHS.icon_file
DEFAULT_PORT = 1111
APP_VERSION = "v1.1.0"
BASE_WINDOW_WIDTH = 1460
BASE_WINDOW_HEIGHT = 1040
URL_WAITING_TEXT = "กดเริ่ม Host เพื่อสร้าง URL"


def enable_windows_dpi_awareness() -> None:
    if os.name != "nt":
        return

    try:
        ctypes.windll.shcore.SetProcessDpiAwareness(2)
    except (AttributeError, OSError):
        try:
            ctypes.windll.user32.SetProcessDPIAware()
        except (AttributeError, OSError):
            pass


def get_lan_ip() -> str | None:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.connect(("8.8.8.8", 80))
            ip = sock.getsockname()[0]
        if ip and not ip.startswith("127."):
            return ip
    except OSError:
        pass

    try:
        host_ip = socket.gethostbyname(socket.gethostname())
        if host_ip and not host_ip.startswith("127."):
            return host_ip
    except OSError:
        pass

    return None


def build_http_url(ip_address: str, port: int) -> str:
    return f"http://{ip_address}:{port}/"


def ensure_windows_firewall_rule(port: int) -> tuple[bool, str]:
    if os.name != "nt":
        return True, "Firewall rule is only needed on Windows."

    rule_name = f"LAN File Drop Host TCP {port}"
    delete_command = [
        "netsh",
        "advfirewall",
        "firewall",
        "delete",
        "rule",
        f"name={rule_name}",
    ]
    command = [
        "netsh",
        "advfirewall",
        "firewall",
        "add",
        "rule",
        f"name={rule_name}",
        "dir=in",
        "action=allow",
        "protocol=TCP",
        f"localport={port}",
        "profile=any",
    ]

    try:
        subprocess.run(delete_command, capture_output=True, text=True, timeout=10)
        completed = subprocess.run(command, capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return False, str(exc)

    output = (completed.stdout or completed.stderr or "").strip()
    if completed.returncode == 0:
        return True, output or "Firewall rule added."
    return False, output or f"netsh exited with code {completed.returncode}"


def needs_elevation(message: str) -> bool:
    lowered = message.lower()
    return "requires elevation" in lowered or "access is denied" in lowered or "administrator" in lowered


def request_elevated_windows_firewall_rule(port: int) -> tuple[bool, str]:
    if os.name != "nt":
        return True, "Firewall rule is only needed on Windows."

    rule_name = f"LAN File Drop Host TCP {port}"
    elevated_script = "\n".join(
        [
            "$ErrorActionPreference = 'Continue'",
            f'netsh advfirewall firewall delete rule name="{rule_name}" | Out-Null',
            (
                f'netsh advfirewall firewall add rule name="{rule_name}" '
                f"dir=in action=allow protocol=TCP localport={port} profile=any"
            ),
            "exit $LASTEXITCODE",
        ]
    )
    encoded_script = base64.b64encode(elevated_script.encode("utf-16le")).decode("ascii")
    command = [
        "powershell",
        "-NoProfile",
        "-ExecutionPolicy",
        "Bypass",
        "-Command",
        (
            "$p = Start-Process -FilePath powershell "
            f"-ArgumentList @('-NoProfile','-ExecutionPolicy','Bypass','-EncodedCommand','{encoded_script}') "
            "-Verb RunAs -Wait -PassThru; "
            "exit $p.ExitCode"
        ),
    ]

    try:
        completed = subprocess.run(command, capture_output=True, text=True, timeout=90)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return False, str(exc)

    output = (completed.stdout or completed.stderr or "").strip()
    if completed.returncode == 0:
        return True, output or "Elevated firewall rule added."
    return False, output or f"elevated netsh exited with code {completed.returncode}"


def ensure_unique_path(folder: Path, filename: str) -> Path:
    safe_name = Path(filename).name or "upload.bin"
    candidate = folder / safe_name
    stem = candidate.stem
    suffix = candidate.suffix
    counter = 1
    while candidate.exists():
        candidate = folder / f"{stem} ({counter}){suffix}"
        counter += 1
    return candidate


def format_size(num_bytes: int) -> str:
    units = ["B", "KB", "MB", "GB", "TB"]
    size = float(num_bytes)
    for unit in units:
        if size < 1024 or unit == units[-1]:
            if unit == "B":
                return f"{int(size)} {unit}"
            return f"{size:.1f} {unit}"
        size /= 1024
    return f"{num_bytes} B"


def clamp(value: float, minimum: float, maximum: float) -> float:
    return max(minimum, min(value, maximum))


def create_flask_app(controller: "ServerController"):
    if Flask is None or jsonify is None or request is None or send_file is None:
        raise RuntimeError("Flask is not installed. Run: pip install -r requirements.txt")

    app = Flask(__name__, static_folder=None)

    @app.get("/")
    @app.get("/index.html")
    def serve_html():
        if not HTML_FILE.exists():
            return ("index.html not found", HTTPStatus.INTERNAL_SERVER_ERROR)
        return send_file(HTML_FILE, mimetype="text/html")

    @app.get("/health")
    def health():
        return jsonify(
            {
                "ok": True,
                "running": controller.running,
                "url": controller.public_url or "",
                "port": controller.port,
            }
        )

    @app.get("/api/info")
    def api_info():
        return jsonify(
            {
                "running": controller.running,
                "upload_dir": str(controller.upload_dir) if controller.upload_dir else "",
                "url": controller.public_url or "",
                "port": controller.port,
                "total_files": controller.total_upload_files,
                "total_bytes": controller.total_upload_bytes,
                "upload_state": controller.get_upload_state_snapshot(),
            }
        )

    @app.get("/api/upload-state")
    def api_upload_state():
        return jsonify(controller.get_upload_state_snapshot())

    @app.post("/api/upload-session")
    def api_upload_session():
        payload = request.get_json(silent=True) or {}
        action = str(payload.get("action", "")).strip().lower()

        if action == "begin":
            total_files = int(payload.get("total_files") or 0)
            controller.begin_upload_session(total_files, request.remote_addr or "unknown")
        elif action == "complete":
            controller.complete_upload_session()
        elif action == "error":
            controller.fail_upload_session(str(payload.get("message") or "อัปโหลดไม่สำเร็จ"))
        elif action == "reset":
            controller.reset_upload_session()
        else:
            return jsonify({"error": "unknown upload session action"}), HTTPStatus.BAD_REQUEST

        return jsonify(controller.get_upload_state_snapshot())

    @app.post("/api/upload-progress")
    def api_upload_progress():
        payload = request.get_json(silent=True) or {}
        controller.update_upload_progress(
            current_index=int(payload.get("current_index") or 0),
            current_file=str(payload.get("current_file") or ""),
            current_file_size=int(payload.get("current_file_size") or 0),
            current_file_loaded=int(payload.get("current_file_loaded") or 0),
        )
        return jsonify(controller.get_upload_state_snapshot())

    @app.post("/api/upload-control")
    def api_upload_control():
        payload = request.get_json(silent=True) or {}
        action = str(payload.get("action", "")).strip().lower()

        if action == "pause":
            controller.pause_upload()
        elif action == "resume":
            controller.resume_upload()
        elif action == "cancel":
            controller.cancel_upload()
        else:
            return jsonify({"error": "unknown upload control action"}), HTTPStatus.BAD_REQUEST

        return jsonify(controller.get_upload_state_snapshot())

    @app.post("/upload")
    def upload():
        if not controller.upload_dir:
            return jsonify({"error": "ยังไม่ได้เลือกโฟลเดอร์ปลายทาง"}), HTTPStatus.BAD_REQUEST

        uploaded_files = request.files.getlist("files")
        if not uploaded_files:
            return jsonify({"error": "ไม่พบไฟล์ในคำขออัปโหลด"}), HTTPStatus.BAD_REQUEST

        saved_files: list[dict[str, str | int]] = []

        try:
            for uploaded in uploaded_files:
                filename = Path(uploaded.filename or "").name
                if not filename:
                    continue

                target = ensure_unique_path(controller.upload_dir, filename)
                uploaded.save(target)
                saved_files.append({"name": target.name, "size": target.stat().st_size})
        except OSError as exc:
            controller.log(f"Save failed: {exc}", level="error")
            return jsonify({"error": f"บันทึกไฟล์ไม่สำเร็จ: {exc}"}), HTTPStatus.INTERNAL_SERVER_ERROR

        if not saved_files:
            return jsonify({"error": "ไม่พบไฟล์ที่มีชื่อถูกต้อง"}), HTTPStatus.BAD_REQUEST

        total_bytes = controller.record_upload(saved_files, request.remote_addr or "unknown")
        return (
            jsonify(
                {
                    "saved": saved_files,
                    "count": len(saved_files),
                    "total_bytes": total_bytes,
                }
            ),
            HTTPStatus.OK,
        )

    return app


class ServerController:
    def __init__(self, logger: Callable[[str, str], None], manage_firewall: bool = True) -> None:
        self.logger = logger
        self.manage_firewall = manage_firewall
        self.server: Any | None = None
        self.app = None
        self.thread: threading.Thread | None = None
        self.upload_dir: Path | None = None
        self.port: int = DEFAULT_PORT
        self.public_ip: str | None = None
        self.total_upload_files = 0
        self.total_upload_bytes = 0
        self.upload_state = {
            "status": "idle",
            "total_files": 0,
            "completed_files": 0,
            "current_index": 0,
            "current_file": "",
            "current_file_size": 0,
            "current_file_loaded": 0,
            "current_client": "",
            "message": "ยังไม่มีการอัปโหลด",
        }
        self.lock = threading.RLock()

    @property
    def running(self) -> bool:
        return self.server is not None

    @property
    def public_url(self) -> str | None:
        if self.running and self.public_ip:
            return build_http_url(self.public_ip, self.port)
        return None

    def log(self, message: str, level: str = "info") -> None:
        self.logger(message, level)

    def set_upload_dir(self, upload_dir: Path) -> None:
        upload_dir = upload_dir.expanduser()
        upload_dir.mkdir(parents=True, exist_ok=True)
        with self.lock:
            self.upload_dir = upload_dir

    def reset_upload_session(self) -> None:
        with self.lock:
            self.upload_state.update(
                {
                    "status": "idle",
                    "total_files": 0,
                    "completed_files": 0,
                    "current_index": 0,
                    "current_file": "",
                    "current_file_size": 0,
                    "current_file_loaded": 0,
                    "current_client": "",
                    "message": "ยังไม่มีการอัปโหลด",
                }
            )

    def begin_upload_session(self, total_files: int, client_ip: str) -> None:
        total_files = max(0, int(total_files))
        with self.lock:
            self.upload_state.update(
                {
                    "status": "uploading" if total_files else "idle",
                    "total_files": total_files,
                    "completed_files": 0,
                    "current_index": 0,
                    "current_file": "",
                    "current_file_size": 0,
                    "current_file_loaded": 0,
                    "current_client": client_ip,
                    "message": "เริ่มคิวอัปโหลด" if total_files else "ยังไม่มีการอัปโหลด",
                }
            )
        if total_files:
            self.log(f"เริ่มคิวอัปโหลด {total_files} ไฟล์ จาก {client_ip}", level="info")

    def update_upload_progress(
        self,
        *,
        current_index: int,
        current_file: str,
        current_file_size: int,
        current_file_loaded: int,
    ) -> None:
        with self.lock:
            if self.upload_state["status"] == "cancelled":
                return
            if self.upload_state["status"] != "paused":
                self.upload_state["status"] = "uploading"
            self.upload_state["current_index"] = max(0, int(current_index))
            self.upload_state["current_file"] = current_file
            self.upload_state["current_file_size"] = max(0, int(current_file_size))
            self.upload_state["current_file_loaded"] = max(0, min(int(current_file_loaded), self.upload_state["current_file_size"] or int(current_file_loaded)))
            self.upload_state["message"] = "กำลังอัปโหลด"

    def pause_upload(self) -> None:
        changed = False
        with self.lock:
            if self.upload_state["status"] == "uploading":
                self.upload_state["status"] = "paused"
                self.upload_state["message"] = "หยุดชั่วคราว"
                changed = True
        if changed:
            self.log("หยุดคิวอัปโหลดชั่วคราว", level="info")

    def resume_upload(self) -> None:
        changed = False
        with self.lock:
            previous_status = self.upload_state["status"]
            if previous_status in {"paused", "cancelled"} and self.upload_state["total_files"] > self.upload_state["completed_files"]:
                self.upload_state["status"] = "uploading"
                self.upload_state["message"] = "ทำงานต่อ"
                if previous_status == "cancelled":
                    self.upload_state["completed_files"] = 0
                changed = True
        if changed:
            self.log("ทำงานต่อคิวอัปโหลด", level="info")

    def cancel_upload(self) -> None:
        changed = False
        with self.lock:
            if self.upload_state["status"] in {"uploading", "paused"} or self.upload_state["total_files"] > self.upload_state["completed_files"]:
                self.upload_state["status"] = "cancelled"
                self.upload_state["message"] = "ยกเลิกแล้ว"
                self.upload_state["current_file_loaded"] = 0
                changed = True
        if changed:
            self.log("ยกเลิกคิวอัปโหลด", level="info")

    def complete_upload_session(self) -> None:
        with self.lock:
            total_files = int(self.upload_state["total_files"])
            completed_files = int(self.upload_state["completed_files"])
            if total_files:
                self.upload_state["completed_files"] = min(total_files, max(completed_files, total_files))
            self.upload_state["current_index"] = min(total_files, max(int(self.upload_state["current_index"]), total_files))
            self.upload_state["current_file_loaded"] = int(self.upload_state["current_file_size"])
            self.upload_state["status"] = "completed"
            self.upload_state["message"] = "อัปโหลดครบแล้ว"

    def fail_upload_session(self, message: str) -> None:
        with self.lock:
            self.upload_state["status"] = "error"
            self.upload_state["message"] = message or "อัปโหลดไม่สำเร็จ"

    def get_upload_state_snapshot(self) -> dict[str, Any]:
        with self.lock:
            state = dict(self.upload_state)
            destination_dir = str(self.upload_dir) if self.upload_dir else ""

        total_files = int(state["total_files"])
        completed_files = int(state["completed_files"])
        current_index = int(state["current_index"])
        current_file_size = int(state["current_file_size"])
        current_file_loaded = int(state["current_file_loaded"])

        progress_units = float(completed_files)
        if total_files and current_index > 0:
            prior_completed = max(completed_files, current_index - 1)
            current_fraction = (current_file_loaded / current_file_size) if current_file_size > 0 else 0.0
            progress_units = min(float(total_files), prior_completed + min(max(current_fraction, 0.0), 1.0))

        percent = int(round((progress_units / total_files) * 100)) if total_files else 0
        display_index = min(total_files, max(completed_files, current_index)) if total_files else 0

        return {
            **state,
            "percent": percent,
            "summary": f"{display_index}/{total_files}" if total_files else "0/0",
            "destination_dir": destination_dir,
            "can_pause": state["status"] == "uploading",
            "can_resume": state["status"] == "paused",
            "can_cancel": state["status"] in {"uploading", "paused"},
        }

    def start(self, port: int, upload_dir: Path) -> None:
        with self.lock:
            if self.running:
                raise RuntimeError("Host กำลังทำงานอยู่แล้ว")

            self.public_ip = get_lan_ip()
            self.set_upload_dir(upload_dir)
            self.app = create_flask_app(self)
            if make_server is None:
                raise RuntimeError("Werkzeug is not installed. Run: pip install -r requirements.txt")
            self.server = make_server("0.0.0.0", port, self.app, threaded=True)
            self.port = int(self.server.server_port)
            self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
            self.thread.start()

        if not self.manage_firewall:
            self.log(f"Firewall rule skipped for TCP port {self.port}", level="info")
        else:
            firewall_ok, firewall_message = ensure_windows_firewall_rule(self.port)
            if not firewall_ok and needs_elevation(firewall_message):
                self.log(f"Firewall needs administrator permission for TCP port {self.port}", level="info")
                firewall_ok, firewall_message = request_elevated_windows_firewall_rule(self.port)

            if firewall_ok:
                self.log(f"Firewall ready for TCP port {self.port}: {firewall_message}", level="success")
            else:
                self.log(f"Firewall rule failed for TCP port {self.port}: {firewall_message}", level="error")

        if self.public_url:
            self.log(f"Host started at {self.public_url}", level="success")
        else:
            self.log("Host started, but no LAN IP was detected. Check network adapter.", level="error")

    def stop(self) -> None:
        with self.lock:
            if not self.running:
                return

            assert self.server is not None
            server = self.server
            thread = self.thread
            self.server = None
            self.app = None
            self.thread = None

        server.shutdown()
        if hasattr(server, "server_close"):
            server.server_close()
        if thread and thread.is_alive():
            thread.join(timeout=2)
        self.log("Host stopped", level="info")

    def record_upload(self, saved_files: list[dict[str, str | int]], client_ip: str) -> int:
        total_bytes = sum(int(item["size"]) for item in saved_files)
        names = ", ".join(str(item["name"]) for item in saved_files)
        with self.lock:
            self.total_upload_files += len(saved_files)
            self.total_upload_bytes += total_bytes
            if int(self.upload_state["total_files"]) > 0:
                self.upload_state["completed_files"] = min(
                    int(self.upload_state["total_files"]),
                    int(self.upload_state["completed_files"]) + len(saved_files),
                )
                self.upload_state["current_file_loaded"] = int(self.upload_state["current_file_size"])
                if int(self.upload_state["completed_files"]) >= int(self.upload_state["total_files"]):
                    self.upload_state["status"] = "completed"
                    self.upload_state["message"] = "อัปโหลดครบแล้ว"
                else:
                    self.upload_state["status"] = "uploading"
                    self.upload_state["message"] = "กำลังอัปโหลด"

        self.log(
            f"อัปโหลดสำเร็จ {len(saved_files)} ไฟล์ จาก {client_ip}: {names} ({format_size(total_bytes)})",
            level="success",
        )
        return total_bytes


class HostApp:
    def __init__(self) -> None:
        enable_windows_dpi_awareness()
        self.root = tk.Tk()
        self.root.title("LAN File Drop Host")
        self.root.configure(bg="#eef3f9")

        self.settings_after_id: str | None = None
        self.resize_after_id: str | None = None
        self.settings = self.load_settings()
        screen_width = self.root.winfo_screenwidth()
        screen_height = self.root.winfo_screenheight()
        self.ui_scale = self.calculate_ui_scale(screen_width, screen_height)
        window_width, window_height = self.resolve_window_size(
            self.settings.get("window_width"),
            self.settings.get("window_height"),
            screen_width,
            screen_height,
        )
        self.root.geometry(f"{window_width}x{window_height}")
        self.root.minsize(self.s(760), self.s(620))

        if ICON_FILE.exists():
            try:
                self.root.iconbitmap(str(ICON_FILE))
            except tk.TclError:
                pass

        self.folder_var = tk.StringVar(value=str(self.settings["upload_dir"]))
        self.port_var = tk.StringVar(value=str(self.settings["port"]))
        self.url_var = tk.StringVar(value="")
        self.qr_hint_var = tk.StringVar(value="เปิด Host เพื่อสร้าง QR Code")
        self.activity_summary_var = tk.StringVar(value="ยังไม่มีการอัปโหลด")
        self.progress_percent_var = tk.StringVar(value="0%")
        self.progress_summary_var = tk.StringVar(value="0/0")
        self.progress_file_var = tk.StringVar(value="ยังไม่มีคิวอัปโหลด")
        self.progress_status_var = tk.StringVar(value="พร้อมเริ่มงาน")

        self.controller = ServerController(self.enqueue_log)
        self.log_queue: queue.Queue[tuple[str, str, str]] = queue.Queue()
        self.activity_items: list[dict[str, str]] = []
        self.qr_photo = None

        self.folder_var.trace_add("write", self.on_config_change)
        self.port_var.trace_add("write", self.on_config_change)

        self.build_ui()
        self.refresh_ui()
        self.render_activities()
        self.flush_logs()
        self.poll_status()

        self.root.bind("<Configure>", self.on_window_resize)
        self.root.protocol("WM_DELETE_WINDOW", self.on_close)
        self.schedule_settings_save()

    def enqueue_log(self, message: str, level: str = "info") -> None:
        self.log_queue.put((datetime.now().strftime("%H:%M:%S"), message, level))

    def s(self, value: int | float) -> int:
        return max(1, int(round(value * self.ui_scale)))

    def font(self, family: str, size: int, *styles: str) -> tuple:
        return (family, self.s(size), *styles)

    def calculate_ui_scale(self, screen_width: int, screen_height: int) -> float:
        scale = min(screen_width / BASE_WINDOW_WIDTH, screen_height / BASE_WINDOW_HEIGHT)
        return clamp(scale, 0.74, 1.08)

    def resolve_window_size(
        self,
        saved_width: object,
        saved_height: object,
        screen_width: int,
        screen_height: int,
    ) -> tuple[int, int]:
        max_width = max(self.s(760), screen_width - self.s(80))
        max_height = max(self.s(620), screen_height - self.s(120))
        default_width = min(self.s(BASE_WINDOW_WIDTH), max_width)
        default_height = min(self.s(BASE_WINDOW_HEIGHT), max_height)

        try:
            width = int(saved_width)
            height = int(saved_height)
        except (TypeError, ValueError):
            return default_width, default_height

        width = int(clamp(width, self.s(760), max_width))
        height = int(clamp(height, self.s(620), max_height))
        return width, height

    def sanitize_settings(self, payload: object) -> dict[str, object]:
        data = payload if isinstance(payload, dict) else {}
        default_folder = str(Path.home() / "Downloads")
        folder = str(data.get("upload_dir") or default_folder).strip() or default_folder
        port = data.get("port", DEFAULT_PORT)
        try:
            port = int(port)
        except (TypeError, ValueError):
            port = DEFAULT_PORT
        if not 1 <= port <= 65535:
            port = DEFAULT_PORT

        return {
            "upload_dir": folder,
            "port": port,
            "window_width": data.get("window_width"),
            "window_height": data.get("window_height"),
        }

    def load_settings(self) -> dict[str, object]:
        try:
            content = json.loads(SETTINGS_FILE.read_text(encoding="utf-8"))
            return self.sanitize_settings(content)
        except (OSError, json.JSONDecodeError):
            return self.sanitize_settings({})

    def schedule_settings_save(self) -> None:
        if self.settings_after_id is not None:
            self.root.after_cancel(self.settings_after_id)
        self.settings_after_id = self.root.after(250, self.save_settings)

    def save_settings(self) -> None:
        self.settings_after_id = None
        payload = self.sanitize_settings(
            {
                "upload_dir": self.folder_var.get().strip(),
                "port": self.port_var.get().strip(),
                "window_width": self.root.winfo_width(),
                "window_height": self.root.winfo_height(),
            }
        )
        try:
            SETTINGS_FILE.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
        except OSError as exc:
            self.enqueue_log(f"Save settings failed: {exc}", "error")

    def build_ui(self) -> None:
        style = ttk.Style()
        style.theme_use("clam")
        style.configure("Clean.TEntry", padding=self.s(10), fieldbackground="#ffffff", bordercolor="#d7e1ee")
        style.configure("Clean.TSpinbox", padding=self.s(10), fieldbackground="#ffffff", bordercolor="#d7e1ee")

        self.canvas = tk.Canvas(self.root, bg="#eef3f9", highlightthickness=0)
        self.v_scroll = ttk.Scrollbar(self.root, orient="vertical", command=self.canvas.yview)
        self.canvas.configure(yscrollcommand=self.v_scroll.set)
        self.canvas.pack(side="left", fill="both", expand=True)
        self.v_scroll.pack(side="right", fill="y")

        self.content = tk.Frame(self.canvas, bg="#ffffff", highlightbackground="#dce6f4", highlightthickness=1)
        self.window_id = self.canvas.create_window((self.s(24), self.s(18)), window=self.content, anchor="nw")

        self.content.grid_columnconfigure(0, weight=1)
        self.content.grid_rowconfigure(1, weight=1)
        self.content.bind("<Configure>", self.on_content_configure)
        self.canvas.bind("<Configure>", self.on_canvas_configure)
        self.root.bind_all("<MouseWheel>", self.on_mousewheel)

        self.build_header(self.content)
        self.build_body(self.content)
        self.build_footer(self.content)

    def build_header(self, parent: tk.Frame) -> None:
        header = tk.Frame(parent, bg="#ffffff", padx=self.s(28), pady=self.s(24))
        header.grid(row=0, column=0, sticky="ew")
        header.grid_columnconfigure(1, weight=1)

        icon_box = tk.Canvas(
            header,
            width=self.s(104),
            height=self.s(104),
            bg="#eef6ff",
            highlightthickness=1,
            highlightbackground="#cae0fb",
        )
        icon_box.grid(row=0, column=0, rowspan=2, sticky="nw")
        icon_box.create_rectangle(self.s(24), self.s(34), self.s(80), self.s(72), fill="#2f8de3", outline="#2f8de3")
        icon_box.create_polygon(self.s(30), self.s(34), self.s(47), self.s(22), self.s(80), self.s(22), self.s(80), self.s(34), fill="#62b4f4", outline="")
        icon_box.create_oval(self.s(58), self.s(58), self.s(86), self.s(86), fill="#17a77a", outline="")
        icon_box.create_line(self.s(72), self.s(49), self.s(72), self.s(74), fill="#ffffff", width=self.s(4))
        icon_box.create_line(self.s(62), self.s(62), self.s(72), self.s(51), self.s(82), self.s(62), fill="#ffffff", width=self.s(4), smooth=True)

        title_block = tk.Frame(header, bg="#ffffff")
        title_block.grid(row=0, column=1, sticky="ew", padx=(self.s(24), self.s(20)))
        title_block.grid_columnconfigure(0, weight=1)

        tk.Label(
            title_block,
            text="LAN File Drop Host",
            bg="#ffffff",
            fg="#13233d",
            font=self.font("Segoe UI Semibold", 38),
            anchor="w",
        ).grid(row=0, column=0, sticky="ew")

        tk.Label(
            title_block,
            text="เปิดเซิร์ฟเวอร์ในคอมเครื่องนี้ เพื่อให้มือถือในวงแลนเดียวกันอัปโหลดไฟล์เข้าโฟลเดอร์ที่เลือกไว้",
            bg="#ffffff",
            fg="#5f7190",
            font=self.font("Segoe UI", 15),
            wraplength=self.s(790),
            justify="left",
            anchor="w",
        ).grid(row=1, column=0, sticky="ew", pady=(self.s(8), 0))

        self.status_pill = tk.Frame(
            header,
            bg="#f7f9fc",
            highlightbackground="#d9e2ef",
            highlightthickness=1,
            padx=self.s(24),
            pady=self.s(15),
        )
        self.status_pill.grid(row=0, column=2, rowspan=2, sticky="e")

        self.status_icon = tk.Canvas(self.status_pill, width=self.s(36), height=self.s(36), bg=self.status_pill["bg"], highlightthickness=0)
        self.status_icon.grid(row=0, column=0, rowspan=2, padx=(0, self.s(14)))

        self.status_title_label = tk.Label(
            self.status_pill,
            text="Host ปิดอยู่",
            bg=self.status_pill["bg"],
            fg="#38506f",
            font=self.font("Segoe UI Semibold", 17),
        )
        self.status_title_label.grid(row=0, column=1, sticky="w")

        self.status_hint_label = tk.Label(
            self.status_pill,
            text="กดเริ่มเพื่อเปิดรับไฟล์",
            bg=self.status_pill["bg"],
            fg="#7c8ca6",
            font=self.font("Segoe UI", 12),
        )
        self.status_hint_label.grid(row=1, column=1, sticky="w")

    def build_body(self, parent: tk.Frame) -> None:
        self.body_frame = tk.Frame(parent, bg="#ffffff", padx=self.s(24), pady=self.s(8))
        self.body_frame.grid(row=1, column=0, sticky="nsew")
        self.body_frame.grid_columnconfigure(0, weight=1, uniform="body", minsize=self.s(500))
        self.body_frame.grid_columnconfigure(1, weight=1, uniform="body", minsize=self.s(500))
        self.body_frame.grid_rowconfigure(0, weight=1)

        self.left_card = self.make_card(self.body_frame)
        self.left_card.grid(row=0, column=0, sticky="nsew", padx=(0, self.s(14)))
        self.left_card.grid_columnconfigure(0, weight=1)
        self.build_controls_card(self.left_card)

        self.right_column = tk.Frame(self.body_frame, bg="#ffffff")
        self.right_column.grid(row=0, column=1, sticky="nsew", padx=(self.s(14), 0))
        self.right_column.grid_columnconfigure(0, weight=1)
        self.right_column.grid_rowconfigure(1, weight=1)
        self.build_qr_card(self.right_column)
        self.build_activity_card(self.right_column)

    def build_controls_card(self, card: tk.Frame) -> None:
        self.section_title(card, "โฟลเดอร์รับไฟล์", row=0)

        folder_row = tk.Frame(card, bg="#ffffff")
        folder_row.grid(row=1, column=0, sticky="ew", pady=(self.s(14), self.s(20)))
        folder_row.grid_columnconfigure(0, weight=1)

        folder_entry = ttk.Entry(folder_row, textvariable=self.folder_var, style="Clean.TEntry", font=self.font("Segoe UI", 12))
        folder_entry.grid(row=0, column=0, sticky="ew", padx=(0, self.s(12)), ipady=self.s(8))
        self.browse_button = self.make_button(folder_row, "เลือกโฟลเดอร์", self.choose_folder, kind="soft")
        self.browse_button.grid(row=0, column=1, sticky="ew")

        self.separator(card, row=2)
        self.section_title(card, "พอร์ต", row=3, pady=(20, 0))

        port_row = tk.Frame(card, bg="#ffffff")
        port_row.grid(row=4, column=0, sticky="ew", pady=(self.s(14), 0))
        port_row.grid_columnconfigure(1, weight=1)

        self.port_spin = ttk.Spinbox(
            port_row,
            from_=1,
            to=65535,
            textvariable=self.port_var,
            style="Clean.TSpinbox",
            font=self.font("Segoe UI", 15),
            width=11,
        )
        self.port_spin.grid(row=0, column=0, sticky="w", ipady=self.s(10))
        tk.Label(
            port_row,
            text="แนะนำ 1024-65535",
            bg="#ffffff",
            fg="#7c8ca6",
            font=self.font("Segoe UI", 12),
        ).grid(row=0, column=1, sticky="w", padx=(self.s(18), 0))

        self.separator(card, row=5, pady=(20, 0))
        self.section_title(card, "URL สำหรับมือถือ", row=6, pady=(20, 0))

        url_row = tk.Frame(card, bg="#ffffff")
        url_row.grid(row=7, column=0, sticky="ew", pady=(self.s(14), self.s(18)))
        url_row.grid_columnconfigure(0, weight=1)

        self.url_box = tk.Frame(url_row, bg="#f4f9ff", highlightbackground="#7eb8f2", highlightthickness=1, padx=self.s(18), pady=self.s(18))
        self.url_box.grid(row=0, column=0, sticky="ew", padx=(0, self.s(14)))
        self.url_box.grid_columnconfigure(0, weight=1)
        self.url_label = tk.Label(
            self.url_box,
            textvariable=self.url_var,
            bg="#f4f9ff",
            fg="#1973cf",
            font=self.font("Segoe UI Semibold", 20),
            anchor="w",
            justify="left",
            wraplength=self.s(520),
        )
        self.url_label.grid(row=0, column=0, sticky="ew")
        self.copy_left_button = self.make_button(url_row, "คัดลอก", self.copy_url, kind="soft")
        self.copy_left_button.grid(row=0, column=1, sticky="ns")

        buttons = tk.Frame(card, bg="#ffffff")
        buttons.grid(row=8, column=0, sticky="ew", pady=(0, self.s(18)))
        for idx in range(3):
            buttons.grid_columnconfigure(idx, weight=1, uniform="actions")

        self.start_button = self.make_button(buttons, "เริ่ม Host", self.start_server, kind="primary")
        self.start_button.grid(row=0, column=0, sticky="ew", padx=(0, self.s(12)))
        self.stop_button = self.make_button(buttons, "หยุด Host", self.stop_server, kind="soft")
        self.stop_button.grid(row=0, column=1, sticky="ew", padx=(0, self.s(12)))
        self.open_button = self.make_button(buttons, "เปิดโฟลเดอร์", self.open_folder, kind="soft")
        self.open_button.grid(row=0, column=2, sticky="ew")

        progress = tk.Frame(card, bg="#f8fbff", highlightbackground="#d8e4f6", highlightthickness=1, padx=self.s(18), pady=self.s(16))
        progress.grid(row=9, column=0, sticky="ew", pady=(0, self.s(18)))
        progress.grid_columnconfigure(0, weight=1)
        tk.Label(
            progress,
            text="สถานะการอัปโหลด",
            bg="#f8fbff",
            fg="#223a5a",
            font=self.font("Segoe UI Semibold", 13),
            anchor="w",
        ).grid(row=0, column=0, sticky="w")
        tk.Label(
            progress,
            textvariable=self.progress_percent_var,
            bg="#f8fbff",
            fg="#1f76d2",
            font=self.font("Segoe UI Semibold", 18),
            anchor="e",
        ).grid(row=0, column=1, sticky="e")
        self.progress_bar = ttk.Progressbar(progress, orient="horizontal", mode="determinate", maximum=100)
        self.progress_bar.grid(row=1, column=0, columnspan=2, sticky="ew", pady=(self.s(10), self.s(10)))
        tk.Label(
            progress,
            textvariable=self.progress_summary_var,
            bg="#f8fbff",
            fg="#223a5a",
            font=self.font("Segoe UI Semibold", 12),
            anchor="w",
        ).grid(row=2, column=0, sticky="w")
        tk.Label(
            progress,
            textvariable=self.progress_status_var,
            bg="#f8fbff",
            fg="#6b7c97",
            font=self.font("Segoe UI", 11),
            anchor="e",
        ).grid(row=2, column=1, sticky="e")
        tk.Label(
            progress,
            textvariable=self.progress_file_var,
            bg="#f8fbff",
            fg="#6b7c97",
            font=self.font("Segoe UI", 11),
            anchor="w",
            justify="left",
            wraplength=self.s(520),
        ).grid(row=3, column=0, columnspan=2, sticky="ew", pady=(self.s(6), 0))

        upload_controls = tk.Frame(progress, bg="#f8fbff")
        upload_controls.grid(row=4, column=0, columnspan=2, sticky="ew", pady=(self.s(12), 0))
        upload_controls.grid_columnconfigure(0, weight=1, uniform="upload-actions")
        upload_controls.grid_columnconfigure(1, weight=1, uniform="upload-actions")
        self.pause_resume_button = self.make_button(upload_controls, "หยุดชั่วคราว", self.toggle_upload_pause, kind="soft")
        self.pause_resume_button.grid(row=0, column=0, sticky="ew", padx=(0, self.s(12)))
        self.cancel_upload_button = self.make_button(upload_controls, "ยกเลิก", self.cancel_active_upload, kind="soft")
        self.cancel_upload_button.grid(row=0, column=1, sticky="ew")

        notice = tk.Frame(card, bg="#f4f8fe", highlightbackground="#d8e4f6", highlightthickness=1, padx=self.s(18), pady=self.s(16))
        notice.grid(row=10, column=0, sticky="ew")
        tk.Label(
            notice,
            text="มือถือและคอมต้องอยู่ Wi-Fi / LAN เดียวกัน และเปิดด้วยลิงก์ HTTP",
            bg="#f4f8fe",
            fg="#35689f",
            font=self.font("Segoe UI Semibold", 13),
            anchor="w",
        ).pack(anchor="w")
        tk.Label(
            notice,
            text="ตอนเริ่ม Host โปรแกรมจะพยายามเปิด Windows Firewall สำหรับพอร์ตนี้ให้อัตโนมัติ",
            bg="#f4f8fe",
            fg="#6b7c97",
            font=self.font("Segoe UI", 12),
            anchor="w",
        ).pack(anchor="w", pady=(self.s(6), 0))

    def build_qr_card(self, parent: tk.Frame) -> None:
        qr_card = self.make_card(parent)
        qr_card.grid(row=0, column=0, sticky="ew", pady=(0, self.s(14)))
        qr_card.grid_columnconfigure(0, weight=1)

        tk.Label(
            qr_card,
            text="สแกนเพื่อเปิดหน้าอัปโหลดบนมือถือ",
            bg="#ffffff",
            fg="#223a5a",
            font=self.font("Segoe UI Semibold", 16),
        ).grid(row=0, column=0, pady=(0, self.s(18)))

        qr_frame = tk.Frame(qr_card, bg="#f8fffc", highlightbackground="#cfeee2", highlightthickness=1, padx=self.s(18), pady=self.s(18))
        qr_frame.grid(row=1, column=0, sticky="n", padx=self.s(40))
        qr_size = self.s(250)
        self.qr_canvas = tk.Canvas(
            qr_frame,
            width=qr_size,
            height=qr_size,
            bg="#ffffff",
            highlightthickness=0,
        )
        self.qr_canvas.pack()

        strip = tk.Frame(qr_card, bg="#f4f9ff", highlightbackground="#cfe0f8", highlightthickness=1, padx=self.s(18), pady=self.s(12))
        strip.grid(row=2, column=0, sticky="ew", pady=(self.s(18), self.s(10)))
        strip.grid_columnconfigure(0, weight=1)
        self.qr_url_label = tk.Label(
            strip,
            textvariable=self.url_var,
            bg="#f4f9ff",
            fg="#1973cf",
            font=self.font("Segoe UI Semibold", 15),
            anchor="w",
            justify="left",
            wraplength=self.s(420),
        )
        self.qr_url_label.grid(row=0, column=0, sticky="ew")
        self.copy_right_button = self.make_button(strip, "คัดลอก", self.copy_url, kind="soft", compact=True)
        self.copy_right_button.grid(row=0, column=1, padx=(self.s(12), 0))

        tk.Label(
            qr_card,
            textvariable=self.qr_hint_var,
            bg="#ffffff",
            fg="#7c8ca6",
            font=self.font("Segoe UI", 11),
        ).grid(row=3, column=0, pady=(self.s(2), 0))

    def build_activity_card(self, parent: tk.Frame) -> None:
        activity_card = self.make_card(parent)
        activity_card.grid(row=1, column=0, sticky="nsew")
        activity_card.grid_columnconfigure(0, weight=1)
        activity_card.grid_rowconfigure(1, weight=1)

        top_bar = tk.Frame(activity_card, bg="#ffffff")
        top_bar.grid(row=0, column=0, sticky="ew")
        top_bar.grid_columnconfigure(0, weight=1)
        tk.Label(
            top_bar,
            text="กิจกรรมล่าสุด",
            bg="#ffffff",
            fg="#223a5a",
            font=self.font("Segoe UI Semibold", 16),
        ).grid(row=0, column=0, sticky="w")
        self.help_button = self.make_button(top_bar, "วิธีใช้งาน", self.show_help, kind="soft", compact=True)
        self.help_button.grid(row=0, column=1, sticky="e")

        self.activity_list = tk.Frame(activity_card, bg="#ffffff")
        self.activity_list.grid(row=1, column=0, sticky="nsew", pady=(self.s(16), self.s(14)))

        tk.Label(
            activity_card,
            textvariable=self.activity_summary_var,
            bg="#ffffff",
            fg="#6b7c97",
            font=self.font("Segoe UI", 11),
            anchor="w",
        ).grid(row=2, column=0, sticky="w")

    def build_footer(self, parent: tk.Frame) -> None:
        footer = tk.Frame(parent, bg="#fbfdff", padx=self.s(28), pady=self.s(16), highlightbackground="#e2eaf5", highlightthickness=1)
        footer.grid(row=2, column=0, sticky="ew")
        footer.grid_columnconfigure(1, weight=1)
        tk.Label(
            footer,
            text="ช่องทางภายใน LAN เท่านั้น",
            bg="#fbfdff",
            fg="#2b7d45",
            font=self.font("Segoe UI Semibold", 11),
        ).grid(row=0, column=0, sticky="w")
        tk.Label(
            footer,
            text=APP_VERSION,
            bg="#fbfdff",
            fg="#43536b",
            font=self.font("Segoe UI", 11),
        ).grid(row=0, column=2, sticky="e")

    def make_card(self, parent: tk.Widget) -> tk.Frame:
        return tk.Frame(
            parent,
            bg="#ffffff",
            padx=self.s(34),
            pady=self.s(28),
            highlightbackground="#dbe5f1",
            highlightthickness=1,
        )

    def section_title(self, parent: tk.Widget, text: str, row: int, pady: tuple[int, int] = (0, 0)) -> None:
        tk.Label(
            parent,
            text=text,
            bg="#ffffff",
            fg="#223a5a",
            font=self.font("Segoe UI Semibold", 15),
            anchor="w",
        ).grid(row=row, column=0, sticky="w", pady=(self.s(pady[0]), self.s(pady[1])))

    def separator(self, parent: tk.Widget, row: int, pady: tuple[int, int] = (18, 0)) -> None:
        tk.Frame(parent, bg="#e6edf6", height=max(1, self.s(1))).grid(row=row, column=0, sticky="ew", pady=(self.s(pady[0]), self.s(pady[1])))

    def make_button(
        self,
        parent: tk.Widget,
        text: str,
        command: Callable[[], None],
        *,
        kind: str = "soft",
        compact: bool = False,
    ) -> tk.Button:
        if kind == "primary":
            bg = "#0fa79a"
            fg = "#ffffff"
            active_bg = "#0b8d82"
        else:
            bg = "#ffffff"
            fg = "#253a57"
            active_bg = "#edf4fb"

        return tk.Button(
            parent,
            text=text,
            command=command,
            bg=bg,
            fg=fg,
            activebackground=active_bg,
            activeforeground=fg,
            disabledforeground="#9aa8bb",
            relief="flat",
            bd=0,
            highlightthickness=1,
            highlightbackground="#d2deec" if kind != "primary" else "#0fa79a",
            padx=self.s(14 if compact else 22),
            pady=self.s(8 if compact else 14),
            font=self.font("Segoe UI Semibold", 11 if compact else 12),
            cursor="hand2",
        )

    def on_content_configure(self, _event: tk.Event) -> None:
        self.canvas.configure(scrollregion=self.canvas.bbox("all"))

    def on_canvas_configure(self, event: tk.Event) -> None:
        available = max(self.s(720), event.width - self.s(48))
        self.canvas.itemconfigure(self.window_id, width=available)
        self.update_responsive_layout(event.width)

    def on_mousewheel(self, event: tk.Event) -> None:
        if self.canvas.winfo_height() < self.content.winfo_height() + self.s(36):
            self.canvas.yview_scroll(int(-1 * (event.delta / 120)), "units")

    def on_config_change(self, *_args) -> None:
        if self.controller.running:
            folder_text = self.folder_var.get().strip()
            if folder_text:
                try:
                    self.controller.set_upload_dir(Path(folder_text))
                except OSError as exc:
                    self.enqueue_log(f"เปลี่ยนโฟลเดอร์ปลายทางไม่สำเร็จ: {exc}", "error")
        self.refresh_ui()
        self.schedule_settings_save()

    def on_window_resize(self, event: tk.Event) -> None:
        if event.widget is self.root:
            if self.resize_after_id is not None:
                self.root.after_cancel(self.resize_after_id)
            self.resize_after_id = self.root.after(150, self.schedule_settings_save)

    def update_responsive_layout(self, width: int) -> None:
        if not hasattr(self, "right_column"):
            return

        if width < self.s(1050):
            self.body_frame.grid_columnconfigure(0, weight=1, uniform="", minsize=0)
            self.body_frame.grid_columnconfigure(1, weight=0, uniform="", minsize=0)
            self.left_card.grid_configure(row=0, column=0, padx=0, pady=(0, self.s(14)))
            self.right_column.grid_configure(row=1, column=0, padx=0, pady=(0, 0), sticky="nsew")
            self.url_label.configure(wraplength=max(self.s(420), width - self.s(240)))
            self.qr_url_label.configure(wraplength=max(self.s(360), width - self.s(260)))
        else:
            self.body_frame.grid_columnconfigure(0, weight=1, uniform="body", minsize=self.s(500))
            self.body_frame.grid_columnconfigure(1, weight=1, uniform="body", minsize=self.s(500))
            self.left_card.grid_configure(row=0, column=0, padx=(0, self.s(14)), pady=0)
            self.right_column.grid_configure(row=0, column=1, padx=(self.s(14), 0), pady=0, sticky="nsew")
            self.url_label.configure(wraplength=self.s(520))
            self.qr_url_label.configure(wraplength=self.s(420))

    def choose_folder(self) -> None:
        selected = filedialog.askdirectory(initialdir=self.folder_var.get() or str(Path.home()))
        if selected:
            self.folder_var.set(selected)
            self.enqueue_log(f"Selected upload folder: {selected}", "info")

    def open_folder(self) -> None:
        folder = Path(self.folder_var.get().strip())
        folder.mkdir(parents=True, exist_ok=True)
        os.startfile(folder)

    def copy_url(self) -> None:
        url = self.controller.public_url
        if not url:
            messagebox.showinfo("Copy URL", "ยังไม่มี URL เพราะ Host ยังไม่ได้เปิด")
            return

        self.root.clipboard_clear()
        self.root.clipboard_append(url)
        self.enqueue_log(f"Copied URL: {url}", "success")

    def preview_url(self) -> str:
        try:
            port = int(self.port_var.get().strip())
        except ValueError:
            port = DEFAULT_PORT

        ip = self.controller.public_ip or get_lan_ip()
        if not ip:
            return f"http://<LAN-IP>:{port}/"
        return build_http_url(ip, port)

    def start_server(self) -> None:
        folder = Path(self.folder_var.get().strip())
        try:
            port = int(self.port_var.get().strip())
            if not 1 <= port <= 65535:
                raise ValueError
        except ValueError:
            messagebox.showerror("พอร์ตไม่ถูกต้อง", "กรอกพอร์ตเป็นตัวเลขระหว่าง 1 ถึง 65535")
            return

        self.enqueue_log(f"Starting host on port {port} with folder {folder}", "info")
        try:
            self.controller.start(port, folder)
        except OSError as exc:
            messagebox.showerror("เปิด Host ไม่สำเร็จ", f"พอร์ตนี้อาจถูกใช้งานอยู่แล้ว\n\n{exc}")
            self.enqueue_log(f"Start failed: {exc}", "error")
            return
        except RuntimeError as exc:
            messagebox.showinfo("Host", str(exc))
            return

        self.port_var.set(str(self.controller.port))
        self.refresh_ui()

    def stop_server(self) -> None:
        self.controller.stop()
        self.refresh_ui()

    def toggle_upload_pause(self) -> None:
        state = self.controller.get_upload_state_snapshot()
        if state["status"] == "uploading":
            self.controller.pause_upload()
        elif state["status"] == "paused":
            self.controller.resume_upload()
        self.refresh_ui()

    def cancel_active_upload(self) -> None:
        self.controller.cancel_upload()
        self.refresh_ui()

    def draw_status_icon(self, running: bool) -> None:
        bg = self.status_pill["bg"]
        self.status_icon.configure(bg=bg)
        self.status_icon.delete("all")
        if running:
            self.status_icon.create_oval(self.s(6), self.s(6), self.s(31), self.s(31), fill="#23b35e", outline="")
            self.status_icon.create_line(self.s(12), self.s(18), self.s(18), self.s(24), self.s(28), self.s(12), fill="#ffffff", width=self.s(4), smooth=True)
        else:
            self.status_icon.create_oval(self.s(6), self.s(6), self.s(31), self.s(31), fill="#d8e1ef", outline="")
            self.status_icon.create_line(self.s(13), self.s(13), self.s(24), self.s(24), fill="#7c8ca6", width=self.s(4))
            self.status_icon.create_line(self.s(24), self.s(13), self.s(13), self.s(24), fill="#7c8ca6", width=self.s(4))

    def build_qr_photo(self, url: str | None, size: int = 250):
        if not url or qrcode is None or Image is None or ImageTk is None:
            return None

        scaled_size = self.s(size)
        qr = qrcode.QRCode(
            version=None,
            error_correction=qrcode.constants.ERROR_CORRECT_M,
            box_size=10,
            border=2,
        )
        qr.add_data(url)
        qr.make(fit=True)
        image = qr.make_image(fill_color="black", back_color="white").convert("RGB")
        resample = getattr(Image, "Resampling", Image).NEAREST
        image = image.resize((scaled_size, scaled_size), resample)
        return ImageTk.PhotoImage(image)

    def refresh_qr(self, url: str | None) -> None:
        self.qr_photo = self.build_qr_photo(url)
        self.qr_canvas.delete("all")
        canvas_width = int(self.qr_canvas.cget("width"))
        canvas_height = int(self.qr_canvas.cget("height"))
        if self.qr_photo is not None:
            self.qr_canvas.create_image(canvas_width // 2, canvas_height // 2, image=self.qr_photo)
        else:
            title = "กดเริ่ม Host"
            detail = "เพื่อสร้าง QR Code"
            if url:
                title = "สร้าง QR ไม่ได้"
                detail = "ติดตั้ง pillow และ qrcode[pil]"
            self.qr_canvas.create_rectangle(
                self.s(10),
                self.s(10),
                canvas_width - self.s(10),
                canvas_height - self.s(10),
                outline="#dce6f4",
                width=max(1, self.s(2)),
            )
            self.qr_canvas.create_text(
                canvas_width // 2,
                canvas_height // 2 - self.s(10),
                text=title,
                fill="#223a5a",
                font=self.font("Segoe UI Semibold", 14),
            )
            self.qr_canvas.create_text(
                canvas_width // 2,
                canvas_height // 2 + self.s(20),
                text=detail,
                fill="#6b7c97",
                font=self.font("Segoe UI", 11),
            )

    def refresh_ui(self) -> None:
        running = self.controller.running
        active_url = self.controller.public_url if running else None
        shown_url = active_url or URL_WAITING_TEXT
        upload_state = self.controller.get_upload_state_snapshot()
        self.url_var.set(shown_url)

        if running:
            self.status_pill.configure(bg="#f3fcf6", highlightbackground="#38b26a")
            self.status_title_label.configure(text="Host เปิดอยู่", bg="#f3fcf6", fg="#21804a")
            self.status_hint_label.configure(text="พร้อมรับการอัปโหลด", bg="#f3fcf6", fg="#5f7190")
            self.qr_hint_var.set("สแกน QR แล้วเปิดลิงก์ HTTP ภายใน LAN")
        else:
            self.status_pill.configure(bg="#f7f9fc", highlightbackground="#d9e2ef")
            self.status_title_label.configure(text="Host ปิดอยู่", bg="#f7f9fc", fg="#38506f")
            self.status_hint_label.configure(text="กดเริ่มเพื่อเปิดรับไฟล์", bg="#f7f9fc", fg="#7c8ca6")
            self.qr_hint_var.set("เปิด Host เพื่อสร้าง QR Code")

        self.draw_status_icon(running)
        self.start_button.configure(state="disabled" if running else "normal")
        self.stop_button.configure(state="normal" if running else "disabled")
        copy_state = "normal" if active_url else "disabled"
        self.copy_left_button.configure(state=copy_state)
        self.copy_right_button.configure(state=copy_state)

        if self.controller.total_upload_files:
            self.activity_summary_var.set(
                f"วันนี้ {self.controller.total_upload_files} ไฟล์  •  รวม {format_size(self.controller.total_upload_bytes)}"
            )
        else:
            self.activity_summary_var.set("ยังไม่มีการอัปโหลด")

        self.progress_percent_var.set(f"{upload_state['percent']}%")
        self.progress_summary_var.set(upload_state["summary"])
        self.progress_status_var.set(upload_state["message"])
        self.progress_file_var.set(upload_state["current_file"] or upload_state["destination_dir"] or "ยังไม่มีคิวอัปโหลด")
        self.progress_bar.configure(value=upload_state["percent"])
        self.pause_resume_button.configure(
            text="ทำงานต่อ" if upload_state["status"] == "paused" else "หยุดชั่วคราว",
            state="normal" if upload_state["can_pause"] or upload_state["can_resume"] else "disabled",
        )
        self.cancel_upload_button.configure(state="normal" if upload_state["can_cancel"] else "disabled")

        self.refresh_qr(active_url)

    def render_activities(self) -> None:
        for child in self.activity_list.winfo_children():
            child.destroy()

        if not self.activity_items:
            tk.Label(
                self.activity_list,
                text="ยังไม่มีกิจกรรมล่าสุด",
                bg="#ffffff",
                fg="#7c8ca6",
                font=self.font("Segoe UI", 12),
            ).pack(anchor="w")
            return

        for item in self.activity_items:
            row = tk.Frame(self.activity_list, bg="#ffffff", pady=self.s(6))
            row.pack(fill="x", anchor="n")
            row.grid_columnconfigure(1, weight=1)

            color = {
                "success": "#21b46a",
                "error": "#df5a56",
                "debug": "#3a82e3",
                "info": "#2c6dd7",
            }.get(item["level"], "#2c6dd7")

            dot = tk.Canvas(row, width=self.s(26), height=self.s(26), bg="#ffffff", highlightthickness=0)
            dot.grid(row=0, column=0, rowspan=2, sticky="n", padx=(0, self.s(12)))
            dot.create_oval(self.s(3), self.s(3), self.s(23), self.s(23), fill=color, outline="")

            tk.Label(
                row,
                text=item["message"],
                bg="#ffffff",
                fg="#223a5a",
                font=self.font("Segoe UI Semibold", 12),
                anchor="w",
                justify="left",
                wraplength=self.s(420),
            ).grid(row=0, column=1, sticky="w")

            tk.Label(
                row,
                text=item["time"],
                bg="#ffffff",
                fg="#7c8ca6",
                font=self.font("Segoe UI", 11),
            ).grid(row=0, column=2, sticky="e")

            tk.Label(
                row,
                text=item["detail"],
                bg="#ffffff",
                fg="#7c8ca6",
                font=self.font("Segoe UI", 11),
                anchor="w",
                justify="left",
                wraplength=self.s(420),
            ).grid(row=1, column=1, columnspan=2, sticky="w", pady=(self.s(2), 0))

            tk.Frame(self.activity_list, bg="#edf2f8", height=max(1, self.s(1))).pack(fill="x", pady=(self.s(6), 0))

    def flush_logs(self) -> None:
        updated = False
        while True:
            try:
                timestamp, message, level = self.log_queue.get_nowait()
            except queue.Empty:
                break

            self.activity_items.insert(
                0,
                {
                    "time": timestamp,
                    "message": self.activity_title(message, level),
                    "detail": message,
                    "level": level,
                },
            )
            self.activity_items = self.activity_items[:6]
            updated = True

        if updated:
            self.render_activities()

        self.root.after(150, self.flush_logs)

    def activity_title(self, message: str, level: str) -> str:
        if level == "success" and "อัปโหลดสำเร็จ" in message:
            return "อัปโหลดไฟล์สำเร็จ"
        if level == "success" and "Host started" in message:
            return "เริ่ม Host สำเร็จ"
        if level == "error":
            return "เกิดข้อผิดพลาด"
        if level == "debug":
            return "รายละเอียดเพิ่มเติม"
        return "สถานะระบบ"

    def poll_status(self) -> None:
        self.refresh_ui()
        self.root.after(800, self.poll_status)

    def show_help(self) -> None:
        messagebox.showinfo(
            "วิธีใช้งาน",
            "1. เลือกโฟลเดอร์ปลายทาง\n"
            "2. ตั้งพอร์ตที่ต้องการ\n"
            "3. กด เริ่ม Host\n"
            "4. ใช้มือถือสแกน QR หรือเปิด URL แบบ http:// ที่แสดง\n"
            "5. อัปโหลดไฟล์จากมือถือในวง LAN เดียวกัน",
        )

    def on_close(self) -> None:
        if self.settings_after_id is not None:
            self.root.after_cancel(self.settings_after_id)
            self.settings_after_id = None
        self.save_settings()
        self.controller.stop()
        self.root.destroy()

    def run(self) -> None:
        self.root.mainloop()


def run_headless(port: int, folder: Path, open_browser: bool) -> None:
    print(f"Preparing host on port {port}")

    def log_to_console(message: str, level: str = "info") -> None:
        print(f"[{level.upper()}] {message}")

    controller = ServerController(log_to_console, manage_firewall=False)
    controller.start(port, folder)

    if open_browser and controller.public_url:
        webbrowser.open(controller.public_url)

    try:
        while True:
            threading.Event().wait(1)
    except KeyboardInterrupt:
        controller.stop()


def main() -> None:
    parser = argparse.ArgumentParser(description="LAN file upload host")
    parser.add_argument("--headless", action="store_true", help="Run without desktop UI")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT, help="Port to bind")
    parser.add_argument("--folder", type=Path, default=BASE_DIR / "received_files", help="Upload target folder")
    parser.add_argument("--open-browser", action="store_true", help="Open browser after start in headless mode")
    args = parser.parse_args()

    if args.headless:
        run_headless(args.port, args.folder, args.open_browser)
    else:
        HostApp().run()


if __name__ == "__main__":
    main()
