import gc
import json
import os
from pathlib import Path
import sys
import time
from urllib.parse import urlparse


# --- 必要なライブラリの高速チェック＆自動インストール ---
def _ensure_package(import_name: str, pip_name: str | None = None):
    """必要なパッケージが未インストールの場合のみインストールを実行する"""
    try:
        __import__(import_name)
    except ImportError:
        import subprocess

        subprocess.check_call([sys.executable, "-m", "pip", "install", pip_name or import_name])


_ensure_package("PySide6")

from PySide6.QtCore import (
    QDateTime,
    QEasingCurve,
    QObject,
    QSize,
    Qt,
    QTimer,
    QUrl,
    QVariantAnimation,
    Signal,
    Slot,
)
from PySide6.QtGui import (
    QAction,
    QColor,
    QDesktopServices,
    QIcon,
    QImage,
    QPainter,
    QPixmap,
    QTransform,
)
from PySide6.QtNetwork import QNetworkCookie
from PySide6.QtWebChannel import QWebChannel
from PySide6.QtWebEngineCore import (
    QWebEnginePage,
    QWebEngineProfile,
    QWebEngineScript,
    QWebEngineSettings,
)
from PySide6.QtWebEngineWidgets import QWebEngineView


def _resolve_permission_items() -> list[tuple[str, object]]:
    """PySide6のバージョン差異（Feature / PermissionType）を吸収して権限項目を返す"""
    items: list[tuple[str, object]] = []
    feature_enum = getattr(QWebEnginePage, "Feature", None)
    perm_enum = getattr(QWebEnginePage, "PermissionType", None)

    candidates = [
        ("通知 (Notifications)", ["Notifications"]),
        ("カメラ (MediaAudioVideoCapture)", ["MediaAudioVideoCapture"]),
        ("マイク (MediaAudioCapture)", ["MediaAudioCapture"]),
        ("画面共有 (DesktopAudioVideoCapture)", ["DesktopAudioVideoCapture", "DesktopVideoCapture"]),
        ("位置情報 (Geolocation)", ["Geolocation"]),
        ("クリップボード読取 (ClipboardReadWrite)", ["ClipboardReadWrite"]),
    ]

    for label, attr_names in candidates:
        resolved = None
        for src in (perm_enum, feature_enum):
            if src is None:
                continue
            for name in attr_names:
                if hasattr(src, name):
                    resolved = getattr(src, name)
                    break
            if resolved is not None:
                break
        if resolved is not None:
            items.append((label, resolved))
    return items


def _extract_request_permission_key(request):
    """QWebEnginePermission / featurePermissionRequested のリクエストから権限キーを取り出す"""
    if hasattr(request, "permissionType"):
        try:
            return request.permissionType()
        except Exception:
            pass
    if isinstance(request, tuple) and len(request) >= 2:
        return request[1]
    return request
from PySide6.QtWidgets import (
    QApplication,
    QCheckBox,
    QColorDialog,
    QComboBox,
    QDialog,
    QFileDialog,
    QFormLayout,
    QGroupBox,
    QHBoxLayout,
    QHeaderView,
    QInputDialog,
    QLabel,
    QLineEdit,
    QMainWindow,
    QMenu,
    QMessageBox,
    QPlainTextEdit,
    QProgressBar,
    QPushButton,
    QScrollArea,
    QSlider,
    QSpinBox,
    QSplitter,
    QStyle,
    QSystemTrayIcon,
    QTableWidget,
    QTableWidgetItem,
    QTabWidget,
    QToolBar,
    QToolButton,
    QVBoxLayout,
    QWidget,
)


# ==========================================
# 1. 暗号化パスワード管理クラス（遅延ロード対応）
# ==========================================
class PasswordVault:
    """secret.key を用いてパスワードを暗号化保存する管理クラス（必要時のみ暗号ライブラリをロード）"""

    def __init__(self, base_dir: Path):
        self.base_dir = base_dir
        self.key_file = base_dir / "secret.key"
        self.vault_file = base_dir / "passwords.enc"
        self._fernet = None
        self._entries: list[dict] | None = None

    def _get_fernet(self):
        if self._fernet is not None:
            return self._fernet
        _ensure_package("cryptography")
        from cryptography.fernet import Fernet

        if self.key_file.exists():
            raw = self.key_file.read_bytes().strip()
            if raw:
                try:
                    self._fernet = Fernet(raw)
                    return self._fernet
                except Exception:
                    pass
        key = Fernet.generate_key()
        self.key_file.write_bytes(key)
        self._fernet = Fernet(key)
        return self._fernet

    @property
    def entries(self) -> list[dict]:
        if self._entries is None:
            self._entries = self._load_entries()
        return self._entries

    def _load_entries(self) -> list[dict]:
        if not self.vault_file.exists():
            return []
        try:
            encrypted = self.vault_file.read_bytes()
            decrypted = self._get_fernet().decrypt(encrypted)
            data = json.loads(decrypted.decode("utf-8"))
            return data if isinstance(data, list) else []
        except Exception as e:
            print(f"パスワード読み込みエラー: {e}")
            return []

    def save_entries(self):
        raw = json.dumps(self.entries, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        encrypted = self._get_fernet().encrypt(raw)
        self.vault_file.write_bytes(encrypted)

    def get_by_domain(self, domain: str) -> list[dict]:
        if not domain or not self.vault_file.exists():
            return []
        return [e for e in self.entries if e.get("domain") == domain]

    def upsert_entry(self, domain: str, username: str, password: str):
        for entry in self.entries:
            if entry.get("domain") == domain and entry.get("username") == username:
                entry["password"] = password
                self.save_entries()
                return
        self.entries.append({"domain": domain, "username": username, "password": password})
        self.save_entries()

    def delete_entry(self, index: int):
        if 0 <= index < len(self.entries):
            self.entries.pop(index)
            self.save_entries()


# ==========================================
# 2. ページとPython間の自動入力ブリッジ
# ==========================================
class AutofillBridge(QObject):
    """Webページ内のログインフォーム検知と保存要求を処理するQWebChannelオブジェクト"""

    def __init__(self, vault: PasswordVault, main_window: "MainWindow"):
        super().__init__()
        self.vault = vault
        self.main_window = main_window

    @Slot(str, result=str)
    def getCredentials(self, url_str: str) -> str:
        domain = urlparse(url_str).netloc
        matches = self.vault.get_by_domain(domain)
        return json.dumps(matches, ensure_ascii=False)

    @Slot(str, str, str)
    def offerSaveCredentials(self, url_str: str, username: str, password: str):
        domain = urlparse(url_str).netloc
        if not domain or not password:
            return
        existing = self.vault.get_by_domain(domain)
        for item in existing:
            if item.get("username") == username and item.get("password") == password:
                return

        reply = QMessageBox.question(
            self.main_window,
            "パスワードの保存",
            f"「{domain}」のログイン情報を暗号化して保存しますか？\nユーザー名: {username or '(未入力)'}",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
        )
        if reply == QMessageBox.StandardButton.Yes:
            self.vault.upsert_entry(domain, username, password)
            self.main_window.show_notification("パスワード保存", f"{domain} の認証情報を保存しました。")


# ==========================================
# 3. SSD仮想メモリマネージャー
# ==========================================
class SsdVirtualMemoryManager:
    """SSD上のスワップファイルを用いて退避タブ情報を管理する軽量マネージャー"""

    def __init__(self, swap_path: Path, max_mb: int = 256):
        self.swap_path = swap_path
        self.max_mb = max(16, int(max_mb))
        self.index_path = swap_path.with_suffix(".json")
        self._records: dict[str, dict] = {}
        self._load_index()

    def _load_index(self):
        if self.index_path.exists():
            try:
                data = json.loads(self.index_path.read_text(encoding="utf-8"))
                if isinstance(data, dict):
                    self._records = data
            except Exception:
                self._records = {}

    def _save_index(self):
        try:
            self.index_path.write_text(
                json.dumps(self._records, ensure_ascii=False, indent=2),
                encoding="utf-8",
            )
        except Exception as e:
            print(f"SSD仮想メモリ索引保存エラー: {e}")

    @property
    def max_bytes(self) -> int:
        return self.max_mb * 1024 * 1024

    def allocated_bytes(self) -> int:
        try:
            return self.swap_path.stat().st_size if self.swap_path.exists() else 0
        except Exception:
            return 0

    def used_bytes(self) -> int:
        return sum(int(rec.get("size", 0)) for rec in self._records.values())

    def allocate_space(self, target_mb: int | None = None) -> bool:
        """指定容量までSSD仮想メモリ領域を確保する"""
        if target_mb is not None:
            self.max_mb = max(16, int(target_mb))
        try:
            self.swap_path.parent.mkdir(parents=True, exist_ok=True)
            with open(self.swap_path, "ab") as f:
                current_size = f.seek(0, os.SEEK_END)
                if current_size < self.max_bytes:
                    remaining = self.max_bytes - current_size
                    chunk = b"\x00" * min(remaining, 4 * 1024 * 1024)
                    written = 0
                    while written < remaining:
                        to_write = min(len(chunk), remaining - written)
                        f.write(chunk[:to_write])
                        written += to_write
            self._save_index()
            return True
        except Exception as e:
            print(f"SSD仮想メモリ確保エラー: {e}")
            return False

    def offload_tab_snapshot(self, tab_key: str, url: str, title: str):
        """破棄されるタブのメタデータをSSD仮想メモリ領域へ退避する"""
        try:
            payload = json.dumps(
                {"url": url, "title": title, "saved_at": time.time()},
                ensure_ascii=False,
            ).encode("utf-8")
            if len(payload) > self.max_bytes:
                return
            self.allocate_space()
            offset = self.used_bytes()
            if offset + len(payload) > self.max_bytes:
                offset = 0
            with open(self.swap_path, "r+b") as f:
                f.seek(offset)
                f.write(payload)
            self._records[tab_key] = {
                "url": url,
                "title": title,
                "offset": offset,
                "size": len(payload),
                "updated_at": time.strftime("%H:%M:%S"),
            }
            self._save_index()
        except Exception as e:
            print(f"SSD仮想メモリ退避エラー: {e}")

    def clear_swap(self):
        """仮想メモリ領域と退避レコードを初期化する"""
        self._records.clear()
        try:
            if self.swap_path.exists():
                self.swap_path.unlink()
            if self.index_path.exists():
                self.index_path.unlink()
        except Exception as e:
            print(f"SSD仮想メモリ解放エラー: {e}")


# ==========================================
# 4. 各種ダイアログ
# ==========================================
class PasswordManagerDialog(QDialog):
    """保存済みパスワードの一覧・追加・削除・コピーを行うダイアログ"""

    def __init__(self, vault: PasswordVault, parent=None):
        super().__init__(parent)
        self.vault = vault
        self.setWindowTitle("PY MANAGER - パスワード管理")
        self.resize(650, 420)

        layout = QVBoxLayout(self)

        self.table = QTableWidget(0, 3)
        self.table.setHorizontalHeaderLabels(["ドメイン", "ユーザー名 / ID", "パスワード"])
        self.table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        self.table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        layout.addWidget(self.table)

        btn_layout = QHBoxLayout()
        add_btn = QPushButton("＋ 新規登録")
        add_btn.clicked.connect(self.add_entry)
        copy_user_btn = QPushButton("IDコピー")
        copy_user_btn.clicked.connect(lambda: self.copy_cell(1))
        copy_pass_btn = QPushButton("パスワードコピー")
        copy_pass_btn.clicked.connect(lambda: self.copy_cell(2))
        del_btn = QPushButton("削除")
        del_btn.clicked.connect(self.delete_selected)

        btn_layout.addWidget(add_btn)
        btn_layout.addWidget(copy_user_btn)
        btn_layout.addWidget(copy_pass_btn)
        btn_layout.addStretch()
        btn_layout.addWidget(del_btn)
        layout.addLayout(btn_layout)

        self.refresh_table()

    def refresh_table(self):
        self.table.setRowCount(0)
        for entry in self.vault.entries:
            row = self.table.rowCount()
            self.table.insertRow(row)
            self.table.setItem(row, 0, QTableWidgetItem(entry.get("domain", "")))
            self.table.setItem(row, 1, QTableWidgetItem(entry.get("username", "")))
            masked = "•" * len(entry.get("password", ""))
            pass_item = QTableWidgetItem(masked)
            pass_item.setData(Qt.ItemDataRole.UserRole, entry.get("password", ""))
            self.table.setItem(row, 2, pass_item)

    def add_entry(self):
        domain, ok1 = QInputDialog.getText(self, "新規登録", "ドメイン (例: example.com):")
        if not ok1 or not domain.strip():
            return
        username, ok2 = QInputDialog.getText(self, "新規登録", "ユーザー名 / メールアドレス:")
        if not ok2:
            return
        password, ok3 = QInputDialog.getText(self, "新規登録", "パスワード:", QLineEdit.EchoMode.Password)
        if not ok3 or not password:
            return
        self.vault.upsert_entry(domain.strip(), username.strip(), password)
        self.refresh_table()

    def copy_cell(self, col: int):
        row = self.table.currentRow()
        if row < 0:
            return
        item = self.table.item(row, col)
        if not item:
            return
        value = item.data(Qt.ItemDataRole.UserRole) if col == 2 else item.text()
        QApplication.clipboard().setText(value or "")

    def delete_selected(self):
        row = self.table.currentRow()
        if row < 0:
            return
        self.vault.delete_entry(row)
        self.refresh_table()


class BookmarkManagerDialog(QDialog):
    """ブックマークの追加・編集・削除・新規タブ開きの管理ダイアログ"""

    def __init__(self, main_window: "MainWindow", parent=None):
        super().__init__(parent)
        self.main_window = main_window
        self.setWindowTitle("PY MANAGER - ブックマーク管理")
        self.resize(640, 420)

        layout = QVBoxLayout(self)

        self.table = QTableWidget(0, 2)
        self.table.setHorizontalHeaderLabels(["タイトル", "URL"])
        self.table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        self.table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        self.table.doubleClicked.connect(self.open_selected)
        layout.addWidget(self.table)

        btn_layout = QHBoxLayout()
        add_btn = QPushButton("＋ 追加")
        add_btn.clicked.connect(self.add_bookmark)
        edit_btn = QPushButton("編集")
        edit_btn.clicked.connect(self.edit_selected)
        open_btn = QPushButton("タブで開く")
        open_btn.clicked.connect(self.open_selected)
        del_btn = QPushButton("削除")
        del_btn.clicked.connect(self.delete_selected)

        btn_layout.addWidget(add_btn)
        btn_layout.addWidget(edit_btn)
        btn_layout.addWidget(open_btn)
        btn_layout.addStretch()
        btn_layout.addWidget(del_btn)
        layout.addLayout(btn_layout)

        self.refresh_table()

    def refresh_table(self):
        self.table.setRowCount(0)
        for title, url in self.main_window.bookmarks.items():
            row = self.table.rowCount()
            self.table.insertRow(row)
            self.table.setItem(row, 0, QTableWidgetItem(title))
            self.table.setItem(row, 1, QTableWidgetItem(url))

    def add_bookmark(self):
        title, ok1 = QInputDialog.getText(self, "ブックマーク追加", "タイトル:")
        if not ok1 or not title.strip():
            return
        url, ok2 = QInputDialog.getText(self, "ブックマーク追加", "URL:", text="https://")
        if not ok2 or not url.strip():
            return
        self.main_window.bookmarks[title.strip()] = url.strip()
        self.main_window.save_bookmarks()
        self.refresh_table()

    def edit_selected(self):
        row = self.table.currentRow()
        if row < 0:
            return
        old_title = self.table.item(row, 0).text()
        old_url = self.table.item(row, 1).text()
        new_title, ok1 = QInputDialog.getText(self, "ブックマーク編集", "タイトル:", text=old_title)
        if not ok1 or not new_title.strip():
            return
        new_url, ok2 = QInputDialog.getText(self, "ブックマーク編集", "URL:", text=old_url)
        if not ok2 or not new_url.strip():
            return
        if new_title.strip() != old_title:
            self.main_window.bookmarks.pop(old_title, None)
        self.main_window.bookmarks[new_title.strip()] = new_url.strip()
        self.main_window.save_bookmarks()
        self.refresh_table()

    def open_selected(self):
        row = self.table.currentRow()
        if row < 0:
            return
        url = self.table.item(row, 1).text()
        self.main_window.add_tab(QUrl(url))

    def delete_selected(self):
        row = self.table.currentRow()
        if row < 0:
            return
        title = self.table.item(row, 0).text()
        self.main_window.bookmarks.pop(title, None)
        self.main_window.save_bookmarks()
        self.refresh_table()


class DefaultViewerRegistrationDialog(QDialog):
    """Windowsのレジストリ（HKCU）にPY MANAGERを標準ビュアー候補として登録するダイアログ"""

    CATEGORIES = {
        "html": ("HTMLドキュメント (.html, .htm)", [".html", ".htm"]),
        "pdf": ("PDFドキュメント (.pdf)", [".pdf"]),
        "image": ("画像ファイル (.png, .jpg, .jpeg, .gif, .webp, .bmp)", [".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp"]),
        "video": ("動画ファイル (.mp4, .webm, .mkv, .avi, .mov)", [".mp4", ".webm", ".mkv", ".avi", ".mov"]),
    }

    def __init__(self, script_path: Path, icon_path: Path, parent=None):
        super().__init__(parent)
        self.script_path = script_path
        self.icon_path = icon_path
        self.setWindowTitle("PY MANAGER - 標準ビュアー登録")
        self.resize(520, 320)

        layout = QVBoxLayout(self)
        info = QLabel(
            "チェックを入れたファイル形式の標準ビュアー候補として Windows に登録します。\n"
            "登録後、エクスプローラーの「プログラムから開く」や Windows の「既定のアプリ」から選択できます。"
        )
        info.setWordWrap(True)
        layout.addWidget(info)

        group = QGroupBox("登録するファイル種別")
        group_layout = QVBoxLayout(group)
        self.checkboxes = {}
        for key, (label, _) in self.CATEGORIES.items():
            cb = QCheckBox(label)
            cb.setChecked(True)
            self.checkboxes[key] = cb
            group_layout.addWidget(cb)
        layout.addWidget(group)

        btn_row = QHBoxLayout()
        reg_btn = QPushButton("選択した形式を標準ビュアーに登録")
        reg_btn.clicked.connect(self.register_selected)
        open_win_settings_btn = QPushButton("Windows「既定のアプリ」を開く")
        open_win_settings_btn.clicked.connect(lambda: QDesktopServices.openUrl(QUrl("ms-settings:defaultapps")))
        btn_row.addWidget(reg_btn)
        btn_row.addWidget(open_win_settings_btn)
        layout.addLayout(btn_row)

    def register_selected(self):
        if sys.platform != "win32":
            QMessageBox.information(self, "お知らせ", "この機能は Windows 環境でのみ動作します。")
            return

        import winreg

        selected_exts = []
        for key, cb in self.checkboxes.items():
            if cb.isChecked():
                selected_exts.extend(self.CATEGORIES[key][1])

        if not selected_exts:
            QMessageBox.warning(self, "未選択", "1つ以上のカテゴリを選択してください。")
            return

        try:
            pythonw = Path(sys.executable).with_name("pythonw.exe")
            exe_cmd = str(pythonw if pythonw.exists() else Path(sys.executable))
            open_cmd = f'"{exe_cmd}" "{self.script_path}" "%1"'
            prog_id = "PyManager.Viewer.1"
            app_reg_path = r"Software\PY MANAGER\Capabilities"

            with winreg.CreateKey(winreg.HKEY_CURRENT_USER, rf"Software\Classes\{prog_id}") as k:
                winreg.SetValueEx(k, "", 0, winreg.REG_SZ, "PY MANAGER Viewer")
            if self.icon_path.exists():
                with winreg.CreateKey(winreg.HKEY_CURRENT_USER, rf"Software\Classes\{prog_id}\DefaultIcon") as k:
                    winreg.SetValueEx(k, "", 0, winreg.REG_SZ, f'"{self.icon_path}",0')
            with winreg.CreateKey(winreg.HKEY_CURRENT_USER, rf"Software\Classes\{prog_id}\shell\open\command") as k:
                winreg.SetValueEx(k, "", 0, winreg.REG_SZ, open_cmd)

            with winreg.CreateKey(winreg.HKEY_CURRENT_USER, app_reg_path) as k:
                winreg.SetValueEx(k, "ApplicationName", 0, winreg.REG_SZ, "PY MANAGER")
                winreg.SetValueEx(k, "ApplicationDescription", 0, winreg.REG_SZ, "Personal Browser, Password Tool & Media Viewer")

            with winreg.CreateKey(winreg.HKEY_CURRENT_USER, rf"{app_reg_path}\FileAssociations") as k:
                for ext in selected_exts:
                    winreg.SetValueEx(k, ext, 0, winreg.REG_SZ, prog_id)
                    with winreg.CreateKey(winreg.HKEY_CURRENT_USER, rf"Software\Classes\{ext}\OpenWithProgids") as ext_k:
                        winreg.SetValueEx(ext_k, prog_id, 0, winreg.REG_NONE, b"")

            with winreg.CreateKey(winreg.HKEY_CURRENT_USER, r"Software\RegisteredApplications") as k:
                winreg.SetValueEx(k, "PY MANAGER", 0, winreg.REG_SZ, app_reg_path)

            QMessageBox.information(
                self,
                "登録完了",
                f"{len(selected_exts)}種類の拡張子を PY MANAGER の標準ビュアー候補として登録しました！",
            )
        except Exception as e:
            QMessageBox.critical(self, "登録エラー", f"レジストリ登録に失敗しました:\n{e}")


class TabPermissionsDialog(QDialog):
    """現在のタブの各種権限（通知・カメラ・マイク・位置情報・クリップボード等）を管理するダイアログ"""

    def __init__(self, browser_tab: "BrowserTab", parent=None):
        super().__init__(parent)
        self.browser_tab = browser_tab
        self.setWindowTitle(f"PY MANAGER - タブ権限 ({browser_tab.url().host() or '現在のタブ'})")
        self.resize(480, 320)

        layout = QVBoxLayout(self)
        form = QFormLayout()
        self.combos = {}
        self.permission_items = _resolve_permission_items()

        if not self.permission_items:
            form.addRow(QLabel("このQt/PySide6環境で利用可能な権限項目がありません。"))

        for label, ptype in self.permission_items:
            cb = QComboBox()
            cb.addItem("確認 (Ask)", "ask")
            cb.addItem("許可 (Allow)", "allow")
            cb.addItem("拒否 (Deny)", "deny")
            current_policy = browser_tab.permission_overrides.get(ptype, "ask")
            idx = cb.findData(current_policy)
            if idx >= 0:
                cb.setCurrentIndex(idx)
            self.combos[ptype] = cb
            form.addRow(label, cb)

        layout.addLayout(form)

        btn_row = QHBoxLayout()
        save_btn = QPushButton("適用")
        save_btn.clicked.connect(self._apply)
        close_btn = QPushButton("閉じる")
        close_btn.clicked.connect(self.reject)
        btn_row.addStretch()
        btn_row.addWidget(save_btn)
        btn_row.addWidget(close_btn)
        layout.addLayout(btn_row)

    def _apply(self):
        for ptype, cb in self.combos.items():
            self.browser_tab.permission_overrides[ptype] = cb.currentData()
        self.accept()


class AudioMixerDialog(QDialog):
    """開いているWebタブ・動画ビュアーのミュート/音量を一括操作する音声ミキサー"""

    def __init__(self, main_window: "MainWindow", parent=None):
        super().__init__(parent)
        self.main_window = main_window
        self.setWindowTitle("PY MANAGER - 音声ミキサー")
        self.resize(560, 360)

        layout = QVBoxLayout(self)
        self.table = QTableWidget(0, 3)
        self.table.setHorizontalHeaderLabels(["タブ / メディア", "ミュート", "音量"])
        self.table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        self.table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        self.table.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeMode.Fixed)
        self.table.setColumnWidth(2, 160)
        layout.addWidget(self.table)

        self._populate()

    def _populate(self):
        self.table.setRowCount(0)
        for tw in (self.main_window.tabs, self.main_window.secondary_tabs):
            for i in range(tw.count()):
                w = tw.widget(i)
                title = tw.tabText(i)
                if isinstance(w, BrowserTab):
                    row = self.table.rowCount()
                    self.table.insertRow(row)
                    self.table.setItem(row, 0, QTableWidgetItem(f"🌐 {title}"))

                    mute_cb = QCheckBox("ミュート")
                    mute_cb.setChecked(w.page().isAudioMuted())
                    mute_cb.toggled.connect(lambda checked, page=w.page(): page.setAudioMuted(checked))
                    self.table.setCellWidget(row, 1, mute_cb)

                    vol_slider = QSlider(Qt.Orientation.Horizontal)
                    vol_slider.setRange(0, 100)
                    vol_slider.setValue(0 if w.page().isAudioMuted() else 100)
                    vol_slider.valueChanged.connect(lambda val, page=w.page(): page.setAudioMuted(val == 0))
                    self.table.setCellWidget(row, 2, vol_slider)
                elif isinstance(w, VideoViewerTab):
                    row = self.table.rowCount()
                    self.table.insertRow(row)
                    self.table.setItem(row, 0, QTableWidgetItem(f"🎬 {title}"))

                    mute_cb = QCheckBox("ミュート")
                    mute_cb.setChecked(w.audio.isMuted())
                    mute_cb.toggled.connect(lambda checked, aud=w.audio: aud.setMuted(checked))
                    self.table.setCellWidget(row, 1, mute_cb)

                    vol_slider = QSlider(Qt.Orientation.Horizontal)
                    vol_slider.setRange(0, 100)
                    vol_slider.setValue(int(w.audio.volume() * 100))
                    vol_slider.valueChanged.connect(lambda val, aud=w.audio: aud.setVolume(val / 100.0))
                    self.table.setCellWidget(row, 2, vol_slider)


class EfficiencySettingsDialog(QDialog):
    """手動で効率化パラメータを設定・適用するダイアログ"""

    def __init__(self, main_window: "MainWindow", parent=None):
        super().__init__(parent)
        self.main_window = main_window
        self.setWindowTitle("PY MANAGER - 手動で効率化を設定")
        self.resize(480, 320)

        layout = QVBoxLayout(self)
        form = QFormLayout()

        self.auto_suspend_cb = QCheckBox("非アクティブタブの自動凍結/破棄を有効化")
        self.auto_suspend_cb.setChecked(main_window._suspend_timer.isActive())

        self.freeze_sec_spin = QSpinBox()
        self.freeze_sec_spin.setRange(15, 3600)
        self.freeze_sec_spin.setSuffix(" 秒")
        self.freeze_sec_spin.setValue(main_window.freeze_after_sec)

        self.discard_sec_spin = QSpinBox()
        self.discard_sec_spin.setRange(60, 7200)
        self.discard_sec_spin.setSuffix(" 秒")
        self.discard_sec_spin.setValue(main_window.discard_after_sec)

        self.cache_mb_spin = QSpinBox()
        self.cache_mb_spin.setRange(1, 1024)
        self.cache_mb_spin.setSuffix(" MB")
        self.cache_mb_spin.setValue(max(1, main_window.profile.httpCacheMaximumSize() // (1024 * 1024)))

        self.smooth_scroll_cb = QCheckBox("スムーズスクロールを有効化")
        self.smooth_scroll_cb.setChecked(
            main_window.profile.settings().testAttribute(QWebEngineSettings.WebAttribute.ScrollAnimatorEnabled)
        )

        self.webgl_cb = QCheckBox("WebGL を有効化（GPUメモリ使用増）")
        self.webgl_cb.setChecked(
            main_window.profile.settings().testAttribute(QWebEngineSettings.WebAttribute.WebGLEnabled)
        )

        form.addRow(self.auto_suspend_cb)
        form.addRow("凍結までの時間:", self.freeze_sec_spin)
        form.addRow("メモリ破棄までの時間:", self.discard_sec_spin)
        form.addRow("HTTPキャッシュ上限:", self.cache_mb_spin)
        form.addRow(self.smooth_scroll_cb)
        form.addRow(self.webgl_cb)
        layout.addLayout(form)

        btn_row = QHBoxLayout()
        now_free_btn = QPushButton("🧹 今すぐメモリ解放")
        now_free_btn.clicked.connect(main_window.force_free_memory)
        apply_btn = QPushButton("適用して保存")
        apply_btn.clicked.connect(self._apply)
        close_btn = QPushButton("閉じる")
        close_btn.clicked.connect(self.reject)

        btn_row.addWidget(now_free_btn)
        btn_row.addStretch()
        btn_row.addWidget(apply_btn)
        btn_row.addWidget(close_btn)
        layout.addLayout(btn_row)

    def _apply(self):
        mw = self.main_window
        mw.freeze_after_sec = self.freeze_sec_spin.value()
        mw.discard_after_sec = max(mw.freeze_after_sec + 10, self.discard_sec_spin.value())
        if self.auto_suspend_cb.isChecked():
            mw._suspend_timer.start()
        else:
            mw._suspend_timer.stop()

        mw.profile.setHttpCacheMaximumSize(self.cache_mb_spin.value() * 1024 * 1024)
        mw.profile.settings().setAttribute(
            QWebEngineSettings.WebAttribute.ScrollAnimatorEnabled, self.smooth_scroll_cb.isChecked()
        )
        mw.profile.settings().setAttribute(
            QWebEngineSettings.WebAttribute.WebGLEnabled, self.webgl_cb.isChecked()
        )
        mw.save_ui_settings()
        self.accept()


class SsdVirtualMemoryDialog(QDialog):
    """SSDに割り当てる仮想メモリ容量の設定・確保・解放を行うダイアログ"""

    def __init__(self, main_window: "MainWindow", parent=None):
        super().__init__(parent)
        self.main_window = main_window
        self.ssd_vm = main_window.ssd_vm
        self.setWindowTitle("PY MANAGER - SSD仮想メモリ設定")
        self.resize(520, 320)

        layout = QVBoxLayout(self)
        form = QFormLayout()

        self.path_label = QLabel(str(self.ssd_vm.swap_path))
        self.path_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)

        self.size_spin = QSpinBox()
        self.size_spin.setRange(16, 8192)
        self.size_spin.setSuffix(" MB")
        self.size_spin.setValue(self.ssd_vm.max_mb)

        self.preset_combo = QComboBox()
        self.preset_combo.addItems(["プリセット選択...", "128 MB (軽量)", "256 MB (標準)", "512 MB (大容量)", "1024 MB (1GB)"])
        self.preset_combo.currentTextChanged.connect(self._on_preset)

        self.status_label = QLabel()
        self.status_label.setWordWrap(True)

        form.addRow("スワップファイル:", self.path_label)
        form.addRow("割り当て容量:", self.size_spin)
        form.addRow("容量プリセット:", self.preset_combo)
        form.addRow("現在の状態:", self.status_label)
        layout.addLayout(form)

        btn_row = QHBoxLayout()
        alloc_btn = QPushButton("領域を確保・適用")
        alloc_btn.clicked.connect(self._allocate)
        clear_btn = QPushButton("領域をクリア")
        clear_btn.clicked.connect(self._clear)
        close_btn = QPushButton("閉じる")
        close_btn.clicked.connect(self.reject)

        btn_row.addWidget(alloc_btn)
        btn_row.addWidget(clear_btn)
        btn_row.addStretch()
        btn_row.addWidget(close_btn)
        layout.addLayout(btn_row)

        self._refresh_status()

    def _on_preset(self, text: str):
        for mb in (128, 256, 512, 1024):
            if text.startswith(f"{mb} MB"):
                self.size_spin.setValue(mb)
                break

    def _refresh_status(self):
        alloc_mb = self.ssd_vm.allocated_bytes() / (1024 * 1024)
        used_kb = self.ssd_vm.used_bytes() / 1024
        count = len(self.ssd_vm._records)
        self.status_label.setText(f"確保済み: {alloc_mb:.1f} MB / 退避レコード: {count}件 ({used_kb:.1f} KB)")

    def _allocate(self):
        if self.ssd_vm.allocate_space(self.size_spin.value()):
            self.main_window.save_ui_settings()
            self._refresh_status()
            QMessageBox.information(self, "SSD仮想メモリ", f"{self.size_spin.value()} MB のSSD仮想メモリを確保しました。")

    def _clear(self):
        self.ssd_vm.clear_swap()
        self._refresh_status()
        QMessageBox.information(self, "SSD仮想メモリ", "SSD仮想メモリ領域をクリアしました。")


class TopBarCustomizerDialog(QDialog):
    """上のバーの表示項目カスタマイズと背景色・文字色作成を行うダイアログ"""

    PRESETS = {
        "ライトクリーン": ("#f4f6f9", "#1e242b"),
        "ダークスレート": ("#1e242d", "#f0f4f8"),
        "オーシャンブルー": ("#e6f2ff", "#0f2942"),
        "ウォームサンド": ("#f8f4ec", "#2c241b"),
    }

    def __init__(self, main_window: "MainWindow", parent=None):
        super().__init__(parent)
        self.main_window = main_window
        self.style_cfg = main_window.bar_style
        self.setWindowTitle("PY MANAGER - 上のバーをカスタマイズ＆色作成")
        self.resize(520, 440)

        layout = QVBoxLayout(self)

        # 色作成セクション
        color_group = QGroupBox("上のバーの色を作る")
        color_layout = QFormLayout(color_group)

        self.preset_combo = QComboBox()
        self.preset_combo.addItem("カスタム")
        for name in self.PRESETS:
            self.preset_combo.addItem(name)
        self.preset_combo.currentTextChanged.connect(self._on_preset_selected)

        self.bg_edit = QLineEdit(self.style_cfg.get("bg_color", "#f4f6f9"))
        bg_pick_btn = QPushButton("🎨 背景色を選ぶ")
        bg_pick_btn.clicked.connect(lambda: self._pick_color(self.bg_edit))
        bg_row = QHBoxLayout()
        bg_row.addWidget(self.bg_edit)
        bg_row.addWidget(bg_pick_btn)

        self.fg_edit = QLineEdit(self.style_cfg.get("text_color", "#1e242b"))
        fg_pick_btn = QPushButton("✏ 文字色を選ぶ")
        fg_pick_btn.clicked.connect(lambda: self._pick_color(self.fg_edit))
        fg_row = QHBoxLayout()
        fg_row.addWidget(self.fg_edit)
        fg_row.addWidget(fg_pick_btn)

        color_layout.addRow("カラープリセット:", self.preset_combo)
        color_layout.addRow("背景色 (HEX/rgba):", bg_row)
        color_layout.addRow("文字色 (HEX/rgba):", fg_row)
        layout.addWidget(color_group)

        # 表示項目カスタマイズセクション
        vis_group = QGroupBox("上のバーに表示する項目")
        vis_layout = QVBoxLayout(vis_group)
        self.item_checks: dict[str, QCheckBox] = {}
        vis_map = self.style_cfg.get("visible_items", {})
        for key, label in main_window.CUSTOMIZABLE_BAR_LABELS.items():
            cb = QCheckBox(label)
            cb.setChecked(bool(vis_map.get(key, True)))
            self.item_checks[key] = cb
            vis_layout.addWidget(cb)
        layout.addWidget(vis_group)

        btn_row = QHBoxLayout()
        preview_btn = QPushButton("即時反映")
        preview_btn.clicked.connect(self._apply_changes)
        save_btn = QPushButton("💾 保存して閉じる")
        save_btn.clicked.connect(self._save_and_close)
        btn_row.addStretch()
        btn_row.addWidget(preview_btn)
        btn_row.addWidget(save_btn)
        layout.addLayout(btn_row)

    def _on_preset_selected(self, name: str):
        if name in self.PRESETS:
            bg, fg = self.PRESETS[name]
            self.bg_edit.setText(bg)
            self.fg_edit.setText(fg)
            self._apply_changes()

    def _pick_color(self, target_edit: QLineEdit):
        initial = QColor(target_edit.text().strip())
        chosen = QColorDialog.getColor(initial if initial.isValid() else QColor("#ffffff"), self, "色を選択")
        if chosen.isValid():
            target_edit.setText(chosen.name())
            self._apply_changes()

    def _apply_changes(self):
        self.style_cfg["bg_color"] = self.bg_edit.text().strip() or "#f4f6f9"
        self.style_cfg["text_color"] = self.fg_edit.text().strip() or "#1e242b"
        for key, cb in self.item_checks.items():
            self.style_cfg["visible_items"][key] = cb.isChecked()
        self.main_window.apply_top_bar_customization()

    def _save_and_close(self):
        self._apply_changes()
        self.main_window.save_ui_settings()
        self.accept()


class ProfileSettingsDialog(QDialog):
    """プロファイルの基本情報・キャッシュ・UserAgent・Cookie方針を設定するダイアログ"""

    UA_PRESETS = {
        "標準 (PY MANAGER / Desktop)": "",
        "Windows Chrome 最新相当": (
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
            "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
        ),
        "モバイル Safari (iPhone)": (
            "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) "
            "AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1"
        ),
    }

    def __init__(self, main_window: "MainWindow", profile: QWebEngineProfile, parent=None):
        super().__init__(parent)
        self.main_window = main_window
        self.profile = profile
        self.setWindowTitle("PY MANAGER - プロファイル設定")
        self.resize(580, 380)

        layout = QVBoxLayout(self)
        form = QFormLayout()

        profile_name = profile.storageName() if hasattr(profile, "storageName") else "PyManagerProfile"
        self.name_label = QLabel(profile_name)
        self.storage_label = QLabel(profile.persistentStoragePath())
        self.storage_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self.cache_path_label = QLabel(profile.cachePath())
        self.cache_path_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)

        self.cache_spin = QSpinBox()
        self.cache_spin.setRange(1, 2048)
        self.cache_spin.setSuffix(" MB")
        self.cache_spin.setValue(max(1, profile.httpCacheMaximumSize() // (1024 * 1024)))

        self.cookie_policy_combo = QComboBox()
        self.cookie_policy_combo.addItem(
            "永続保存 (ForcePersistentCookies)", QWebEngineProfile.PersistentCookiesPolicy.ForcePersistentCookies
        )
        self.cookie_policy_combo.addItem(
            "セッション/許可のみ (AllowPersistentCookies)", QWebEngineProfile.PersistentCookiesPolicy.AllowPersistentCookies
        )
        self.cookie_policy_combo.addItem(
            "メモリのみ/保存しない (NoPersistentCookies)", QWebEngineProfile.PersistentCookiesPolicy.NoPersistentCookies
        )
        current_policy = profile.persistentCookiesPolicy()
        for i in range(self.cookie_policy_combo.count()):
            if self.cookie_policy_combo.itemData(i) == current_policy:
                self.cookie_policy_combo.setCurrentIndex(i)
                break

        self.ua_preset_combo = QComboBox()
        for label in self.UA_PRESETS:
            self.ua_preset_combo.addItem(label)
        self.ua_preset_combo.currentTextChanged.connect(self._on_preset_changed)

        self.ua_edit = QLineEdit(profile.httpUserAgent())
        self.home_edit = QLineEdit(main_window.start_page_url.toString())

        form.addRow("プロファイル名:", self.name_label)
        form.addRow("ストレージパス:", self.storage_label)
        form.addRow("キャッシュパス:", self.cache_path_label)
        form.addRow("HTTPキャッシュ上限:", self.cache_spin)
        form.addRow("Cookie保存ポリシー:", self.cookie_policy_combo)
        form.addRow("User-Agent プリセット:", self.ua_preset_combo)
        form.addRow("User-Agent:", self.ua_edit)
        form.addRow("ホームURL:", self.home_edit)
        layout.addLayout(form)

        btn_row = QHBoxLayout()
        clear_cache_btn = QPushButton("🧹 HTTPキャッシュ消去")
        clear_cache_btn.clicked.connect(self._clear_cache)
        save_btn = QPushButton("💾 適用して保存")
        save_btn.clicked.connect(self._apply_and_save)
        close_btn = QPushButton("閉じる")
        close_btn.clicked.connect(self.reject)

        btn_row.addWidget(clear_cache_btn)
        btn_row.addStretch()
        btn_row.addWidget(save_btn)
        btn_row.addWidget(close_btn)
        layout.addLayout(btn_row)

    def _on_preset_changed(self, preset_name: str):
        ua = self.UA_PRESETS.get(preset_name)
        if ua:
            self.ua_edit.setText(ua)

    def _clear_cache(self):
        try:
            self.profile.clearHttpCache()
            QMessageBox.information(self, "キャッシュ消去", "HTTPキャッシュを消去しました。")
        except Exception as e:
            QMessageBox.warning(self, "エラー", f"キャッシュ消去に失敗しました:\n{e}")

    def _apply_and_save(self):
        try:
            self.profile.setHttpCacheMaximumSize(self.cache_spin.value() * 1024 * 1024)
            policy = self.cookie_policy_combo.currentData()
            if policy is not None:
                self.profile.setPersistentCookiesPolicy(policy)
            ua_text = self.ua_edit.text().strip()
            if ua_text:
                self.profile.setHttpUserAgent(ua_text)
            home_text = self.home_edit.text().strip()
            if home_text:
                self.main_window.start_page_url = QUrl.fromUserInput(home_text)
            self.main_window.save_ui_settings()
            QMessageBox.information(self, "保存完了", "プロファイル設定を適用して保存しました。")
            self.accept()
        except Exception as e:
            QMessageBox.critical(self, "保存エラー", f"プロファイル設定の保存に失敗しました:\n{e}")


class CookieEditorDialog(QDialog):
    """プロファイルのCookie一覧表示・追加/編集・削除を行うクッキーエディットダイアログ"""

    def __init__(self, profile: QWebEngineProfile, default_filter: str = "", parent=None):
        super().__init__(parent)
        self.profile = profile
        self.cookie_store = profile.cookieStore()
        self._cookies: list[QNetworkCookie] = []
        self.setWindowTitle("PY MANAGER - クッキーエディット")
        self.resize(820, 460)

        layout = QVBoxLayout(self)

        filter_row = QHBoxLayout()
        filter_row.addWidget(QLabel("ドメイン/名前フィルタ:"))
        self.filter_edit = QLineEdit()
        if default_filter:
            parsed_host = QUrl(default_filter).host()
            if parsed_host:
                self.filter_edit.setText(parsed_host)
        self.filter_edit.setPlaceholderText("例: example.com または session")
        self.filter_edit.textChanged.connect(self._render_table)
        reload_btn = QPushButton("↻ 再読み込み")
        reload_btn.clicked.connect(self.reload_cookies)
        filter_row.addWidget(self.filter_edit, stretch=1)
        filter_row.addWidget(reload_btn)
        layout.addLayout(filter_row)

        self.table = QTableWidget(0, 5)
        self.table.setHorizontalHeaderLabels(["ドメイン", "パス", "名前", "値", "有効期限"])
        self.table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        self.table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        self.table.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        self.table.horizontalHeader().setSectionResizeMode(3, QHeaderView.ResizeMode.Stretch)
        self.table.horizontalHeader().setSectionResizeMode(4, QHeaderView.ResizeMode.ResizeToContents)
        self.table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        layout.addWidget(self.table)

        btn_row = QHBoxLayout()
        add_btn = QPushButton("＋ 新規追加/編集")
        add_btn.clicked.connect(self.add_or_edit_cookie)
        del_btn = QPushButton("選択削除")
        del_btn.clicked.connect(self.delete_selected_cookie)
        del_filtered_btn = QPushButton("表示中を一括削除")
        del_filtered_btn.clicked.connect(self.delete_filtered_cookies)
        close_btn = QPushButton("閉じる")
        close_btn.clicked.connect(self.accept)

        btn_row.addWidget(add_btn)
        btn_row.addWidget(del_btn)
        btn_row.addWidget(del_filtered_btn)
        btn_row.addStretch()
        btn_row.addWidget(close_btn)
        layout.addLayout(btn_row)

        self.cookie_store.cookieAdded.connect(self._on_cookie_added)
        self.cookie_store.cookieRemoved.connect(self._on_cookie_removed)
        self.reload_cookies()

    def reload_cookies(self):
        self._cookies.clear()
        try:
            self.cookie_store.loadAllCookies()
        except Exception:
            pass
        self._render_table()

    def _on_cookie_added(self, cookie: QNetworkCookie):
        self._cookies = [
            c
            for c in self._cookies
            if not (c.domain() == cookie.domain() and c.path() == cookie.path() and c.name() == cookie.name())
        ]
        self._cookies.append(QNetworkCookie(cookie))
        self._render_table()

    def _on_cookie_removed(self, cookie: QNetworkCookie):
        self._cookies = [
            c
            for c in self._cookies
            if not (c.domain() == cookie.domain() and c.path() == cookie.path() and c.name() == cookie.name())
        ]
        self._render_table()

    def _filtered_cookies(self) -> list[QNetworkCookie]:
        kw = self.filter_edit.text().strip().lower()
        if not kw:
            return list(self._cookies)
        result = []
        for c in self._cookies:
            name_str = bytes(c.name()).decode("utf-8", errors="replace").lower()
            val_str = bytes(c.value()).decode("utf-8", errors="replace").lower()
            if kw in c.domain().lower() or kw in name_str or kw in val_str:
                result.append(c)
        return result

    def _render_table(self):
        items = self._filtered_cookies()
        self.table.setRowCount(0)
        for idx, c in enumerate(items):
            row = self.table.rowCount()
            self.table.insertRow(row)
            name_str = bytes(c.name()).decode("utf-8", errors="replace")
            val_str = bytes(c.value()).decode("utf-8", errors="replace")
            exp_dt = c.expirationDate()
            exp_str = "セッション" if not exp_dt.isValid() else exp_dt.toString("yyyy-MM-dd HH:mm")

            domain_item = QTableWidgetItem(c.domain())
            domain_item.setData(Qt.ItemDataRole.UserRole, idx)
            self.table.setItem(row, 0, domain_item)
            self.table.setItem(row, 1, QTableWidgetItem(c.path()))
            self.table.setItem(row, 2, QTableWidgetItem(name_str))
            self.table.setItem(row, 3, QTableWidgetItem(val_str))
            self.table.setItem(row, 4, QTableWidgetItem(exp_str))

    def _selected_cookie(self) -> QNetworkCookie | None:
        row = self.table.currentRow()
        if row < 0:
            return None
        item = self.table.item(row, 0)
        if not item:
            return None
        idx = item.data(Qt.ItemDataRole.UserRole)
        filtered = self._filtered_cookies()
        if isinstance(idx, int) and 0 <= idx < len(filtered):
            return filtered[idx]
        return None

    def add_or_edit_cookie(self):
        selected = self._selected_cookie()
        default_domain = selected.domain() if selected else (self.filter_edit.text().strip() or "localhost")
        default_path = selected.path() if selected else "/"
        default_name = bytes(selected.name()).decode("utf-8", errors="replace") if selected else ""
        default_val = bytes(selected.value()).decode("utf-8", errors="replace") if selected else ""

        domain, ok1 = QInputDialog.getText(self, "Cookie 設定", "ドメイン:", text=default_domain)
        if not ok1 or not domain.strip():
            return
        path, ok2 = QInputDialog.getText(self, "Cookie 設定", "パス:", text=default_path or "/")
        if not ok2:
            return
        name, ok3 = QInputDialog.getText(self, "Cookie 設定", "名前:", text=default_name)
        if not ok3 or not name.strip():
            return
        value, ok4 = QInputDialog.getText(self, "Cookie 設定", "値:", text=default_val)
        if not ok4:
            return

        try:
            cookie = QNetworkCookie(name.strip().encode("utf-8"), value.encode("utf-8"))
            cookie.setDomain(domain.strip())
            cookie.setPath(path.strip() or "/")
            cookie.setExpirationDate(QDateTime.currentDateTimeUtc().addDays(30))
            self.cookie_store.setCookie(cookie, QUrl(f"https://{domain.strip().lstrip('.')}"))
            QTimer.singleShot(120, self.reload_cookies)
        except Exception as e:
            QMessageBox.critical(self, "Cookie エラー", f"Cookieの保存に失敗しました:\n{e}")

    def delete_selected_cookie(self):
        selected = self._selected_cookie()
        if not selected:
            return
        try:
            self.cookie_store.deleteCookie(selected)
            QTimer.singleShot(120, self.reload_cookies)
        except Exception as e:
            QMessageBox.warning(self, "削除エラー", f"Cookieの削除に失敗しました:\n{e}")

    def delete_filtered_cookies(self):
        targets = self._filtered_cookies()
        if not targets:
            return
        for c in targets:
            try:
                self.cookie_store.deleteCookie(c)
            except Exception:
                pass
        QTimer.singleShot(150, self.reload_cookies)


# ==========================================
# 5. 専用ビュアー＆編集タブ（ダウンロード・画像・動画・HTML編集）
# ==========================================
class DownloadManagerTab(QWidget):
    """ダウンロード進捗と完了済みファイル一覧を表示する専用タブ"""

    def __init__(self, parent=None):
        super().__init__(parent)
        layout = QVBoxLayout(self)

        header = QHBoxLayout()
        title = QLabel("ダウンロード履歴")
        title.setStyleSheet("font-size: 16px; font-weight: bold;")
        header.addWidget(title)
        header.addStretch()

        clear_btn = QPushButton("完了済みをクリア")
        clear_btn.clicked.connect(self.clear_completed)
        header.addWidget(clear_btn)
        layout.addLayout(header)

        self.table = QTableWidget(0, 4)
        self.table.setHorizontalHeaderLabels(["ファイル名", "進捗", "状態", "操作"])
        self.table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        self.table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.Fixed)
        self.table.setColumnWidth(1, 180)
        self.table.setColumnWidth(2, 130)
        self.table.setColumnWidth(3, 180)
        self.table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        layout.addWidget(self.table)

    def add_download(self, download):
        row = self.table.rowCount()
        self.table.insertRow(row)

        file_name = download.suggestedFileName() or download.url().fileName() or "download"
        save_path = Path(download.downloadDirectory()) / download.downloadFileName()

        self.table.setItem(row, 0, QTableWidgetItem(file_name))

        progress = QProgressBar()
        progress.setRange(0, 100)
        progress.setValue(0)
        self.table.setCellWidget(row, 1, progress)

        status_item = QTableWidgetItem("ダウンロード中...")
        status_item.setData(Qt.ItemDataRole.UserRole, False)
        self.table.setItem(row, 2, status_item)

        action_box = QWidget()
        action_layout = QHBoxLayout(action_box)
        action_layout.setContentsMargins(4, 2, 4, 2)
        open_file_btn = QPushButton("開く")
        open_file_btn.setEnabled(False)
        open_file_btn.clicked.connect(lambda: QDesktopServices.openUrl(QUrl.fromLocalFile(str(save_path))))

        open_dir_btn = QPushButton("フォルダ")
        open_dir_btn.clicked.connect(lambda: QDesktopServices.openUrl(QUrl.fromLocalFile(str(save_path.parent))))

        action_layout.addWidget(open_file_btn)
        action_layout.addWidget(open_dir_btn)
        self.table.setCellWidget(row, 3, action_box)

        def on_progress():
            total = download.totalBytes()
            received = download.receivedBytes()
            if total > 0:
                progress.setValue(int(received * 100 / total))

        def on_finished():
            progress.setValue(100)
            status_item.setText("完了")
            status_item.setData(Qt.ItemDataRole.UserRole, True)
            open_file_btn.setEnabled(True)

        download.receivedBytesChanged.connect(on_progress)
        download.finished.connect(on_finished)

    def clear_completed(self):
        for r in range(self.table.rowCount() - 1, -1, -1):
            item = self.table.item(r, 2)
            if item and item.data(Qt.ItemDataRole.UserRole) is True:
                self.table.removeRow(r)


class ImageViewerTab(QWidget):
    """ズーム・回転・反転・グレースケール・明るさ調整・保存に対応した軽量画像ビュアー"""

    def __init__(self, file_path: Path, parent=None):
        super().__init__(parent)
        self.file_path = file_path
        self.orig_image = QImage(str(file_path))
        if not self.orig_image.isNull() and max(self.orig_image.width(), self.orig_image.height()) > 1600:
            self.preview_base = self.orig_image.scaled(
                1600, 1600, Qt.AspectRatioMode.KeepAspectRatio, Qt.TransformationMode.SmoothTransformation
            )
        else:
            self.preview_base = self.orig_image
        self.scale_factor = 1.0
        self.rotation = 0
        self.flip_h = False
        self.grayscale = False
        self.brightness = 0

        layout = QVBoxLayout(self)

        ctrl = QHBoxLayout()
        for label, cb in [
            ("拡大 (+)", lambda: self.zoom(1.25)),
            ("縮小 (-)", lambda: self.zoom(0.8)),
            ("原寸 (100%)", self.reset_zoom),
            ("回転 (90°)", self.rotate_90),
            ("左右反転", self.toggle_flip),
            ("モノクロ", self.toggle_grayscale),
        ]:
            btn = QPushButton(label)
            btn.clicked.connect(cb)
            ctrl.addWidget(btn)

        ctrl.addWidget(QLabel("明るさ:"))
        self.bright_slider = QSlider(Qt.Orientation.Horizontal)
        self.bright_slider.setRange(-100, 100)
        self.bright_slider.setValue(0)
        self.bright_slider.setFixedWidth(120)
        self._bright_debounce = QTimer(self)
        self._bright_debounce.setSingleShot(True)
        self._bright_debounce.setInterval(40)
        self._bright_debounce.timeout.connect(self.render_image)
        self.bright_slider.valueChanged.connect(self.on_brightness_changed)
        ctrl.addWidget(self.bright_slider)

        ctrl.addStretch()
        save_btn = QPushButton("💾 上書き保存")
        save_btn.clicked.connect(self.save_overwrite)
        save_as_btn = QPushButton("別名保存")
        save_as_btn.clicked.connect(self.save_as)
        ctrl.addWidget(save_btn)
        ctrl.addWidget(save_as_btn)
        layout.addLayout(ctrl)

        self.scroll = QScrollArea()
        self.scroll.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.scroll.setStyleSheet("background: #1e1e1e;")
        self.image_label = QLabel()
        self.image_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.scroll.setWidget(self.image_label)
        layout.addWidget(self.scroll)

        self.render_image()

    def build_edited_image(self, source: QImage | None = None) -> QImage:
        base = source if source is not None else self.orig_image
        if base.isNull():
            return QImage()
        img = base.convertToFormat(QImage.Format.Format_ARGB32)

        if self.flip_h:
            img = img.mirrored(True, False)
        if self.rotation % 360 != 0:
            img = img.transformed(QTransform().rotate(self.rotation), Qt.TransformationMode.SmoothTransformation)
        if self.grayscale:
            img = img.convertToFormat(QImage.Format.Format_Grayscale8).convertToFormat(QImage.Format.Format_ARGB32)

        if self.brightness != 0:
            painter = QPainter(img)
            alpha = min(220, int(abs(self.brightness) * 2.2))
            overlay = QColor(255, 255, 255, alpha) if self.brightness > 0 else QColor(0, 0, 0, alpha)
            painter.fillRect(img.rect(), overlay)
            painter.end()
        return img

    def render_image(self):
        edited = self.build_edited_image(self.preview_base)
        if edited.isNull():
            self.image_label.setText("画像を読み込めませんでした。")
            return
        pix = QPixmap.fromImage(edited)
        new_size = pix.size() * self.scale_factor
        scaled = pix.scaled(new_size, Qt.AspectRatioMode.KeepAspectRatio, Qt.TransformationMode.SmoothTransformation)
        self.image_label.setPixmap(scaled)
        self.image_label.resize(scaled.size())

    def zoom(self, factor: float):
        self.scale_factor = max(0.1, min(8.0, self.scale_factor * factor))
        self.render_image()

    def reset_zoom(self):
        self.scale_factor = 1.0
        self.render_image()

    def rotate_90(self):
        self.rotation = (self.rotation + 90) % 360
        self.render_image()

    def toggle_flip(self):
        self.flip_h = not self.flip_h
        self.render_image()

    def toggle_grayscale(self):
        self.grayscale = not self.grayscale
        self.render_image()

    def on_brightness_changed(self, val: int):
        self.brightness = val
        self._bright_debounce.start()

    def save_overwrite(self):
        edited = self.build_edited_image()
        if not edited.isNull() and edited.save(str(self.file_path)):
            self.orig_image = edited
            if max(edited.width(), edited.height()) > 1600:
                self.preview_base = edited.scaled(
                    1600, 1600, Qt.AspectRatioMode.KeepAspectRatio, Qt.TransformationMode.SmoothTransformation
                )
            else:
                self.preview_base = edited
            self.rotation = 0
            self.flip_h = False
            self.grayscale = False
            self.brightness = 0
            self.bright_slider.setValue(0)
            self.render_image()
            QMessageBox.information(self, "保存完了", f"上書き保存しました:\n{self.file_path.name}")

    def save_as(self):
        path, _ = QFileDialog.getSaveFileName(self, "別名で保存", str(self.file_path), "Images (*.png *.jpg *.bmp *.webp)")
        if path:
            edited = self.build_edited_image()
            if not edited.isNull() and edited.save(path):
                QMessageBox.information(self, "保存完了", f"保存しました:\n{path}")


class VideoViewerTab(QWidget):
    """再生・一時停止・停止・シーク・音量調整を備えた動画ビュアー（遅延ロード対応）"""

    def __init__(self, file_path: Path, parent=None):
        super().__init__(parent)
        from PySide6.QtMultimedia import QAudioOutput, QMediaPlayer
        from PySide6.QtMultimediaWidgets import QVideoWidget

        self.file_path = file_path

        layout = QVBoxLayout(self)
        self.video_widget = QVideoWidget()
        self.video_widget.setStyleSheet("background: black;")
        layout.addWidget(self.video_widget, stretch=1)

        self.player = QMediaPlayer(self)
        self.audio = QAudioOutput(self)
        self.player.setAudioOutput(self.audio)
        self.player.setVideoOutput(self.video_widget)
        self.audio.setVolume(0.8)

        ctrl = QHBoxLayout()
        play_btn = QPushButton("▶ 再生")
        play_btn.clicked.connect(self.player.play)
        pause_btn = QPushButton("⏸ 一時停止")
        pause_btn.clicked.connect(self.player.pause)
        stop_btn = QPushButton("⏹ 停止")
        stop_btn.clicked.connect(self.player.stop)

        self.seek_slider = QSlider(Qt.Orientation.Horizontal)
        self.seek_slider.setRange(0, 0)
        self.seek_slider.sliderMoved.connect(self.player.setPosition)

        self.time_label = QLabel("00:00 / 00:00")

        vol_slider = QSlider(Qt.Orientation.Horizontal)
        vol_slider.setRange(0, 100)
        vol_slider.setValue(80)
        vol_slider.setFixedWidth(90)
        vol_slider.valueChanged.connect(lambda v: self.audio.setVolume(v / 100.0))

        ctrl.addWidget(play_btn)
        ctrl.addWidget(pause_btn)
        ctrl.addWidget(stop_btn)
        ctrl.addWidget(self.seek_slider, stretch=1)
        ctrl.addWidget(self.time_label)
        ctrl.addWidget(QLabel("音量:"))
        ctrl.addWidget(vol_slider)
        layout.addLayout(ctrl)

        self.player.positionChanged.connect(self._on_pos_changed)
        self.player.durationChanged.connect(self._on_dur_changed)
        self.player.setSource(QUrl.fromLocalFile(str(file_path)))
        self.player.play()

    def _fmt(self, ms: int) -> str:
        s = max(0, ms // 1000)
        return f"{s // 60:02d}:{s % 60:02d}"

    def _on_pos_changed(self, pos: int):
        if not self.seek_slider.isSliderDown():
            self.seek_slider.setValue(pos)
        self.time_label.setText(f"{self._fmt(pos)} / {self._fmt(self.player.duration())}")

    def _on_dur_changed(self, dur: int):
        self.seek_slider.setRange(0, dur)

    def closeEvent(self, event):
        self.player.stop()
        super().closeEvent(event)


class HtmlEditorTab(QWidget):
    """HTMLソース編集とリアルタイムプレビューを並べた編集タブ"""

    def __init__(self, file_path: Path, profile: QWebEngineProfile, parent=None):
        super().__init__(parent)
        self.file_path = file_path

        layout = QVBoxLayout(self)
        top_bar = QHBoxLayout()
        top_bar.addWidget(QLabel(f"編集中: {file_path.name}"))
        top_bar.addStretch()

        preview_btn = QPushButton("▶ プレビュー反映")
        preview_btn.clicked.connect(self.update_preview)
        save_btn = QPushButton("💾 保存")
        save_btn.clicked.connect(self.save_file)
        top_bar.addWidget(preview_btn)
        top_bar.addWidget(save_btn)
        layout.addLayout(top_bar)

        splitter = QSplitter(Qt.Orientation.Horizontal)
        self.editor = QPlainTextEdit()
        self.editor.setStyleSheet("font-family: Consolas, monospace; font-size: 13px;")
        if file_path.exists():
            try:
                self.editor.setPlainText(file_path.read_text(encoding="utf-8"))
            except Exception:
                self.editor.setPlainText(file_path.read_text(errors="replace"))

        self.preview = QWebEngineView()
        self.preview.setPage(QWebEnginePage(profile, self.preview))

        splitter.addWidget(self.editor)
        splitter.addWidget(self.preview)
        splitter.setSizes([500, 500])
        layout.addWidget(splitter, stretch=1)

        self.update_preview()

    def update_preview(self):
        self.preview.setHtml(self.editor.toPlainText(), QUrl.fromLocalFile(str(self.file_path)))

    def save_file(self):
        self.file_path.write_text(self.editor.toPlainText(), encoding="utf-8")
        self.update_preview()
        QMessageBox.information(self, "保存完了", f"保存しました:\n{self.file_path}")


# ==========================================
# 6. HTTP遠隔操作サーバー＆コンソール
# ==========================================
class RemoteCommandBridge(QObject):
    command_received = Signal(dict, object)


class RemoteControlServer:
    """外部スクリプトや同一LAN端末からブラウザを操作できるHTTPサーバー"""

    def __init__(self, bridge: RemoteCommandBridge):
        import secrets

        self.bridge = bridge
        self.server = None
        self.thread = None
        self.host = "127.0.0.1"
        self.port = 8765
        self.token = secrets.token_urlsafe(12)

    @property
    def is_running(self) -> bool:
        return self.server is not None

    def start(self, host: str = "127.0.0.1", port: int = 8765):
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
        import threading

        if self.is_running:
            self.stop()
        self.host = host
        self.port = port
        parent_self = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                pass

            def _send_json(self, code: int, payload: dict):
                body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_POST(self):
                auth = self.headers.get("X-Token", "")
                if auth != parent_self.token:
                    self._send_json(401, {"ok": False, "error": "Invalid X-Token"})
                    return
                length = int(self.headers.get("Content-Length", 0))
                raw = self.rfile.read(length) if length > 0 else b"{}"
                try:
                    cmd = json.loads(raw.decode("utf-8"))
                except Exception:
                    self._send_json(400, {"ok": False, "error": "Invalid JSON"})
                    return

                done_event = threading.Event()
                result_holder = {}
                parent_self.bridge.command_received.emit(cmd, (done_event, result_holder))
                done_event.wait(timeout=3.0)
                self._send_json(200, result_holder.get("response", {"ok": True}))

        self.server = ThreadingHTTPServer((self.host, self.port), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def stop(self):
        if self.server:
            self.server.shutdown()
            self.server.server_close()
            self.server = None
            self.thread = None


class RemoteControlDialog(QDialog):
    """遠隔操作サーバーの起動・停止・トークン確認ダイアログ"""

    def __init__(self, server: RemoteControlServer, parent=None):
        super().__init__(parent)
        self.server = server
        self.setWindowTitle("PY MANAGER - 遠隔操作設定 (HTTP API)")
        self.resize(560, 320)

        layout = QVBoxLayout(self)
        form = QFormLayout()

        self.host_combo = QComboBox()
        self.host_combo.addItems(["127.0.0.1", "0.0.0.0"])
        self.host_combo.setCurrentText(server.host)

        self.port_spin = QSpinBox()
        self.port_spin.setRange(1024, 65535)
        self.port_spin.setValue(server.port)

        self.token_edit = QLineEdit(server.token)
        self.token_edit.setReadOnly(True)

        form.addRow("バインドアドレス:", self.host_combo)
        form.addRow("ポート番号:", self.port_spin)
        form.addRow("認証トークン (X-Token):", self.token_edit)
        layout.addLayout(form)

        self.status_label = QLabel()
        layout.addWidget(self.status_label)

        self.sample_box = QPlainTextEdit()
        self.sample_box.setReadOnly(True)
        self.sample_box.setMaximumHeight(95)
        layout.addWidget(self.sample_box)

        btn_row = QHBoxLayout()
        self.toggle_btn = QPushButton()
        self.toggle_btn.clicked.connect(self.toggle_server)
        copy_btn = QPushButton("curlコマンドをコピー")
        copy_btn.clicked.connect(lambda: QApplication.clipboard().setText(self.sample_box.toPlainText()))
        btn_row.addWidget(self.toggle_btn)
        btn_row.addWidget(copy_btn)
        layout.addLayout(btn_row)

        self.refresh_ui()

    def refresh_ui(self):
        running = self.server.is_running
        self.status_label.setText(f"状態: {'🟢 稼働中' if running else '⚪ 停止中'}")
        self.toggle_btn.setText("サーバー停止" if running else "サーバー起動")
        sample = (
            f'curl -X POST http://127.0.0.1:{self.port_spin.value()}/cmd '
            f'-H "X-Token: {self.server.token}" '
            f'-d "{{\\"action\\": \\"navigate\\", \\"url\\": \\"https://www.google.com\\"}}"'
        )
        self.sample_box.setPlainText(sample)

    def toggle_server(self):
        if self.server.is_running:
            self.server.stop()
        else:
            self.server.start(self.host_combo.currentText(), self.port_spin.value())
        self.refresh_ui()


# ==========================================
# 7. WebEngineページ・ブラウザタブ
# ==========================================
class CustomWebEnginePage(QWebEnginePage):
    def __init__(self, profile, main_window, parent=None):
        super().__init__(profile, parent)
        self.main_window = main_window
        if hasattr(self, "permissionRequested"):
            self.permissionRequested.connect(self._on_permission_requested)
        elif hasattr(self, "featurePermissionRequested"):
            self.featurePermissionRequested.connect(self._on_feature_permission_requested)

    def createWindow(self, _type):
        new_tab = self.main_window.add_tab()
        return new_tab.page()

    def _on_permission_requested(self, request):
        """タブごとの権限オーバーライドまたは確認ダイアログで応答する（新API向け）"""
        tab_widget = self.parent()
        overrides = getattr(tab_widget, "permission_overrides", {})
        ptype = _extract_request_permission_key(request)
        policy = overrides.get(ptype, "ask")
        if policy == "allow":
            request.grant()
            return
        if policy == "deny":
            request.deny()
            return

        origin = request.origin().toString() if hasattr(request, "origin") else "このページ"
        perm_name = getattr(ptype, "name", str(ptype))
        reply = QMessageBox.question(
            self.main_window,
            "権限リクエスト",
            f"「{origin}」が権限を要求しています:\n{perm_name}\n\n許可しますか？",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
        )
        if reply == QMessageBox.StandardButton.Yes:
            request.grant()
        else:
            request.deny()

    def _on_feature_permission_requested(self, security_origin, feature):
        """タブごとの権限オーバーライドまたは確認ダイアログで応答する（旧featurePermissionRequested互換）"""
        tab_widget = self.parent()
        overrides = getattr(tab_widget, "permission_overrides", {})
        policy = overrides.get(feature, "ask")
        if policy == "allow":
            self.setFeaturePermission(security_origin, feature, QWebEnginePage.PermissionPolicy.PermissionGrantedByUser)
            return
        if policy == "deny":
            self.setFeaturePermission(security_origin, feature, QWebEnginePage.PermissionPolicy.PermissionDeniedByUser)
            return

        origin = security_origin.toString() if hasattr(security_origin, "toString") else str(security_origin)
        feat_name = getattr(feature, "name", str(feature))
        reply = QMessageBox.question(
            self.main_window,
            "権限リクエスト",
            f"「{origin}」が権限を要求しています:\n{feat_name}\n\n許可しますか？",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
        )
        if reply == QMessageBox.StandardButton.Yes:
            self.setFeaturePermission(security_origin, feature, QWebEnginePage.PermissionPolicy.PermissionGrantedByUser)
        else:
            self.setFeaturePermission(security_origin, feature, QWebEnginePage.PermissionPolicy.PermissionDeniedByUser)


class BrowserTab(QWebEngineView):
    def __init__(self, profile: QWebEngineProfile, main_window: "MainWindow"):
        super().__init__()
        self.main_window = main_window
        self.channel = None
        self.permission_overrides: dict = {}
        page = CustomWebEnginePage(profile, main_window, self)
        self.setPage(page)

        if main_window.vault.vault_file.exists():
            self.ensure_web_channel()

        self.page().profile().downloadRequested.connect(self.on_download_requested)

    def ensure_web_channel(self):
        if self.channel is None:
            self.channel = QWebChannel(self.page())
            self.channel.registerObject("pyManagerBridge", self.main_window.autofill_bridge)
            self.page().setWebChannel(self.channel)

    def on_download_requested(self, download):
        self.main_window.open_downloads_tab(download)


# ==========================================
# 8. メインウィンドウ
# ==========================================
class MainWindow(QMainWindow):
    IMAGE_EXTS = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp"}
    VIDEO_EXTS = {".mp4", ".webm", ".mkv", ".avi", ".mov"}
    CUSTOMIZABLE_BAR_LABELS = {
        "nav_history": "戻る・進む・再読み込み・ホーム",
        "url_bar": "検索エンジン選択＆アドレスバー",
        "new_tab": "新しいタブ (+)",
        "add_bookmark": "ブックマーク追加 (☆+)",
        "toggle_bm_bar": "ブックマークバー開閉 (📌)",
        "password_mgr": "パスワード管理 (🔑)",
        "split_view": "左右分割 (◫ 分割)",
        "free_memory": "省メモリ解放 (🧹 省メモリ)",
        "tools_menu": "ツールメニュー (☰ ツール)",
        "bookmark_menu": "ブックマークメニュー (★)",
    }

    def __init__(self, profile: QWebEngineProfile, initial_files: list[str] | None = None):
        super().__init__()
        self.profile = profile
        self.base_dir = Path(__file__).resolve().parent
        self.data_dir = self.base_dir / "browser_data"
        self.data_dir.mkdir(exist_ok=True)

        self.bookmarks_file = self.base_dir / "bookmarks.json"
        self.start_page_url = QUrl.fromLocalFile(str(self.base_dir / "start_page.html"))

        # バー設定・リキッドグラス・効率化パラメータ
        self.bar_style = {
            "bg_color": "#f4f6f9",
            "text_color": "#1e242b",
            "glass_mode": "off",  # "off" | "light" | "dark"
            "visible_items": {key: True for key in self.CUSTOMIZABLE_BAR_LABELS},
        }
        self.freeze_after_sec = 90
        self.discard_after_sec = 300

        # パスワード金庫と自動入力ブリッジ
        self.vault = PasswordVault(self.base_dir)
        self.autofill_bridge = AutofillBridge(self.vault, self)
        self._install_autofill_script()

        self.setWindowTitle("PY MANAGER - Personal Browser & Viewer")
        self.setMinimumSize(QSize(1150, 780))

        icon_path = self.base_dir / "icon.ico"
        self.icon = QIcon(str(icon_path)) if icon_path.exists() else QIcon()
        if not self.icon.isNull():
            self.setWindowIcon(self.icon)

        self.tray = QSystemTrayIcon(
            self.icon if not self.icon.isNull() else self.style().standardIcon(QStyle.StandardPixmap.SP_ComputerIcon),
            self,
        )

        self.bookmarks = self.load_bookmarks()

        # 左右分割スプリッター
        self.splitter = QSplitter(Qt.Orientation.Horizontal)
        self.tabs = self._create_tab_widget()
        self.secondary_tabs = self._create_tab_widget()
        self.secondary_tabs.hide()

        self.active_tab_widget = self.tabs
        self.splitter.addWidget(self.tabs)
        self.splitter.addWidget(self.secondary_tabs)

        self._download_tab = None

        # 遠隔操作ブリッジとサーバー（オンデマンド起動）
        self.remote_bridge = RemoteCommandBridge(self)
        self.remote_bridge.command_received.connect(self._on_remote_command)
        self.remote_server = RemoteControlServer(self.remote_bridge)

        # SSD仮想メモリマネージャー
        self.ssd_vm = SsdVirtualMemoryManager(self.data_dir / "ssd_swap.bin", max_mb=256)

        # 非アクティブタブのメモリ節約タイマー
        self._tab_last_active = {}
        self._suspend_timer = QTimer(self)
        self._suspend_timer.setInterval(60_000)
        self._suspend_timer.timeout.connect(self.suspend_inactive_tabs)
        self._suspend_timer.start()

        self.engine_urls = {
            "Google": "https://www.google.com/search?q=",
            "Yahoo": "https://search.yahoo.co.jp/search?p=",
            "Bing": "https://www.bing.com/search?q=",
        }

        self.build_toolbar()
        self.build_bookmark_bar()
        self.build_progress_bar()
        self.setCentralWidget(self.splitter)

        # 保存済み設定の読み込み・適用
        self.load_ui_settings()
        self.apply_top_bar_customization()
        self.apply_liquid_glass_mode(animate=False)

        if initial_files:
            for f in initial_files:
                self.open_local_file(Path(f))
        else:
            self.add_tab(self.start_page_url)

    def _create_tab_widget(self) -> QTabWidget:
        tw = QTabWidget()
        tw.setTabsClosable(True)
        tw.setMovable(True)
        tw.setDocumentMode(True)
        tw.tabCloseRequested.connect(lambda idx, t=tw: self.close_tab(idx, t))
        tw.currentChanged.connect(lambda idx, t=tw: self.sync_url_bar(idx, t))
        tw.tabBarClicked.connect(lambda _idx, t=tw: setattr(self, "active_tab_widget", t))
        return tw

    def _install_autofill_script(self):
        """パスワードフォームが存在するページのみQWebChannelを遅延ロードして軽量化"""
        import PySide6

        qwebchannel_js_path = Path(PySide6.__file__).parent / "Qt" / "resources" / "qwebchannel.js"
        qwebchannel_code = qwebchannel_js_path.read_text(encoding="utf-8") if qwebchannel_js_path.exists() else ""

        js_code = f"""
        (function() {{
            if (window.__pyManagerInitialized) return;
            window.__pyManagerInitialized = true;

            function initWhenNeeded() {{
                const passInputs = document.querySelectorAll('input[type="password"]');
                if (passInputs.length === 0) return;
                if (typeof qt === 'undefined' || !qt.webChannelTransport) return;

                {qwebchannel_code}
                new QWebChannel(qt.webChannelTransport, function(channel) {{
                    const bridge = channel.objects.pyManagerBridge;
                    if (!bridge) return;

                    bridge.getCredentials(window.location.href, function(resJson) {{
                        try {{
                            const creds = JSON.parse(resJson);
                            if (creds && creds.length > 0) {{
                                const cred = creds[0];
                                passInputs.forEach(pInput => {{
                                    if (!pInput.value) {{
                                        pInput.value = cred.password;
                                        pInput.dispatchEvent(new Event('input', {{ bubbles: true }}));
                                    }}
                                    const form = pInput.closest('form') || document;
                                    const userInput = form.querySelector('input[type="email"], input[type="text"], input[name*="user"], input[name*="id"], input[name*="login"]');
                                    if (userInput && !userInput.value && cred.username) {{
                                        userInput.value = cred.username;
                                        userInput.dispatchEvent(new Event('input', {{ bubbles: true }}));
                                    }}
                                }});
                            }}
                        }} catch (e) {{}}
                    }});

                    document.querySelectorAll('form').forEach(form => {{
                        if (form.dataset.pymHooked) return;
                        form.dataset.pymHooked = '1';
                        form.addEventListener('submit', function() {{
                            const pInput = form.querySelector('input[type="password"]');
                            if (!pInput || !pInput.value) return;
                            const uInput = form.querySelector('input[type="email"], input[type="text"], input[name*="user"], input[name*="id"], input[name*="login"]');
                            bridge.offerSaveCredentials(window.location.href, uInput ? uInput.value : '', pInput.value);
                        }});
                    }});
                }});
            }}

            if (document.readyState === 'loading') {{
                document.addEventListener('DOMContentLoaded', initWhenNeeded, {{ once: true }});
            }} else {{
                initWhenNeeded();
            }}
        }})();
        """
        script = QWebEngineScript()
        script.setName("PyManagerAutofill")
        script.setSourceCode(js_code)
        script.setInjectionPoint(QWebEngineScript.InjectionPoint.DocumentReady)
        script.setWorldId(QWebEngineScript.ScriptWorldId.MainWorld)
        script.setRunsOnSubFrames(False)
        self.profile.scripts().insert(script)

    def build_toolbar(self):
        self.navbar = QToolBar("Navigation")
        self.navbar.setMovable(False)
        self.addToolBar(self.navbar)

        self._nav_actions: list[QAction] = []
        for text, tip, handler in [
            ("←", "戻る", lambda: self.current_browser() and self.current_browser().back()),
            ("→", "進む", lambda: self.current_browser() and self.current_browser().forward()),
            ("↻", "再読み込み", lambda: self.current_browser() and self.current_browser().reload()),
            ("⌂", "ホーム", lambda: self.current_browser() and self.current_browser().setUrl(self.start_page_url)),
        ]:
            act = QAction(text, self)
            act.setToolTip(tip)
            act.triggered.connect(handler)
            self.navbar.addAction(act)
            self._nav_actions.append(act)

        self.engine_selector = QComboBox()
        self.engine_selector.addItems(["Google", "Yahoo", "Bing"])
        self.engine_selector.setToolTip("検索エンジン")
        self.engine_selector_act = self.navbar.addWidget(self.engine_selector)

        self.url_bar = QLineEdit()
        self.url_bar.setPlaceholderText("URLまたは検索キーワード、ローカルファイルパスを入力...")
        self.url_bar.returnPressed.connect(self.navigate)
        self.url_bar_act = self.navbar.addWidget(self.url_bar)

        self._bar_widgets: dict[str, QWidget] = {}
        button_defs = [
            ("new_tab", "+", "新しいタブ", lambda: self.add_tab()),
            ("add_bookmark", "☆+", "現在のページをブックマークに追加", self.add_current_bookmark),
            ("toggle_bm_bar", "📌", "ブックマークバーの開閉アニメーション", self.toggle_bookmark_bar),
            ("password_mgr", "🔑", "パスワード管理", self.open_password_manager),
            ("split_view", "◫ 分割", "ブラウザの左右分割表示切替", self.toggle_split_view),
            ("free_memory", "🧹 省メモリ", "非アクティブタブを即時解放してメモリを節約", self.force_free_memory),
        ]
        for key, label, tip, slot in button_defs:
            btn = QToolButton()
            btn.setText(label)
            btn.setToolTip(tip)
            btn.clicked.connect(slot)
            self.navbar.addWidget(btn)
            self._bar_widgets[key] = btn

        tools_btn = QToolButton()
        tools_btn.setText("☰ ツール")
        tools_btn.setToolTip("権限・ミキサー・効率化・SSD仮想メモリ・グラス・バー設定・プロファイル・Cookie・保存")
        tools_menu = QMenu(self)
        tools_menu.addAction("📂 ファイルを開く (HTML/PDF/画像/動画)", self.choose_and_open_file)
        tools_menu.addAction("✎ HTMLエディタ＆プレビュー", self.choose_and_edit_html)
        tools_menu.addAction("⬇ ダウンロードタブ", lambda: self.open_downloads_tab())
        tools_menu.addSeparator()
        tools_menu.addAction("🛡 現在のタブの権限", self.open_tab_permissions_dialog)
        tools_menu.addAction("🔊 音声ミキサー", self.open_audio_mixer_dialog)
        tools_menu.addAction("⚡ 手動で効率化を設定", self.open_efficiency_dialog)
        tools_menu.addAction("💾 SSD仮想メモリ設定", self.open_ssd_virtual_memory_dialog)
        tools_menu.addSeparator()
        tools_menu.addAction("🧊 リキッドグラス モード切替", self.cycle_liquid_glass_mode)
        tools_menu.addAction("🎨 上のバーをカスタマイズ＆色作成", self.open_topbar_customizer)
        tools_menu.addSeparator()
        tools_menu.addAction("👤 プロファイルを設定", self.open_profile_settings_dialog)
        tools_menu.addAction("🍪 クッキーエディット", self.open_cookie_editor_dialog)
        tools_menu.addAction("💾 設定を保存", self.save_all_settings_now)
        tools_menu.addSeparator()
        tools_menu.addAction("📡 HTTP遠隔操作設定", self.open_remote_dialog)
        tools_menu.addAction("⚙ Windows標準ビュアー登録", self.open_default_reg_dialog)
        tools_btn.setMenu(tools_menu)
        tools_btn.setPopupMode(QToolButton.ToolButtonPopupMode.InstantPopup)
        self.navbar.addWidget(tools_btn)
        self._bar_widgets["tools_menu"] = tools_btn

        self.bookmark_btn = QToolButton()
        self.bookmark_btn.setText("★")
        self.bookmark_btn.setToolTip("ブックマークメニュー / Chromeインポート")
        self.bookmark_menu = QMenu(self)
        self.bookmark_btn.setMenu(self.bookmark_menu)
        self.bookmark_btn.setPopupMode(QToolButton.ToolButtonPopupMode.InstantPopup)
        self.bookmark_menu.aboutToShow.connect(self.rebuild_bookmark_menu)
        self.navbar.addWidget(self.bookmark_btn)
        self._bar_widgets["bookmark_menu"] = self.bookmark_btn

    def build_bookmark_bar(self):
        self.bm_bar = QToolBar("Bookmarks")
        self.bm_bar.setMovable(False)
        self.addToolBarBreak()
        self.addToolBar(self.bm_bar)
        self._bm_bar_expanded = True
        self.rebuild_bookmark_bar()

    def build_progress_bar(self):
        """ページ読み込み進捗を滑らかに表示する超軽量プログレスバー"""
        self.load_progress = QProgressBar(self)
        self.load_progress.setRange(0, 100)
        self.load_progress.setValue(0)
        self.load_progress.setTextVisible(False)
        self.load_progress.setFixedHeight(3)
        self.load_progress.setStyleSheet(
            "QProgressBar { border: none; background: transparent; }"
            "QProgressBar::chunk { background: qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 #4a90e2, stop:1 #50e3c2); }"
        )
        self.load_progress.hide()

        self._progress_anim = QVariantAnimation(self)
        self._progress_anim.setDuration(160)
        self._progress_anim.setEasingCurve(QEasingCurve.Type.OutCubic)
        self._progress_anim.valueChanged.connect(lambda v: self.load_progress.setValue(int(v)))

    def resizeEvent(self, event):
        super().resizeEvent(event)
        if hasattr(self, "load_progress"):
            y_pos = self.splitter.y()
            self.load_progress.setGeometry(0, y_pos, self.width(), 3)
            self.load_progress.raise_()

    # --- バーカスタマイズ・リキッドグラス・設定保存 ---
    def apply_top_bar_customization(self):
        vis = self.bar_style.get("visible_items", {})
        nav_visible = bool(vis.get("nav_history", True))
        for act in self._nav_actions:
            act.setVisible(nav_visible)

        url_visible = bool(vis.get("url_bar", True))
        self.engine_selector_act.setVisible(url_visible)
        self.url_bar_act.setVisible(url_visible)

        for key, widget in self._bar_widgets.items():
            widget.setVisible(bool(vis.get(key, True)))

        self.apply_liquid_glass_mode(animate=False)

    def cycle_liquid_glass_mode(self):
        order = ["off", "light", "dark"]
        cur = self.bar_style.get("glass_mode", "off")
        nxt = order[(order.index(cur) + 1) % len(order)] if cur in order else "light"
        self.bar_style["glass_mode"] = nxt
        self.apply_liquid_glass_mode(animate=True)
        self.save_ui_settings()
        labels = {"off": "OFF (標準軽量)", "light": "Light Glass", "dark": "Dark Glass"}
        self.show_notification("リキッドグラス", f"モード切替: {labels.get(nxt, nxt)}")

    def apply_liquid_glass_mode(self, animate: bool = True):
        """ブラー演算を使わず半透明レイヤーと枠線で軽量なリキッドグラスを再現する"""
        mode = self.bar_style.get("glass_mode", "off")
        custom_bg = self.bar_style.get("bg_color", "#f4f6f9")
        custom_fg = self.bar_style.get("text_color", "#1e242b")

        if mode == "light":
            bar_qss = (
                f"QToolBar {{ background: rgba(255, 255, 255, 0.76); color: {custom_fg}; "
                f"border: 1px solid rgba(255, 255, 255, 0.92); border-radius: 10px; padding: 3px; }}"
                f"QToolButton, QPushButton {{ background: rgba(255, 255, 255, 0.62); color: {custom_fg}; "
                f"border: 1px solid rgba(255, 255, 255, 0.85); border-radius: 7px; padding: 3px 7px; }}"
                f"QToolButton:hover, QPushButton:hover {{ background: rgba(255, 255, 255, 0.9); }}"
                f"QLineEdit, QComboBox {{ background: rgba(255, 255, 255, 0.82); color: {custom_fg}; "
                f"border: 1px solid rgba(180, 200, 225, 0.8); border-radius: 7px; padding: 3px 6px; }}"
            )
        elif mode == "dark":
            fg_dark = custom_fg if custom_fg != "#1e242b" else "#eef3f8"
            bar_qss = (
                f"QToolBar {{ background: rgba(24, 28, 38, 0.78); color: {fg_dark}; "
                f"border: 1px solid rgba(255, 255, 255, 0.22); border-radius: 10px; padding: 3px; }}"
                f"QToolButton, QPushButton {{ background: rgba(255, 255, 255, 0.12); color: {fg_dark}; "
                f"border: 1px solid rgba(255, 255, 255, 0.24); border-radius: 7px; padding: 3px 7px; }}"
                f"QToolButton:hover, QPushButton:hover {{ background: rgba(255, 255, 255, 0.24); }}"
                f"QLineEdit, QComboBox {{ background: rgba(15, 18, 26, 0.75); color: {fg_dark}; "
                f"border: 1px solid rgba(255, 255, 255, 0.25); border-radius: 7px; padding: 3px 6px; }}"
            )
        else:
            bar_qss = (
                f"QToolBar {{ background: {custom_bg}; color: {custom_fg}; "
                f"border-bottom: 1px solid rgba(128, 128, 128, 0.25); padding: 2px; }}"
                f"QToolButton {{ color: {custom_fg}; border-radius: 4px; padding: 3px 6px; }}"
                f"QToolButton:hover {{ background: rgba(128, 128, 128, 0.16); }}"
                f"QLineEdit, QComboBox {{ background: #ffffff; color: #1e242b; "
                f"border: 1px solid #c8d0d8; border-radius: 4px; padding: 2px 6px; }}"
            )

        self.navbar.setStyleSheet(bar_qss)
        self.bm_bar.setStyleSheet(bar_qss)

        if animate:
            anim = QVariantAnimation(self)
            anim.setDuration(150)
            anim.setStartValue(6)
            anim.setEndValue(0)
            anim.setEasingCurve(QEasingCurve.Type.OutCubic)
            anim.valueChanged.connect(lambda pad: self.navbar.setContentsMargins(int(pad), 0, int(pad), 0))
            anim.finished.connect(lambda: self.navbar.setContentsMargins(0, 0, 0, 0))
            anim.start(QVariantAnimation.DeletionPolicy.DeleteWhenStopped)

    def load_ui_settings(self):
        """保存済みUI・プロファイル・効率化設定を安全に読み込む"""
        settings_path = self.base_dir / "ui_settings.json"
        if not settings_path.exists():
            return
        try:
            data = json.loads(settings_path.read_text(encoding="utf-8"))
            if not isinstance(data, dict):
                return
            saved_bar = data.get("bar_style")
            if isinstance(saved_bar, dict):
                if "bg_color" in saved_bar:
                    self.bar_style["bg_color"] = saved_bar["bg_color"]
                if "text_color" in saved_bar:
                    self.bar_style["text_color"] = saved_bar["text_color"]
                if "glass_mode" in saved_bar:
                    self.bar_style["glass_mode"] = saved_bar["glass_mode"]
                if isinstance(saved_bar.get("visible_items"), dict):
                    self.bar_style["visible_items"].update(saved_bar["visible_items"])

            saved_home = data.get("home_url")
            if isinstance(saved_home, str) and saved_home.strip():
                self.start_page_url = QUrl.fromUserInput(saved_home.strip())

            saved_engine = data.get("default_engine")
            if isinstance(saved_engine, str) and hasattr(self, "engine_selector"):
                idx = self.engine_selector.findText(saved_engine)
                if idx >= 0:
                    self.engine_selector.setCurrentIndex(idx)

            if isinstance(data.get("freeze_after_sec"), int):
                self.freeze_after_sec = max(10, data["freeze_after_sec"])
            if isinstance(data.get("discard_after_sec"), int):
                self.discard_after_sec = max(self.freeze_after_sec + 10, data["discard_after_sec"])
            if isinstance(data.get("ssd_swap_mb"), int) and hasattr(self, "ssd_vm"):
                self.ssd_vm.max_mb = max(16, data["ssd_swap_mb"])
            if isinstance(data.get("cache_mb"), int):
                self.profile.setHttpCacheMaximumSize(max(1, data["cache_mb"]) * 1024 * 1024)
            if isinstance(data.get("http_user_agent"), str) and data["http_user_agent"].strip():
                self.profile.setHttpUserAgent(data["http_user_agent"].strip())
        except Exception as e:
            print(f"設定読み込みエラー: {e}")

    def save_ui_settings(self):
        """現在のバー設定・リキッドグラス・プロファイル・効率化設定をJSONへ保存"""
        settings_path = self.base_dir / "ui_settings.json"
        try:
            payload = {
                "bar_style": self.bar_style,
                "home_url": self.start_page_url.toString(),
                "default_engine": self.engine_selector.currentText() if hasattr(self, "engine_selector") else "Google",
                "profile_name": self.profile.storageName() if hasattr(self.profile, "storageName") else "PyManagerProfile",
                "http_user_agent": self.profile.httpUserAgent(),
                "cache_mb": max(1, self.profile.httpCacheMaximumSize() // (1024 * 1024)),
                "freeze_after_sec": self.freeze_after_sec,
                "discard_after_sec": self.discard_after_sec,
                "ssd_swap_mb": self.ssd_vm.max_mb if hasattr(self, "ssd_vm") else 256,
            }
            settings_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
        except Exception as e:
            print(f"設定保存エラー: {e}")

    def save_all_settings_now(self):
        """手動で設定を保存し、ユーザーに通知する"""
        self.save_ui_settings()
        self.save_bookmarks()
        self.show_notification("設定を保存", "UI設定・プロファイル設定・ブックマークを保存しました。")

    def toggle_bookmark_bar(self):
        """ブックマークバーを高さアニメーションでなめらかに開閉"""
        anim = QVariantAnimation(self)
        anim.setDuration(180)
        anim.setEasingCurve(QEasingCurve.Type.OutCubic)

        if self._bm_bar_expanded:
            start_h = self.bm_bar.height() or 32
            anim.setStartValue(start_h)
            anim.setEndValue(0)
            anim.valueChanged.connect(lambda h: self.bm_bar.setMaximumHeight(int(h)))
            anim.finished.connect(self.bm_bar.hide)
            self._bm_bar_expanded = False
        else:
            self.bm_bar.show()
            anim.setStartValue(0)
            anim.setEndValue(34)
            anim.valueChanged.connect(lambda h: self.bm_bar.setMaximumHeight(int(h)))
            anim.finished.connect(lambda: self.bm_bar.setMaximumHeight(16777215))
            self._bm_bar_expanded = True

        anim.start(QVariantAnimation.DeletionPolicy.DeleteWhenStopped)

    # --- ヘルパー・ブックマーク管理 ---
    def current_browser(self) -> BrowserTab | None:
        widget = self.active_tab_widget.currentWidget()
        return widget if isinstance(widget, BrowserTab) else None

    def show_notification(self, title: str, message: str):
        if not self.tray.isVisible():
            self.tray.show()
        self.tray.showMessage(title, message, QSystemTrayIcon.MessageIcon.Information, 2500)

    def load_bookmarks(self) -> dict[str, str]:
        if self.bookmarks_file.exists():
            try:
                data = json.loads(self.bookmarks_file.read_text(encoding="utf-8"))
                if isinstance(data, dict):
                    return data
            except Exception as e:
                print(f"ブックマーク読み込みエラー: {e}")
        return {"PY MANAGER Start Page": str(self.start_page_url)}

    def save_bookmarks(self):
        self.bookmarks_file.write_text(
            json.dumps(self.bookmarks, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        self.rebuild_bookmark_bar()

    def rebuild_bookmark_bar(self):
        self.bm_bar.clear()
        manage_act = QAction("📑 管理", self)
        manage_act.triggered.connect(self.open_bookmark_manager)
        self.bm_bar.addAction(manage_act)
        self.bm_bar.addSeparator()

        for title, url in list(self.bookmarks.items())[:15]:
            short_title = title if len(title) <= 18 else title[:17] + "…"
            act = QAction(short_title, self)
            act.setToolTip(f"{title}\n{url}")
            act.triggered.connect(lambda checked=False, u=url: self.add_tab(QUrl(u)))
            self.bm_bar.addAction(act)

    def rebuild_bookmark_menu(self):
        self.bookmark_menu.clear()

        add_act = QAction("現在のページを追加", self)
        add_act.triggered.connect(self.add_current_bookmark)
        self.bookmark_menu.addAction(add_act)

        manage_act = QAction("ブックマーク管理...", self)
        manage_act.triggered.connect(self.open_bookmark_manager)
        self.bookmark_menu.addAction(manage_act)

        import_act = QAction("Chromeからインポート", self)
        import_act.triggered.connect(self.import_from_chrome)
        self.bookmark_menu.addAction(import_act)

        self.bookmark_menu.addSeparator()

        if not self.bookmarks:
            empty_act = QAction("(ブックマークなし)", self)
            empty_act.setEnabled(False)
            self.bookmark_menu.addAction(empty_act)
            return

        for title, url in self.bookmarks.items():
            act = QAction(title, self)
            act.setToolTip(url)
            act.triggered.connect(lambda checked=False, u=url: self.add_tab(QUrl(u)))
            self.bookmark_menu.addAction(act)

    @Slot()
    def add_current_bookmark(self):
        browser = self.current_browser()
        if not browser:
            return
        url = browser.url().toString()
        if not url:
            return
        default_title = browser.title() or url
        title, ok = QInputDialog.getText(self, "ブックマーク追加", "タイトル:", text=default_title)
        if ok and title.strip():
            self.bookmarks[title.strip()] = url
            self.save_bookmarks()
            self.show_notification("ブックマーク", f"追加しました: {title.strip()}")

    # --- 各種ダイアログ・専用タブ起動 ---
    def open_password_manager(self):
        dlg = PasswordManagerDialog(self.vault, self)
        dlg.exec()

    def open_bookmark_manager(self):
        dlg = BookmarkManagerDialog(self, self)
        dlg.exec()

    def open_default_reg_dialog(self):
        dlg = DefaultViewerRegistrationDialog(Path(__file__).resolve(), self.base_dir / "icon.ico", self)
        dlg.exec()

    def open_remote_dialog(self):
        dlg = RemoteControlDialog(self.remote_server, self)
        dlg.exec()

    def open_tab_permissions_dialog(self):
        browser = self.current_browser()
        if not browser:
            QMessageBox.information(self, "タブ権限", "現在のタブはWebページではありません。")
            return
        dlg = TabPermissionsDialog(browser, self)
        dlg.exec()

    def open_audio_mixer_dialog(self):
        dlg = AudioMixerDialog(self, self)
        dlg.exec()

    def open_efficiency_dialog(self):
        dlg = EfficiencySettingsDialog(self, self)
        dlg.exec()

    def open_ssd_virtual_memory_dialog(self):
        dlg = SsdVirtualMemoryDialog(self, self)
        dlg.exec()

    def open_topbar_customizer(self):
        dlg = TopBarCustomizerDialog(self, self)
        dlg.exec()

    def open_profile_settings_dialog(self):
        try:
            dlg = ProfileSettingsDialog(self, self.profile, self)
            dlg.exec()
        except Exception as e:
            QMessageBox.critical(self, "プロファイル設定エラー", f"プロファイル設定を開けませんでした:\n{e}")

    def open_cookie_editor_dialog(self):
        try:
            current_url = ""
            browser = self.current_browser()
            if browser is not None:
                current_url = browser.url().toString()
            dlg = CookieEditorDialog(self.profile, default_filter=current_url, parent=self)
            dlg.exec()
        except Exception as e:
            QMessageBox.critical(self, "クッキーエディットエラー", f"クッキーエディットを開けませんでした:\n{e}")

    def open_downloads_tab(self, download=None):
        if self._download_tab is None:
            self._download_tab = DownloadManagerTab(self)
        if download is not None:
            self._download_tab.add_download(download)

        idx = self.active_tab_widget.indexOf(self._download_tab)
        if idx == -1:
            idx = self.active_tab_widget.addTab(self._download_tab, "⬇ ダウンロード")
        self.active_tab_widget.setCurrentIndex(idx)
        self.animate_widget_fade_in(self._download_tab)

    def choose_and_open_file(self):
        file_filter = (
            "対応ファイル (*.html *.htm *.pdf *.png *.jpg *.jpeg *.gif *.webp *.bmp *.mp4 *.webm *.mkv *.avi *.mov);;"
            "HTML (*.html *.htm);;PDF (*.pdf);;画像 (*.png *.jpg *.jpeg *.gif *.webp *.bmp);;動画 (*.mp4 *.webm *.mkv *.avi *.mov);;すべて (*.*)"
        )
        path_str, _ = QFileDialog.getOpenFileName(self, "ファイルを開く", str(self.base_dir), file_filter)
        if path_str:
            self.open_local_file(Path(path_str))

    def choose_and_edit_html(self):
        path_str, _ = QFileDialog.getOpenFileName(
            self, "編集するHTMLファイルを選択", str(self.base_dir), "HTML Files (*.html *.htm);;All Files (*.*)"
        )
        if path_str:
            self.open_html_editor(Path(path_str))

    def open_html_editor(self, file_path: Path):
        editor_tab = HtmlEditorTab(file_path, self.profile, self)
        idx = self.active_tab_widget.addTab(editor_tab, f"✎ {file_path.name}")
        self.active_tab_widget.setCurrentIndex(idx)
        self.url_bar.setText(str(file_path))
        self.animate_widget_fade_in(editor_tab)

    def open_local_file(self, file_path: Path):
        if not file_path.exists():
            QMessageBox.warning(self, "ファイルエラー", f"ファイルが見つかりません:\n{file_path}")
            return
        ext = file_path.suffix.lower()
        if ext in self.IMAGE_EXTS:
            viewer = ImageViewerTab(file_path, self)
            idx = self.active_tab_widget.addTab(viewer, f"🖼 {file_path.name}")
            self.active_tab_widget.setCurrentIndex(idx)
            self.url_bar.setText(str(file_path))
            self.animate_widget_fade_in(viewer)
        elif ext in self.VIDEO_EXTS:
            viewer = VideoViewerTab(file_path, self)
            idx = self.active_tab_widget.addTab(viewer, f"🎬 {file_path.name}")
            self.active_tab_widget.setCurrentIndex(idx)
            self.url_bar.setText(str(file_path))
            self.animate_widget_fade_in(viewer)
        else:
            self.add_tab(QUrl.fromLocalFile(str(file_path)))

    def toggle_split_view(self):
        """左右2ペインの分割表示をなめらかなサイズアニメーション付きで切り替え"""
        if self.secondary_tabs.isHidden():
            self.secondary_tabs.show()
            if self.secondary_tabs.count() == 0:
                self.add_tab(self.start_page_url, target_tabs=self.secondary_tabs)
            self.active_tab_widget = self.secondary_tabs

            total_w = max(400, self.splitter.width())
            anim = QVariantAnimation(self)
            anim.setDuration(200)
            anim.setStartValue(0)
            anim.setEndValue(total_w // 2)
            anim.setEasingCurve(QEasingCurve.Type.OutCubic)
            anim.valueChanged.connect(lambda w, tw=total_w: self.splitter.setSizes([tw - int(w), int(w)]))
            anim.start(QVariantAnimation.DeletionPolicy.DeleteWhenStopped)
        else:
            while self.secondary_tabs.count() > 0:
                w = self.secondary_tabs.widget(0)
                title = self.secondary_tabs.tabText(0)
                self.secondary_tabs.removeTab(0)
                self.tabs.addTab(w, title)
            self.secondary_tabs.hide()
            self.active_tab_widget = self.tabs

    # --- 遠隔操作コマンド実行 ---
    @Slot(dict, object)
    def _on_remote_command(self, cmd: dict, sync_pair):
        done_event, result_holder = sync_pair
        action = cmd.get("action", "")
        resp = {"ok": True}
        try:
            if action == "navigate" and cmd.get("url"):
                browser = self.current_browser() or self.add_tab()
                browser.setUrl(QUrl(cmd["url"]))
            elif action == "new_tab":
                url = cmd.get("url")
                self.add_tab(QUrl(url) if url else self.start_page_url)
            elif action == "reload":
                if self.current_browser():
                    self.current_browser().reload()
            elif action == "js" and cmd.get("code"):
                if self.current_browser():
                    self.current_browser().page().runJavaScript(cmd["code"])
            elif action == "status":
                b = self.current_browser()
                resp["url"] = b.url().toString() if b else ""
                resp["title"] = b.title() if b else ""
            else:
                resp = {"ok": False, "error": f"Unknown action: {action}"}
        except Exception as e:
            resp = {"ok": False, "error": str(e)}
        finally:
            result_holder["response"] = resp
            done_event.set()

    # --- Chromeインポート ---
    def _extract_chrome_bookmarks(self, node, acc):
        if not isinstance(node, dict):
            return
        if node.get("type") == "url" and node.get("url"):
            acc[node.get("name") or node["url"]] = node["url"]
        for child in node.get("children", []):
            self._extract_chrome_bookmarks(child, acc)

    @Slot()
    def import_from_chrome(self):
        import shutil
        import tempfile

        chrome_bm_path = Path(os.path.expanduser(r"~\AppData\Local\Google\Chrome\User Data\Default\Bookmarks"))
        if not chrome_bm_path.exists():
            QMessageBox.warning(self, "インポート", "ChromeのBookmarksファイルが見つかりません。")
            return
        try:
            with tempfile.NamedTemporaryFile(delete=False, suffix=".json") as tmp:
                tmp_path = Path(tmp.name)
            shutil.copy2(chrome_bm_path, tmp_path)
            raw = json.loads(tmp_path.read_text(encoding="utf-8"))
            tmp_path.unlink(missing_ok=True)

            imported = {}
            roots = raw.get("roots", {})
            for root_key in ("bookmark_bar", "other", "synced"):
                if root_key in roots:
                    self._extract_chrome_bookmarks(roots[root_key], imported)

            self.bookmarks.update(imported)
            self.save_bookmarks()
            QMessageBox.information(self, "インポート完了", f"{len(imported)}件のブックマークを取り込みました。")
        except Exception as e:
            QMessageBox.critical(self, "エラー", f"インポートに失敗しました:\n{e}")

    # --- 軽量化：非アクティブタブ凍結＆マイクロアニメーション ---
    def animate_widget_fade_in(self, widget: QWidget):
        if widget is None or isinstance(widget, BrowserTab):
            return
        anim = QVariantAnimation(widget)
        anim.setDuration(160)
        anim.setStartValue(14)
        anim.setEndValue(0)
        anim.setEasingCurve(QEasingCurve.Type.OutCubic)
        anim.valueChanged.connect(lambda offset, w=widget: w.setContentsMargins(int(offset), 0, 0, 0))
        anim.finished.connect(lambda w=widget: w.setContentsMargins(0, 0, 0, 0))
        anim.start(QVariantAnimation.DeletionPolicy.DeleteWhenStopped)

    def suspend_inactive_tabs(self):
        """非アクティブタブを段階的に凍結→メモリ破棄（SSDスワップ退避）してRAMを節約"""
        now = time.monotonic()
        for tw in (self.tabs, self.secondary_tabs):
            if not tw.isVisible() and tw is self.secondary_tabs:
                continue
            current = tw.currentWidget()
            for i in range(tw.count()):
                w = tw.widget(i)
                if not isinstance(w, BrowserTab):
                    continue
                if w is current:
                    self._tab_last_active[w] = now
                    if w.page().lifecycleState() != QWebEnginePage.LifecycleState.Active:
                        w.page().setLifecycleState(QWebEnginePage.LifecycleState.Active)
                else:
                    last = self._tab_last_active.setdefault(w, now)
                    idle = now - last
                    state = w.page().lifecycleState()
                    if idle > self.discard_after_sec and state != QWebEnginePage.LifecycleState.Discarded:
                        self.ssd_vm.offload_tab_snapshot(str(id(w)), w.url().toString(), w.title())
                        w.page().setLifecycleState(QWebEnginePage.LifecycleState.Discarded)
                    elif idle > self.freeze_after_sec and state == QWebEnginePage.LifecycleState.Active:
                        w.page().setLifecycleState(QWebEnginePage.LifecycleState.Frozen)

    def force_free_memory(self):
        """非アクティブタブを即座に破棄(Discarded)し、SSD仮想メモリへ退避＋キャッシュ解放"""
        freed = 0
        for tw in (self.tabs, self.secondary_tabs):
            current = tw.currentWidget()
            for i in range(tw.count()):
                w = tw.widget(i)
                if isinstance(w, BrowserTab) and w is not current:
                    if w.page().lifecycleState() != QWebEnginePage.LifecycleState.Discarded:
                        self.ssd_vm.offload_tab_snapshot(str(id(w)), w.url().toString(), w.title())
                        w.page().setLifecycleState(QWebEnginePage.LifecycleState.Discarded)
                        freed += 1
        self.profile.clearHttpCache()
        gc.collect()
        self.show_notification("省メモリ完了", f"非アクティブタブ {freed} 個とキャッシュを解放しました。")

    # --- タブ操作・ナビゲーション ---
    def add_tab(self, url=None, target_tabs: QTabWidget | None = None) -> BrowserTab:
        tw = target_tabs or self.active_tab_widget
        browser = BrowserTab(self.profile, self)
        target_url = url if isinstance(url, QUrl) else (QUrl(url) if url else self.start_page_url)
        browser.setUrl(target_url)

        index = tw.addTab(browser, "読み込み中...")
        browser.titleChanged.connect(lambda t, b=browser, tabw=tw: self._on_title_changed(tabw, b, t))
        browser.urlChanged.connect(lambda u, b=browser: self._on_url_changed(b, u))
        browser.loadStarted.connect(lambda b=browser: self._on_load_started(b))
        browser.loadProgress.connect(lambda p, b=browser: self._on_load_progress(b, p))
        browser.loadFinished.connect(lambda ok, b=browser: self._on_load_finished(b, ok))
        tw.setCurrentIndex(index)
        self.active_tab_widget = tw
        self._tab_last_active[browser] = time.monotonic()
        return browser

    def _on_load_started(self, browser: BrowserTab):
        if browser is self.current_browser():
            self.load_progress.setGeometry(0, self.splitter.y(), self.width(), 3)
            self.load_progress.setValue(5)
            self.load_progress.show()
            self.load_progress.raise_()

    def _on_load_progress(self, browser: BrowserTab, progress: int):
        if browser is self.current_browser():
            self._progress_anim.stop()
            self._progress_anim.setStartValue(self.load_progress.value())
            self._progress_anim.setEndValue(progress)
            self._progress_anim.start()

    def _on_load_finished(self, browser: BrowserTab, _ok: bool):
        if browser is self.current_browser():
            self._progress_anim.stop()
            self.load_progress.setValue(100)
            QTimer.singleShot(180, self.load_progress.hide)

    def _on_title_changed(self, tw: QTabWidget, browser: BrowserTab, title: str):
        idx = tw.indexOf(browser)
        if idx != -1:
            tw.setTabText(idx, title or "無題")

    def _on_url_changed(self, browser: BrowserTab, qurl: QUrl):
        if browser is self.current_browser():
            self.url_bar.setText(qurl.toString())

    def sync_url_bar(self, index: int, tw: QTabWidget):
        self.active_tab_widget = tw
        widget = tw.widget(index)
        if isinstance(widget, BrowserTab):
            self._tab_last_active[widget] = time.monotonic()
            if widget.page().lifecycleState() != QWebEnginePage.LifecycleState.Active:
                widget.page().setLifecycleState(QWebEnginePage.LifecycleState.Active)
            self.url_bar.setText(widget.url().toString())
        elif hasattr(widget, "file_path"):
            self.url_bar.setText(str(widget.file_path))
        elif self._download_tab is not None and widget is self._download_tab:
            self.url_bar.setText("pymanager://downloads")

    def close_tab(self, index: int, tabs: QTabWidget | None = None):
        tw = tabs or self.active_tab_widget
        if tw.count() <= 1 and tw is self.tabs:
            widget = tw.widget(0)
            if isinstance(widget, BrowserTab):
                widget.setUrl(self.start_page_url)
            else:
                tw.removeTab(0)
                if widget:
                    widget.deleteLater()
                self.add_tab(self.start_page_url, target_tabs=tw)
            return

        widget = tw.widget(index)
        tw.removeTab(index)
        if widget is not None and widget is not self._download_tab:
            self._tab_last_active.pop(widget, None)
            widget.deleteLater()
            gc.collect()

        if tw is self.secondary_tabs and tw.count() == 0:
            self.secondary_tabs.hide()
            self.active_tab_widget = self.tabs

    def navigate(self):
        text = self.url_bar.text().strip()
        if not text:
            return

        candidate_path = Path(text.strip('"'))
        if candidate_path.exists() and candidate_path.is_file():
            self.open_local_file(candidate_path)
            return

        browser = self.current_browser()
        if not browser:
            browser = self.add_tab()

        if text.startswith(("http://", "https://", "file://")):
            url = text
        elif "." in text and " " not in text:
            url = "https://" + text
        else:
            url = self.engine_urls[self.engine_selector.currentText()] + QUrl.toPercentEncoding(text).data().decode()
        browser.setUrl(QUrl(url))

    def closeEvent(self, event):
        self._suspend_timer.stop()
        self.save_ui_settings()
        if self.remote_server.is_running:
            self.remote_server.stop()
        super().closeEvent(event)


if __name__ == "__main__":
    os.environ.setdefault(
        "QTWEBENGINE_CHROMIUM_FLAGS",
        "--no-sandbox --renderer-process-limit=1 --process-per-site "
        "--disk-cache-size=8388608 --media-cache-size=8388608 --disable-dev-shm-usage "
        "--disable-background-networking --disable-default-apps --disable-extensions --disable-sync "
        "--disable-smooth-scrolling --disable-3d-apis "
        "--disable-features=Translate,OptimizationHints,MediaRouter,CalculateNativeWinOcclusion,InterestFeedContentSuggestions,AudioServiceOutOfProcess",
    )
    app = QApplication(sys.argv)

    base_dir = Path(__file__).resolve().parent
    data_path = base_dir / "browser_data"
    data_path.mkdir(exist_ok=True)

    profile = QWebEngineProfile("PyManagerProfile", app)
    profile.setPersistentStoragePath(str(data_path / "storage"))
    profile.setCachePath(str(data_path / "cache"))
    profile.setHttpCacheMaximumSize(8 * 1024 * 1024)
    profile.setPersistentCookiesPolicy(QWebEngineProfile.PersistentCookiesPolicy.ForcePersistentCookies)

    settings = profile.settings()
    settings.setAttribute(QWebEngineSettings.WebAttribute.PdfViewerEnabled, True)
    settings.setAttribute(QWebEngineSettings.WebAttribute.PluginsEnabled, True)
    settings.setAttribute(QWebEngineSettings.WebAttribute.LocalContentCanAccessFileUrls, True)
    settings.setAttribute(QWebEngineSettings.WebAttribute.ScrollAnimatorEnabled, False)
    settings.setAttribute(QWebEngineSettings.WebAttribute.WebGLEnabled, False)
    settings.setAttribute(QWebEngineSettings.WebAttribute.PlaybackRequiresUserGesture, True)

    initial_files = [arg for arg in sys.argv[1:] if Path(arg).exists()]
    window = MainWindow(profile, initial_files=initial_files)
    window.show()

    exit_code = app.exec()
    profile.clearHttpCache()
    sys.exit(exit_code)