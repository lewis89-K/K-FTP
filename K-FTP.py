import os
import json
import stat
import base64
import socket
import string
import threading
import urllib.parse
from pathlib import Path
from ftplib import FTP, FTP_TLS, error_perm
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import paramiko
import webview
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

BOOKMARK_FILE = os.path.join(Path.home(), '.kftp_vault.dat')
SALT_FILE = os.path.join(Path.home(), '.kftp_salt.bin')
current_conn = {}


def get_cipher(master_password: str) -> Fernet:
    if not os.path.exists(SALT_FILE):
        with open(SALT_FILE, 'wb') as f:
            f.write(os.urandom(16))
    with open(SALT_FILE, 'rb') as f:
        salt = f.read()

    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=100_000,
    )
    key = base64.urlsafe_b64encode(kdf.derive(master_password.encode('utf-8')))
    return Fernet(key)


def load_vault(master_password: str):
    if not os.path.exists(BOOKMARK_FILE):
        return []
    cipher = get_cipher(master_password)
    with open(BOOKMARK_FILE, 'rb') as f:
        encrypted_data = f.read()
    decrypted = cipher.decrypt(encrypted_data)
    return json.loads(decrypted.decode('utf-8'))


def save_vault(master_password: str, bookmarks: list):
    cipher = get_cipher(master_password)
    raw = json.dumps(bookmarks, ensure_ascii=False).encode('utf-8')
    encrypted = cipher.encrypt(raw)
    with open(BOOKMARK_FILE, 'wb') as f:
        f.write(encrypted)


class RemoteClient:
    def __init__(self, cfg):
        self.cfg = cfg
        self.proto = cfg.get('protocol', 'ftp')
        self.enc = cfg.get('encoding', 'utf-8')
        self.host = cfg['host']
        self.port = int(cfg.get('port', 22 if self.proto == 'sftp' else 21))
        self.user = cfg['user']
        self.password = cfg['password']
        self.ftp = None
        self.ssh = None
        self.sftp = None

    def connect(self):
        if self.proto in ['ftp', 'ftps']:
            self.ftp = FTP_TLS() if self.proto == 'ftps' else FTP()
            self.ftp.encoding = self.enc
            self.ftp.connect(self.host, self.port, timeout=10)
            self.ftp.login(self.user, self.password)
            if self.proto == 'ftps':
                self.ftp.prot_p()
            if self.enc == 'utf-8':
                try:
                    self.ftp.sendcmd('OPTS UTF8 ON')
                except Exception:
                    pass
        elif self.proto == 'sftp':
            self.ssh = paramiko.SSHClient()
            self.ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            self.ssh.connect(
                self.host,
                port=self.port,
                username=self.user,
                password=self.password,
                timeout=10,
            )
            self.sftp = self.ssh.open_sftp()

    def close(self):
        try:
            if self.ftp:
                self.ftp.quit()
            if self.sftp:
                self.sftp.close()
            if self.ssh:
                self.ssh.close()
        except Exception:
            pass

    def list_dir(self, path):
        items = []
        if self.proto in ['ftp', 'ftps']:
            self.ftp.cwd(path)
            pwd = self.ftp.pwd()
            try:
                for name, facts in self.ftp.mlsd():
                    if name in ['.', '..']:
                        continue
                    is_dir = facts.get('type') == 'dir'
                    size = int(facts.get('size', 0)) if not is_dir else 0
                    items.append({"name": name, "is_dir": is_dir, "size": size})
            except error_perm:
                for name in self.ftp.nlst():
                    if name in ['.', '..']:
                        continue
                    is_dir = False
                    try:
                        self.ftp.cwd(name)
                        self.ftp.cwd('..')
                        is_dir = True
                    except Exception:
                        is_dir = False
                    items.append({"name": name, "is_dir": is_dir, "size": 0})
            items.sort(key=lambda x: (not x['is_dir'], x['name'].lower()))
            return pwd, items

        elif self.proto == 'sftp':
            target = (
                self.sftp.normalize('.')
                if (not path or path == '/')
                else self.sftp.normalize(path)
            )
            for attr in self.sftp.listdir_attr(target):
                is_dir = stat.S_ISDIR(attr.st_mode)
                size = attr.st_size if not is_dir else 0
                items.append({"name": attr.filename, "is_dir": is_dir, "size": size})
            items.sort(key=lambda x: (not x['is_dir'], x['name'].lower()))
            return target, items

    def mkdir(self, remote_dir, name):
        target = remote_dir.rstrip('/') + '/' + name
        if self.proto in ['ftp', 'ftps']:
            try:
                self.ftp.mkd(target)
            except Exception:
                pass
        elif self.proto == 'sftp':
            try:
                self.sftp.mkdir(target)
            except Exception:
                pass

    def upload_recursive(self, local_path, remote_dir):
        name = os.path.basename(local_path)
        if os.path.isfile(local_path):
            if self.proto in ['ftp', 'ftps']:
                self.ftp.cwd(remote_dir)
                with open(local_path, 'rb') as f:
                    self.ftp.storbinary(f'STOR {name}', f)
            elif self.proto == 'sftp':
                remote_file = remote_dir.rstrip('/') + '/' + name
                self.sftp.put(local_path, remote_file)
        elif os.path.isdir(local_path):
            new_remote_dir = remote_dir.rstrip('/') + '/' + name
            self.mkdir(remote_dir, name)
            for entry in os.scandir(local_path):
                self.upload_recursive(entry.path, new_remote_dir)

    def download_recursive(self, remote_path, local_dir, is_dir):
        name = os.path.basename(remote_path.rstrip('/'))
        if not is_dir:
            local_dest = os.path.join(local_dir, name)
            if self.proto in ['ftp', 'ftps']:
                with open(local_dest, 'wb') as f:
                    self.ftp.retrbinary(f'RETR {remote_path}', f.write)
            elif self.proto == 'sftp':
                self.sftp.get(remote_path, local_dest)
        else:
            new_local_dir = os.path.join(local_dir, name)
            os.makedirs(new_local_dir, exist_ok=True)
            _, items = self.list_dir(remote_path)
            for item in items:
                child_remote = remote_path.rstrip('/') + '/' + item['name']
                self.download_recursive(child_remote, new_local_dir, item['is_dir'])

    def delete_recursive(self, remote_path, is_dir):
        if not is_dir:
            if self.proto in ['ftp', 'ftps']:
                self.ftp.delete(remote_path)
            elif self.proto == 'sftp':
                self.sftp.remove(remote_path)
        else:
            _, items = self.list_dir(remote_path)
            for item in items:
                child = remote_path.rstrip('/') + '/' + item['name']
                self.delete_recursive(child, item['is_dir'])
            if self.proto in ['ftp', 'ftps']:
                self.ftp.rmd(remote_path)
            elif self.proto == 'sftp':
                self.sftp.rmdir(remote_path)


def get_client():
    if not current_conn:
        raise Exception("연결된 서버가 없습니다.")
    client = RemoteClient(current_conn)
    client.connect()
    return client


class AppHandler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        pass

    def send_json(self, data, status=200):
        body = json.dumps(data, ensure_ascii=False).encode('utf-8')
        self.send_response(status)
        self.send_header('Content-Type', 'application/json; charset=utf-8')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def read_json(self):
        length = int(self.headers.get('Content-Length', 0))
        return json.loads(self.rfile.read(length).decode('utf-8')) if length else {}

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        qs = urllib.parse.parse_qs(parsed.query)

        if path == '/':
            body = HTML_TEMPLATE.encode('utf-8')
            self.send_response(200)
            self.send_header('Content-Type', 'text/html; charset=utf-8')
            self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        elif path == '/api/vault/status':
            self.send_json({"exists": os.path.exists(BOOKMARK_FILE)})

        elif path == '/api/local/drives':
            home = str(Path.home())
            drives = (
                [f"{d}:\\" for d in string.ascii_uppercase if os.path.exists(f"{d}:\\")]
                if os.name == 'nt'
                else ['/']
            )
            self.send_json({"home": home, "drives": drives})

        elif path == '/api/local/list':
            target = qs.get('path', [str(Path.home())])[0]
            try:
                items = []
                for entry in os.scandir(target):
                    try:
                        is_dir = entry.is_dir()
                        size = entry.stat().st_size if not is_dir else 0
                        items.append({"name": entry.name, "is_dir": is_dir, "size": size})
                    except PermissionError:
                        continue
                items.sort(key=lambda x: (not x['is_dir'], x['name'].lower()))
                self.send_json({
                    "success": True,
                    "path": os.path.abspath(target),
                    "sep": os.sep,
                    "items": items,
})
except Exception as e:
self.send_json({"success": False, "error": str(e)})
elif path == '/api/local/parent':
target = qs.get('path', [''])[0]
self.send_json({"parent": os.path.dirname(os.path.abspath(target))})
elif path == '/api/remote/list':
target = qs.get('path', ['/'])[0]
try:
client = get_client()
pwd, items = client.list_dir(target)
client.close()
self.send_json({"success": True, "path": pwd, "items": items})
except Exception as e:
self.send_json({"success": False, "error": str(e)})
def do_POST(self):
global current_conn
path = urllib.parse.urlparse(self.path).path
data = self.read_json()
if path == '/api/vault/unlock':
try:
bms = load_vault(data['master_pw'])
self.send_json({"success": True, "bookmarks": bms})
except Exception:
self.send_json({"success": False, "error": "마스터 비밀번호가 올바르지 않습니다."})
elif path == '/api/vault/save':
try:
save_vault(data['master_pw'], data['bookmarks'])
self.send_json({"success": True})
except Exception as e:
self.send_json({"success": False, "error": str(e)})
elif path == '/api/local/mkdir':
try:
os.makedirs(os.path.join(data['path'], data['name']), exist_ok=True)
self.send_json({"success": True})
except Exception as e:
self.send_json({"success": False, "error": str(e)})
elif path == '/api/remote/connect':
current_conn = data
try:
client = get_client()
client.close()
self.send_json({"success": True})
except Exception as e:
current_conn = {}
self.send_json({"success": False, "error": str(e)})
elif path == '/api/remote/mkdir':
try:
client = get_client()
client.mkdir(data['path'], data['name'])
client.close()
self.send_json({"success": True})
except Exception as e:
self.send_json({"success": False, "error": str(e)})
elif path == '/api/remote/delete':
try:
client = get_client()
client.delete_recursive(data['path'], data['is_dir'])
client.close()
self.send_json({"success": True})
except Exception as e:
self.send_json({"success": False, "error": str(e)})
elif path == '/api/transfer/upload':
try:
client = get_client()
client.upload_recursive(data['local_path'], data['remote_dir'])
client.close()
self.send_json({"success": True})
except Exception as e:
self.send_json({"success": False, "error": str(e)})
elif path == '/api/transfer/download':
try:
client = get_client()
client.download_recursive(data['remote_path'], data['local_dir'], data['is_dir'])
client.close()
self.send_json({"success": True})
except Exception as e:
self.send_json({"success": False, "error": str(e)})
HTML_TEMPLATE = """



K-FTP

:root { --bg: #f1f2f6; --sidebar: #1e272e; --accent: #0fbcf9; --border: #dcdde1; }
* { box-sizing: border-box; }
body { margin: 0; font-family: "Malgun Gothic", "Apple SD Gothic Neo", sans-serif; display: flex; height: 100vh; background: var(--bg); user-select: none; overflow: hidden; }
.sidebar { width: 270px; background: var(--sidebar); color: white; padding: 15px; display: flex; flex-direction: column; gap: 7px; overflow-y: auto; }
.sidebar h2 { margin: 0 0 4px 0; font-size: 18px; color: var(--accent); letter-spacing: 0.5px; }
.sidebar label { font-size: 11px; color: #d2dae2; margin-top: 2px; }
.sidebar input, .sidebar select { padding: 7px 8px; border-radius: 5px; border: 1px solid #485460; background: #2f3640; color: white; font-size: 12px; width: 100%; }
.row-2 { display: flex; gap: 6px; }
.btn-connect { margin-top: 4px; padding: 9px; border: none; border-radius: 5px; background: var(--accent); color: #1e272e; font-weight: bold; cursor: pointer; font-size: 13px; }
.btn-connect:hover { background: #4bcffa; }
.btn-save { padding: 7px; border: 1px solid #485460; border-radius: 5px; background: #2f3640; color: #ffdd59; cursor: pointer; font-size: 12px; font-weight: bold; }
.btn-save:hover { background: #3c4552; }
.vault-box { margin-top: 8px; border-top: 1px solid #3d3d3d; padding-top: 8px; flex: 1; display: flex; flex-direction: column; }
.vault-box h3 { font-size: 12px; color: #0fbcf9; margin: 0 0 6px 0; }
.bm-item { background: #2f3640; padding: 7px 9px; border-radius: 5px; margin-bottom: 5px; display: flex; justify-content: space-between; align-items: center; cursor: pointer; font-size: 12px; }
.bm-item:hover { background: #3c4552; }
.bm-badge { font-size: 10px; background: #0fbcf9; color: #1e272e; padding: 1px 4px; border-radius: 3px; font-weight: bold; margin-right: 5px; }
.bm-del { color: #ff5e57; font-weight: bold; padding: 0 4px; }
.workspace { flex: 1; display: flex; gap: 8px; padding: 8px; overflow: hidden; }
.pane { flex: 1; background: white; border-radius: 8px; border: 1px solid var(--border); display: flex; flex-direction: column; overflow: hidden; }
.pane-header { background: #f8f9fa; padding: 9px 12px; border-bottom: 1px solid var(--border); display: flex; flex-direction: column; gap: 6px; }
.pane-title { font-size: 13px; font-weight: bold; color: #2f3640; display: flex; justify-content: space-between; align-items: center; }
.nav-bar { display: flex; gap: 5px; align-items: center; }
.path-box { flex: 1; background: #eef1f5; padding: 5px 8px; border-radius: 4px; font-size: 12px; color: #2f3640; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.btn-sm { padding: 4px 7px; border: 1px solid #ced6e0; background: white; border-radius: 4px; cursor: pointer; font-size: 11px; }
.btn-sm:hover { background: #f1f2f6; }
.btn-transfer { background: #0984e3; color: white; border: none; }
.btn-transfer:hover { background: #74b9ff; }
.table-wrap { flex: 1; overflow-y: auto; }
.table-wrap.drag-over { background: #e3f2fd; outline: 2px dashed #0984e3; }
table { width: 100%; border-collapse: collapse; }
th, td { padding: 7px 9px; text-align: left; border-bottom: 1px solid #f1f2f6; font-size: 12px; }
th { background: #fafafa; color: #747d8c; position: sticky; top: 0; z-index: 1; }
tr:hover { background: #f5f6fa; }
.item-link { cursor: pointer; display: flex; align-items: center; gap: 6px; word-break: break-all; }
.dir-text { color: #d35400; font-weight: 600; }
.file-text { color: #2f3640; }
.status-bar { font-size: 11px; color: #ffdd59; min-height: 16px; word-break: break-all; }


K-FTP
즐겨찾기 별칭
프로토콜
FTP
SFTP (SSH)
FTPS (TLS)


포트
서버 주소 (Host)
사용자 아이디
비밀번호
한글 인코딩 (FTP용)
UTF-8 (최신 서버/NAS)
CP949 / EUC-KR (구형 윈도우)
서버 연결
암호화 즐겨찾기 저장
대기 중...
암호화된 서버 금고


잠금해제



내 PC (파일/폴더 드래그 업로드)



상위

새폴더



이름	크기	전송

K-FTP.py 전체 소스의 오류를 확인하고 다시  출력해죠에 대한 AI 모드 대답스프레드시트로 내보내기
원격 서버 (미연결)
새로고침


상위
/
새폴더



이름	크기	작업
왼쪽에서 서버에 연결해 주세요.

표 2스프레드시트로 내보내기
let currentLocalPath = "";
let currentRemotePath = "/";
let isConnected = false;
let unlockedMasterPw = "";
let bookmarksCache = [];
function formatSize(bytes) {
if (!bytes) return "-";
const units = ['B', 'KB', 'MB', 'GB'];
let i = 0;
while (bytes >= 1024 && i < units.length - 1) { bytes /= 1024; i++; }
return bytes.toFixed(1) + ' ' + units[i];
}
function onProtoChange() {
const proto = document.getElementById('protocol').value;
document.getElementById('port').value = (proto === 'sftp') ? 22 : 21;
}
async function unlockVault() {
const pw = document.getElementById('masterPw').value;
if (!pw) return alert("마스터 비밀번호를 입력하세요.");
const res = await fetch('/api/vault/unlock', {
method: 'POST',
headers: {'Content-Type': 'application/json'},
body: JSON.stringify({ master_pw: pw })
});
const data = await res.json();
if (data.success) {
unlockedMasterPw = pw;
bookmarksCache = data.bookmarks;
renderBookmarks();
document.getElementById('vaultControls').innerHTML = <span style="font-size:11px; color:#0be881;">금고 잠금 해제됨</span>;
} else {
alert(data.error);
}
}
function renderBookmarks() {
const container = document.getElementById('bookmarkList');
container.innerHTML = "";
bookmarksCache.forEach((bm, idx) => {
const div = document.createElement('div');
div.className = 'bm-item';
div.innerHTML = <div onclick="applyBookmark(${idx})" style="flex:1; overflow:hidden; text-overflow:ellipsis; white-space:nowrap;"> <span class="bm-badge">${bm.protocol.toUpperCase()}</span>${bm.name || bm.host} </div> <span class="bm-del" onclick="deleteBookmark(${idx})">×</span>;
container.appendChild(div);
});
}
function applyBookmark(idx) {
const bm = bookmarksCache[idx];
document.getElementById('bmName').value = bm.name || '';
document.getElementById('protocol').value = bm.protocol;
document.getElementById('port').value = bm.port;
document.getElementById('host').value = bm.host;
document.getElementById('user').value = bm.user;
document.getElementById('password').value = bm.password;
document.getElementById('encoding').value = bm.encoding || 'utf-8';
connectServer();
}
async function saveBookmark() {
const cfg = getFormConfig();
if (!cfg.host) return alert("서버 주소를 입력하세요.");
if (!unlockedMasterPw) {
const pw = prompt("즐겨찾기를 암호화할 '마스터 비밀번호'를 입력하세요:");
if (!pw) return;
unlockedMasterPw = pw;
}
cfg.name = document.getElementById('bmName').value.trim() || ${cfg.user}@${cfg.host};
bookmarksCache.push(cfg);
const res = await fetch('/api/vault/save', {
method: 'POST',
headers: {'Content-Type': 'application/json'},
body: JSON.stringify({ master_pw: unlockedMasterPw, bookmarks: bookmarksCache })
});
const data = await res.json();
if (data.success) {
renderBookmarks();
document.getElementById('vaultControls').innerHTML = <span style="font-size:11px; color:#0be881;">금고 암호화 저장됨</span>;
alert("마스터 암호로 안전하게 저장되었습니다.");
} else {
alert(data.error);
}
}
async function deleteBookmark(idx) {
bookmarksCache.splice(idx, 1);
await fetch('/api/vault/save', {
method: 'POST',
headers: {'Content-Type': 'application/json'},
body: JSON.stringify({ master_pw: unlockedMasterPw, bookmarks: bookmarksCache })
});
renderBookmarks();
}
function getFormConfig() {
return {
protocol: document.getElementById('protocol').value,
port: document.getElementById('port').value,
host: document.getElementById('host').value.trim(),
user: document.getElementById('user').value.trim(),
password: document.getElementById('password').value,
encoding: document.getElementById('encoding').value
};
}
async function initLocal() {
const vRes = await fetch('/api/vault/status');
const vData = await vRes.json();
if (!vData.exists) {
document.getElementById('bookmarkList').innerHTML = <div style="font-size:11px; color:#808e9b;">저장된 서버가 없습니다. 상단 '암호화 즐겨찾기 저장'으로 금고를 만드세요.</div>;
}
const res = await fetch('/api/local/drives');
const data = await res.json();
const sel = document.getElementById('driveSelect');
data.drives.forEach(d => {
const opt = document.createElement('option');
opt.value = d;
opt.textContent = d;
sel.appendChild(opt);
});
loadLocal(data.home);
}
async function loadLocal(path) {
const res = await fetch(/api/local/list?path=${encodeURIComponent(path)});
const data = await res.json();
if (!data.success) return alert(data.error);
currentLocalPath = data.path;
document.getElementById('localPath').textContent = currentLocalPath;
const tbody = document.getElementById('localTable');
tbody.innerHTML = "";
data.items.forEach(item => {
const tr = document.createElement('tr');
const fullPath = data.sep === '\'
? (currentLocalPath.endsWith('\') ? currentLocalPath + item.name : currentLocalPath + '\' + item.name)
: (currentLocalPath === '/' ? '/' + item.name : currentLocalPath + '/' + item.name);
tr.draggable = true;
tr.ondragstart = (e) => {
e.dataTransfer.setData('source', 'local');
e.dataTransfer.setData('filepath', fullPath);
};
const tdName = document.createElement('td');
const span = document.createElement('span');
span.className = item-link ${item.is_dir ? 'dir-text' : 'file-text'};
span.textContent = ${item.is_dir ? '[폴더]' : '[파일]'} ${item.name};
if (item.is_dir) span.onclick = () => loadLocal(fullPath);
tdName.appendChild(span);
const tdSize = document.createElement('td');
tdSize.textContent = item.is_dir ? '폴더' : formatSize(item.size);
const tdAct = document.createElement('td');
const btn = document.createElement('button');
btn.className = 'btn-sm btn-transfer';
btn.textContent = '업로드';
btn.onclick = () => transferToRemote(fullPath);
tdAct.appendChild(btn);
tr.appendChild(tdName);
tr.appendChild(tdSize);
tr.appendChild(tdAct);
tbody.appendChild(tr);
});
}
async function localUp() {
const res = await fetch(/api/local/parent?path=${encodeURIComponent(currentLocalPath)});
const data = await res.json();
loadLocal(data.parent);
}
async function localMkdir() {
const name = prompt("로컬 새 폴더 이름:");
if (!name) return;
const res = await fetch('/api/local/mkdir', {
method: 'POST',
headers: {'Content-Type': 'application/json'},
body: JSON.stringify({ path: currentLocalPath, name })
});
const data = await res.json();
if (data.success) loadLocal(currentLocalPath);
else alert(data.error);
}
async function connectServer() {
const cfg = getFormConfig();
if (!cfg.host) return alert("서버 주소를 입력하세요.");
document.getElementById('status').textContent = "연결 시도 중...";
const res = await fetch('/api/remote/connect', {
method: 'POST',
headers: {'Content-Type': 'application/json'},
body: JSON.stringify(cfg)
});
const data = await res.json();
if (data.success) {
isConnected = true;
document.getElementById('status').textContent = 연결됨 (${cfg.protocol.toUpperCase()});
document.getElementById('remoteTitle').textContent = ${cfg.host} (${cfg.protocol.toUpperCase()});
loadRemote("/");
} else {
isConnected = false;
document.getElementById('status').textContent = "실패: " + data.error;
}
}
async function loadRemote(path) {
const res = await fetch(/api/remote/list?path=${encodeURIComponent(path)});
const data = await res.json();
if (!data.success) return alert("원격 목록 오류: " + data.error);
currentRemotePath = data.path;
document.getElementById('remotePath').textContent = currentRemotePath;
const tbody = document.getElementById('remoteTable');
tbody.innerHTML = "";
if (data.items.length === 0) {
tbody.innerHTML = <tr><td colspan="3" style="text-align:center; color:#a4b0be; padding:30px;">빈 폴더입니다.</td></tr>;
return;
}
data.items.forEach(item => {
const tr = document.createElement('tr');
const nextPath = (currentRemotePath === "/" ? "" : currentRemotePath) + "/" + item.name;
tr.draggable = true;
tr.ondragstart = (e) => {
e.dataTransfer.setData('source', 'remote');
e.dataTransfer.setData('filepath', nextPath);
e.dataTransfer.setData('isdir', item.is_dir ? '1' : '0');
};
const tdName = document.createElement('td');
const span = document.createElement('span');
span.className = item-link ${item.is_dir ? 'dir-text' : 'file-text'};
span.textContent = ${item.is_dir ? '[폴더]' : '[파일]'} ${item.name};
if (item.is_dir) span.onclick = () => loadRemote(nextPath);
tdName.appendChild(span);
const tdSize = document.createElement('td');
tdSize.textContent = item.is_dir ? '폴더' : formatSize(item.size);
const tdAct = document.createElement('td');
const downBtn = document.createElement('button');
downBtn.className = 'btn-sm btn-transfer';
downBtn.textContent = '받기';
downBtn.style.marginRight = '4px';
downBtn.onclick = () => transferToLocal(nextPath, item.is_dir);
tdAct.appendChild(downBtn);
const delBtn = document.createElement('button');
delBtn.className = 'btn-sm';
delBtn.style.color = '#e84118';
delBtn.textContent = '삭제';
delBtn.onclick = () => remoteDelete(nextPath, item.is_dir, item.name);
tdAct.appendChild(delBtn);
tr.appendChild(tdName);
tr.appendChild(tdSize);
tr.appendChild(tdAct);
tbody.appendChild(tr);
});
}
function refreshRemote() {
if (isConnected) loadRemote(currentRemotePath);
}
function remoteUp() {
if (!isConnected || currentRemotePath === "/") return;
const parts = currentRemotePath.split("/").filter(Boolean);
parts.pop();
loadRemote("/" + parts.join("/"));
}
async function remoteMkdir() {
if (!isConnected) return alert("먼저 서버에 연결하세요.");
const name = prompt("원격 새 폴더 이름 (한글 가능):");
if (!name) return;
const res = await fetch('/api/remote/mkdir', {
method: 'POST',
headers: {'Content-Type': 'application/json'},
body: JSON.stringify({ path: currentRemotePath, name })
});
const data = await res.json();
if (data.success) loadRemote(currentRemotePath);
else alert(data.error);
}
async function remoteDelete(path, isDir, name) {
const msg = isDir ? 폴더와 내부의 모든 파일을 통째로 삭제할까요?\n대상: ${name} : 파일을 삭제할까요?\n대상: ${name};
if (!confirm(msg)) return;
document.getElementById('status').textContent = "삭제 중...";
const res = await fetch('/api/remote/delete', {
method: 'POST',
headers: {'Content-Type': 'application/json'},
body: JSON.stringify({ path, is_dir: isDir })
});
const data = await res.json();
if (data.success) {
document.getElementById('status').textContent = "삭제 완료";
loadRemote(currentRemotePath);
} else {
document.getElementById('status').textContent = "삭제 실패";
alert(data.error);
}
}
async function transferToRemote(localPath) {
if (!isConnected) return alert("먼저 원격 서버에 연결해 주세요.");
document.getElementById('status').textContent = "일괄 업로드 중...";
const res = await fetch('/api/transfer/upload', {
method: 'POST',
headers: {'Content-Type': 'application/json'},
body: JSON.stringify({ local_path: localPath, remote_dir: currentRemotePath })
});
const data = await res.json();
if (data.success) {
document.getElementById('status').textContent = "업로드 완료!";
loadRemote(currentRemotePath);
} else {
document.getElementById('status').textContent = "업로드 실패";
alert(data.error);
}
}
async function transferToLocal(remotePath, isDir) {
document.getElementById('status').textContent = "일괄 다운로드 중...";
const res = await fetch('/api/transfer/download', {
method: 'POST',
headers: {'Content-Type': 'application/json'},
body: JSON.stringify({ remote_path: remotePath, local_dir: currentLocalPath, is_dir: isDir })
});
const data = await res.json();
if (data.success) {
document.getElementById('status').textContent = "다운로드 완료!";
loadLocal(currentLocalPath);
} else {
document.getElementById('status').textContent = "다운로드 실패";
alert(data.error);
}
}
function allowDrop(e) {
e.preventDefault();
e.currentTarget.classList.add('drag-over');
}
function leaveDrop(e) {
e.currentTarget.classList.remove('drag-over');
}
function dropToRemote(e) {
e.preventDefault();
leaveDrop(e);
if (e.dataTransfer.getData('source') === 'local') {
transferToRemote(e.dataTransfer.getData('filepath'));
}
}
function dropToLocal(e) {
e.preventDefault();
leaveDrop(e);
if (e.dataTransfer.getData('source') === 'remote') {
transferToLocal(e.dataTransfer.getData('filepath'), e.dataTransfer.getData('isdir') === '1');
}
}
window.onload = () => {
initLocal();
};


"""
def find_free_port():
with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
s.bind(('127.0.0.1', 0))
return s.getsockname()[1]
if name == 'main':
port = find_free_port()
server = ThreadingHTTPServer(('127.0.0.1', port), AppHandler)
t = threading.Thread(target=server.serve_forever, daemon=True)
t.start()
webview.create_window(
'K-FTP - 초경량 듀얼 창 FTP / SFTP 클라이언트',
f'http://127.0.0.1:{port}',
width=1280,
height=780,
)
webview.start()
