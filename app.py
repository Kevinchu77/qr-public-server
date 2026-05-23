from flask import Flask, request, Response
from flask_sqlalchemy import SQLAlchemy
from datetime import datetime
import os
import csv
import io
import html

app = Flask(__name__)

ADMIN_KEY = os.environ.get("ADMIN_KEY", "123456")

database_url = os.environ.get("DATABASE_URL")

if database_url:
    if database_url.startswith("postgres://"):
        database_url = database_url.replace("postgres://", "postgresql://", 1)
    app.config["SQLALCHEMY_DATABASE_URI"] = database_url
else:
    app.config["SQLALCHEMY_DATABASE_URI"] = "sqlite:///qr_logs.db"

app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False

db = SQLAlchemy(app)


class QRToken(db.Model):
    __tablename__ = "qr_tokens"

    id = db.Column(db.Integer, primary_key=True)
    token = db.Column(db.String(150), unique=True, nullable=False, index=True)
    mshv = db.Column(db.String(80))
    full_name = db.Column(db.String(255))
    class_code = db.Column(db.String(100))
    created_at = db.Column(db.DateTime, default=datetime.utcnow)


class QRScanLog(db.Model):
    __tablename__ = "qr_scan_logs"

    id = db.Column(db.Integer, primary_key=True)
    token = db.Column(db.String(150), nullable=False, index=True)
    mshv = db.Column(db.String(80))
    full_name = db.Column(db.String(255))
    class_code = db.Column(db.String(100))

    ip_address = db.Column(db.String(100))
    forwarded_for = db.Column(db.Text)
    user_agent = db.Column(db.Text)
    accept_language = db.Column(db.Text)
    referer = db.Column(db.Text)
    host = db.Column(db.String(255))
    path = db.Column(db.Text)

    device_type = db.Column(db.String(80))
    browser_hint = db.Column(db.String(120))
    os_hint = db.Column(db.String(120))

    scan_time = db.Column(db.DateTime, default=datetime.utcnow, index=True)
    warning_level = db.Column(db.String(80))
    note = db.Column(db.Text)


def require_admin():
    key = request.args.get("key", "")
    return key == ADMIN_KEY


def get_client_ip():
    cf_ip = request.headers.get("CF-Connecting-IP", "")
    if cf_ip:
        return cf_ip.strip()

    x_forwarded_for = request.headers.get("X-Forwarded-For", "")
    if x_forwarded_for:
        return x_forwarded_for.split(",")[0].strip()

    x_real_ip = request.headers.get("X-Real-IP", "")
    if x_real_ip:
        return x_real_ip.strip()

    return request.remote_addr or ""


def detect_device(user_agent):
    ua = user_agent.lower()

    if "iphone" in ua:
        device_type = "iPhone"
    elif "ipad" in ua:
        device_type = "iPad"
    elif "android" in ua:
        device_type = "Android"
    elif "windows" in ua:
        device_type = "Windows PC"
    elif "macintosh" in ua or "mac os" in ua:
        device_type = "Mac"
    elif "linux" in ua:
        device_type = "Linux"
    else:
        device_type = "Unknown"

    if "zalo" in ua:
        browser_hint = "Zalo Browser"
    elif "edg/" in ua:
        browser_hint = "Microsoft Edge"
    elif "chrome/" in ua and "safari/" in ua:
        browser_hint = "Chrome"
    elif "safari/" in ua and "chrome/" not in ua:
        browser_hint = "Safari"
    elif "firefox/" in ua:
        browser_hint = "Firefox"
    else:
        browser_hint = "Unknown"

    if "android" in ua:
        os_hint = "Android"
    elif "iphone" in ua or "ipad" in ua or "ios" in ua:
        os_hint = "iOS/iPadOS"
    elif "windows nt 10" in ua:
        os_hint = "Windows 10/11"
    elif "windows" in ua:
        os_hint = "Windows"
    elif "mac os" in ua or "macintosh" in ua:
        os_hint = "macOS"
    elif "linux" in ua:
        os_hint = "Linux"
    else:
        os_hint = "Unknown"

    return device_type, browser_hint, os_hint


def get_token_info(token):
    return QRToken.query.filter_by(token=token).first()


def count_token_scans(token):
    return QRScanLog.query.filter_by(token=token).count()


def count_ip_scans(ip_address):
    return QRScanLog.query.filter_by(ip_address=ip_address).count()


def save_scan_log(token):
    token_info = get_token_info(token)

    ip_address = get_client_ip()
    forwarded_for = request.headers.get("X-Forwarded-For", "")
    user_agent = request.headers.get("User-Agent", "")
    accept_language = request.headers.get("Accept-Language", "")
    referer = request.headers.get("Referer", "")
    host = request.headers.get("Host", "")
    path = request.path

    device_type, browser_hint, os_hint = detect_device(user_agent)

    previous_token_scans = count_token_scans(token)
    previous_ip_scans = count_ip_scans(ip_address)

    if token_info is None:
        warning_level = "UNKNOWN_TOKEN"
        note = "Token không có trong danh sách học viên/bài thi."
    elif previous_token_scans >= 1:
        warning_level = "TOKEN_OPENED_MULTIPLE_TIMES"
        note = "QR này đã bị mở nhiều lần."
    elif previous_ip_scans >= 10:
        warning_level = "ONE_IP_OPENED_MANY_QR"
        note = "Một IP đã mở nhiều QR, có dấu hiệu quét hàng loạt."
    else:
        warning_level = "QR_OPENED"
        note = "QR link was opened."

    log = QRScanLog(
        token=token,
        mshv=token_info.mshv if token_info else None,
        full_name=token_info.full_name if token_info else None,
        class_code=token_info.class_code if token_info else None,
        ip_address=ip_address,
        forwarded_for=forwarded_for,
        user_agent=user_agent,
        accept_language=accept_language,
        referer=referer,
        host=host,
        path=path,
        device_type=device_type,
        browser_hint=browser_hint,
        os_hint=os_hint,
        warning_level=warning_level,
        note=note,
    )

    db.session.add(log)
    db.session.commit()

    return log


@app.route("/")
def home():
    return """
    <html>
    <head>
        <meta charset="utf-8">
        <title>QR Tracking Server</title>
    </head>
    <body style="font-family: Arial; padding: 30px;">
        <h2>QR Tracking Server đang hoạt động</h2>
        <p>Domain triển khai: <b>qrdhcsnd.space</b></p>
        <p>Đường dẫn QR mẫu: <code>/q/&lt;token&gt;</code></p>
        <p>Ví dụ: <a href="/q/test123">/q/test123</a></p>
    </body>
    </html>
    """


@app.route("/health")
def health():
    return "OK"


@app.route("/q/<token>")
def track_qr(token):
    token = token.strip()
    if len(token) > 150:
        return Response("Invalid token", status=400)

    save_scan_log(token)

    return """
    <html>
    <head>
        <meta charset="utf-8">
        <title>QR đã được ghi nhận</title>
    </head>
    <body style="font-family: Arial; text-align: center; padding-top: 60px;">
        <h2>Mã QR đã được hệ thống ghi nhận.</h2>
        <p>Vui lòng không tự ý quét mã QR trên bài thi.</p>
    </body>
    </html>
    """


@app.route("/add-sample")
def add_sample():
    if not require_admin():
        return Response("Unauthorized", status=401)

    token = "abc123"

    existing = QRToken.query.filter_by(token=token).first()
    if existing:
        return "Token mẫu đã tồn tại: abc123"

    item = QRToken(
        token=token,
        mshv="MSHV001",
        full_name="Nguyen Van A",
        class_code="Lop X",
    )

    db.session.add(item)
    db.session.commit()

    return "Đã thêm token mẫu: abc123"


@app.route("/register-token")
def register_token():
    if not require_admin():
        return Response("Unauthorized", status=401)

    token = request.args.get("token", "").strip()
    mshv = request.args.get("mshv", "").strip()
    full_name = request.args.get("full_name", "").strip()
    class_code = request.args.get("class_code", "").strip()

    if not token:
        return Response("Missing token", status=400)

    existing = QRToken.query.filter_by(token=token).first()

    if existing:
        existing.mshv = mshv
        existing.full_name = full_name
        existing.class_code = class_code
        db.session.commit()
        return f"Đã cập nhật token: {html.escape(token)}"

    item = QRToken(
        token=token,
        mshv=mshv,
        full_name=full_name,
        class_code=class_code,
    )

    db.session.add(item)
    db.session.commit()

    return f"Đã thêm token: {html.escape(token)}"


@app.route("/logs")
def view_logs():
    if not require_admin():
        return Response("Unauthorized", status=401)

    logs = QRScanLog.query.order_by(QRScanLog.id.desc()).limit(500).all()

    html_page = """
    <html>
    <head>
        <meta charset="utf-8">
        <title>QR Scan Logs</title>
        <style>
            body { font-family: Arial; padding: 20px; }
            table { border-collapse: collapse; width: 100%; font-size: 13px; }
            th, td { border: 1px solid #ccc; padding: 6px; text-align: left; vertical-align: top; }
            th { background: #f2f2f2; }
            .ua { max-width: 420px; word-break: break-all; }
            .warn { font-weight: bold; color: #a00000; }
            .top { margin-bottom: 15px; }
        </style>
    </head>
    <body>
        <h2>Danh sách QR đã bị mở</h2>
        <div class="top">
            <a href="/export.csv?key=""" + html.escape(ADMIN_KEY) + """">Xuất CSV</a>
        </div>
        <table>
            <tr>
                <th>ID</th>
                <th>Token</th>
                <th>MSHV</th>
                <th>Họ tên</th>
                <th>Lớp</th>
                <th>IP</th>
                <th>Thời gian UTC</th>
                <th>Thiết bị</th>
                <th>Trình duyệt</th>
                <th>Hệ điều hành</th>
                <th>Cảnh báo</th>
                <th>User-Agent</th>
            </tr>
    """

    for log in logs:
        html_page += f"""
            <tr>
                <td>{log.id}</td>
                <td>{html.escape(log.token or "")}</td>
                <td>{html.escape(log.mshv or "")}</td>
                <td>{html.escape(log.full_name or "")}</td>
                <td>{html.escape(log.class_code or "")}</td>
                <td>{html.escape(log.ip_address or "")}</td>
                <td>{log.scan_time}</td>
                <td>{html.escape(log.device_type or "")}</td>
                <td>{html.escape(log.browser_hint or "")}</td>
                <td>{html.escape(log.os_hint or "")}</td>
                <td class="warn">{html.escape(log.warning_level or "")}</td>
                <td class="ua">{html.escape(log.user_agent or "")}</td>
            </tr>
        """

    html_page += """
        </table>
    </body>
    </html>
    """

    return html_page


@app.route("/export.csv")
def export_csv():
    if not require_admin():
        return Response("Unauthorized", status=401)

    logs = QRScanLog.query.order_by(QRScanLog.id.desc()).all()

    output = io.StringIO()
    writer = csv.writer(output)

    writer.writerow([
        "id",
        "token",
        "mshv",
        "full_name",
        "class_code",
        "ip_address",
        "forwarded_for",
        "scan_time_utc",
        "device_type",
        "browser_hint",
        "os_hint",
        "accept_language",
        "referer",
        "host",
        "path",
        "warning_level",
        "note",
        "user_agent",
    ])

    for log in logs:
        writer.writerow([
            log.id,
            log.token,
            log.mshv,
            log.full_name,
            log.class_code,
            log.ip_address,
            log.forwarded_for,
            log.scan_time,
            log.device_type,
            log.browser_hint,
            log.os_hint,
            log.accept_language,
            log.referer,
            log.host,
            log.path,
            log.warning_level,
            log.note,
            log.user_agent,
        ])

    response = Response(output.getvalue(), mimetype="text/csv")
    response.headers["Content-Disposition"] = "attachment; filename=qr_scan_logs.csv"
    return response


with app.app_context():
    db.create_all()


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    app.run(host="0.0.0.0", port=port)