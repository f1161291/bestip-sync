#!/usr/bin/env python3
"""定时从域名（DNS 解析）或 URL（HTTP 页面/接口）抓取公网 IP，去重后覆盖写入文件，可选自动推送到 Git 仓库。

仅使用 Python 标准库，Python 3.8+ 可直接运行。
"""

import argparse
import base64
import ipaddress
import json
import logging
import os
import re
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.parse
import urllib.request
from datetime import datetime
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
DEFAULT_CONFIG = BASE_DIR / "config.json"

IPV4_RE = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d./])")
IPV6_RE = re.compile(r"(?<![\w:])(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}(?![\w:/])")
SPLIT_RE = re.compile(r"[&,;|\s]+")
SOURCE_RE = re.compile(r"^(?P<host>\[[^\]]+\]|[^:#\s]+)(?::(?P<port>\d+))?(?P<tail>.*)$")

logger = logging.getLogger("ip-crawler")


def parse_source_spec(spec, default_port=443):
    """解析数据源，支持 host:port#名称、host:port名称、host、http(s)://url[#名称]。"""
    raw = str(spec).strip()
    left, name = raw.split("#", 1) if "#" in raw else (raw, "")
    name = name.strip()
    left = left.strip()
    if left.startswith(("http://", "https://")):
        parsed = urllib.parse.urlsplit(left)
        return {
            "kind": "http",
            "target": left,
            "host": parsed.hostname or "",
            "port": parsed.port or default_port,
            "name": name,
        }
    match = SOURCE_RE.match(left)
    if not match:
        raise ValueError(f"无法解析数据源: {spec}")
    host = match.group("host").strip("[]")
    port = int(match.group("port")) if match.group("port") else default_port
    tail = (match.group("tail") or "").strip()
    if not name and tail:
        name = tail.lstrip("#").strip()
    return {"kind": "dns", "target": host, "host": host, "port": port, "name": name}


def format_entry(ip, port, name=""):
    """按 ip:port#名称 输出；IPv6 自动加方括号。"""
    host_part = f"[{ip}]" if ":" in ip else ip
    line = f"{host_part}:{port}"
    return f"{line}#{name}" if name else line


def setup_logging(log_file):
    fmt = logging.Formatter("%(asctime)s [%(levelname)s] %(message)s", "%Y-%m-%d %H:%M:%S")
    logger.setLevel(logging.INFO)
    logger.handlers.clear()
    console = logging.StreamHandler(sys.stdout)
    console.setFormatter(fmt)
    logger.addHandler(console)
    if log_file:
        path = Path(log_file)
        if not path.is_absolute():
            path = BASE_DIR / path
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            file_handler = logging.FileHandler(path, encoding="utf-8")
            file_handler.setFormatter(fmt)
            logger.addHandler(file_handler)
        except OSError as exc:
            logger.warning("日志文件不可用: %s", exc)


def normalize_ip(text, allow_ipv6=True):
    """返回规范化的公网 IP 字符串；私网/保留地址或非法值返回 None。"""
    try:
        ip = ipaddress.ip_address(text.strip())
    except ValueError:
        return None
    if not ip.is_global:
        return None
    if isinstance(ip, ipaddress.IPv6Address) and not allow_ipv6:
        return None
    return str(ip)


def extract_ips_from_text(text, allow_ipv6=True):
    """按所有常见分隔符切分精确解析，并用正则补充粘连在 HTML/标点中的 IP；去重且保序。"""
    found = []
    seen = set()

    def add(value):
        ip = normalize_ip(value, allow_ipv6)
        if ip and ip not in seen:
            seen.add(ip)
            found.append(ip)

    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        for part in SPLIT_RE.split(line):
            add(part.strip("<>\"'()[]{}"))

    for match in IPV4_RE.finditer(text):
        add(match.group())
    if allow_ipv6:
        for match in IPV6_RE.finditer(text):
            add(match.group())
    return found


def build_ssl_context(verify_ssl=True):
    """自动探测可用的 CA 证书包，兼容内置 Python 缺少证书链的环境。"""
    if not verify_ssl:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        logger.warning("已关闭 SSL 证书校验（verify_ssl=false），仅建议临时使用")
        return ctx

    defaults = ssl.get_default_verify_paths()
    candidates = [
        os.environ.get("SSL_CERT_FILE"),
        "/etc/ssl/certs/ca-certificates.crt",
        "/etc/pki/tls/certs/ca-bundle.crt",
        r"C:\Program Files\Git\mingw64\ssl\certs\ca-bundle.crt",
        r"C:\Program Files\Git\usr\ssl\certs\ca-bundle.crt",
        r"C:\Program Files\Common Files\SSL\cert.pem",
        defaults.cafile,
        defaults.openssl_cafile,
    ]
    try:
        import certifi
        candidates.insert(1, certifi.where())
    except ImportError:
        pass
    for path in candidates:
        if path and os.path.isfile(path):
            return ssl.create_default_context(cafile=path)
    return ssl.create_default_context()


def fetch_http(url, timeout=15, ssl_context=None):
    request = urllib.request.Request(
        url,
        headers={
            "User-Agent": "Mozilla/5.0 (compatible; ip-crawler/1.0)",
            "Accept": "text/plain, text/html, */*",
        },
    )
    kwargs = {"timeout": timeout}
    if ssl_context is not None:
        kwargs["context"] = ssl_context
    with urllib.request.urlopen(request, **kwargs) as response:
        charset = response.headers.get_content_charset() or "utf-8"
        raw = response.read(2 * 1024 * 1024)  # 最多读取 2MB
        return raw.decode(charset, errors="replace")


def fetch_dns(host, allow_ipv6=True):
    infos = socket.getaddrinfo(host, None)
    ips = []
    for info in infos:
        ip = normalize_ip(info[4][0], allow_ipv6)
        if ip and ip not in ips:
            ips.append(ip)
    return ips


def collect_from_source(source, timeout, allow_ipv6, ssl_context=None, default_port=443):
    spec = source if isinstance(source, dict) else parse_source_spec(source, default_port)
    if spec["kind"] == "http":
        return extract_ips_from_text(fetch_http(spec["target"], timeout, ssl_context), allow_ipv6)
    return fetch_dns(spec["target"], allow_ipv6)


def fetch_lines_from_url(url, timeout, ssl_context=None):
    """从 URL 抓取文本，返回非空、非注释的记录行（保留 ip:port#名称 格式）。"""
    text = fetch_http(url, timeout, ssl_context)
    return [line.strip() for line in text.splitlines()
            if line.strip() and not line.strip().startswith("#")]


def write_ips(output_path, lines):
    """原子覆盖写入记录行：先写临时文件再替换，避免产生半截文件。"""
    path = Path(output_path)
    if not path.is_absolute():
        path = BASE_DIR / path
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".ipcrawler-", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write("\n".join(lines) + "\n")
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.remove(tmp)
    return path


def mask_token(text, token):
    return text.replace(token, "***") if token else text


def git_push(repo_dir, output_path, branch, commit_prefix, token=None):
    """在目标仓库中提交并推送更新后的 IP 文件。token 只经命令行传入，不写入配置或文件。"""
    repo = Path(repo_dir)
    if not repo.is_absolute():
        repo = BASE_DIR / repo
    if not (repo / ".git").exists():
        raise RuntimeError(f"不是 Git 仓库: {repo}")
    rel_path = os.path.relpath(os.path.abspath(output_path), str(repo))

    def run_git(*args, check=True):
        cmd = ["git"]
        if token:
            cred = base64.b64encode(f"x-access-token:{token}".encode()).decode()
            cmd += ["-c", f"http.extraheader=AUTHORIZATION: basic {cred}"]
        cmd += ["-C", str(repo)] + list(args)
        proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace")
        stdout = mask_token((proc.stdout or "").strip(), token)
        stderr = mask_token((proc.stderr or "").strip(), token)
        if check and proc.returncode != 0:
            raise RuntimeError(f"git {' '.join(args)} 失败: {stderr or stdout}")
        return proc.returncode, stdout, stderr

    run_git("add", "--", rel_path)
    code, _, _ = run_git("diff", "--cached", "--quiet", check=False)
    if code == 0:
        logger.info("Git 无变化，跳过提交")
        return False
    message = f"{commit_prefix} {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}"
    run_git("commit", "-m", message)
    run_git("pull", "--rebase", "origin", branch)
    run_git("push", "origin", branch)
    return True


def run_once(config, dry_run=False):
    allow_ipv6 = "ipv6" in config.get("ip_types", ["ipv4", "ipv6"])
    sources = config.get("sources", [])
    if not sources:
        logger.error("配置中的 sources 为空，请至少填写一个域名或 URL")
        return

    timeout = config.get("request_timeout", 15)
    default_port = int(config.get("default_port", 443))
    ssl_context = build_ssl_context(config.get("verify_ssl", True))
    all_lines = []
    for source in sources:
        try:
            spec = source if isinstance(source, dict) else parse_source_spec(source, default_port)
            ips = collect_from_source(spec, timeout, allow_ipv6, ssl_context, default_port)
            logger.info("源 %s（%s:%s）获取到 %d 个公网 IP",
                        source, spec["host"], spec["port"], len(ips))
            for ip in ips:
                line = format_entry(ip, spec["port"], spec["name"])
                if line not in all_lines:
                    all_lines.append(line)
        except Exception as exc:
            logger.warning("源 %s 获取失败: %s", source, exc)

    if not all_lines:
        logger.error("本次未获取到任何有效公网 IP，保留原有文件不覆盖")
        return

    max_ips = int(config.get("max_ips", 0))
    selected = all_lines[:max_ips] if max_ips > 0 else all_lines
    logger.info("去重后共 %d 条记录%s:\n%s", len(selected),
                f"（上限 {max_ips}）" if max_ips > 0 else "（不限制数量）",
                "\n".join(selected))
    if dry_run:
        logger.info("dry-run 模式，不写文件、不推送")
        return

    output = write_ips(config.get("output_file", "IPfile/bestip.txt"), selected)
    logger.info("已覆盖写入 %s", output)

    merge_sources = config.get("merge_sources", [])
    merge_output = config.get("merge_output", "")
    if merge_sources and merge_output:
        merged = list(selected)
        for src in merge_sources:
            try:
                lines = fetch_lines_from_url(src, timeout, ssl_context)
                logger.info("汇总源 %s 获取到 %d 条记录", src, len(lines))
                for line in lines:
                    if line not in merged:
                        merged.append(line)
            except Exception as exc:
                logger.warning("汇总源 %s 获取失败: %s", src, exc)
        if len(merged) > len(selected):
            merged_path = write_ips(merge_output, merged)
            logger.info("已汇总写入 %d 条记录到 %s", len(merged), merged_path)
        else:
            logger.warning("汇总源全部失败，保留原有汇总文件不覆盖")

    git_cfg = config.get("git", {})
    if git_cfg.get("enabled"):
        token = os.environ.get("GITHUB_TOKEN", "")
        if git_push(
            git_cfg.get("repo_dir", "."),
            output,
            git_cfg.get("branch", "main"),
            git_cfg.get("commit_prefix", "chore: update bestip"),
            token,
        ):
            logger.info("已推送到远程仓库")


def main():
    parser = argparse.ArgumentParser(description="定时从域名/URL 抓取公网 IP 并覆盖写入文件")
    parser.add_argument("--config", default=str(DEFAULT_CONFIG), help="配置文件路径")
    parser.add_argument("--once", action="store_true", help="只执行一次（适合配合 crontab / 任务计划程序）")
    parser.add_argument("--dry-run", action="store_true", help="只抓取并打印结果，不写文件、不推送")
    parser.add_argument("--interval", type=float, help="覆盖配置中的 interval_hours")
    args = parser.parse_args()

    config = json.loads(Path(args.config).read_text(encoding="utf-8"))
    setup_logging(config.get("log_file", "crawler.log"))
    interval_hours = args.interval or float(config.get("interval_hours", 4))

    if args.once:
        run_once(config, args.dry_run)
        return

    logger.info("定时模式启动，每 %.2f 小时执行一次，按 Ctrl+C 退出", interval_hours)
    while True:
        try:
            run_once(config, args.dry_run)
        except Exception as exc:
            logger.exception("本轮执行异常: %s", exc)
        time.sleep(interval_hours * 3600)


if __name__ == "__main__":
    main()
