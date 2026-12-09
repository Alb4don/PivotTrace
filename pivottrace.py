from __future__ import annotations

import asyncio
import base64
import hashlib
import ipaddress
import json
import logging
import os
import platform
import re
import socket
import sqlite3
import stat
import subprocess
import sys
import tempfile
import time
import unicodedata
import uuid
from abc import ABC, abstractmethod
from dataclasses import dataclass, field, asdict
from difflib import SequenceMatcher
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Any, Callable, ClassVar, Dict, Generic, Iterable, List, Optional, Sequence, Set, Tuple, Type, TypeVar, Union
from urllib.parse import urljoin, urlparse, urlsplit

TOOL_NAME = "PivotTrace"
TOOL_VERSION = "0.1.0"
SCHEMA_VERSION = 1
OUTPUT_SCHEMA_VERSION = 1
DEFAULT_DB_PATH = Path("pivottrace.sqlite3")
USERNAME_MAX_LEN = 64
USERNAME_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
MAX_DEPTH = 8
MAX_NODE_CAP = 5000
DEFAULT_CONFIDENCE_THRESHOLD = 0.55
MAX_RESPONSE_BYTES = 2 * 1024 * 1024
REQUEST_TIMEOUT = 15.0
RATE_LIMIT_PER_HOST_SECONDS = 0.5
MAX_VIOLATIONS = 8
BACKOFF_BASE = 2.0
MAX_BACKOFF = 30.0

try:
    import click
    import platformdirs
    import requests
    import urllib3
    from bs4 import BeautifulSoup
    from lxml import etree

    try:
        from cryptography.fernet import Fernet
        _HAS_FERNET = True
    except Exception:
        Fernet = None
        _HAS_FERNET = False

    try:
        import PyQt6
        from PyQt6.QtCore import QPointF, QRectF, Qt, QTimer
        from PyQt6.QtGui import QAction, QBrush, QColor, QFont, QImage, QPainter, QPen, QPolygonF
        from PyQt6.QtWidgets import (
            QApplication,
            QFileDialog,
            QGraphicsEllipseItem,
            QGraphicsItem,
            QGraphicsLineItem,
            QGraphicsScene,
            QGraphicsTextItem,
            QGraphicsView,
            QHBoxLayout,
            QLabel,
            QLineEdit,
            QMainWindow,
            QMessageBox,
            QPushButton,
            QSpinBox,
            QSplitter,
            QStatusBar,
            QVBoxLayout,
            QWidget,
            QToolBar,
        )
        _HAS_PYQT = True
    except Exception:
        _HAS_PYQT = False

    try:
        import maigret
        from maigret import search as maigret_search
        from maigret.sites import MaigretDatabase
        _HAS_MAIGRET = True
    except Exception:
        _HAS_MAIGRET = False

    try:
        import sherlock
        _HAS_SHERLOCK = False
    except Exception:
        _HAS_SHERLOCK = False

except Exception as exc:
    _SELF_CHECK_ERROR = exc
else:
    _SELF_CHECK_ERROR = None


def _self_check() -> None:
    if _SELF_CHECK_ERROR is not None:
        print(f"{TOOL_NAME}: missing or broken dependency: {_SELF_CHECK_ERROR}", file=sys.stderr)
        print("Install: pip install click platformdirs requests urllib3 beautifulsoup4 lxml cryptography PyQt6 maigret", file=sys.stderr)
        sys.exit(1)
    required_symbols = [
        ("click", "command"),
        ("platformdirs", "user_data_dir"),
        ("requests", "Session"),
        ("bs4", "BeautifulSoup"),
        ("lxml", "etree"),
    ]
    for mod_name, sym_name in required_symbols:
        mod = sys.modules.get(mod_name)
        if mod is None or not hasattr(mod, sym_name):
            print(f"{TOOL_NAME}: missing symbol {mod_name}.{sym_name}", file=sys.stderr)
            sys.exit(1)


T = TypeVar("T")


def _sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()


def _atomic_write(path: Path, data: bytes) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=".pivottrace-", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)
    finally:
        try:
            os.unlink(tmp)
        except FileNotFoundError:
            pass


def _safe_text(value: Any, max_len: int = 4096) -> str:
    text = str(value)
    text = unicodedata.normalize("NFKC", text)
    text = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", "", text)
    return text[:max_len]


def _sanitize_xml(value: str) -> str:
    return _safe_text(value, 8192).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;").replace("'", "&apos;")


def _canonical_url(url: str) -> Optional[str]:
    raw = (url or "").strip()
    if not raw:
        return None
    parsed = urlsplit(raw)
    if parsed.scheme.lower() not in ("http", "https"):
        return None
    host = (parsed.hostname or "").rstrip(".")
    if not host:
        return None
    path = re.sub(r"/+", "/", parsed.path or "/")
    if path != "/" and path.endswith("/"):
        path = path[:-1]
    return f"{parsed.scheme.lower()}://{host.lower()}{path}"


def _is_private_address(host: str) -> bool:
    try:
        infos = socket.getaddrinfo(host, None)
    except Exception:
        return True
    for info in infos:
        addr = info[4][0]
        try:
            ip = ipaddress.ip_address(addr)
        except ValueError:
            return True
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved:
            return True
    return False


def _validate_url(url: str) -> bool:
    parsed = urlsplit(url)
    if parsed.scheme.lower() not in ("http", "https"):
        return False
    host = parsed.hostname
    if not host:
        return False
    if _is_private_address(host):
        return False
    if len(url) > 2048:
        return False
    return True


def _validate_username(username: str) -> bool:
    if not username or len(username) > USERNAME_MAX_LEN:
        return False
    return bool(USERNAME_PATTERN.fullmatch(username))


def _validate_depth(depth: int, max_depth: int = MAX_DEPTH) -> bool:
    return isinstance(depth, int) and 1 <= depth <= max_depth


def _similarity(a: str, b: str) -> float:
    return SequenceMatcher(None, a.lower(), b.lower()).ratio()


_BANNER_FONT: Dict[str, List[str]] = {
    "A": [" ### ", "#   #", "#####", "#   #", "#   #"],
    "C": [" ####", "#    ", "#    ", "#    ", " ####"],
    "E": ["#####", "#    ", "#### ", "#    ", "#####"],
    "I": ["#####", "  #  ", "  #  ", "  #  ", "#####"],
    "O": [" ### ", "#   #", "#   #", "#   #", " ### "],
    "P": ["#### ", "#   #", "#### ", "#    ", "#    "],
    "R": ["#### ", "#   #", "#### ", "#  # ", "#   #"],
    "T": ["#####", "  #  ", "  #  ", "  #  ", "  #  "],
    "V": ["#   #", "#   #", "#   #", " # # ", "  #  "],
}


def _render_banner() -> str:
    rows: List[str] = ["" for _ in range(5)]
    for ch in TOOL_NAME.upper():
        glyph = _BANNER_FONT.get(ch, ["     " for _ in range(5)])
        for i in range(5):
            rows[i] += glyph[i] + " "
    return "\n".join(rows).rstrip()


def _show_banner(interactive: bool) -> None:
    art = _render_banner()
    click.echo(click.style(art, fg="cyan", bold=True))
    subtitle = (
        click.style(f"{TOOL_NAME} v{TOOL_VERSION}", fg="bright_white", bold=True)
        + click.style("  ·  ", fg="bright_black")
        + click.style("authorized use only", fg="yellow")
    )
    click.echo(subtitle)
    click.echo(click.style("Use only on accounts you own or are explicitly authorized to assess.", fg="bright_black"))
    if interactive and sys.stdin.isatty():
        try:
            click.prompt(
                click.style(f"Press Enter to launch {TOOL_NAME}", fg="bright_cyan"),
                default="",
                show_default=False,
                prompt_suffix=" ",
            )
        except (click.Abort, EOFError):
            click.echo("")
            sys.exit(0)


class SecurityEventLogger:
    def __init__(self, logger: logging.Logger) -> None:
        self._logger = logger

    def violation(self, reason: str, identifier: str = "") -> None:
        masked = identifier[:2] + "***" if identifier else ""
        self._logger.warning("security_event reason=%s identifier=%s", reason, masked)


class RateLimiter:
    def __init__(self) -> None:
        self._last: Dict[str, float] = {}

    def wait(self, host: str) -> None:
        now = time.monotonic()
        last = self._last.get(host, 0.0)
        delta = now - last
        if delta < RATE_LIMIT_PER_HOST_SECONDS:
            time.sleep(RATE_LIMIT_PER_HOST_SECONDS - delta)
        self._last[host] = time.monotonic()


class SafeSession:
    def __init__(self, timeout: float = REQUEST_TIMEOUT) -> None:
        self._session = requests.Session()
        self._session.max_redirects = 5
        self._timeout = timeout
        self._limiter = RateLimiter()

    def get(self, url: str) -> Optional[requests.Response]:
        if not _validate_url(url):
            return None
        host = urlsplit(url).hostname or ""
        self._limiter.wait(host)
        try:
            response = self._session.get(url, timeout=self._timeout, allow_redirects=True, stream=True, verify=True)
        except requests.RequestException:
            return None
        if response.url != url and not _validate_url(response.url):
            response.close()
            return None
        content_length = response.headers.get("Content-Length")
        if content_length and int(content_length) > MAX_RESPONSE_BYTES:
            response.close()
            return None
        chunks: List[bytes] = []
        total = 0
        try:
            for chunk in response.iter_content(8192):
                total += len(chunk)
                if total > MAX_RESPONSE_BYTES:
                    response.close()
                    return None
                chunks.append(chunk)
        finally:
            response.close()
        response._content = b"".join(chunks)
        return response


class Database:
    def __init__(self, path: Path) -> None:
        self.path = path
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(path))
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA foreign_keys=ON")
        self._init_schema()
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass

    def _init_schema(self) -> None:
        cur = self._conn.cursor()
        cur.execute("CREATE TABLE IF NOT EXISTS schema_version (version INTEGER NOT NULL)")
        row = cur.execute("SELECT version FROM schema_version").fetchone()
        if row is None:
            cur.execute("INSERT INTO schema_version (version) VALUES (?)", (SCHEMA_VERSION,))
        elif row[0] < SCHEMA_VERSION:
            cur.execute("UPDATE schema_version SET version=?", (SCHEMA_VERSION,))
        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS nodes (
                id TEXT PRIMARY KEY,
                username TEXT NOT NULL,
                url TEXT NOT NULL,
                platform TEXT NOT NULL,
                display_name TEXT,
                bio TEXT,
                confidence REAL NOT NULL,
                signals_json TEXT NOT NULL,
                depth INTEGER NOT NULL,
                created_at REAL NOT NULL
            )
            """
        )
        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS edges (
                source_id TEXT NOT NULL,
                target_id TEXT NOT NULL,
                pivot_type TEXT NOT NULL,
                pivot_value TEXT,
                depth INTEGER NOT NULL,
                PRIMARY KEY (source_id, target_id, pivot_type)
            )
            """
        )
        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS feedback (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                node_id TEXT NOT NULL,
                decision TEXT NOT NULL,
                signal_name TEXT NOT NULL,
                weight_delta REAL NOT NULL,
                created_at REAL NOT NULL
            )
            """
        )
        self._conn.commit()

    def add_node(self, node: "GraphNode") -> None:
        self._conn.execute(
            "INSERT OR REPLACE INTO nodes (id, username, url, platform, display_name, bio, confidence, signals_json, depth, created_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
            (
                node.id,
                node.username,
                node.url,
                node.platform,
                node.display_name,
                node.bio,
                node.confidence,
                json.dumps(node.signals, sort_keys=True),
                node.depth,
                time.time(),
            ),
        )
        self._conn.commit()

    def add_edge(self, edge: "GraphEdge") -> None:
        self._conn.execute(
            "INSERT OR REPLACE INTO edges (source_id, target_id, pivot_type, pivot_value, depth) VALUES (?,?,?,?,?)",
            (edge.source_id, edge.target_id, edge.pivot_type, edge.pivot_value, edge.depth),
        )
        self._conn.commit()

    def add_feedback(self, node_id: str, decision: str, signal_name: str, weight_delta: float) -> None:
        self._conn.execute(
            "INSERT INTO feedback (node_id, decision, signal_name, weight_delta, created_at) VALUES (?,?,?,?,?)",
            (node_id, decision, signal_name, weight_delta, time.time()),
        )
        self._conn.commit()

    def signal_weights(self) -> Dict[str, float]:
        rows = self._conn.execute(
            "SELECT signal_name, SUM(weight_delta) FROM feedback GROUP BY signal_name"
        ).fetchall()
        return {name: float(total) for name, total in rows}

    def close(self) -> None:
        self._conn.close()


@dataclass
class GraphNode:
    id: str
    username: str
    url: str
    platform: str
    display_name: Optional[str]
    bio: Optional[str]
    confidence: float
    signals: Dict[str, float]
    depth: int

    @staticmethod
    def make_id(platform: str, username: str) -> str:
        return _sha256_hex(f"{platform}:{username.lower()}")[:32]


@dataclass
class GraphEdge:
    source_id: str
    target_id: str
    pivot_type: str
    pivot_value: Optional[str]
    depth: int


@dataclass
class ExtractedIdentifier:
    kind: str
    value: str


@dataclass
class ExtractionResult:
    display_name: Optional[str]
    bio: Optional[str]
    outbound_urls: List[str]
    handles: List[str]


@dataclass
class Candidate:
    username: str
    platform: str
    url: str
    http_status: int
    confidence: float
    signals: Dict[str, float]
    display_name: Optional[str] = None
    bio: Optional[str] = None
    outbound_urls: List[str] = field(default_factory=list)
    handles: List[str] = field(default_factory=list)


class Extractor(ABC):
    @abstractmethod
    def extract(self, html: str, base_url: str) -> ExtractionResult:
        raise NotImplementedError


class HtmlExtractor(Extractor):
    def extract(self, html: str, base_url: str) -> ExtractionResult:
        soup = BeautifulSoup(html, "lxml")
        display_name = None
        bio = None
        outbound: List[str] = []
        handles: List[str] = []
        title = soup.find("title")
        if title and title.string:
            display_name = _safe_text(title.string, 256)
        meta_desc = soup.find("meta", attrs={"name": "description"})
        if meta_desc and meta_desc.get("content"):
            bio = _safe_text(meta_desc["content"], 1024)
        for a in soup.find_all("a", href=True):
            href = a["href"].strip()
            absolute = urljoin(base_url, href)
            canon = _canonical_url(absolute)
            if canon and _validate_url(canon):
                outbound.append(canon)
                parsed = urlsplit(canon)
                segments = [s for s in parsed.path.split("/") if s]
                if segments:
                    candidate_handle = segments[-1]
                    if _validate_username(candidate_handle):
                        handles.append(candidate_handle)
        return ExtractionResult(
            display_name=display_name,
            bio=bio,
            outbound_urls=sorted(set(outbound)),
            handles=sorted(set(handles)),
        )


class Scorer(ABC):
    @abstractmethod
    def score(self, candidate: Candidate, page_text: str, known_nodes: Sequence[GraphNode]) -> Tuple[float, Dict[str, float]]:
        raise NotImplementedError


class WeightedScorer(Scorer):
    DEFAULT_WEIGHTS: ClassVar[Dict[str, float]] = {
        "http_ok": 0.20,
        "title_match": 0.20,
        "body_match": 0.15,
        "name_similarity": 0.15,
        "link_reciprocity": 0.20,
        "cross_corroboration": 0.10,
    }

    def __init__(self, weights: Optional[Dict[str, float]] = None) -> None:
        self._weights = dict(self.DEFAULT_WEIGHTS)
        if weights:
            for key, value in weights.items():
                if key in self._weights:
                    self._weights[key] += value

    def score(self, candidate: Candidate, page_text: str, known_nodes: Sequence[GraphNode]) -> Tuple[float, Dict[str, float]]:
        signals: Dict[str, float] = {}
        signals["http_ok"] = 1.0 if 200 <= candidate.http_status < 300 else 0.0
        text_lower = page_text.lower()
        signals["title_match"] = 1.0 if candidate.username.lower() in (candidate.display_name or "").lower() else 0.0
        signals["body_match"] = 1.0 if candidate.username.lower() in text_lower else 0.0
        best_name = 0.0
        for node in known_nodes:
            if node.display_name and candidate.display_name:
                best_name = max(best_name, _similarity(node.display_name, candidate.display_name))
        signals["name_similarity"] = best_name
        reciprocity = 0.0
        if candidate.outbound_urls:
            for node in known_nodes:
                if node.url in candidate.outbound_urls:
                    reciprocity = 1.0
                    break
        signals["link_reciprocity"] = reciprocity
        cross = 0.0
        if candidate.handles and known_nodes:
            known_usernames = {n.username.lower() for n in known_nodes}
            cross = 1.0 if any(h.lower() in known_usernames for h in candidate.handles) else 0.0
        signals["cross_corroboration"] = cross
        total = 0.0
        for key, weight in self._weights.items():
            total += signals.get(key, 0.0) * weight
        return min(1.0, max(0.0, total)), signals


class EnumerationBackend(ABC):
    name: ClassVar[str]

    @abstractmethod
    async def enumerate(self, username: str) -> List[Candidate]:
        raise NotImplementedError


class MaigretBackend(EnumerationBackend):
    name = "maigret"

    def __init__(self, top_sites: int = 500) -> None:
        if not _HAS_MAIGRET:
            raise RuntimeError("Maigret is not installed")
        self._db = MaigretDatabase().load_from_path(
            str(Path(maigret.__file__).parent / "resources" / "data.json")
        )
        self._sites = self._db.ranked_sites_dict(top=top_sites)

    async def enumerate(self, username: str) -> List[Candidate]:
        results = await maigret_search(
            username=username,
            site_dict=self._sites,
            logger=logging.getLogger("maigret"),
            timeout=REQUEST_TIMEOUT,
            is_parsing_enabled=True,
        )
        candidates: List[Candidate] = []
        for site_name, result in results.items():
            status = result.get("status")
            if status is not None and hasattr(status, "is_found") and status.is_found():
                url = result.get("url_user")
                if not url:
                    continue
                candidates.append(
                    Candidate(
                        username=username,
                        platform=site_name,
                        url=url,
                        http_status=int(result.get("http_status", 200) or 200),
                        confidence=float(result.get("score", 0.6) or 0.6),
                        signals={},
                    )
                )
        return candidates


class SherlockBackend(EnumerationBackend):
    name = "sherlock"

    async def enumerate(self, username: str) -> List[Candidate]:
        cmd = [
            sys.executable,
            "-m",
            "sherlock",
            "--print-found",
            "--no-color",
            "--json",
            "-",
            username,
        ]
        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=180)
        except Exception:
            return []
        if proc.returncode != 0:
            return []
        try:
            payload = json.loads(stdout.decode("utf-8", "replace"))
        except Exception:
            return []
        candidates: List[Candidate] = []
        for item in payload if isinstance(payload, list) else payload.get("results", []):
            url = item.get("url_user") or item.get("site_url_user")
            if not url:
                continue
            candidates.append(
                Candidate(
                    username=username,
                    platform=item.get("site_name") or item.get("site", "unknown"),
                    url=url,
                    http_status=200,
                    confidence=0.6,
                    signals={},
                )
            )
        return candidates


class Exporter(ABC):
    name: ClassVar[str]

    @abstractmethod
    def export(self, nodes: Sequence[GraphNode], edges: Sequence[GraphEdge]) -> bytes:
        raise NotImplementedError


class JsonExporter(Exporter):
    name = "json"

    def export(self, nodes: Sequence[GraphNode], edges: Sequence[GraphEdge]) -> bytes:
        payload = {
            "schema_version": OUTPUT_SCHEMA_VERSION,
            "tool": TOOL_NAME,
            "nodes": [asdict(n) for n in nodes],
            "edges": [asdict(e) for e in edges],
        }
        return json.dumps(payload, indent=2, default=str).encode("utf-8")


class GraphMLExporter(Exporter):
    name = "graphml"

    def export(self, nodes: Sequence[GraphNode], edges: Sequence[GraphEdge]) -> bytes:
        lines: List[str] = []
        lines.append('<?xml version="1.0" encoding="UTF-8"?>')
        lines.append('<graphml xmlns="http://graphml.graphdrawing.org/xmlns">')
        lines.append('<key id="label" for="node" attr.name="label" attr.type="string"/>')
        lines.append('<key id="confidence" for="node" attr.name="confidence" attr.type="double"/>')
        lines.append('<key id="platform" for="node" attr.name="platform" attr.type="string"/>')
        lines.append('<key id="pivot_type" for="edge" attr.name="pivot_type" attr.type="string"/>')
        lines.append('<key id="depth" for="edge" attr.name="depth" attr.type="int"/>')
        lines.append('<graph edgedefault="directed">')
        for node in nodes:
            lines.append(f'<node id="{_sanitize_xml(node.id)}">')
            lines.append(f'<data key="label">{_sanitize_xml(node.username)}</data>')
            lines.append(f'<data key="platform">{_sanitize_xml(node.platform)}</data>')
            lines.append(f'<data key="confidence">{node.confidence:.4f}</data>')
            lines.append("</node>")
        for edge in edges:
            lines.append(
                f'<edge source="{_sanitize_xml(edge.source_id)}" target="{_sanitize_xml(edge.target_id)}">'
            )
            lines.append(f'<data key="pivot_type">{_sanitize_xml(edge.pivot_type)}</data>')
            lines.append(f'<data key="depth">{edge.depth}</data>')
            lines.append("</edge>")
        lines.append("</graph>")
        lines.append("</graphml>")
        return "\n".join(lines).encode("utf-8")


class Registry(Generic[T]):
    def __init__(self) -> None:
        self._items: Dict[str, Type[T]] = {}

    def register(self, name: str, cls: Type[T]) -> None:
        self._items[name] = cls

    def get(self, name: str) -> Type[T]:
        if name not in self._items:
            raise KeyError(name)
        return self._items[name]

    def names(self) -> List[str]:
        return sorted(self._items)


BACKEND_REGISTRY: Registry[EnumerationBackend] = Registry()
EXTRACTOR_REGISTRY: Registry[Extractor] = Registry()
SCORER_REGISTRY: Registry[Scorer] = Registry()
EXPORTER_REGISTRY: Registry[Exporter] = Registry()

BACKEND_REGISTRY.register("maigret", MaigretBackend)
BACKEND_REGISTRY.register("sherlock", SherlockBackend)
EXTRACTOR_REGISTRY.register("html", HtmlExtractor)
SCORER_REGISTRY.register("weighted", WeightedScorer)
EXPORTER_REGISTRY.register("json", JsonExporter)
EXPORTER_REGISTRY.register("graphml", GraphMLExporter)


class EnumerationEngine:
    def __init__(
        self,
        backend: EnumerationBackend,
        extractor: Extractor,
        scorer: Scorer,
        db: Database,
        max_depth: int = 3,
        node_cap: int = 200,
        threshold: float = DEFAULT_CONFIDENCE_THRESHOLD,
        session: Optional[SafeSession] = None,
    ) -> None:
        self._backend = backend
        self._extractor = extractor
        self._scorer = scorer
        self._db = db
        self._max_depth = max_depth
        self._node_cap = node_cap
        self._threshold = threshold
        self._session = session or SafeSession()
        self._visited: Set[str] = set()
        self._nodes: List[GraphNode] = []
        self._edges: List[GraphEdge] = []
        self._security = SecurityEventLogger(logging.getLogger("pivottrace.security"))

    async def run(self, seed: str) -> Tuple[List[GraphNode], List[GraphEdge]]:
        if not _validate_username(seed):
            self._security.violation("invalid_username", seed)
            raise ValueError("invalid username")
        queue: List[Tuple[str, int, Optional[str], Optional[str]]] = [(seed, 0, None, None)]
        while queue and len(self._nodes) < self._node_cap:
            current_username, depth, parent_id, pivot_type = queue.pop(0)
            if depth >= self._max_depth:
                continue
            if current_username.lower() in self._visited:
                continue
            self._visited.add(current_username.lower())
            try:
                candidates = await self._backend.enumerate(current_username)
            except Exception as exc:
                logging.getLogger("pivottrace.backend").error("backend_error error_id=%s", uuid.uuid4().hex[:8])
                continue
            for candidate in candidates[: self._node_cap - len(self._nodes)]:
                if not _validate_url(candidate.url):
                    continue
                page_text = ""
                if self._session:
                    response = self._session.get(candidate.url)
                    if response is None:
                        continue
                    page_text = response.text[:MAX_RESPONSE_BYTES]
                extracted = self._extractor.extract(page_text, candidate.url) if page_text else ExtractionResult(None, None, [], [])
                candidate.display_name = extracted.display_name
                candidate.bio = extracted.bio
                candidate.outbound_urls = extracted.outbound_urls
                candidate.handles = extracted.handles
                score, signals = self._scorer.score(candidate, page_text, self._nodes)
                candidate.confidence = score
                candidate.signals = signals
                if score < self._threshold:
                    continue
                node_id = GraphNode.make_id(candidate.platform, candidate.username)
                if any(n.id == node_id for n in self._nodes):
                    continue
                node = GraphNode(
                    id=node_id,
                    username=candidate.username,
                    url=candidate.url,
                    platform=candidate.platform,
                    display_name=candidate.display_name,
                    bio=candidate.bio,
                    confidence=score,
                    signals=signals,
                    depth=depth + 1,
                )
                self._nodes.append(node)
                self._db.add_node(node)
                if parent_id is not None:
                    edge = GraphEdge(
                        source_id=parent_id,
                        target_id=node.id,
                        pivot_type=pivot_type or "unknown",
                        pivot_value=current_username,
                        depth=depth + 1,
                    )
                    self._edges.append(edge)
                    self._db.add_edge(edge)
                for handle in extracted.handles:
                    if _validate_username(handle) and handle.lower() not in self._visited:
                        queue.append((handle, depth + 1, node.id, "handle"))
                for url in extracted.outbound_urls:
                    parsed = urlsplit(url)
                    segments = [s for s in parsed.path.split("/") if s]
                    if segments:
                        handle = segments[-1]
                        if _validate_username(handle) and handle.lower() not in self._visited:
                            queue.append((handle, depth + 1, node.id, "link"))
        return self._nodes, self._edges


class _PivotNodeItem(QGraphicsEllipseItem):
    def __init__(self, node: GraphNode, radius: float = 22.0) -> None:
        super().__init__(-radius, -radius, radius * 2, radius * 2)
        self.node = node
        color = QColor(40, 180, 120)
        if node.confidence < 0.7:
            color = QColor(220, 180, 60)
        if node.confidence < 0.55:
            color = QColor(200, 80, 80)
        self.setBrush(QBrush(color))
        self.setPen(QPen(QColor(20, 20, 20), 1.5))
        self.setFlag(QGraphicsItem.GraphicsItemFlag.ItemIsMovable, True)
        self.setToolTip(f"{node.username}\n{node.platform}\nconfidence={node.confidence:.2f}")


class _PivotEdgeItem(QGraphicsLineItem):
    def __init__(self, source: _PivotNodeItem, target: _PivotNodeItem, edge: GraphEdge) -> None:
        super().__init__()
        self.source = source
        self.target = target
        self.edge = edge
        self.setPen(QPen(QColor(150, 150, 150), 1.2))
        self.setToolTip(f"{edge.pivot_type} depth={edge.depth}")


class PivotGraphView(QGraphicsView):
    def __init__(self, parent: Optional[QWidget] = None) -> None:
        super().__init__(parent)
        self._scene = QGraphicsScene(self)
        self.setScene(self._scene)
        self.setRenderHint(QPainter.RenderHint.Antialiasing)
        self.setDragMode(QGraphicsView.DragMode.ScrollHandDrag)
        self.setBackgroundBrush(QBrush(QColor(18, 18, 24)))
        self._node_items: Dict[str, _PivotNodeItem] = {}
        self._edge_items: List[_PivotEdgeItem] = []

    def load_graph(self, nodes: Sequence[GraphNode], edges: Sequence[GraphEdge]) -> None:
        self._scene.clear()
        self._node_items.clear()
        self._edge_items.clear()
        for node in nodes:
            item = _PivotNodeItem(node)
            self._node_items[node.id] = item
            self._scene.addItem(item)
        for edge in edges:
            src = self._node_items.get(edge.source_id)
            dst = self._node_items.get(edge.target_id)
            if src and dst:
                item = _PivotEdgeItem(src, dst, edge)
                self._edge_items.append(item)
                self._scene.addItem(item)
        self._layout_force_directed()

    def _layout_force_directed(self, iterations: int = 120) -> None:
        items = list(self._node_items.values())
        if not items:
            return
        positions = {id(item): QPointF((i % 8) * 120.0, (i // 8) * 120.0) for i, item in enumerate(items)}
        for _ in range(iterations):
            forces = {id(item): QPointF(0, 0) for item in items}
            for i, a in enumerate(items):
                for b in items[i + 1:]:
                    delta = positions[id(a)] - positions[id(b)]
                    dist = max(1.0, (delta.x() ** 2 + delta.y() ** 2) ** 0.5)
                    repulse = 6000.0 / (dist ** 2)
                    direction = delta / dist
                    forces[id(a)] += direction * repulse
                    forces[id(b)] -= direction * repulse
            for item in self._edge_items:
                a = item.source
                b = item.target
                delta = positions[id(a)] - positions[id(b)]
                dist = max(1.0, (delta.x() ** 2 + delta.y() ** 2) ** 0.5)
                attract = (dist - 160.0) * 0.02
                direction = delta / dist
                forces[id(a)] -= direction * attract
                forces[id(b)] += direction * attract
            for item in items:
                f = forces[id(item)]
                pos = positions[id(item)]
                positions[id(item)] = QPointF(pos.x() + max(-10.0, min(10.0, f.x())), pos.y() + max(-10.0, min(10.0, f.y())))
            for item in items:
                item.setPos(positions[id(item)])
        for item in self._edge_items:
            item.setLine(
                item.source.pos().x(),
                item.source.pos().y(),
                item.target.pos().x(),
                item.target.pos().y(),
            )


class MainWindow(QMainWindow):
    def __init__(self) -> None:
        super().__init__()
        self.setWindowTitle(TOOL_NAME)
        self.resize(1200, 800)
        self._view = PivotGraphView()
        self.setCentralWidget(self._view)
        toolbar = QToolBar("Main")
        self.addToolBar(toolbar)
        export_action = QAction("Export PNG", self)
        export_action.triggered.connect(self._export_png)
        toolbar.addAction(export_action)
        self.setStatusBar(QStatusBar())

    def load(self, nodes: Sequence[GraphNode], edges: Sequence[GraphEdge]) -> None:
        self._view.load_graph(nodes, edges)

    def _export_png(self) -> None:
        path, _ = QFileDialog.getSaveFileName(self, "Export PNG", str(Path.home() / "pivottrace.png"), "PNG (*.png)")
        if not path:
            return
        rect = self._view.scene().itemsBoundingRect()
        image = QImage(int(rect.width()) + 100, int(rect.height()) + 100, QImage.Format.Format_ARGB32)
        image.fill(QColor(18, 18, 24))
        painter = QPainter(image)
        self._view.scene().render(painter)
        painter.end()
        image.save(path)


def _configure_logging() -> logging.Logger:
    base = Path(platformdirs.user_data_dir(TOOL_NAME, TOOL_NAME))
    base.mkdir(parents=True, exist_ok=True)
    log_path = base / "pivottrace.log"
    handler = RotatingFileHandler(log_path, maxBytes=2_000_000, backupCount=3, encoding="utf-8")
    formatter = logging.Formatter("%(asctime)s %(levelname)s %(name)s %(message)s")
    handler.setFormatter(formatter)
    root = logging.getLogger("pivottrace")
    root.setLevel(logging.INFO)
    root.addHandler(handler)
    return root


def _run_cli(
    username: str,
    depth: int,
    output_format: str,
    output: Path,
    backend_name: str,
    threshold: float,
    node_cap: int,
) -> None:
    _self_check()
    logger = _configure_logging()
    if not _validate_username(username):
        raise click.BadParameter("invalid username")
    if not _validate_depth(depth):
        raise click.BadParameter("invalid depth")
    if backend_name not in BACKEND_REGISTRY.names():
        raise click.BadParameter(f"unknown backend {backend_name}")
    db = Database(DEFAULT_DB_PATH)
    try:
        backend_cls = BACKEND_REGISTRY.get(backend_name)
        backend = backend_cls()
        extractor = EXTRACTOR_REGISTRY.get("html")()
        scorer = SCORER_REGISTRY.get("weighted")(db.signal_weights())
        engine = EnumerationEngine(
            backend=backend,
            extractor=extractor,
            scorer=scorer,
            db=db,
            max_depth=depth,
            node_cap=node_cap,
            threshold=threshold,
        )
        nodes, edges = asyncio.run(engine.run(username))
        exporter = EXPORTER_REGISTRY.get(output_format)()
        data = exporter.export(nodes, edges)
        _atomic_write(output, data)
        click.echo(f"{TOOL_NAME}: exported {len(nodes)} nodes and {len(edges)} edges to {output}")
    finally:
        db.close()


@click.command()
@click.option("--username", required=True, help="Seed username")
@click.option("--depth", default=3, type=int, show_default=True)
@click.option("--format", "output_format", type=click.Choice(["json", "graphml"]), default="json")
@click.option("--output", type=click.Path(dir_okay=False, path_type=Path), default=Path("pivottrace.json"))
@click.option("--backend", "backend_name", type=click.Choice(["maigret", "sherlock"]), default="maigret")
@click.option("--threshold", default=DEFAULT_CONFIDENCE_THRESHOLD, type=float)
@click.option("--node-cap", default=200, type=int)
@click.option("--no-banner", is_flag=True, help=f"Suppress the interactive {TOOL_NAME} banner")
@click.option("--gui", is_flag=True, help="Launch GUI after export")
def cli(
    username: str,
    depth: int,
    output_format: str,
    output: Path,
    backend_name: str,
    threshold: float,
    node_cap: int,
    no_banner: bool,
    gui: bool,
) -> None:
    _self_check()
    if not no_banner:
        _show_banner(interactive=True)
    _run_cli(username, depth, output_format, output, backend_name, threshold, node_cap)
    if gui:
        if not _HAS_PYQT:
            click.echo("PyQt6 is not available", err=True)
            return
        app = QApplication(sys.argv)
        window = MainWindow()
        db = Database(DEFAULT_DB_PATH)
        try:
            node_rows = db._conn.execute(
                "SELECT id, username, url, platform, display_name, bio, confidence, signals_json, depth FROM nodes"
            ).fetchall()
            edge_rows = db._conn.execute(
                "SELECT source_id, target_id, pivot_type, pivot_value, depth FROM edges"
            ).fetchall()
            nodes = [
                GraphNode(
                    id=r[0],
                    username=r[1],
                    url=r[2],
                    platform=r[3],
                    display_name=r[4],
                    bio=r[5],
                    confidence=r[6],
                    signals=json.loads(r[7]),
                    depth=r[8],
                )
                for r in node_rows
            ]
            edges = [
                GraphEdge(
                    source_id=r[0],
                    target_id=r[1],
                    pivot_type=r[2],
                    pivot_value=r[3],
                    depth=r[4],
                )
                for r in edge_rows
            ]
        finally:
            db.close()
        window.load(nodes, edges)
        window.show()
        sys.exit(app.exec())


def _run_gui() -> None:
    if not _HAS_PYQT:
        print(f"{TOOL_NAME}: PyQt6 is not installed", file=sys.stderr)
        sys.exit(1)
    app = QApplication(sys.argv)
    window = MainWindow()
    window.show()
    sys.exit(app.exec())


if __name__ == "__main__":
    cli()
