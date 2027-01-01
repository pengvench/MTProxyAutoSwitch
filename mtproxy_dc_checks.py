"""Проверки MTProto-прокси и узлов через дата-центры Telegram.

Портировано из SubGenerator (checkers/telegram_pro.py + checkers/route.py +
checkers/base.py) и эталонной реализации tdlib (td/mtproto/TlsInit.cpp +
TcpTransport.cpp). DPI-проверки (checkers/dpi*.py, zapret.py) сознательно
НЕ переносятся.

Что умеет модуль:

1. **TCP-ping до DC Telegram** — MTProto-запрос req_pq_multi (работает без
   auth key) с проверкой эха nonce в resPQ: честный RTT до дата-центра через
   прокси. Серия замеров -> avg/p95/min/max/jitter/loss (система route.py).
2. **Проверка через DC Telegram** — MTProto-обмен req_pq -> resPQ подтверждает,
   что транспортный слой MTProto живой и DC отвечает (система telegram_pro.py).
3. **Туннель к MTProto-прокси собственного производства** — поддерживает все
   типы секретов: plain (obfuscated2/intermediate), dd (random padding) и
   ee (FakeTLS с HMAC-подписью ClientHello по спецификации tdlib/mtg).
   Telethon ee-секреты не умеет вовсе, поэтому без этого туннеля FakeTLS-прокси
   (например, весь список cyb-portal type=fakettls) считались бы недоступными.
4. **Загрузка данных в инфраструктуру Telegram** — POST 4 МБ на
   api.telegram.org с замером скорости (для SOCKS5-прокси и sing-box узлов).
5. **telegram_score (0..100)** — взвешенная сумма компонентов
   (connect 0.30 / auth 0.30 / upload-media 0.40), как в SubGenerator.

Всё синхронное (чистые сокеты) — вызывается из потоков/executor'ов.
"""

from __future__ import annotations

import hashlib
import hmac as hmac_module
import ipaddress
import os
import random as python_random
import secrets
import socket
import ssl
import struct
import time
from dataclasses import dataclass, field
from typing import Sequence

from telethon.crypto import AESModeCTR

# ---------------------------------------------------------------------------
# DC Telegram (список как в SubGenerator checkers/telegram_pro.py).
# ---------------------------------------------------------------------------

# (dc_id, host, port). dc_id нужен для obfuscated2-заголовка MTProto-прокси:
# прокси сам подключается к выбранному дата-центру.
TELEGRAM_MT_PROTO_DCS: tuple[tuple[int, str, int], ...] = (
    (1, "149.154.175.50", 443),    # DC1
    (2, "149.154.167.50", 443),    # DC2
    (3, "149.154.175.100", 443),   # DC3
    (4, "149.154.167.91", 443),    # DC4
    (5, "91.108.56.130", 443),     # DC5
)

# Хост приёма данных Telegram-инфраструктурой (Bot API): POST «загрузки файла»
# без реального бота измеряет пропускную способность выгрузки.
TELEGRAM_UPLOAD_HOST = "api.telegram.org"
TELEGRAM_UPLOAD_PATH = "/file/bot0/sendDocument"
TG_UPLOAD_BYTES = 4 * 1024 * 1024        # 4 МБ «загрузка файла»
TG_UPLOAD_SAMPLE_SEC = 3.0               # окно замера скорости
TG_GOOD_KBPS = 2048.0                    # порог «хорошего» Telegram (КБ/с)
TG_UPLOAD_MIN_KBPS = TG_GOOD_KBPS * 0.25  # минимум для upload-компонента (512 КБ/с)

# Веса компонентов telegram_score (сумма = 1.0), как в SubGenerator.
TG_WEIGHTS = {"connect": 0.30, "auth": 0.30, "upload": 0.40}
TG_MIN_SCORE = 60.0

# Таймауты проверки DC.
TG_DC_TIMEOUT = 5.0
TG_DC_CONNECT_ATTEMPTS = len(TELEGRAM_MT_PROTO_DCS)

# Пороги стабильности маршрута (система route.py из SubGenerator).
ROUTE_PROBES = 10                 # число замеров RTT в серии
ROUTE_MAX_LOSS = 0.05             # 5% потерь
ROUTE_MAX_AVG_MS = 500.0
ROUTE_MAX_P95_MS = 800.0
ROUTE_MAX_JITTER_MS = 80.0

# Константы MTProto (транспортный уровень, auth key не нужен).
MTPROTO_REQ_PQ = 0x60469778        # req_pq(nonce)
MTPROTO_REQ_PQ_MULTI = 0xBE7E8EF1  # req_pq_multi(nonce) — «пинг» до DC
MTPROTO_RES_PQ = 0x05162463        # resPQ — ответ сервера


# ---------------------------------------------------------------------------
# MTProto-сообщения транспортного уровня (без auth key).
# ---------------------------------------------------------------------------


def _message_id() -> int:
    return int(time.time() * (2 ** 32)) & ~7


def build_req_pq_multi_message() -> tuple[bytes, bytes]:
    """req_pq_multi + случайный nonce. Возвращает (сообщение, nonce).

    DC отвечает resPQ с тем же nonce — двойная проверка: и то, что это
    настоящий Telegram DC, и то, что ответ соответствует запросу.
    """
    nonce = secrets.randbits(127).to_bytes(16, "little", signed=True)
    body = struct.pack("<I", MTPROTO_REQ_PQ_MULTI) + nonce
    return struct.pack("<qqi", 0, _message_id(), len(body)) + body, nonce


def build_req_pq_message() -> tuple[bytes, bytes]:
    """req_pq + nonce (транспортная «авторизация» req_pq -> resPQ)."""
    nonce = secrets.randbits(127).to_bytes(16, "little", signed=True)
    body = struct.pack("<I", MTPROTO_REQ_PQ) + nonce
    return struct.pack("<qqi", 0, _message_id(), len(body)) + body, nonce


def parse_respq(payload: bytes, nonce: bytes) -> bool:
    """Проверить, что payload — валидный resPQ с эхом нашего nonce.

    Формат MTProto-сообщения: auth_key_id(8) + message_id(8) + length(4) +
    body(constructor(4) + ...). Для resPQ auth_key_id = 0.
    """
    if len(payload) < 24 or payload[:8] != b"\x00" * 8:
        return False
    try:
        body_len = struct.unpack("<i", payload[16:20])[0]
    except struct.error:
        return False
    if body_len <= 0 or 20 + body_len > len(payload):
        return False
    body = payload[20:20 + body_len]
    if len(body) < 4:
        return False
    return struct.unpack("<I", body[:4])[0] == MTPROTO_RES_PQ and nonce in body


def looks_like_respq(payload: bytes) -> bool:
    """resPQ без проверки nonce (для случаев, когда nonce неизвестен)."""
    if len(payload) < 24 or payload[:8] != b"\x00" * 8:
        return False
    try:
        body_len = struct.unpack("<i", payload[16:20])[0]
    except struct.error:
        return False
    if body_len <= 0 or 20 + body_len > len(payload):
        return False
    body = payload[20:20 + body_len]
    return len(body) >= 4 and struct.unpack("<I", body[:4])[0] == MTPROTO_RES_PQ


# ---------------------------------------------------------------------------
# Кадрирование MTProto-транспорта (intermediate / padded intermediate).
# ---------------------------------------------------------------------------


def intermediate_encode_frame(message: bytes, with_padding: bool) -> bytes:
    """Кадр intermediate: int32 LE длина + данные (+ 0..15 байт паддинга)."""
    padding = os.urandom(os.urandom(1)[0] % 16) if with_padding else b""
    data = message + padding
    return struct.pack("<i", len(data)) + data


def intermediate_parse_frames(buffer: bytes) -> list[bytes]:
    """Разобрать все ПОЛНЫЕ intermediate-кадры из буфера."""
    frames: list[bytes] = []
    pos = 0
    while pos + 4 <= len(buffer):
        length = struct.unpack("<i", buffer[pos:pos + 4])[0]
        if length < 0 or length > 16 * 1024 * 1024:
            break
        if pos + 4 + length > len(buffer):
            break
        frames.append(buffer[pos + 4:pos + 4 + length])
        pos += 4 + length
    return frames


def abridged_encode_frame(message: bytes) -> bytes:
    """Кадр abridged (для прямых соединений с DC через SOCKS5)."""
    length = len(message) >> 2
    if length < 127:
        return struct.pack("B", length) + message
    return b"\x7f" + length.to_bytes(3, "little") + message


def abridged_read_packet(sock: socket.socket, timeout: float) -> bytes:
    """Прочитать один abridged-кадр (для прямых соединений с DC)."""
    sock.settimeout(timeout)
    first = _recv_exact(sock, 1)
    if not first:
        return b""
    length = first[0]
    if length >= 127:
        extra = _recv_exact(sock, 3)
        if len(extra) < 3:
            return b""
        length = int.from_bytes(extra + b"\0", "little")
    return _recv_exact(sock, length << 2)


def _recv_exact(sock: socket.socket, size: int) -> bytes:
    chunks = []
    remaining = size
    while remaining > 0:
        chunk = sock.recv(remaining)
        if not chunk:
            break
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


# ---------------------------------------------------------------------------
# FakeTLS (ee-секреты): ClientHello по спецификации tdlib/mtg.
# ---------------------------------------------------------------------------

# «GREASE»-значения TLS (RFC 8701): byte = (rand & 0xF0) + 0x0A.
class _Grease:
    def __init__(self, size: int = 7) -> None:
        values = [(os.urandom(1)[0] & 0xF0) + 0x0A for _ in range(size)]
        for i in range(1, size):
            if values[i] == values[i - 1]:
                values[i] ^= 0x10
        self._values = values

    def pair(self, index: int) -> bytes:
        value = self._values[index]
        return bytes([value, value])


_P25519 = 2 ** 255 - 19


def _curve_y2(x: int) -> int:
    return (x * x * x + 486662 * x * x + x) % _P25519


def _x25519_fake_key() -> bytes:
    """Валидная u-координата curve25519 (как Op::key в tdlib).

    Генерирует ключ, неотличимый от настоящего x25519-ключа: TDLib делает
    выборку до квадратичной вычетливости и три «удвоения» точки — иначе
    фейковые ключи легко отличались бы статистически.
    """
    for _ in range(64):
        candidate = bytearray(os.urandom(32))
        candidate[31] &= 0x7F
        x = int.from_bytes(candidate, "little")
        if pow(_curve_y2(x), (_P25519 - 1) // 2, _P25519) != 1:
            continue
        for _ in range(3):
            numerator = ((x * x - 1) % _P25519) ** 2 % _P25519
            denominator = (4 * _curve_y2(x)) % _P25519
            x = numerator * pow(denominator, _P25519 - 2, _P25519) % _P25519
        return x.to_bytes(32, "little")
    return os.urandom(32)


def _ml_kem768_fake_key() -> bytes:
    """Фейковый ключ ML-KEM768 (порт Op::ml_kem_768_key из tdlib)."""
    out = bytearray()
    for _ in range(384):
        a = int.from_bytes(os.urandom(4), "little") % 3329
        b = int.from_bytes(os.urandom(4), "little") % 3329
        out += bytes([(a & 255), ((a >> 8) + ((b & 15) << 4)) & 255, b >> 4])
    out += os.urandom(32)
    return bytes(out)


def build_faketls_client_hello(secret: bytes, domain: str) -> bytes:
    """ClientHello для FakeTLS-прокси: random = 32 нуля (подписывается HMAC).

    Структура повторяет tdlib TlsInit.cpp: GREASE, расширения в случайном
    порядке, TLS 1.3 расширения, key_share с ML-KEM768 + x25519, ECH-подобный
    хвост, паддинг до 517 байт. Прокси (mtg/официальный MTProxy) строго
    валидируют «похожесть» на клиента Telegram — минималистичный hello
    уходит в cloak-редирект на реальный сайт.
    """
    grease = _Grease()
    exts: list[bytes] = []
    # SNI: type(2) + ext_len(2) + list_len(2) + name_type(1) + host_len(2) + host
    host = domain.encode("ascii")[:182]
    sni = bytearray(b"\x00\x00\x00\x00\x00\x00\x00\x00\x00" + host)
    sni[2:4] = struct.pack(">H", len(host) + 5)
    sni[4:6] = struct.pack(">H", len(host) + 3)
    sni[6] = 0
    sni[7:9] = struct.pack(">H", len(host))
    exts.append(bytes(sni))
    # status_request
    exts.append(bytes.fromhex("000500050100000000"))
    # supported_groups (с GREASE-группой внутри)
    exts.append(bytes.fromhex("000a000c000a") + grease.pair(4) + bytes.fromhex("11ec001d00170018"))
    # ec_point_formats
    exts.append(bytes.fromhex("000b00020100"))
    # signature_algorithms
    exts.append(bytes.fromhex("000d00180016" "09040905090604030804040105030805050108060601"))
    # ALPN
    exts.append(bytes.fromhex("0010000e000c") + b"\x02h2\x08http/1.1")
    # signed_certificate_timestamp
    exts.append(bytes.fromhex("00120000"))
    # extended_master_secret
    exts.append(bytes.fromhex("00170000"))
    # compress_certificate
    exts.append(bytes.fromhex("001b0003020002"))
    # session_ticket
    exts.append(bytes.fromhex("00230000"))
    # supported_versions (TLS 1.3 + GREASE)
    exts.append(bytes.fromhex("002b000706") + grease.pair(6) + bytes.fromhex("03040303"))
    # psk_key_exchange_modes
    exts.append(bytes.fromhex("002d00020101"))
    # key_share: GREASE-группа + X25519MLKEM768 (1184+32) + x25519 (32)
    ks = bytearray(bytes.fromhex("003304ef04ed") + grease.pair(4) + bytes.fromhex("000100" "11ec" "04c0"))
    ks += _ml_kem768_fake_key()
    ks += _x25519_fake_key()
    ks += bytes.fromhex("001d0020")
    ks += _x25519_fake_key()
    exts.append(bytes(ks))
    # ALPS
    exts.append(bytes.fromhex("44cd0005000302") + b"h2")
    # ECH-подобное расширение (fe0d)
    ech_len = python_random.randint(0, 3) * 32 + 144
    ech = bytearray(bytes.fromhex("fe0d") + b"\x00\x00" + bytes.fromhex("0000010001") + os.urandom(1)
                    + bytes.fromhex("0020") + _x25519_fake_key() + b"\x00\x00" + os.urandom(ech_len))
    ech[16:18] = struct.pack(">H", ech_len)
    ech[2:4] = struct.pack(">H", len(ech) - 4)
    exts.append(bytes(ech))
    # renegotiation_info
    exts.append(bytes.fromhex("ff010001") + b"\x00")

    python_random.shuffle(exts)

    body = bytearray()
    body += b"\x16\x03\x01"
    record_len_at = len(body)
    body += b"\x00\x00"
    body += b"\x01\x00"
    handshake_len_at = len(body)
    body += b"\x00\x00"
    body += b"\x03\x03"
    body += b"\x00" * 32                 # random — нули, заменяется HMAC
    body += b"\x20" + os.urandom(32)     # session_id (32 случайных, как tdlib)
    body += b"\x00\x20"                  # cipher suites length = 32
    body += grease.pair(0)
    body += bytes.fromhex("130113021303c02bc02fc02cc030cca9cca8c013c014009c009d002f0035")
    body += b"\x01\x00"                  # compression methods
    ext_len_at = len(body)
    body += b"\x00\x00"
    body += grease.pair(2)
    body += b"\x00\x00"
    for ext in exts:
        body += ext
    body += grease.pair(3)
    body += b"\x00\x01\x00"
    # padding до 517 байт (расширение 0x0015)
    if len(body) < 513:
        pad = 513 - len(body)
        body += bytes.fromhex("0015")
        pad_len_at = len(body)
        body += b"\x00\x00"
        body += b"\x00" * pad
        body[pad_len_at:pad_len_at + 2] = struct.pack(">H", pad)
    # заполнение длин
    body[ext_len_at:ext_len_at + 2] = struct.pack(">H", len(body) - ext_len_at - 2)
    body[handshake_len_at:handshake_len_at + 2] = struct.pack(">H", len(body) - handshake_len_at - 2)
    body[record_len_at:record_len_at + 2] = struct.pack(">H", len(body) - record_len_at - 2)
    return bytes(body)


def sign_faketls_hello(hello: bytes, secret: bytes, unix_time: int | None = None) -> tuple[bytes, bytes]:
    """Подписать hello: random := HMAC-SHA256(secret, hello) ^ time.

    Младшие 4 байта random XOR-ятся с LE-int32 меткой времени (анти-реплей).
    Возвращает (подписанный hello, random). Сервер проверяет:
    HMAC(secret, hello_c_zero_random) XOR random == нули + timestamp.
    """
    if unix_time is None:
        unix_time = int(time.time())
    digest = bytearray(hmac_module.new(secret, hello, hashlib.sha256).digest())
    old = struct.unpack("<i", bytes(digest[28:32]))[0]
    digest[28:32] = struct.pack("<i", old ^ int(unix_time))
    signed = hello[:11] + bytes(digest) + hello[43:]
    return signed, bytes(digest)


def verify_faketls_response(response: bytes, client_random: bytes, secret: bytes) -> bool:
    """Проверить HMAC ответа сервера (ServerHello + CCS + noise-запись).

    server_random (offset 11) = HMAC(secret, client_random || response
    c обнулённым random). Доказывает, что отвечающий знает секрет прокси.
    """
    if len(response) < 44:
        return False
    check = bytearray(response)
    server_random = bytes(check[11:43])
    if server_random == b"\x00" * 32:
        return False
    check[11:43] = b"\x00" * 32
    expect = hmac_module.new(secret, client_random + bytes(check), hashlib.sha256).digest()
    return hmac_module.compare_digest(expect, server_random)


# ---------------------------------------------------------------------------
# obfuscated2-туннель (клиент MTProto-прокси; протокол tdlib/mtg/telethon).
# ---------------------------------------------------------------------------

# connection type (байты 56..60 заголовка): padded intermediate (dd) или
# intermediate (ee). FakeTLS-прокси (mtg) принимают только dddddddd.
_CONN_TYPE_PADDED = bytes.fromhex("dddddddd")
_CONN_TYPE_INTERMEDIATE = bytes.fromhex("eeeeeeee")


class Obfuscated2Stream:
    """AES-CTR обфускация потока MTProto поверх TCP.

    Заголовок 64 байта: 8 шума + 32 ключа + 16 IV + 4 connection type +
    2 dc_id (LE int16) + 2 шума. Ключи: sha256(key || secret) в обе стороны,
    приёмная — от развёрнутого заголовка (как в tdlib/telethon/mtg).
    """

    def __init__(self, secret16: bytes, dc_id: int, with_padding: bool) -> None:
        self._with_padding = bool(with_padding)
        frame = bytearray(os.urandom(64))
        frame[56:60] = _CONN_TYPE_PADDED if self._with_padding else _CONN_TYPE_INTERMEDIATE
        frame[60:62] = struct.pack("<h", int(dc_id))
        send_key = hashlib.sha256(bytes(frame[8:40]) + secret16).digest()
        send_iv = bytes(frame[40:56])
        reversed_frame = bytes(frame[8:56])[::-1]
        recv_key = hashlib.sha256(reversed_frame[:32] + secret16).digest()
        recv_iv = reversed_frame[32:48]
        self._send = AESModeCTR(send_key, send_iv)
        self._recv = AESModeCTR(recv_key, recv_iv)
        encrypted = bytearray(self._send.encrypt(bytes(frame)))
        encrypted[8:56] = frame[8:56]  # ключ/IV остаются открытыми (как mtg)
        self.header = bytes(encrypted)

    def send_packet(self, sock: socket.socket, message: bytes) -> None:
        payload = self._send.encrypt(intermediate_encode_frame(message, self._with_padding))
        sock.sendall(payload)

    def decrypt(self, data: bytes) -> bytes:
        return self._recv.encrypt(data)


# ---------------------------------------------------------------------------
# Туннель к MTProto-прокси (plain / dd / ee) до выбранного DC.
# ---------------------------------------------------------------------------


def parse_mtproxy_secret(secret_hex: str) -> tuple[str, bytes, str]:
    """Разобрать секрет MTProto-прокси.

    Возвращает (тип, 16 байт секрета, домен):
    - 'ee'  — FakeTLS (ee + 16 байт + hex-домен, опционально);
    - 'dd'  — random padding (dd + 16 байт);
    - 'plain' — классический obfuscated2 (16 байт).
    """
    raw = bytes.fromhex(secret_hex)
    if not raw:
        return "plain", b"", ""
    if raw[0] == 0xEE and len(raw) >= 17:
        domain = ""
        try:
            domain = raw[17:].decode("ascii")
        except UnicodeDecodeError:
            domain = ""
        return "ee", raw[1:17], domain
    if raw[0] == 0xDD and len(raw) >= 17:
        return "dd", raw[1:17], ""
    return "plain", raw[:16], ""


def _recv_tls_record(sock: socket.socket, timeout: float) -> tuple[int, bytes] | None:
    """Прочитать одну TLS-запись: (тип, payload) или None."""
    sock.settimeout(timeout)
    header = _recv_exact(sock, 5)
    if len(header) < 5:
        return None
    rtype = header[0]
    length = int.from_bytes(header[3:5], "big")
    if length > 16 * 1024 + 64:
        return None
    payload = _recv_exact(sock, length)
    if len(payload) < length:
        return None
    return rtype, payload


def _recv_exact_deadline(sock: socket.socket, size: int, deadline: float) -> bytes:
    out = b""
    while len(out) < size:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("deadline exceeded")
        sock.settimeout(max(0.05, remaining))
        chunk = sock.recv(size - len(out))
        if not chunk:
            raise ConnectionError("socket closed")
        out += chunk
    return out


class MtprotoProxyTunnel:
    """Открытый туннель до DC через MTProto-прокси (plain/dd/ee).

    Через туннель можно слать MTProto-сообщения транспортного уровня
    (req_pq_multi «пинг», req_pq «авторизация») и замерять RTT.
    """

    def __init__(self, host: str, port: int, secret_hex: str, dc_id: int, timeout: float) -> None:
        self.host = host
        self.port = int(port)
        self.secret_hex = secret_hex
        self.dc_id = int(dc_id)
        self.timeout = float(timeout)
        self.kind, self.secret16, self.domain = parse_mtproxy_secret(secret_hex)
        if len(self.secret16) != 16:
            raise ValueError("bad mtproxy secret")
        self._sock: socket.socket | None = None
        self._obf: Obfuscated2Stream | None = None
        # Стриминг-дешифрация: AES-CTR расшифровывает поток строго последовательно,
        # каждый сырой байт должен пройти через decryptor ровно один раз.
        self._decrypted = b""

    # -- жизненный цикл ----------------------------------------------------

    def open(self) -> bool:
        """Установить туннель: TCP + (FakeTLS handshake | obfuscated2 header)."""
        try:
            sock = socket.create_connection((self.host, self.port), timeout=self.timeout)
        except OSError:
            return False
        try:
            sock.settimeout(self.timeout)
            with_padding = self.kind in ("dd", "ee")
            self._obf = Obfuscated2Stream(self.secret16, self.dc_id, with_padding)
            if self.kind == "ee":
                if not self._faketls_handshake(sock):
                    sock.close()
                    return False
                # Первая запись клиента: CCS + app-data(obf2 заголовок), как tdlib
                payload = self._obf.header
                record = bytes.fromhex("170303") + struct.pack(">H", len(payload)) + payload
                ccs = bytes.fromhex("140303000101")
                sock.sendall(ccs + record)
            else:
                # plain/dd: заголовок obfuscated2 прямо в TCP-поток
                sock.sendall(self._obf.header)
            self._decrypted = b""
            self._sock = sock
            return True
        except (OSError, ValueError):
            with _suppress():
                sock.close()
            return False

    def _faketls_handshake(self, sock: socket.socket) -> bool:
        """FakeTLS-хендшейк по tdlib: hello с HMAC, разбор и проверка ответа."""
        domain = self.domain or "www.cloudflare.com"
        hello = build_faketls_client_hello(self.secret16, domain)
        signed, client_random = sign_faketls_hello(hello, self.secret16)
        sock.sendall(signed)
        # Ответ: [16 03 03 + u16 len + ServerHello][14 03 03 00 01 01][17 03 03 + u16 len + noise]
        deadline = time.monotonic() + self.timeout
        try:
            header = _recv_exact_deadline(sock, 3, deadline)
            if header[:3] != b"\x16\x03\x03":
                return False
            sh_len = struct.unpack(">H", _recv_exact_deadline(sock, 2, deadline))[0]
            server_hello = _recv_exact_deadline(sock, sh_len, deadline)
            prefix = _recv_exact_deadline(sock, 9, deadline)
            if prefix != bytes.fromhex("140303000101170303"):
                return False
            noise_len = struct.unpack(">H", _recv_exact_deadline(sock, 2, deadline))[0]
            noise = _recv_exact_deadline(sock, noise_len, deadline)
            response = (
                header + struct.pack(">H", sh_len) + server_hello
                + prefix + struct.pack(">H", noise_len) + noise
            )
            return verify_faketls_response(response, client_random, self.secret16)
        except (TimeoutError, ConnectionError, OSError, struct.error):
            return False

    def close(self) -> None:
        sock, self._sock = self._sock, None
        if sock is not None:
            with _suppress():
                sock.close()

    def __enter__(self) -> "MtprotoProxyTunnel":
        return self

    def __exit__(self, *exc_info) -> None:
        self.close()

    # -- обмен сообщениями ---------------------------------------------------

    def send_message(self, message: bytes) -> bool:
        if self._sock is None or self._obf is None:
            return False
        try:
            if self.kind == "ee":
                payload = self._obf._send.encrypt(intermediate_encode_frame(message, True))
                record = bytes.fromhex("170303") + struct.pack(">H", len(payload)) + payload
                self._sock.sendall(record)
            else:
                self._obf.send_packet(self._sock, message)
            return True
        except OSError:
            return False

    def read_message(self, timeout: float | None = None) -> bytes | None:
        """Прочитать следующее MTProto-сообщение (один intermediate-кадр)."""
        if self._sock is None or self._obf is None:
            return None
        timeout = self.timeout if timeout is None else float(timeout)
        deadline = time.monotonic() + timeout
        try:
            while True:
                frames = intermediate_parse_frames(self._decrypted)
                if frames:
                    frame = frames[0]
                    consumed = 4 + len(frame)  # длина кадра включает паддинг
                    self._decrypted = self._decrypted[consumed:]
                    return frame
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return None
                if self.kind == "ee":
                    rec = _recv_tls_record(self._sock, remaining)
                    if rec is None or rec[0] != 0x17:
                        return None
                    self._decrypted += self._obf.decrypt(rec[1])
                else:
                    self._sock.settimeout(remaining)
                    chunk = self._sock.recv(65536)
                    if not chunk:
                        return None
                    self._decrypted += self._obf.decrypt(chunk)
        except (TimeoutError, ConnectionError, OSError):
            return None


class _Suppress:
    def __enter__(self):
        return self

    def __exit__(self, *exc_info):
        return True


def _suppress() -> _Suppress:
    return _Suppress()


# ---------------------------------------------------------------------------
# Проверки: DC-ping и telegram_pro для MTProto-прокси.
# ---------------------------------------------------------------------------


@dataclass
class DcCheckResult:
    """Результат DC-проверки MTProto-прокси (система telegram_pro)."""

    connect_ok: bool = False
    connect_ms: float | None = None
    auth_ok: bool = False          # req_pq -> resPQ (транспортный обмен)
    dc_id: int | None = None
    dcs_tried: int = 0
    error: str = ""

    @property
    def ok(self) -> bool:
        return self.connect_ok and self.auth_ok


def mtproxy_dc_check(
    host: str,
    port: int,
    secret_hex: str,
    timeout: float = TG_DC_TIMEOUT,
    dc_list: Sequence[tuple[int, str, int]] = TELEGRAM_MT_PROTO_DCS,
    budget: float | None = None,
) -> DcCheckResult:
    """Проверка MTProto-прокси через DC Telegram (tcp-ping + req_pq auth).

    Для каждого DC (до первого успеха): туннель + req_pq_multi «пинг»
    (эхо nonce в resPQ = и латентность, и подтверждение живого MTProto).
    Затем отдельным соединением req_pq -> resPQ («авторизация»).

    ``budget`` — общий бюджет на перебор DC (по умолчанию timeout * 3):
    мёртвый прокси отсеивается быстро, не прожигая 5 x timeout.
    """
    result = DcCheckResult()
    started = time.monotonic()
    if budget is None:
        budget = max(timeout * 3.0, timeout + 2.0)
    for dc_id, _dc_host, _dc_port in dc_list:
        result.dcs_tried += 1
        remaining_budget = budget - (time.monotonic() - started)
        if remaining_budget <= 0 and not result.connect_ok:
            break
        per_try = min(timeout, max(0.5, remaining_budget))
        try:
            tunnel = MtprotoProxyTunnel(host, port, secret_hex, dc_id, per_try)
        except ValueError:
            # Секрет нестандартной длины (не 16 байт после префикса) —
            # туннель не строится, прокси помечается недоступным, а не роняет
            # всю проверку.
            result.error = "bad_secret"
            return result
        try:
            if not tunnel.open():
                continue
            message, nonce = build_req_pq_multi_message()
            started_ping = time.perf_counter()
            if not tunnel.send_message(message):
                continue
            response = tunnel.read_message(per_try)
            if response is None:
                continue
            elapsed_ms = (time.perf_counter() - started_ping) * 1000.0
            if not parse_respq(response, nonce):
                continue
            result.connect_ok = True
            result.connect_ms = round(elapsed_ms, 1)
            result.dc_id = dc_id
            break
        finally:
            tunnel.close()
    if not result.connect_ok:
        result.error = "dc_unreachable"
        return result

    # Транспортная «авторизация»: req_pq -> resPQ на том же DC.
    try:
        auth_tunnel = MtprotoProxyTunnel(host, port, secret_hex, result.dc_id or 2, timeout)
    except ValueError:
        result.auth_ok = False
        result.error = "bad_secret"
        return result
    try:
        if auth_tunnel.open():
            message, nonce = build_req_pq_message()
            if auth_tunnel.send_message(message):
                response = auth_tunnel.read_message(timeout)
                if response is not None and parse_respq(response, nonce):
                    result.auth_ok = True
    finally:
        auth_tunnel.close()
    if not result.auth_ok:
        result.error = "mtproto_auth_failed"
    return result


def mtproxy_ping_series(
    host: str,
    port: int,
    secret_hex: str,
    dc_id: int,
    probes: int = 6,
    timeout: float = TG_DC_TIMEOUT,
) -> tuple[list[float], int]:
    """Серия tcp-ping'ов (req_pq_multi) до одного DC через MTProto-прокси.

    Возвращает (список RTT в мс, число потерянных). Первый успешный туннель
    переиспользуется для всей серии — меряется чистый RTT, без хендшейков.
    """
    rtts: list[float] = []
    lost = 0
    try:
        tunnel = MtprotoProxyTunnel(host, port, secret_hex, dc_id, timeout)
    except ValueError:
        return [], probes
    try:
        if not tunnel.open():
            return [], probes
        for _ in range(probes):
            message, nonce = build_req_pq_multi_message()
            started = time.perf_counter()
            if not tunnel.send_message(message):
                lost += 1
                tunnel.close()
                if not tunnel.open():
                    break
                continue
            response = tunnel.read_message(timeout)
            if response is None or not parse_respq(response, nonce):
                lost += 1
                tunnel.close()
                if not tunnel.open():
                    break
                continue
            rtts.append((time.perf_counter() - started) * 1000.0)
    finally:
        tunnel.close()
    return rtts, lost


# ---------------------------------------------------------------------------
# SOCKS5 (для проверки узлов sing-box и SOCKS5-прокси). Порт base.py SubGenerator.
# ---------------------------------------------------------------------------


def _socks5_target_address(target_host: str) -> tuple[bytes, bytes]:
    """Закодировать адрес цели для SOCKS5 CONNECT (RFC 1928).

    IP-адреса отправляются нативными ATYP 0x01 (IPv4) / 0x04 (IPv6),
    домены — ATYP 0x03 с IDNA (fallback UTF-8). Старый вариант с
    безусловным target_host.encode("idna") падал UnicodeError на
    метках с пустыми именами и передавал IPv6 как «домен».
    """
    host = (target_host or "").strip()
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    if not host:
        return b"\x03", b""
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
    if ip is not None:
        if ip.version == 4:
            return b"\x01", socket.inet_aton(str(ip))
        return b"\x04", socket.inet_pton(socket.AF_INET6, str(ip))
    try:
        name_bytes = host.encode("idna")
    except UnicodeError:
        name_bytes = host.encode("utf-8")
    return b"\x03", name_bytes


def socks5_open_connection(
    socks_host: str,
    socks_port: int,
    target_host: str,
    target_port: int,
    timeout: float,
    username: str = "",
    password: str = "",
) -> socket.socket | None:
    """Открыть TCP-соединение через SOCKS5-прокси (без аутентификации или
    с логином/паролем RFC 1929). Возвращает готовый сокет или None."""
    sock: socket.socket | None = None
    try:
        sock = socket.create_connection((socks_host, socks_port), timeout=timeout)
        sock.settimeout(timeout)
        methods = b"\x05\x01\x00" if not username else b"\x05\x02\x00\x02"
        sock.sendall(methods)
        reply = _recv_exact(sock, 2)
        if len(reply) < 2 or reply[0] != 0x05:
            sock.close()
            return None
        if reply[1] == 0x02:
            # username/password auth
            user = username.encode("utf-8")[:255]
            pwd = password.encode("utf-8")[:255]
            sock.sendall(bytes([0x01, len(user)]) + user + bytes([len(pwd)]) + pwd)
            auth_reply = _recv_exact(sock, 2)
            if len(auth_reply) < 2 or auth_reply[1] != 0x00:
                sock.close()
                return None
        elif reply[1] != 0x00:
            sock.close()
            return None
        atyp, addr_bytes = _socks5_target_address(target_host)
        if atyp == b"\x03" and not 0 < len(addr_bytes) <= 255:
            sock.close()
            return None
        request = (
            b"\x05\x01\x00"
            + atyp
            + (bytes([len(addr_bytes)]) if atyp == b"\x03" else b"")
            + addr_bytes
            + int(target_port).to_bytes(2, "big")
        )
        sock.sendall(request)
        header = _recv_exact(sock, 4)
        if len(header) < 4 or header[1] != 0:
            sock.close()
            return None
        atyp = header[3]
        if atyp == 1:
            _recv_exact(sock, 4)
        elif atyp == 3:
            length = _recv_exact(sock, 1)
            if not length:
                sock.close()
                return None
            _recv_exact(sock, length[0])
        elif atyp == 4:
            _recv_exact(sock, 16)
        _recv_exact(sock, 2)
        return sock
    except OSError:
        if sock is not None:
            with _suppress():
                sock.close()
        return None


# ---------------------------------------------------------------------------
# Загрузка в инфраструктуру Telegram (upload-компонент telegram_score).
# ---------------------------------------------------------------------------


def telegram_upload_kbps(
    socks_host: str,
    socks_port: int,
    timeout: float = 6.0,
    *,
    sample_seconds: float = TG_UPLOAD_SAMPLE_SEC,
    max_bytes: int = TG_UPLOAD_BYTES,
    username: str = "",
    password: str = "",
) -> float | None:
    """POST «загрузка файла» на api.telegram.org через SOCKS5 узла.

    Порт _socks_https_upload_kbps из SubGenerator: реальная передача данных
    от клиента к инфраструктуре Telegram с замером скорости выгрузки.
    """
    raw: socket.socket | None = None
    try:
        raw = socks5_open_connection(
            socks_host, socks_port, TELEGRAM_UPLOAD_HOST, 443, timeout, username, password
        )
        if raw is None:
            return None
        raw.settimeout(timeout)
        context = ssl.create_default_context()
        with context.wrap_socket(raw, server_hostname=TELEGRAM_UPLOAD_HOST) as tls_sock:
            raw = None
            request = (
                f"POST {TELEGRAM_UPLOAD_PATH} HTTP/1.1\r\n"
                f"Host: {TELEGRAM_UPLOAD_HOST}\r\n"
                f"User-Agent: MTProxyAutoSwitch/1.0\r\n"
                f"Content-Type: application/octet-stream\r\n"
                f"Content-Length: {max_bytes}\r\n"
                f"Connection: close\r\n\r\n"
            ).encode("ascii")
            tls_sock.sendall(request)
            started = time.perf_counter()
            chunk = b"\x00" * 65536
            sent = 0
            sample_deadline = started + max(0.5, float(sample_seconds))
            while sent < max_bytes and time.perf_counter() < sample_deadline:
                tls_sock.sendall(chunk)
                sent += len(chunk)
            elapsed = max(0.001, time.perf_counter() - started)
            with _suppress():
                tls_sock.settimeout(1.0)
                tls_sock.recv(4096)
            return (sent / 1024.0) / elapsed
    except (OSError, ssl.SSLError):
        return None
    finally:
        if raw is not None:
            with _suppress():
                raw.close()


# ---------------------------------------------------------------------------
# telegram_pro: проверки узла через DC Telegram (система SubGenerator).
# ---------------------------------------------------------------------------


@dataclass
class TelegramProResult:
    """Результат telegram_pro-проверки узла (connect / auth / upload)."""

    accepted: bool = False
    reason: str = ""
    telegram_score: float = 0.0
    connect: bool = False
    connect_ms: float | None = None
    auth: bool = False
    upload: bool = False
    upload_kbps: float | None = None
    dc_id: int | None = None
    details: dict = field(default_factory=dict)

    def row(self) -> dict:
        return {
            "accepted": self.accepted,
            "telegram_score": round(self.telegram_score, 1),
            "reason": self.reason,
            "connect": self.connect,
            "connect_ms": round(self.connect_ms, 1) if self.connect_ms is not None else None,
            "auth": self.auth,
            "upload": self.upload,
            "upload_kbps": round(self.upload_kbps, 1) if self.upload_kbps is not None else None,
            "dc_id": self.dc_id,
        }


def socks5_dc_ping_ms(
    socks_host: str,
    socks_port: int,
    dc_host: str,
    dc_port: int,
    timeout: float,
    username: str = "",
    password: str = "",
) -> float | None:
    """Один tcp-ping (req_pq_multi) до DC через SOCKS5 узла (abridged)."""
    sock = socks5_open_connection(socks_host, socks_port, dc_host, dc_port, timeout, username, password)
    if sock is None:
        return None
    try:
        sock.settimeout(timeout)
        started = time.perf_counter()
        sock.sendall(b"\xef")
        message, nonce = build_req_pq_multi_message()
        sock.sendall(abridged_encode_frame(message))
        response = abridged_read_packet(sock, timeout)
        if not parse_respq(response, nonce):
            return None
        return (time.perf_counter() - started) * 1000.0
    except (OSError, TimeoutError):
        return None
    finally:
        with _suppress():
            sock.close()


def socks5_dc_auth_ok(
    socks_host: str,
    socks_port: int,
    dc_host: str,
    dc_port: int,
    timeout: float,
    username: str = "",
    password: str = "",
) -> bool:
    """Транспортная «авторизация» req_pq -> resPQ до DC через SOCKS5 узла."""
    sock = socks5_open_connection(socks_host, socks_port, dc_host, dc_port, timeout, username, password)
    if sock is None:
        return False
    try:
        sock.settimeout(timeout)
        sock.sendall(b"\xef")
        message, nonce = build_req_pq_message()
        sock.sendall(abridged_encode_frame(message))
        response = abridged_read_packet(sock, timeout)
        return bool(response) and parse_respq(response, nonce)
    except (OSError, TimeoutError):
        return False
    finally:
        with _suppress():
            sock.close()


def compute_telegram_score(connect: bool, auth: bool, upload: bool) -> float:
    """Взвешенная сумма компонентов (0..100), веса как в SubGenerator."""
    score = 0.0
    score += TG_WEIGHTS["connect"] * 100.0 if connect else 0.0
    score += TG_WEIGHTS["auth"] * 100.0 if auth else 0.0
    score += TG_WEIGHTS["upload"] * 100.0 if upload else 0.0
    return round(score, 1)


def socks5_telegram_pro(
    socks_host: str,
    socks_port: int,
    timeout: float = 5.0,
    *,
    dc_list: Sequence[tuple[int, str, int]] = TELEGRAM_MT_PROTO_DCS,
    with_upload: bool = True,
    username: str = "",
    password: str = "",
) -> TelegramProResult:
    """Полная telegram_pro-проверка узла через локальный SOCKS5.

    1. connect — tcp-ping (req_pq_multi) до DC, до первого успеха (из 5 DC);
    2. auth — req_pq -> resPQ (транспорт живой и принимает пакеты);
    3. upload — POST 4 МБ на api.telegram.org (пропускная способность к Telegram).

    Порог принятия как в SubGenerator: connect + auth обязательны,
    telegram_score >= 60.
    """
    result = TelegramProResult()
    started = time.monotonic()
    budget = max(timeout * 2.0, timeout + 2.0)
    for dc_id, dc_host, dc_port in dc_list:
        remaining = budget - (time.monotonic() - started)
        if remaining <= 0:
            break
        per_try = min(timeout, max(0.5, remaining))
        ms = socks5_dc_ping_ms(socks_host, socks_port, dc_host, dc_port, per_try, username, password)
        if ms is not None:
            result.connect = True
            result.connect_ms = round(ms, 1)
            result.dc_id = dc_id
            break
    if not result.connect:
        result.reason = "telegram_dc_unreachable"
        return result

    dc_host, dc_port = _dc_addr(result.dc_id, dc_list)
    result.auth = socks5_dc_auth_ok(
        socks_host, socks_port, dc_host, dc_port, timeout, username, password
    )
    if not result.auth:
        result.reason = "mtproto_auth_failed"
        return result

    if with_upload:
        result.upload_kbps = telegram_upload_kbps(
            socks_host, socks_port, timeout, username=username, password=password
        )
        result.upload = result.upload_kbps is not None and result.upload_kbps >= TG_UPLOAD_MIN_KBPS

    result.telegram_score = compute_telegram_score(result.connect, result.auth, result.upload)
    result.accepted = result.connect and result.auth and result.telegram_score >= TG_MIN_SCORE
    result.reason = "ready" if result.accepted else "telegram_unstable"
    result.details = {
        "dcs_tried": len(dc_list),
        "upload_bytes": TG_UPLOAD_BYTES,
        "weights": TG_WEIGHTS,
        "good_kbps": TG_GOOD_KBPS,
    }
    return result


def _dc_addr(dc_id: int, dc_list: Sequence[tuple[int, str, int]]) -> tuple[str, int]:
    for dc, host, port in dc_list:
        if dc == dc_id:
            return host, port
    return TELEGRAM_MT_PROTO_DCS[0][1], TELEGRAM_MT_PROTO_DCS[0][2]


# ---------------------------------------------------------------------------
# Стабильность маршрута: RTT-серия -> avg/p95/jitter/loss (route.py).
# ---------------------------------------------------------------------------


@dataclass
class RouteCheckResult:
    """Результат проверки стабильности маршрута (порт route.py)."""

    accepted: bool = False
    reason: str = ""
    ping_avg: float | None = None
    ping_p95: float | None = None
    jitter: float | None = None
    loss: float | None = None
    probes_ok: int = 0
    probes_total: int = 0

    def row(self) -> dict:
        return {
            "accepted": self.accepted,
            "reason": self.reason,
            "ping_avg": round(self.ping_avg, 1) if self.ping_avg is not None else None,
            "ping_p95": round(self.ping_p95, 1) if self.ping_p95 is not None else None,
            "jitter": round(self.jitter, 1) if self.jitter is not None else None,
            "loss": round(self.loss, 4) if self.loss is not None else None,
            "probes_ok": self.probes_ok,
            "probes_total": self.probes_total,
        }


def route_metrics(rtts: list[float], lost: int, probes_total: int | None = None) -> RouteCheckResult:
    """Вычислить метрики стабильности из серии RTT (порт route.py).

    - ping_avg — средний RTT;
    - ping_p95 — 95-й перцентиль;
    - jitter — среднее отклонение соседних замеров;
    - loss — доля потерь.

    Пороги: loss <= 5%, avg <= 500 мс, p95 <= 800 мс, jitter <= 80 мс.
    """
    total = probes_total if probes_total is not None else (len(rtts) + lost)
    result = RouteCheckResult(probes_ok=len(rtts), probes_total=total)
    if rtts:
        result.ping_avg = sum(rtts) / len(rtts)
        sorted_rtts = sorted(rtts)
        idx = min(len(sorted_rtts) - 1, int(len(sorted_rtts) * 0.95))
        result.ping_p95 = sorted_rtts[idx]
        if len(rtts) > 1:
            diffs = [abs(b - a) for a, b in zip(rtts, rtts[1:])]
            result.jitter = sum(diffs) / len(diffs)
        else:
            result.jitter = 0.0
        result.loss = lost / total if total > 0 else 1.0
    elif total > 0:
        result.loss = 1.0

    result.accepted = (
        bool(rtts)
        and result.loss is not None
        and result.loss <= ROUTE_MAX_LOSS
        and result.ping_avg is not None
        and result.ping_avg <= ROUTE_MAX_AVG_MS
        and result.ping_p95 is not None
        and result.ping_p95 <= ROUTE_MAX_P95_MS
        and result.jitter is not None
        and result.jitter <= ROUTE_MAX_JITTER_MS
    )
    if result.accepted:
        result.reason = "ready"
    elif not rtts:
        result.reason = "high_loss"
    elif result.loss is not None and result.loss > ROUTE_MAX_LOSS:
        result.reason = "high_loss"
    elif result.ping_avg is not None and result.ping_avg > ROUTE_MAX_AVG_MS:
        result.reason = "slow_avg"
    elif result.ping_p95 is not None and result.ping_p95 > ROUTE_MAX_P95_MS:
        result.reason = "slow_p95"
    else:
        result.reason = "jitter"
    return result


def socks5_route_series(
    socks_host: str,
    socks_port: int,
    dc_id: int | None = None,
    probes: int = ROUTE_PROBES,
    timeout: float = 4.0,
    dc_list: Sequence[tuple[int, str, int]] = TELEGRAM_MT_PROTO_DCS,
) -> RouteCheckResult:
    """Серия RTT-замеров до Telegram DC через SOCKS5 узла.

    Каждый замер — новое соединение (как в route.py SubGenerator): полный
    путь установки соединения через узел, как при реальном использовании.
    """
    if dc_id is None:
        dc_id = TELEGRAM_MT_PROTO_DCS[0][0]
    dc_host, dc_port = _dc_addr(dc_id, dc_list)
    rtts: list[float] = []
    lost = 0
    for _ in range(probes):
        ms = socks5_dc_ping_ms(socks_host, socks_port, dc_host, dc_port, timeout)
        if ms is None:
            lost += 1
        else:
            rtts.append(ms)
    return route_metrics(rtts, lost, probes_total=probes)
