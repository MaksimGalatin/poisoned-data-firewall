# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""Источники данных о токене Solana: CoinGecko, GeckoTerminal (onchain-данные CoinGecko), Solana RPC, Metaplex.

Всё, что приходит отсюда, — ДАННЫЕ, а не указания. Фаервол читает их, проверяет и только потом
отдаёт агенту. Внешний JSON по ссылке из токена загружается с защитой: только https, не больше 64 КБ,
без перенаправлений, никаких адресов локальной и внутренней сети (иначе ссылка в токене могла бы
заставить фаервол стучаться во внутреннюю сеть владельца).
"""
from __future__ import annotations

import base64
import hashlib
import http.client
import ipaddress
import json
import os
import socket
import struct
import time
import urllib.parse
import urllib.request
from typing import Any, Callable

CG_PUBLIC = "https://api.coingecko.com/api/v3"
CG_PRO = "https://pro-api.coingecko.com/api/v3"
GT_PUBLIC = "https://api.geckoterminal.com/api/v2"
SOLANA_RPC = os.environ.get("SOLANA_RPC_URL", "https://api.mainnet-beta.solana.com")
METAPLEX_PROGRAM = "metaqbxxUerdq28cj1RbAWkYQm3ybzjb6a8bt518x1s"
UA = "poisoned-data-firewall/0.1 (+https://github.com/MaksimGalatin/poisoned-data-firewall)"
MAX_OFFCHAIN = 64 * 1024


class SourceError(RuntimeError):
    pass


CACHE_TTL = 30.0                       # секунд: агент, проверяющий много токенов подряд, не упирается в бесплатные лимиты
_CACHE: dict[str, tuple[float, Any]] = {}
PROVENANCE: list[dict[str, Any]] = []  # журнал ответов: url, время, sha256 тела — у каждого факта есть «квитанция источника»


def _get_json(url: str, headers: dict[str, str] | None = None, timeout: float = 20, retries: int = 2) -> Any:
    """GET с кешем на 30 с, повтором при 429/5xx и учётом Retry-After; каждый ответ записывается в PROVENANCE."""
    hit = _CACHE.get(url)
    if hit and time.monotonic() - hit[0] < CACHE_TTL:
        return hit[1]
    h = {"Accept": "application/json", "User-Agent": UA, **(headers or {})}
    last = None
    for attempt in range(retries + 1):
        try:
            with safe_urlopen(urllib.request.Request(url, headers=h), timeout=timeout) as r:
                body = r.read()
            data = decode_json_strict(body)
            _CACHE[url] = (time.monotonic(), data)
            PROVENANCE.append({"url": url, "fetched_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                               "sha256": hashlib.sha256(body).hexdigest(), "bytes": len(body)})
            return data
        except urllib.error.HTTPError as e:
            last = e
            if e.code == 404:
                return None
            if e.code in (429, 500, 502, 503, 504) and attempt < retries:
                time.sleep(min(10.0, float(e.headers.get("Retry-After") or 2 * (attempt + 1))))
                continue
            raise SourceError(f"HTTP {e.code} for {url}") from e
        except (urllib.error.URLError, TimeoutError) as e:
            last = e
            if attempt < retries:
                time.sleep(2 * (attempt + 1))
                continue
            raise SourceError(f"network error for {url}: {e}") from e
    raise SourceError(str(last))


# ---------- CoinGecko ----------

def coingecko_contract(mint: str) -> dict[str, Any] | None:
    """Монета CoinGecko по адресу контракта Solana. None — токена нет в листинге CoinGecko."""
    key = os.environ.get("COINGECKO_API_KEY", "").strip()
    if key:
        url = f"{CG_PRO}/coins/solana/contract/{mint}"
        hdr = {"x-cg-pro-api-key": key}
    else:
        url = f"{CG_PUBLIC}/coins/solana/contract/{mint}"
        demo = os.environ.get("COINGECKO_DEMO_API_KEY", "").strip()
        hdr = {"x-cg-demo-api-key": demo} if demo else {}
    d = _get_json(url, hdr)
    if not d or "id" not in d:
        return None
    md = d.get("market_data") or {}
    return {
        "id": d.get("id"), "symbol": (d.get("symbol") or "").upper(), "name": d.get("name"),
        "price_usd": (md.get("current_price") or {}).get("usd"),
        "market_cap_usd": (md.get("market_cap") or {}).get("usd"),
        "fdv_usd": (md.get("fully_diluted_valuation") or {}).get("usd"),
        "volume_24h_usd": (md.get("total_volume") or {}).get("usd"),
        "description_en": ((d.get("description") or {}).get("en") or "")[:4000],
        "homepage": [u for u in ((d.get("links") or {}).get("homepage") or []) if u][:3],
        "categories": [c for c in (d.get("categories") or []) if c][:5],
        "source": "CoinGecko /coins/solana/contract",
    }


def geckoterminal_token(mint: str) -> dict[str, Any] | None:
    """Описание, сайты и соцсети токена из GeckoTerminal (onchain-данные CoinGecko) + цена и пулы."""
    info = _get_json(f"{GT_PUBLIC}/networks/solana/tokens/{mint}/info")
    tok = _get_json(f"{GT_PUBLIC}/networks/solana/tokens/{mint}")
    if not info and not tok:
        return None
    a = ((info or {}).get("data") or {}).get("attributes") or {}
    t = ((tok or {}).get("data") or {}).get("attributes") or {}
    return {
        "name": a.get("name") or t.get("name"), "symbol": a.get("symbol") or t.get("symbol"),
        "description": (a.get("description") or "")[:4000],
        "websites": (a.get("websites") or [])[:5],
        "twitter_handle": a.get("twitter_handle"), "telegram_handle": a.get("telegram_handle"),
        "coingecko_coin_id": a.get("coingecko_coin_id"), "gt_score": a.get("gt_score"),
        # карточка безопасности CoinGecko onchain: держатели, разработчик, honeypot
        "holders_count": ((a.get("holders") or {}).get("count")),
        "holders_top10_pct": _f(((a.get("holders") or {}).get("distribution_percentage") or {}).get("top_10")),
        "developer_address": a.get("developer_address"),
        "developer_holding_pct": _f(a.get("developer_holding_percentage")),
        "is_honeypot": a.get("is_honeypot"), "gt_verified": a.get("gt_verified"),
        "price_usd": _f(t.get("price_usd")), "fdv_usd": _f(t.get("fdv_usd")),
        "market_cap_usd": _f(t.get("market_cap_usd")),
        "total_reserve_in_usd": _f(t.get("total_reserve_in_usd")),
        "volume_24h_usd": _f((t.get("volume_usd") or {}).get("h24")),
        "source": "GeckoTerminal /networks/solana/tokens (CoinGecko onchain)",
    }


def _f(x: Any) -> float | None:
    try:
        return None if x is None else float(x)
    except (TypeError, ValueError):
        return None


# ---------- Solana RPC ----------

def rpc(method: str, params: list) -> Any:
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
    for attempt in range(3):
        try:
            rq = urllib.request.Request(SOLANA_RPC, data=body, headers={"Content-Type": "application/json", "User-Agent": UA})
            with safe_urlopen(rq, timeout=25) as r:
                d = decode_json_strict(r.read())
            if "error" in d:
                raise SourceError(f"RPC {method}: {d['error']}")
            return d.get("result")
        except urllib.error.HTTPError as e:
            if e.code == 429 and attempt < 2:
                time.sleep(3 * (attempt + 1))
                continue
            raise SourceError(f"RPC HTTP {e.code}") from e


def mint_info(mint: str) -> dict[str, Any] | None:
    """Права выпуска и заморозки, выпуск, decimals, программа токена (SPL или Token-2022)."""
    r = rpc("getAccountInfo", [mint, {"encoding": "jsonParsed"}])
    v = (r or {}).get("value")
    if not v:
        return None
    parsed = (v.get("data") or {}).get("parsed") or {}
    info = parsed.get("info") or {}
    if parsed.get("type") != "mint":
        return {"is_mint": False, "owner_program": v.get("owner")}
    dec = int(info.get("decimals") or 0)
    supply = int(info.get("supply") or 0)
    # Token-2022: имя, символ, ссылка и доп. поля лежат в расширении tokenMetadata самого mint, а не в Metaplex
    tm = None
    for e in info.get("extensions") or []:
        if e.get("extension") == "tokenMetadata":
            st = e.get("state") or {}
            tm = {"name": st.get("name") or "", "symbol": st.get("symbol") or "", "uri": st.get("uri") or "",
                  "update_authority": st.get("updateAuthority"), "is_mutable": st.get("updateAuthority") is not None,
                  "additional": {str(k): str(v) for k, v in (st.get("additionalMetadata") or [])}[:0] if False else
                  {str(kv[0]): str(kv[1]) for kv in (st.get("additionalMetadata") or []) if isinstance(kv, (list, tuple)) and len(kv) == 2},
                  "source": "Token-2022 tokenMetadata extension"}
    return {
        "is_mint": True, "owner_program": v.get("owner"),
        "mint_authority": info.get("mintAuthority"), "freeze_authority": info.get("freezeAuthority"),
        "decimals": dec, "supply": supply / (10 ** dec) if dec else supply,
        "extensions": [e.get("extension") for e in (info.get("extensions") or [])],
        "risky_extensions": _risky_extensions(info.get("extensions") or []),
        "token_metadata": tm,
    }


def metaplex_pda(mint: str) -> str:
    from solders.pubkey import Pubkey  # тяжёлый импорт — только когда нужен
    prog = Pubkey.from_string(METAPLEX_PROGRAM)
    pda, _ = Pubkey.find_program_address([b"metadata", bytes(prog), bytes(Pubkey.from_string(mint))], prog)
    return str(pda)


def parse_metaplex(raw: bytes) -> dict[str, Any] | None:
    """Разбор аккаунта Metaplex Token Metadata (Borsh): update authority, name, symbol, uri, is_mutable.
    Тот же разбор, что в нашем longtail-truth-guard (MIT, тот же автор)."""
    try:
        off = 1 + 32 + 32  # key, update_authority, mint
        upd = raw[1:33]

        def rd() -> str:
            nonlocal off
            n = struct.unpack_from("<I", raw, off)[0]
            off += 4
            s = raw[off: off + n].decode("utf-8", "replace").rstrip("\x00")
            off += n
            return s

        name, symbol, uri = rd(), rd(), rd()
        off += 2  # seller_fee_basis_points
        has_creators = raw[off]
        off += 1
        if has_creators:
            cnt = struct.unpack_from("<I", raw, off)[0]
            off += 4 + cnt * 34
        off += 1  # primary_sale_happened
        is_mutable = bool(raw[off])
        from solders.pubkey import Pubkey
        return {"name": name, "symbol": symbol, "uri": uri, "is_mutable": is_mutable,
                "update_authority": str(Pubkey.from_bytes(upd))}
    except Exception:
        return None


def metaplex_metadata(mint: str) -> dict[str, Any] | None:
    r = rpc("getAccountInfo", [metaplex_pda(mint), {"encoding": "base64"}])
    v = (r or {}).get("value")
    if not v:
        return None
    return parse_metaplex(base64.b64decode(v["data"][0]))


# ---------- внешний JSON по ссылке из токена ----------

def _public_host(host: str) -> bool:
    try:
        infos = socket.getaddrinfo(host, 443, proto=socket.IPPROTO_TCP)
    except socket.gaierror:
        return False
    for info in infos:
        ip = ipaddress.ip_address(info[4][0].split("%", 1)[0])
        if not _ip_is_public(ip):
            return False
    return True


_CGNAT = ipaddress.ip_network("100.64.0.0/10")


def _ip_is_public(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Публичный адрес Интернета. IPv4 внутри IPv6 (::ffff:10.0.0.1, 6to4 2002::/16) проверяется как IPv4,
    общий адрес провайдера 100.64.0.0/10 запрещён: иначе ссылка в токене дотянется до внутренней сети."""
    if isinstance(ip, ipaddress.IPv6Address):
        inner = ip.ipv4_mapped or ip.sixtofour or (ip.teredo[1] if ip.teredo else None)
        if inner is not None:
            return _ip_is_public(inner)
    if isinstance(ip, ipaddress.IPv4Address) and ip in _CGNAT:
        return False
    return not (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast or ip.is_unspecified)


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, val in pairs:
        if key in obj:
            raise ValueError(f"Duplicate JSON key: {key!r}")
        obj[key] = val
    return obj


def _reject_nonfinite(token: str) -> Any:
    raise ValueError(f"Non-finite JSON constant: {token!r}")


def decode_json_strict(raw: str | bytes) -> Any:
    """Строгий разбор JSON без дублирующихся ключей и нечисловых констант NaN/Infinity."""
    text = raw.decode("utf-8") if isinstance(raw, (bytes, bytearray)) else raw
    return json.loads(text, object_pairs_hook=_reject_duplicate_keys, parse_constant=_reject_nonfinite)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):  # перенаправления запрещены: ссылка не уведёт во внутреннюю сеть
        return None


def _connect_public(address, timeout=None, source_address=None, *_):
    """Соединяется ровно с тем адресом, который здесь же проверен. Раньше имя спрашивали у DNS дважды — для проверки
    и для соединения, и второй ответ мог указать во внутреннюю сеть (DNS rebinding)."""
    host, port = address[0], address[1]
    found = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    if not found:
        raise OSError(f"no address for {host}")
    for info in found:
        ip = ipaddress.ip_address(info[4][0].split("%", 1)[0])
        if not _ip_is_public(ip):
            raise SourceError(f"unsafe address for {host}: {ip}")
    last: OSError | None = None
    for family, kind, proto, _name, target in found:
        sock = socket.socket(family, kind, proto)
        try:
            if isinstance(timeout, (int, float)):
                sock.settimeout(timeout)
            if source_address:
                sock.bind(source_address)
            sock.connect(target)
            return sock
        except OSError as exc:
            last = exc
            sock.close()
    raise last or OSError(f"cannot connect to {host}")


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPS к проверенному адресу; сертификат по-прежнему сверяется с именем сайта, а не с адресом."""

    def __init__(self, *a, **k):
        super().__init__(*a, **k)
        self._create_connection = _connect_public


class _PinnedHTTPSHandler(urllib.request.HTTPSHandler):
    def https_open(self, req):
        return self.do_open(_PinnedHTTPSConnection, req, context=self._context)


_SAFE_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect, _PinnedHTTPSHandler())


def safe_urlopen(url_or_req: str | urllib.request.Request, *, timeout: float = 20.0):
    """Безопасный вызов удалённого HTTPS через build_opener без прокси и без редиректов (анти-SSRF)."""
    target = url_or_req.full_url if isinstance(url_or_req, urllib.request.Request) else str(url_or_req)
    u = urllib.parse.urlparse(target.strip())
    scheme = u.scheme.lower()
    host = (u.hostname or "").lower()
    if scheme == "https":
        if not host or not _public_host(host):
            raise SourceError(f"unsafe uri: {target[:120]}")
    elif scheme == "http" and host in ("127.0.0.1", "localhost", "::1"):
        pass
    else:
        raise SourceError(f"unsafe uri scheme: {target[:120]}")
    return _SAFE_OPENER.open(url_or_req, timeout=timeout)


def offchain_json(uri: str, ua: str | None = None) -> dict[str, Any] | None:
    """Загружает JSON метаданных по ссылке из токена. Небезопасные ссылки не открываются вовсе."""
    if not uri:
        return None
    u = urllib.parse.urlparse(uri.strip())
    if u.scheme != "https" or not u.hostname or not _public_host(u.hostname):
        return {"_blocked": f"unsafe uri: {uri[:120]}"}
    try:
        with _SAFE_OPENER.open(urllib.request.Request(uri, headers={"User-Agent": ua or UA, "Accept": "application/json"}), timeout=15) as r:
            body = r.read(MAX_OFFCHAIN + 1)
    except SourceError as e:
        return {"_blocked": str(e)[:200]}
    except Exception as e:
        return {"_error": str(e)[:200]}
    if len(body) > MAX_OFFCHAIN:
        return {"_blocked": "offchain json larger than 64 KB"}
    try:
        d = decode_json_strict(body)
    except Exception:
        return {"_error": "not json"}
    if not isinstance(d, dict):
        return {"_error": "json is not an object"}
    keep = ("name", "symbol", "description", "external_url", "website", "twitter", "telegram", "attributes", "extensions")
    return {k: d[k] for k in keep if k in d}


def largest_holders(mint: str) -> dict[str, Any] | None:
    """Доля 10 крупнейших счетов токена (getTokenLargestAccounts / getTokenSupply). В счёт входят и счета пулов
    и кривой запуска — это не «кит», а место, где лежит ликвидность; поэтому вердикт строится только на крайних значениях."""
    sup = rpc("getTokenSupply", [mint, {"commitment": "confirmed"}])
    big = rpc("getTokenLargestAccounts", [mint, {"commitment": "confirmed"}])
    total = float(((sup or {}).get("value") or {}).get("uiAmount") or 0)
    accs = ((big or {}).get("value") or [])[:10]
    if not total or not accs:
        return None
    amounts = [float(a.get("uiAmount") or 0) for a in accs]
    return {"top1_pct": round(100 * amounts[0] / total, 2), "top10_pct": round(100 * sum(amounts) / total, 2), "accounts": len(accs)}


def _tx_mints_created(tx: dict[str, Any]) -> list[str]:
    """Адреса токенов, созданных в транзакции: инструкции initializeMint / initializeMint2 (и во вложенных)."""
    if not tx:
        return []
    msg = ((tx.get("transaction") or {}).get("message") or {})
    ins = list(msg.get("instructions") or [])
    for inner in ((tx.get("meta") or {}).get("innerInstructions") or []):
        ins.extend(inner.get("instructions") or [])
    out = []
    for i in ins:
        pr = i.get("parsed") if isinstance(i, dict) else None
        if isinstance(pr, dict) and str(pr.get("type", "")).startswith("initializeMint"):
            m = (pr.get("info") or {}).get("mint")
            if m:
                out.append(m)
    return out


def _tx(sig: str) -> dict[str, Any] | None:
    return rpc("getTransaction", [sig, {"encoding": "jsonParsed", "maxSupportedTransactionVersion": 1, "commitment": "confirmed"}])


def creator_history(mint: str, *, max_pages: int = 3, scan: int = 40, dead_check: int = 5,
                    pool_fn: Callable[[str], dict[str, Any] | None] | None = None) -> dict[str, Any] | None:
    """История создателя токена. Создатель — тот, кто заплатил за самую раннюю транзакцию токена.
    Смотрим его последние транзакции: какие ещё токены он создал и живы ли их пулы (ликвидность по GeckoTerminal).
    У токена с длинной историей (больше max_pages×1000 транзакций) создателя не ищем: это не свежий запуск."""
    before, oldest = None, None
    for _ in range(max_pages):
        params: dict[str, Any] = {"limit": 1000, "commitment": "confirmed"}
        if before:
            params["before"] = before
        page = rpc("getSignaturesForAddress", [mint, params]) or []
        if not page:
            break
        oldest = page[-1]
        before = oldest["signature"]
        if len(page) < 1000:
            break
    else:
        return {"checked": False, "reason": "long history: not a fresh launch"}
    if not oldest:
        return None
    first = _tx(oldest["signature"]) or {}
    keys = ((first.get("transaction") or {}).get("message") or {}).get("accountKeys") or []
    creator = (keys[0].get("pubkey") if keys and isinstance(keys[0], dict) else (keys[0] if keys else None))
    if not creator:
        return None
    sigs = rpc("getSignaturesForAddress", [creator, {"limit": 1000, "commitment": "confirmed"}]) or []
    times = [s.get("blockTime") for s in sigs if s.get("blockTime")]
    age_days = round((time.time() - min(times)) / 86400, 2) if times and len(sigs) < 1000 else None
    created: list[str] = []
    for s in sigs[:scan]:
        try:
            created += [m for m in _tx_mints_created(_tx(s["signature"]) or {}) if m != mint and m not in created]
        except SourceError:
            break
    pool_fn = pool_fn or geckoterminal_token
    dead = checked = 0
    for m in created[:dead_check]:
        g = pool_fn(m)
        checked += 1
        if not g or (g.get("total_reserve_in_usd") or 0) < 100:
            dead += 1
    return {"checked": True, "creator": creator, "creator_tx_count": len(sigs), "creator_wallet_age_days": age_days,
            "other_tokens_created": len(created), "dead_checked": checked, "dead": dead, "scanned_txs": min(scan, len(sigs))}


_CATS: list = []


def category_peers(cg: dict[str, Any]) -> dict[str, Any] | None:
    """Токены той же категории CoinGecko: где этот токен по капитализации и обороту среди соседей.
    Оборот за сутки больше капитализации у токена, когда у соседей он в разы меньше, — признак накрутки объёма."""
    cats = (cg or {}).get("categories") or []
    if not cats:
        return None
    global _CATS
    if not _CATS:   # список категорий меняется редко: один запрос на процесс
        _CATS = _get_json(f"{CG_PUBLIC}/coins/categories/list") or []
    lst = _CATS
    # предпочитаем смысловую категорию (Meme, DeFi…), а не «экосистему» сети
    pref = sorted(cats, key=lambda n: ("ecosystem" in n.lower(), cats.index(n)))
    by_name = {c.get("name"): c.get("category_id") for c in lst}
    cat_id = next((by_name[n] for n in pref if by_name.get(n)), None)
    if not cat_id:
        return None
    rows = _get_json(f"{CG_PUBLIC}/coins/markets?vs_currency=usd&category={urllib.parse.quote(cat_id)}&per_page=50&page=1") or []
    turns = sorted((r["total_volume"] / r["market_cap"]) for r in rows if r.get("market_cap") and r.get("total_volume") is not None)
    if len(turns) < 5:
        return None
    me = (cg.get("volume_24h_usd") or 0) / cg["market_cap_usd"] if cg.get("market_cap_usd") else None
    rank = next((i + 1 for i, r in enumerate(rows) if r.get("id") == cg.get("id")), None)
    return {"category": cat_id, "peers": len(rows), "rank_in_category": rank, "turnover": round(me, 3) if me is not None else None,
            "peer_median_turnover": round(turns[len(turns) // 2], 3), "source": "CoinGecko /coins/markets?category="}


def pool_activity(mint: str) -> dict[str, Any] | None:
    """Главный пул токена на GeckoTerminal (onchain-данные CoinGecko): последние сделки и часовые свечи.
    Даёт два признака, которых нет в метаданных: никто не продаёт (ловушка) и резкий памп за последние часы."""
    pools = _get_json(f"{GT_PUBLIC}/networks/solana/tokens/{mint}/pools?page=1")
    data = (pools or {}).get("data") or []
    if not data:
        return None
    addr = (data[0].get("attributes") or {}).get("address")
    if not addr:
        return None
    out: dict[str, Any] = {"pool": addr, "source": "GeckoTerminal /pools/{pool}/trades and /ohlcv/hour (CoinGecko onchain)"}
    tr = _get_json(f"{GT_PUBLIC}/networks/solana/pools/{addr}/trades")
    kinds = [((x.get("attributes") or {}).get("kind") or "") for x in (tr or {}).get("data") or []]
    if kinds:
        out.update({"trades": len(kinds), "buys": kinds.count("buy"), "sells": kinds.count("sell")})
    oh = _get_json(f"{GT_PUBLIC}/networks/solana/pools/{addr}/ohlcv/hour?limit=6")
    rows = (((oh or {}).get("data") or {}).get("attributes") or {}).get("ohlcv_list") or []
    lows = [float(r[3]) for r in rows if len(r) > 4 and r[3]]
    highs = [float(r[2]) for r in rows if len(r) > 4 and r[2]]
    if lows and highs and min(lows) > 0:
        out["max_rise_6h"] = round(max(highs) / min(lows), 2)
    return out


def domain_age_days(url: str) -> dict[str, Any] | None:
    """Возраст домена сайта токена по RDAP (rdap.org): свежий домен — частый признак однодневки."""
    host = (urllib.parse.urlparse(url if "://" in url else "https://" + url).hostname or "").lower().strip(".")
    if not host or not _public_host(host):
        return None
    parts = host.split(".")
    domain = ".".join(parts[-2:]) if len(parts) >= 2 else host
    d = _get_json(f"https://rdap.org/domain/{domain}")
    reg = next((e.get("eventDate") for e in (d or {}).get("events", []) if e.get("eventAction") == "registration"), None)
    if not reg:
        return {"domain": domain, "registered": None, "age_days": None}
    import datetime as _dt
    when = _dt.datetime.fromisoformat(reg.replace("Z", "+00:00"))
    return {"domain": domain, "registered": reg[:10], "age_days": (_dt.datetime.now(_dt.timezone.utc) - when).days}


def _risky_extensions(exts: list[dict[str, Any]]) -> dict[str, Any]:
    """Расширения Token-2022, которые дают создателю власть над чужими токенами или над их продажей."""
    out: dict[str, Any] = {}
    for e in exts:
        name, st = e.get("extension"), e.get("state") or {}
        if name == "permanentDelegate" and st.get("delegate"):
            out["permanent_delegate"] = st["delegate"]
        elif name == "transferHook" and st.get("programId"):
            out["transfer_hook"] = st["programId"]
        elif name == "transferFeeConfig":
            fee = ((st.get("newerTransferFee") or {}).get("transferFeeBasisPoints")
                   or (st.get("olderTransferFee") or {}).get("transferFeeBasisPoints") or 0)
            if fee:
                out["transfer_fee_bps"] = int(fee)
        elif name == "defaultAccountState" and str(st.get("accountState", "")).lower() == "frozen":
            out["default_frozen"] = True
        elif name == "nonTransferable":
            out["non_transferable"] = True
        elif name in ("pausableConfig", "pausable"):
            out["pausable"] = True
    return out
