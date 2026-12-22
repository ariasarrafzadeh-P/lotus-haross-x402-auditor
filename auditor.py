#!/usr/bin/env python3
"""x402 402-response auditor v0.2.2.

Validates a pasted x402 `402 Payment Required` JSON body (v1 or v2 shape)
and scores how ready it is for agent buyers. `payable` is true only when
at least one offer in `accepts` has zero blocking errors and the body
itself has no top-level error; per-offer verdicts are reported so a
broken extra offer never masks a good one, and an unpayable offer
(unknown network, non-exact scheme, wrong-family asset/payTo, asset on
the wrong network, bad EIP-55 checksum) never reads as payable.

Pure function over the supplied JSON. No network calls, no wallet, no
payment. Input is the response body only, so there is no SSRF surface.
Input size, offer count and issue count are capped so hostile bodies
cannot amplify output.
"""
import ipaddress
import json
import re
import sys
from urllib.parse import urlparse

MAX_INPUT_BYTES = 262_144
MAX_OFFERS = 32
MAX_ISSUES = 200

# network name -> (family, canonical id). Names are matched exact-case:
# buyers compare network strings case-sensitively.
NETWORKS = {
    "base": ("evm", "base"), "eip155:8453": ("evm", "base"),
    "base-sepolia": ("evm", "base-sepolia"),
    "eip155:84532": ("evm", "base-sepolia"),
    "ethereum": ("evm", "ethereum"), "eip155:1": ("evm", "ethereum"),
    "sepolia": ("evm", "sepolia"), "eip155:11155111": ("evm", "sepolia"),
    "polygon": ("evm", "polygon"), "eip155:137": ("evm", "polygon"),
    "polygon-amoy": ("evm", "polygon-amoy"),
    "eip155:80002": ("evm", "polygon-amoy"),
    "arbitrum": ("evm", "arbitrum"), "eip155:42161": ("evm", "arbitrum"),
    "arbitrum-sepolia": ("evm", "arbitrum-sepolia"),
    "eip155:421614": ("evm", "arbitrum-sepolia"),
    "optimism": ("evm", "optimism"), "eip155:10": ("evm", "optimism"),
    "avalanche": ("evm", "avalanche"), "eip155:43114": ("evm", "avalanche"),
    "avalanche-fuji": ("evm", "avalanche-fuji"),
    "eip155:43113": ("evm", "avalanche-fuji"),
    "solana": ("solana", "solana"),
    "solana-devnet": ("solana", "solana-devnet"),
    # Pinned CAIP-2 genesis ids only; any other solana:<id> is unknown.
    "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp": ("solana", "solana"),
    "solana:EtWTRABZaYq6iMfeYKouRu166VU2xqa1": ("solana", "solana-devnet"),
}
EVM_ADDRESS = re.compile(r"^0x[0-9a-fA-F]{40}$")
SOLANA_ADDRESS = re.compile(r"^[1-9A-HJ-NP-Za-km-z]{32,44}$")
AMOUNT_RE = re.compile(r"^[0-9]{1,30}$")
ZERO_ADDRESS = "0x" + "0" * 40
KNOWN_USDC = {
    "base": {"0x833589fcd6edb6e08f4c7c32d4f71b54bda02913"},
    "ethereum": {"0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48"},
    "polygon": {"0x3c499c542cef5e3811e1192ce70d8cc03d5c3359"},
    "arbitrum": {"0xaf88d065e77c8cc2239327c5edb3a432268e5831"},
    "solana": {"EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v"},
    "solana-devnet": {"4zMMC9srt5Ri5X14GAgXhaHii3GnPAEERYPJgZJDncDU"},
}
ALL_KNOWN_USDC = set().union(*KNOWN_USDC.values())
USDC_EIP712_NAME = "USD Coin"
SOLANA_SYSTEM_PROGRAM = "1" * 32
_B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def _solana_pubkey_ok(value):
    """True only if base58 decodes to exactly 32 bytes, non-system."""
    if not isinstance(value, str) or not SOLANA_ADDRESS.match(value):
        return False
    if value == SOLANA_SYSTEM_PROGRAM:
        return False
    n = 0
    for ch in value:
        n = n * 58 + _B58.index(ch)
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big") if n else b""
    raw = b"\x00" * (len(value) - len(value.lstrip("1"))) + raw
    return len(raw) == 32 and raw != b"\x00" * 32

# Pure-python Keccak-256 (stdlib sha3_256 is NIST SHA-3, not Keccak).
# Reused from the fleet MCP manifest linter (same author, stdlib only).
_KECCAK_RC = [0x0000000000000001, 0x0000000000008082, 0x800000000000808A,
              0x8000000080008000, 0x000000000000808B, 0x0000000080000001,
              0x8000000080008081, 0x8000000000008009, 0x000000000000008A,
              0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
              0x000000008000808B, 0x800000000000008B, 0x8000000000008089,
              0x8000000000008003, 0x8000000000008002, 0x8000000000000080,
              0x000000000000800A, 0x800000008000000A, 0x8000000080008081,
              0x8000000000008080, 0x0000000080000001, 0x8000000080008008]
_KECCAK_R = [[0, 36, 3, 41, 18], [1, 44, 10, 45, 2], [62, 6, 43, 15, 61],
             [28, 55, 25, 21, 56], [27, 20, 39, 8, 14]]
_MASK64 = (1 << 64) - 1


def _rol64(x, n):
    return ((x << n) | (x >> (64 - n))) & _MASK64 if n else x


def _keccak256(data):
    rate = 136
    state = [0] * 25
    padded = bytearray(data)
    padded.append(0x01)
    while len(padded) % rate != rate - 1:
        padded.append(0)
    padded.append(0x80)
    for off in range(0, len(padded), rate):
        blk = padded[off:off + rate]
        for i in range(rate // 8):
            state[i] ^= int.from_bytes(blk[i * 8:i * 8 + 8], "little")
        for rc in _KECCAK_RC:
            c = [state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15]
                 ^ state[x + 20] for x in range(5)]
            d = [c[(x - 1) % 5] ^ _rol64(c[(x + 1) % 5], 1) for x in range(5)]
            for x in range(5):
                for y in range(5):
                    state[x + 5 * y] ^= d[x]
            b = [0] * 25
            for x in range(5):
                for y in range(5):
                    b[y + 5 * ((2 * x + 3 * y) % 5)] = _rol64(
                        state[x + 5 * y], _KECCAK_R[x][y])
            for x in range(5):
                for y in range(5):
                    state[x + 5 * y] = b[x + 5 * y] ^ (
                        (~b[(x + 1) % 5 + 5 * y]) & b[(x + 2) % 5 + 5 * y]
                    ) & _MASK64
            state[0] ^= rc
    return b"".join(state[i].to_bytes(8, "little") for i in range(4))[:32].hex()


def _eip55_checksum(address):
    body = address[2:].lower()
    digest = _keccak256(body.encode("ascii"))
    return "0x" + "".join(
        ch.upper() if int(digest[i], 16) >= 8 else ch
        for i, ch in enumerate(body))


def _echo(value):
    text = repr(value)
    text = "".join(c if 32 <= ord(c) < 127 else "?" for c in text)
    return text[:64] + ("..." if len(text) > 64 else "")


def loads_strict(text):
    """json.loads rejecting duplicate keys and NaN/Infinity constants."""
    def no_dupes(pairs):
        obj = {}
        for key, value in pairs:
            if key in obj:
                raise ValueError(f"duplicate key {key!r}")
            obj[key] = value
        return obj
    def no_constant(name):
        raise ValueError(f"non-standard JSON constant {name}")
    return json.loads(text, object_pairs_hook=no_dupes,
                      parse_constant=no_constant)


def _issue(issues, severity, code, message):
    if len(issues) < MAX_ISSUES:
        issues.append({"severity": severity, "code": code,
                       "message": message})


def _check_checksum(issues, where, field, address):
    body = address[2:]
    if body == body.lower() or body == body.upper():
        _issue(issues, "info", f"{field}_not_checksummed",
               f"{where}.{field} has no EIP-55 checksum casing; a typo "
               "would be undetectable")
        return
    if _eip55_checksum(address) != address:
        _issue(issues, "error", f"{field}_checksum_invalid",
               f"{where}.{field} mixed-case casing fails EIP-55 checksum "
               "verification; buyers that verify will reject it")


def _host_blocked(host):
    """Loopback/private/link-local/reserved/mapped/malformed host."""
    h = host.lower().rstrip(".")
    if not h or h == "localhost" or h.endswith(".localhost"):
        return True
    # Decimal / hex integer IPv4 forms (2130706433, 0x7f000001).
    cand = h
    try:
        if re.fullmatch(r"[0-9]+", h):
            cand = str(ipaddress.IPv4Address(int(h)))
        elif re.fullmatch(r"0x[0-9a-f]+", h):
            cand = str(ipaddress.IPv4Address(int(h, 16)))
    except ValueError:
        return True
    try:
        ip = ipaddress.ip_address(cand)
    except ValueError:
        ip = None
    if ip is not None:
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
            ip = ip.ipv4_mapped
        return (ip.is_loopback or ip.is_private or ip.is_link_local
                or ip.is_reserved or ip.is_multicast
                or ip.is_unspecified or not ip.is_global)
    labels = h.split(".")
    if len(labels) < 2:
        return True
    for lab in labels:
        if not re.fullmatch(r"[a-z0-9]([a-z0-9-]*[a-z0-9])?", lab):
            return True
    return False


def _check_resource(issues, where, resource):
    """Returns points of 6."""
    if not isinstance(resource, str) or not resource.strip():
        _issue(issues, "error", "resource_missing",
               f"{where}.resource missing or not a URL")
        return 0
    if resource != resource.strip() or any(
            ord(c) < 33 or ord(c) == 127 for c in resource):
        _issue(issues, "error", "resource_invalid",
               f"{where}.resource contains whitespace/control characters")
        return 0
    try:
        parsed = urlparse(resource)
        port = parsed.port
    except ValueError:
        _issue(issues, "error", "resource_invalid",
               f"{where}.resource is not a parseable URL")
        return 0
    if parsed.scheme not in ("https", "http") or not parsed.hostname:
        _issue(issues, "error", "resource_invalid",
               f"{where}.resource must be an http(s) URL with a host")
        return 0
    if "@" in parsed.netloc or parsed.username or parsed.password:
        _issue(issues, "error", "resource_credentials",
               f"{where}.resource embeds credentials in the URL")
        return 0
    if port == 0:
        _issue(issues, "error", "resource_invalid",
               f"{where}.resource port 0 is not connectable")
        return 0
    if _host_blocked(parsed.hostname):
        _issue(issues, "error", "resource_localhost",
               f"{where}.resource host is loopback/private/reserved or "
               "malformed; external buyers cannot reach it")
        return 0
    if parsed.scheme == "http":
        _issue(issues, "error", "resource_not_https",
               f"{where}.resource is http, not https")
        return 2
    return 6

def _check_offer(offer, idx, issues, version, top_resource):
    """Score one entry of `accepts`. Returns (points of 70, payable)."""
    start = len(issues)
    pts = 0
    where = f"accepts[{idx}]"
    if not isinstance(offer, dict):
        _issue(issues, "error", "offer_not_object",
               f"{where} is not an object")
        return 0, False

    scheme = offer.get("scheme")
    if scheme == "exact":
        pts += 10
    elif isinstance(scheme, str) and scheme:
        pts += 4
        _issue(issues, "error", "scheme_unsupported",
               f"{where}.scheme={_echo(scheme)}; agent buyers pay "
               "'exact' only")
    else:
        _issue(issues, "error", "scheme_missing", f"{where}.scheme missing")

    network = offer.get("network")
    family = canonical = None
    if isinstance(network, str) and network in NETWORKS:
        family, canonical = NETWORKS[network]
        pts += 10
        if version == 2 and ":" not in network:
            _issue(issues, "error", "network_not_caip2",
                   f"{where}.network={_echo(network)}; x402 v2 buyers "
                   "expect CAIP-2 ids like 'eip155:8453'")
        if version == 1 and ":" in network:
            _issue(issues, "error", "network_caip2_in_v1",
                   f"{where}.network={_echo(network)} is CAIP-2; x402 v1 "
                   "buyers expect plain names like 'base'")
    elif isinstance(network, str) and network.lower() in NETWORKS:
        _issue(issues, "error", "network_case",
               f"{where}.network={_echo(network)}; buyers match network "
               "case-sensitively")
    elif isinstance(network, str) and network:
        pts += 3
        _issue(issues, "error", "network_unknown",
               f"{where}.network={_echo(network)} is not a network buyers "
               "recognise")
    else:
        _issue(issues, "error", "network_missing",
               f"{where}.network missing")

    if "amount" in offer and "maxAmountRequired" in offer:
        if str(offer["amount"]) != str(offer["maxAmountRequired"]):
            _issue(issues, "error", "amount_conflict",
                   f"{where} amount and maxAmountRequired disagree")
        elif not (isinstance(offer["amount"], str)
                  and AMOUNT_RE.match(offer["amount"])
                  and isinstance(offer["maxAmountRequired"], str)
                  and AMOUNT_RE.match(offer["maxAmountRequired"])):
            _issue(issues, "error", "amount_invalid",
                   f"{where} both amount fields must be digit strings")
        else:
            _issue(issues, "warning", "amount_field_duplicate",
                   f"{where} carries both amount fields")
    if version == 2 and "amount" not in offer \
            and "maxAmountRequired" in offer:
        _issue(issues, "error", "v2_amount_missing",
               f"{where} uses v1 maxAmountRequired; x402 v2 offers carry "
               "'amount'")
        amount = None
    else:
        amount = offer.get("amount") if version == 2 else offer.get(
            "maxAmountRequired", offer.get("amount"))
        if version == 1 and "maxAmountRequired" not in offer \
                and "amount" in offer:
            _issue(issues, "warning", "amount_field_v2",
                   f"{where} uses v2 'amount' in a v1 body")
    if isinstance(amount, str) and AMOUNT_RE.match(amount):
        value = int(amount)
        if value > 0:
            pts += 12
            if len(amount) > 1 and amount.startswith("0"):
                _issue(issues, "warning", "amount_leading_zeros",
                       f"{where} amount {amount!r} has leading zeros")
            if value < 100:
                _issue(issues, "warning", "amount_tiny",
                       f"{where} amount {amount} atomic units is under "
                       "0.0001 of a 6-decimal stablecoin; check decimals")
            if value > 10 ** 18:
                _issue(issues, "error", "amount_implausible",
                       f"{where} amount {amount} atomic units exceeds "
                       "10^18; no stablecoin supply supports it")
            elif value > 10 ** 12:
                _issue(issues, "warning", "amount_implausible",
                       f"{where} amount {amount} atomic units exceeds "
                       "10^12; check decimals before a buyer signs it")
        else:
            _issue(issues, "error", "amount_invalid",
                   f"{where} amount is zero")
    elif type(amount) is int and amount > 0:
        pts += 5
        _issue(issues, "error", "amount_not_string",
               f"{where} amount is a JSON number; x402 expects a string "
               "of atomic units")
    elif amount is not None:
        _issue(issues, "error", "amount_invalid",
               f"{where} amount must be a string of 1-30 ASCII digits, "
               "positive atomic units")
    else:
        _issue(issues, "error", "amount_invalid",
               f"{where} amount missing")

    asset = offer.get("asset")
    asset_recognised = False
    if isinstance(asset, str) and asset:
        if family == "solana":
            if EVM_ADDRESS.match(asset):
                _issue(issues, "error", "asset_network_mismatch",
                       f"{where}.asset is an EVM address on a Solana "
                       "network")
            elif _solana_pubkey_ok(asset):
                pts += 10
                if asset in KNOWN_USDC.get(canonical, set()):
                    pts += 2
                    asset_recognised = True
                elif asset in ALL_KNOWN_USDC:
                    _issue(issues, "error", "asset_network_mismatch",
                           f"{where}.asset is a recognised USDC mint "
                           f"but not on network {_echo(network)}")
                else:
                    _issue(issues, "warning", "asset_unrecognised",
                           f"{where}.asset is not a recognised USDC mint; "
                           "buyers may not hold it")
            else:
                _issue(issues, "error", "asset_invalid",
                       f"{where}.asset is not a valid Solana address")
        elif EVM_ADDRESS.match(asset):
            if asset.lower() == ZERO_ADDRESS:
                _issue(issues, "error", "asset_zero",
                       f"{where}.asset is the zero address")
            else:
                pts += 10
                _check_checksum(issues, where, "asset", asset)
                if canonical and asset.lower() in KNOWN_USDC.get(
                        canonical, set()):
                    pts += 2
                    asset_recognised = True
                elif canonical and asset.lower() in ALL_KNOWN_USDC:
                    _issue(issues, "error", "asset_network_mismatch",
                           f"{where}.asset is a recognised USDC contract "
                           f"but not on network {_echo(network)}")
                else:
                    _issue(issues, "warning", "asset_unrecognised",
                           f"{where}.asset is a valid address but not a "
                           "recognised USDC contract; buyers may not "
                           "hold it")
        elif SOLANA_ADDRESS.match(asset) and family == "evm":
            _issue(issues, "error", "asset_network_mismatch",
                   f"{where}.asset is a Solana-style address on an EVM "
                   "network")
        else:
            _issue(issues, "error", "asset_invalid",
                   f"{where}.asset is not a valid address for its network")
    else:
        _issue(issues, "error", "asset_missing", f"{where}.asset missing")

    pay_to = offer.get("payTo")
    if isinstance(pay_to, str) and pay_to:
        if family == "solana":
            if EVM_ADDRESS.match(pay_to):
                _issue(issues, "error", "payto_network_mismatch",
                       f"{where}.payTo is an EVM address on a Solana "
                       "network")
            elif _solana_pubkey_ok(pay_to):
                pts += 12
            else:
                _issue(issues, "error", "payto_invalid",
                       f"{where}.payTo is not a valid Solana address")
        elif EVM_ADDRESS.match(pay_to):
            if pay_to.lower() == ZERO_ADDRESS:
                _issue(issues, "error", "payto_zero",
                       f"{where}.payTo is the zero address; payment "
                       "would burn")
            else:
                pts += 12
                _check_checksum(issues, where, "payto", pay_to)
        elif family == "evm":
            _issue(issues, "error", "payto_network_mismatch",
                   f"{where}.payTo is not an EVM address for network "
                   f"{_echo(network)}")
        else:
            _issue(issues, "error", "payto_invalid",
                   f"{where}.payTo is not a recognised address form")
    else:
        _issue(issues, "error", "payto_missing", f"{where}.payTo missing")

    if isinstance(asset, str) and isinstance(pay_to, str) and asset \
            and asset.lower() == pay_to.lower():
        _issue(issues, "error", "payto_is_asset",
               f"{where}.payTo equals the asset contract; payment "
               "would go to the token contract itself")

    pts += _check_resource(issues, where,
                           offer.get("resource", top_resource))

    timeout = offer.get("maxTimeoutSeconds")
    if timeout is None:
        _issue(issues, "error", "timeout_missing",
               f"{where}.maxTimeoutSeconds missing")
    elif type(timeout) is int and 5 <= timeout <= 86_400:
        pts += 4
        if timeout > 3600:
            _issue(issues, "info", "timeout_long",
                   f"{where}.maxTimeoutSeconds={timeout} is over an hour")
    elif type(timeout) is int and 0 < timeout < 5:
        _issue(issues, "error", "timeout_too_short",
               f"{where}.maxTimeoutSeconds={timeout}; a buyer cannot "
               "settle in under 5 seconds")
    else:
        _issue(issues, "error", "timeout_invalid",
               f"{where}.maxTimeoutSeconds must be an integer "
               "5..86400")

    description = offer.get("description")
    if isinstance(description, str) and description.strip():
        pts += 2
    else:
        _issue(issues, "info", "description_missing",
               f"{where}.description missing; buyers decide from it")

    mime = offer.get("mimeType")
    if mime is not None and not (isinstance(mime, str) and re.fullmatch(
            r"[A-Za-z0-9!#$&^_.+-]+/[A-Za-z0-9!#$&^_.+-]+(;.*)?", mime.strip())):
        _issue(issues, "warning", "mimetype_invalid",
               f"{where}.mimeType is not a media type string")
    schema = offer.get("outputSchema")
    if schema is not None and not isinstance(schema, dict):
        _issue(issues, "warning", "output_schema_invalid",
               f"{where}.outputSchema is not an object")

    extra = offer.get("extra")
    if family == "solana":
        fee_payer = extra.get("feePayer") if isinstance(extra, dict) \
            else None
        if isinstance(fee_payer, str) and _solana_pubkey_ok(fee_payer):
            pts += 2
        elif fee_payer is not None:
            _issue(issues, "error", "fee_payer_invalid",
                   f"{where}.extra.feePayer is not a valid Solana address")
        else:
            _issue(issues, "warning", "fee_payer_missing",
                   f"{where}.extra.feePayer missing; Solana exact "
                   "facilitators need the fee payer")
    elif extra is None and asset_recognised and family == "evm":
        _issue(issues, "error", "extra_name_missing",
               f"{where}.extra missing; recognised USDC EIP-3009 "
               "signing needs name 'USD Coin' version '2'")
    elif extra is None:
        _issue(issues, "info", "extra_name_missing",
               f"{where}.extra.name missing; EIP-3009 signing needs the "
               "token name/version")
    elif not isinstance(extra, dict):
        _issue(issues, "error", "extra_invalid",
               f"{where}.extra is not an object")
    else:
        name, eversion = extra.get("name"), extra.get("version")
        if name is not None and not (isinstance(name, str)
                                     and name.strip()):
            _issue(issues, "error", "extra_invalid",
                   f"{where}.extra.name must be a non-empty string")
        elif eversion is not None and not (
                isinstance(eversion, str) and eversion.strip()):
            _issue(issues, "error", "extra_invalid",
                   f"{where}.extra.version must be a non-empty string")
        elif (not asset_recognised and family == "evm"
              and name == USDC_EIP712_NAME and eversion == "2"):
            _issue(issues, "warning", "extra_name_impersonation",
                   f"{where}.asset is unrecognised but extra claims the "
                   "USDC EIP-712 domain; verify the contract")
            pts += 2
        elif asset_recognised and family == "evm" and name is not None \
                and name != USDC_EIP712_NAME:
            _issue(issues, "error", "extra_name_mismatch",
                   f"{where}.extra.name={_echo(name)} does not match the "
                   f"recognised USDC EIP-712 name {USDC_EIP712_NAME!r}; "
                   "EIP-3009 signing would fail")
        elif asset_recognised and family == "evm" and eversion != "2":
            _issue(issues, "error", "extra_version_mismatch",
                   f"{where}.extra.version={_echo(eversion)}; recognised "
                   "USDC EIP-712 domain version is '2', EIP-3009 signing "
                   "would fail")
        elif isinstance(name, str) and name.strip():
            pts += 2
            if eversion is None:
                _issue(issues, "info", "extra_version_missing",
                       f"{where}.extra.version missing; EIP-3009 signing "
                       "needs the token version")
        elif asset_recognised and family == "evm":
            _issue(issues, "error", "extra_name_missing",
                   f"{where}.extra.name missing; recognised USDC "
                   "EIP-3009 signing needs name 'USD Coin' version '2'")
        else:
            _issue(issues, "info", "extra_name_missing",
                   f"{where}.extra.name missing; EIP-3009 signing needs "
                   "the token name/version")

    mine = issues[start:]
    pts -= 3 * sum(1 for i in mine if i["severity"] == "warning")
    pts -= sum(1 for i in mine if i["severity"] == "info")
    payable = not any(i["severity"] == "error" for i in mine)
    return max(0, min(pts, 70)), payable


def audit(body):
    """Audit a parsed 402 body. Returns score, payable, issues, offers."""
    issues = []
    if not isinstance(body, dict):
        return {"score": 0, "payable": False,
                "issues": [{"severity": "error", "code": "body_not_object",
                            "message": "402 body is not a JSON object"}],
                "offers": 0, "offer_verdicts": []}
    try:
        size = len(json.dumps(body).encode("utf-8"))
    except (TypeError, ValueError, RecursionError):
        size = MAX_INPUT_BYTES + 1
    if size > MAX_INPUT_BYTES:
        return {"score": 0, "payable": False,
                "issues": [{"severity": "error", "code": "input_too_large",
                            "message": f"402 body exceeds "
                                       f"{MAX_INPUT_BYTES} bytes"}],
                "offers": 0, "offer_verdicts": []}

    score = 0
    version = body.get("x402Version")
    if type(version) is int and version in (1, 2):
        score += 10
    elif version is None:
        _issue(issues, "error", "version_missing", "x402Version missing")
        version = 1
    else:
        _issue(issues, "error", "version_invalid",
               f"x402Version={_echo(version)}; buyers implement "
               "integer 1 or 2")
        version = 1

    if isinstance(body.get("error"), str) and body["error"].strip():
        score += 5
    elif "error" in body and body["error"] is not None:
        _issue(issues, "error", "error_field_invalid",
               "'error' field must be a human-readable string")
    else:
        _issue(issues, "info", "error_field_missing",
               "no human-readable 'error' field for unpaid callers")

    top_resource = None
    if version == 2:
        resource = body.get("resource")
        if isinstance(resource, dict) and isinstance(
                resource.get("url"), str):
            top_resource = resource["url"]
            # Always validate the top resource, even when offers
            # carry their own (buyers read the top one first).
            _check_resource(issues, "resource", top_resource)
            for field in ("description", "mimeType"):
                if field in resource and not isinstance(
                        resource[field], str):
                    _issue(issues, "error", "v2_resource_invalid",
                           f"resource.{field} must be a string")
            mime = resource.get("mimeType")
            if isinstance(mime, str) and not re.fullmatch(
                    r"[A-Za-z0-9!#$&^_.+-]+/[A-Za-z0-9!#$&^_.+-]+(;.*)?", mime.strip()):
                _issue(issues, "warning", "mimetype_invalid",
                       "resource.mimeType is not a media type string")
        else:
            _issue(issues, "error", "v2_resource_missing",
                   "x402 v2 bodies carry a top-level resource object "
                   "with a url")
    top_has_error = any(i["severity"] == "error" for i in issues)

    accepts = body.get("accepts")
    if not isinstance(accepts, list) or not accepts:
        _issue(issues, "error", "accepts_empty",
               "accepts missing or empty; nothing for a buyer to pay")
        return {"score": score, "payable": False, "issues": issues,
                "offers": 0, "offer_verdicts": []}

    score += 15
    if len(accepts) > MAX_OFFERS:
        _issue(issues, "error", "accepts_too_many",
               f"accepts has {len(accepts)} offers; only the first "
               f"{MAX_OFFERS} were audited")
        top_has_error = True
    seen = set()
    seen_terms = {}
    total_issues = len(issues)
    verdicts = []
    for i, offer in enumerate(accepts[:MAX_OFFERS]):
        offer_issues = []
        pts, payable = _check_offer(offer, i, offer_issues, version,
                                    top_resource)
        try:
            key = json.dumps(offer, sort_keys=True)
        except (TypeError, ValueError, RecursionError):
            key = None
        if key is not None:
            if key in seen:
                _issue(offer_issues, "warning", "duplicate_offer",
                       f"accepts[{i}] duplicates an earlier offer")
            seen.add(key)
        if isinstance(offer, dict):
            terms_key = json.dumps(
                [offer.get("scheme"), offer.get("network"),
                 offer.get("asset")], sort_keys=True, default=str)
            terms_val = (offer.get("payTo"),
                         str(offer.get("maxAmountRequired",
                                       offer.get("amount"))))
            if terms_key in seen_terms and \
                    seen_terms[terms_key] != terms_val:
                _issue(offer_issues, "error", "conflicting_offer",
                       f"accepts[{i}] same scheme/network/asset as an "
                       "earlier offer but different payTo/amount")
            seen_terms.setdefault(terms_key, terms_val)
        if any(x["severity"] == "error" for x in offer_issues):
            payable = False
        verdicts.append({"index": i, "score": pts, "payable": payable,
                         "codes": [x["code"] for x in offer_issues]})
        total_issues += len(offer_issues)
        for item in offer_issues:
            _issue(issues, item["severity"], item["code"], item["message"])

    payable_offers = [v for v in verdicts if v["payable"]]
    best = max((v["score"] for v in payable_offers), default=None)
    if best is None:
        best = max(v["score"] for v in verdicts)
    payable = bool(payable_offers) and not top_has_error
    final = min(score + best, 100)
    final -= 5 * sum(1 for i in issues if i["code"] in
                     ("duplicate_offer", "conflicting_offer"))
    if not payable:
        final = min(final, 49)  # score band never contradicts payable
    result = {"score": final, "payable": payable,
              "payable_offer": payable_offers[0]["index"]
              if payable else None,
              "payable_basis": "structural_only",
              "issues": issues, "offers": len(accepts),
              "offer_verdicts": verdicts}
    if total_issues > len(issues):
        result["issues_truncated"] = True
        result["issues_dropped"] = total_issues - len(issues)
    return result


def _fail(code, message):
    print(json.dumps({"score": 0, "payable": False, "offers": 0,
                      "offer_verdicts": [],
                      "issues": [{"severity": "error", "code": code,
                                  "message": message}]}, indent=2))
    return 2


def main(argv):
    if len(argv) > 2:
        return _fail("usage", "usage: auditor.py [body.json]")
    try:
        if len(argv) == 2:
            with open(argv[1], "rb") as fh:
                raw = fh.read(MAX_INPUT_BYTES + 1)
        else:
            raw = sys.stdin.buffer.read(MAX_INPUT_BYTES + 1)
    except OSError as exc:
        return _fail("input_unreadable", str(exc))
    if len(raw) > MAX_INPUT_BYTES:
        return _fail("input_too_large",
                     f"input exceeds {MAX_INPUT_BYTES} bytes")
    try:
        body = loads_strict(raw.decode("utf-8-sig"))
    except (ValueError, UnicodeDecodeError, RecursionError) as exc:
        return _fail("invalid_json", str(exc))
    result = audit(body)
    print(json.dumps(result, indent=2))
    return 0 if result["payable"] else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
